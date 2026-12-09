// Package redact implements deterministic, checksum-preserving PII redaction
// for BAI2 and SWIFT MT940 bank statements.
package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/dnoe/r88lint/pkg/lexer"
)

const defaultSeed = "r88lint-default-redaction-salt-v1"

// Options configures deterministic redaction.
type Options struct {
	Seed string
}

// Format identifies the statement format detected for redaction.
type Format string

const (
	FormatBAI2  Format = "bai2"
	FormatMT940 Format = "mt940"
)

// SniffFormat determines whether raw input is BAI2 or MT940.
func SniffFormat(raw []byte) Format {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if bytes.HasPrefix(trimmed, []byte("01,")) {
		return FormatBAI2
	}
	if bytes.HasPrefix(trimmed, []byte("{1:")) || bytes.HasPrefix(trimmed, []byte("{4:")) || bytes.HasPrefix(trimmed, []byte(":20:")) {
		return FormatMT940
	}
	// Secondary scan for :20: or :60F: in first 512 bytes.
	head := trimmed
	if len(head) > 512 {
		head = head[:512]
	}
	if bytes.Contains(head, []byte("\n:20:")) || bytes.Contains(head, []byte("\n:60F:")) {
		return FormatMT940
	}
	return FormatBAI2
}

// RedactAuto detects BAI2 or MT940 and writes the redacted statement to w.
func RedactAuto(r io.Reader, w io.Writer, opts Options) (Format, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return "", fmt.Errorf("read input: %w", err)
	}
	fmtType := SniffFormat(raw)
	switch fmtType {
	case FormatMT940:
		return FormatMT940, RedactMT940(bytes.NewReader(raw), w, opts)
	default:
		return FormatBAI2, RedactBAI2(bytes.NewReader(raw), w, opts)
	}
}

// RedactBAI2 masks sender/receiver IDs, account numbers, bank/customer references,
// and Record 88 narrative continuations on 16 records while preserving column-80
// limits, record counts, and exact 49/98/99 monetary checksums.
func RedactBAI2(r io.Reader, w io.Writer, opts Options) error {
	stream, err := lexer.TokenizeBAI2(r)
	if err != nil {
		return err
	}
	seed := opts.Seed
	if seed == "" {
		seed = defaultSeed
	}
	le := stream.LineEnd

	var out strings.Builder
	for _, rec := range stream.Records {
		line := redactBAI2Record(rec, seed)
		out.WriteString(line)
		out.WriteString(le)

		for idx, cont := range rec.Continuations {
			cline := redactBAI2Continuation(rec.Code, cont, idx, seed)
			out.WriteString(cline)
			out.WriteString(le)
		}
	}

	_, err = io.WriteString(w, out.String())
	return err
}

func redactBAI2Record(rec lexer.BAI2Record, seed string) string {
	slash := ""
	if rec.HasSlash {
		slash = "/"
	}
	origLen := len(rec.Body) + len(slash)
	fields := make([]string, len(rec.Fields))
	copy(fields, rec.Fields)

	switch rec.Code {
	case "01":
		redactPairAndFit(fields, 1, "SND", 2, "RCV", seed, slash, origLen)
	case "02":
		redactPairAndFit(fields, 1, "RCV", 2, "ORG", seed, slash, origLen)
	case "03":
		if len(fields) > 1 && fields[1] != "" {
			origAcct := fields[1]
			fields[1] = token("ACT", origAcct, seed, 10)
			// Never truncate trailing monetary summary fields on record 03;
			// shrink the account token to original width when needed for col-80.
			if origLen <= 80 && joinedLen(fields, slash) > 80 {
				fields[1] = fitToken("ACT", origAcct, seed, len(origAcct))
			}
		}
	case "16":
		if len(fields) >= 4 {
			_, nextIdx, _ := lexer.ConsumeFundsFields(fields, 3)
			var origBR, origCR string
			if nextIdx < len(fields) && fields[nextIdx] != "" {
				origBR = fields[nextIdx]
				fields[nextIdx] = token("BRF", origBR, seed, 8)
			}
			if nextIdx+1 < len(fields) && fields[nextIdx+1] != "" {
				origCR = fields[nextIdx+1]
				fields[nextIdx+1] = token("CRF", origCR, seed, 8)
			}
			if nextIdx+2 < len(fields) {
				origText := strings.Join(fields[nextIdx+2:], ",")
				if origText != "" {
					fields = append(fields[:nextIdx+2], token("TXT", origText, seed, 12))
				}
			}
			if joinedLen(fields, slash) > 80 {
				// First trim only the non-monetary TXT token to respect col-80.
				if nextIdx+2 < len(fields) && fields[nextIdx+2] != "" {
					excess := joinedLen(fields, slash) - 80
					txt := fields[nextIdx+2]
					if excess >= len(txt) {
						fields[nextIdx+2] = ""
					} else {
						fields[nextIdx+2] = txt[:len(txt)-excess]
					}
				}
				if origLen <= 80 && joinedLen(fields, slash) > 80 {
					if origBR != "" {
						fields[nextIdx] = fitToken("BRF", origBR, seed, len(origBR))
					}
					if joinedLen(fields, slash) > 80 && origCR != "" {
						fields[nextIdx+1] = fitToken("CRF", origCR, seed, len(origCR))
					}
				}
			}
		}
	case "49", "98", "99":
		return rec.Raw
	}

	return strings.Join(fields, ",") + slash
}

func joinedLen(fields []string, slash string) int {
	return len(strings.Join(fields, ",")) + len(slash)
}

func redactPairAndFit(fields []string, idx1 int, p1 string, idx2 int, p2, seed, slash string, origLen int) {
	var orig1, orig2 string
	if len(fields) > idx1 && fields[idx1] != "" {
		orig1 = fields[idx1]
		fields[idx1] = token(p1, orig1, seed, 8)
	}
	if len(fields) > idx2 && fields[idx2] != "" {
		orig2 = fields[idx2]
		fields[idx2] = token(p2, orig2, seed, 8)
	}
	if origLen <= 80 && joinedLen(fields, slash) > 80 {
		if orig1 != "" {
			fields[idx1] = fitToken(p1, orig1, seed, len(orig1))
		}
		if joinedLen(fields, slash) > 80 && orig2 != "" {
			fields[idx2] = fitToken(p2, orig2, seed, len(orig2))
		}
	}
}

func redactBAI2Continuation(parentCode string, cont lexer.BAI2Line, idx int, seed string) string {
	// Never alter 03 summary continuations because they hold monetary amounts/counts.
	if parentCode == "03" {
		return cont.Raw
	}
	slash := ""
	if cont.HasSlash {
		slash = "/"
	}
	payload := lexer.ContinuationPayload(cont.Body)
	if strings.TrimSpace(payload) == "" {
		return cont.Raw
	}
	return "88," + token(fmt.Sprintf("C%02d", idx+1), payload, seed, 16) + slash
}

// RedactMT940 masks :20:, :21:, :25:, :61: reference tails, and :86: narratives
// while preserving :60F:/:61:/:62F: dates, polarities, currencies, and amounts.
func RedactMT940(r io.Reader, w io.Writer, opts Options) error {
	stream, err := lexer.TokenizeMT940(r)
	if err != nil {
		return err
	}
	seed := opts.Seed
	if seed == "" {
		seed = defaultSeed
	}
	le := stream.LineEnd

	var out strings.Builder
	for i, stmt := range stream.Statements {
		if stmt.Header != "" {
			for _, hl := range strings.Split(stmt.Header, "\n") {
				if idx := strings.Index(hl, "{4:"); idx >= 0 {
					out.WriteString(hl[:idx+3])
					out.WriteString(le)
				} else {
					out.WriteString(hl)
					out.WriteString(le)
				}
			}
		}
		for _, tag := range stmt.Tags {
			switch tag.Tag {
			case "20":
				out.WriteString(":20:" + token("REF", tag.Value, seed, 10) + le)
			case "21":
				out.WriteString(":21:" + token("REL", tag.Value, seed, 10) + le)
			case "25":
				out.WriteString(":25:" + token("IBAN", tag.Value, seed, 12) + le)
			case "61":
				out.WriteString(":61:" + redactMT940Line61(tag.Value, seed) + le)
			case "86":
				out.WriteString(":86:" + token("NARR", tag.Value, seed, 16) + le)
			default:
				for _, rl := range tag.RawLines {
					out.WriteString(rl + le)
				}
			}
		}
		if stmt.Trailer != "" {
			out.WriteString(stmt.Trailer + le)
		} else if i < len(stream.Statements)-1 && stmt.Header != "" {
			out.WriteString("-" + le)
		}
	}

	_, err = io.WriteString(w, out.String())
	return err
}

func redactMT940Line61(val string, seed string) string {
	lines := strings.Split(val, "\n")
	first := strings.TrimSpace(lines[0])
	if len(first) < 12 {
		return token("RAW61", val, seed, 12)
	}
	pos := 6
	if pos+4 <= len(first) && isDigits(first[pos:pos+4]) {
		pos += 4
	}
	switch {
	case pos+2 <= len(first) && (first[pos:pos+2] == "RC" || first[pos:pos+2] == "RD"):
		pos += 2
	case pos < len(first) && (first[pos] == 'C' || first[pos] == 'D'):
		pos++
	default:
		return token("RAW61", val, seed, 12)
	}
	if pos < len(first) && ((first[pos] >= 'A' && first[pos] <= 'Z') || (first[pos] >= 'a' && first[pos] <= 'z')) {
		pos++
	}
	for pos < len(first) && ((first[pos] >= '0' && first[pos] <= '9') || first[pos] == ',' || first[pos] == '.') {
		pos++
	}
	// Preserve 4-char SWIFT tx type (e.g. NTRF, NMSC).
	if pos+4 <= len(first) {
		pos += 4
	} else {
		pos = len(first)
	}
	prefix := first[:pos]
	refTail := strings.TrimSpace(first[pos:])
	if len(lines) > 1 {
		refTail = strings.TrimSpace(refTail + " " + strings.Join(lines[1:], " "))
	}
	if refTail == "" {
		return prefix
	}
	return prefix + token("R", refTail, seed, 8)
}

func digestHex(prefix, input, seed string) string {
	h := sha256.New()
	h.Write([]byte(seed))
	h.Write([]byte{0})
	h.Write([]byte(prefix))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(input)))
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

func token(prefix, input, seed string, hexLen int) string {
	sum := digestHex(prefix, input, seed)
	return prefix + "_" + sum[:min(hexLen, len(sum))]
}

func fitToken(prefix, input, seed string, maxLen int) string {
	sum := digestHex(prefix, input, seed)
	if maxLen <= 1 {
		return sum[:1]
	}
	return prefix[:1] + sum[:min(maxLen-1, len(sum))]
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
