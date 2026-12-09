package cimp

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
)

var (
	ErrEmptyMessage     = errors.New("empty Cargo-IMP message")
	ErrUnknownMsgHeader = errors.New("missing or unrecognized Cargo-IMP / Type B message header")
)

var (
	reMsgVersioned = regexp.MustCompile(`^([A-Z]{3})/([0-9]{1,2})$`)
	reTypeBPrio    = regexp.MustCompile(`^(QK|QU|QD|QN|QS|QP)(?:\s+[A-Z0-9]{7,8})+$`)
	reTypeBAddrRow = regexp.MustCompile(`^[A-Z0-9]{7,8}(?:\s+[A-Z0-9]{7,8})*$`)
	reTypeBOrigin  = regexp.MustCompile(`^\.[A-Z0-9]{7,8}(?:/[A-Z0-9]{1,8})?(?:\s+[A-Z0-9/]{2,16})*$`)
	reAWBExtract   = regexp.MustCompile(`(?:^|[\s/])([0-9]{3})[- ]?([0-9]{7})([0-9])(?:$|[A-Z/\s])`)
	opMsgTypes     = map[string]bool{"MVT": true, "LDM": true, "UCM": true, "CPM": true, "LIR": true}
)

func isTypeBFramingStart(ln string) bool {
	return ln == "ZCZC" || strings.HasPrefix(ln, "ZCZC ")
}

func isTypeBFramingEnd(ln string) bool {
	return ln == "=" || ln == "==" || ln == "====" || ln == "NNNN"
}

// NormalizeLines strips UTF-8 BOM, SOH/STX/ETX control characters, and normalizes CRLF to LF.
func NormalizeLines(raw []byte) []string {
	b := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	s := string(b)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.Map(func(r rune) rune {
		if r == 0x01 || r == 0x02 || r == 0x03 || r == 0x00 {
			return -1
		}
		return r
	}, s)
	rawLines := strings.Split(s, "\n")
	out := make([]string, 0, len(rawLines))
	for _, ln := range rawLines {
		trimmed := strings.TrimRight(ln, " \t")
		out = append(out, trimmed)
	}
	return out
}

// SplitMessages splits a multi-message SITA/ARINC Type B digest into individual message buffers.
func SplitMessages(raw []byte) [][]byte {
	b := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	// First split on ASCII ETX (0x03) if present.
	if bytes.IndexByte(b, 0x03) >= 0 {
		parts := bytes.Split(b, []byte{0x03})
		var msgs [][]byte
		for _, p := range parts {
			if len(bytes.TrimSpace(p)) > 0 {
				msgs = append(msgs, bytes.TrimSpace(p))
			}
		}
		if len(msgs) > 0 {
			return msgs
		}
	}

	lines := NormalizeLines(b)
	var msgs [][]byte
	var cur []string
	hasBody := false

	flush := func() {
		for len(cur) > 0 && strings.TrimSpace(cur[0]) == "" {
			cur = cur[1:]
		}
		for len(cur) > 0 && strings.TrimSpace(cur[len(cur)-1]) == "" {
			cur = cur[:len(cur)-1]
		}
		if len(cur) > 0 {
			msgs = append(msgs, []byte(strings.Join(cur, "\n")))
		}
		cur = nil
		hasBody = false
	}

	for i := 0; i < len(lines); i++ {
		ln := strings.TrimSpace(lines[i])
		if isTypeBFramingEnd(ln) {
			if len(cur) > 0 {
				flush()
			}
			continue
		}
		if isTypeBFramingStart(ln) {
			if hasBody && len(cur) > 0 {
				flush()
			}
			cur = append(cur, lines[i])
			continue
		}
		if ln == "" {
			if len(cur) > 0 {
				cur = append(cur, "")
			}
			continue
		}
		if hasBody && (reTypeBPrio.MatchString(ln) || isMsgStartLine(ln)) {
			flush()
		}
		if reMsgVersioned.MatchString(ln) || opMsgTypes[ln] {
			hasBody = true
		}
		cur = append(cur, lines[i])
	}
	if len(cur) > 0 {
		flush()
	}
	return msgs
}

func isMsgStartLine(ln string) bool {
	if m := reMsgVersioned.FindStringSubmatch(ln); len(m) == 3 {
		switch m[1] {
		case "FWB", "FHL", "FSU", "FFM", "FFR", "FFA", "FVA", "FVR", "FSA", "FMA", "FNA":
			return true
		}
	}
	return opMsgTypes[ln]
}

// ParseEnvelope parses a single Cargo-IMP or operational Type B message into an Envelope.
func ParseEnvelope(raw []byte) (*Envelope, error) {
	lines := NormalizeLines(raw)
	// Trim leading/trailing blank lines and SITA/ARINC ZCZC / NNNN framing while preserving 1-based line numbers.
	start := 0
	for start < len(lines) {
		t := strings.TrimSpace(lines[start])
		if t == "" || isTypeBFramingStart(t) {
			start++
			continue
		}
		break
	}
	end := len(lines)
	for end > start {
		t := strings.TrimSpace(lines[end-1])
		if t == "" || isTypeBFramingEnd(t) {
			end--
			continue
		}
		break
	}
	if start >= end {
		if len(bytes.TrimSpace(raw)) > 0 {
			// Input contained only Type B framing tokens (e.g. ZCZC / NNNN) without a message header.
			for _, ln := range lines {
				t := strings.TrimSpace(ln)
				if isTypeBFramingStart(t) || isTypeBFramingEnd(t) {
					return nil, ErrUnknownMsgHeader
				}
			}
		}
		return nil, ErrEmptyMessage
	}

	env := &Envelope{}
	idx := start

	// Optional Type B addressing header:
	//   Priority + 1..4 lines of 7-8 char recipient addresses, followed by .ORIGIN [DDHHMM[/CSN] [SIG]].
	firstTrim := strings.TrimSpace(lines[idx])
	if reTypeBPrio.MatchString(firstTrim) {
		toks := strings.Fields(firstTrim)
		hdr := &TypeBHeader{
			Priority:   toks[0],
			Recipients: append([]string(nil), toks[1:]...),
		}
		idx++
		// Up to 3 additional recipient continuation lines before .ORIGIN or message start.
		for extraRows := 0; extraRows < 3 && idx < end; extraRows++ {
			cand := strings.TrimSpace(lines[idx])
			if cand == "" || strings.HasPrefix(cand, ".") || isMsgStartLine(cand) || !reTypeBAddrRow.MatchString(cand) {
				break
			}
			hdr.Recipients = append(hdr.Recipients, strings.Fields(cand)...)
			idx++
		}
		if idx < end {
			origTrim := strings.TrimSpace(lines[idx])
			if reTypeBOrigin.MatchString(origTrim) {
				parseOriginInto(origTrim, hdr)
				idx++
			}
		}
		env.Header = hdr
	} else if reTypeBOrigin.MatchString(firstTrim) {
		hdr := &TypeBHeader{}
		parseOriginInto(firstTrim, hdr)
		env.Header = hdr
		idx++
	}

	for idx < end && strings.TrimSpace(lines[idx]) == "" {
		idx++
	}
	if idx >= end {
		return nil, ErrUnknownMsgHeader
	}

	msgLine := strings.TrimSpace(lines[idx])
	if m := reMsgVersioned.FindStringSubmatch(msgLine); len(m) == 3 {
		env.MessageType = m[1]
		env.Version = m[2]
	} else if opMsgTypes[msgLine] {
		env.MessageType = msgLine
	} else {
		return nil, ErrUnknownMsgHeader
	}

	var curSection string
	for i := idx; i < end; i++ {
		rawLine := lines[i]
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		ln := Line{
			Number: i + 1,
			Raw:    rawLine,
		}
		if i == idx {
			ln.Section = env.MessageType
			ln.Fields = []string{trimmed}
			env.Lines = append(env.Lines, ln)
			continue
		}

		if strings.HasPrefix(trimmed, "/") {
			ln.IsContinuation = true
			ln.Section = curSection
			ln.Fields = strings.Split(trimmed[1:], "/")
		} else if env.MessageType == "MVT" || env.MessageType == "LDM" || env.MessageType == "UCM" {
			ln.Section = opLineSection(trimmed)
			curSection = ln.Section
			ln.Fields = strings.Split(trimmed, "/")
		} else {
			parts := strings.Split(trimmed, "/")
			ln.Fields = parts
			if len(parts) > 0 {
				cand := parts[0]
				if isSectionTag(cand) {
					ln.Section = cand
					curSection = cand
				} else if env.MessageType != "" && i == idx+1 {
					ln.Section = "AWB"
					curSection = "AWB"
				} else {
					ln.Section = cand
					curSection = cand
				}
			}
		}

		if env.AWB == nil && ln.Section != "AGT" && ln.Section != "OCI" && ln.Section != "SHP" && ln.Section != "CNE" {
			if awb, ok := extractFirstAWB(trimmed); ok {
				env.AWB = &awb
			}
		}
		env.Lines = append(env.Lines, ln)
	}

	return env, nil
}

func parseOriginInto(origTrim string, hdr *TypeBHeader) {
	parts := strings.Fields(strings.TrimPrefix(origTrim, "."))
	if len(parts) == 0 {
		return
	}
	orig := parts[0]
	if slash := strings.IndexByte(orig, '/'); slash > 0 {
		hdr.Origin = orig[:slash]
	} else {
		hdr.Origin = orig
	}
	if len(parts) > 1 {
		ts := parts[1]
		if slash := strings.IndexByte(ts, '/'); slash > 0 {
			ts = ts[:slash]
		}
		hdr.OriginTimestamp = ts
	}
}

func isSectionTag(tag string) bool {
	if len(tag) < 2 || len(tag) > 4 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		if tag[i] < 'A' || tag[i] > 'Z' {
			return false
		}
	}
	return true
}

func opLineSection(trimmed string) string {
	for _, prefix := range []string{"AD", "AA", "ED", "EA", "DL", "PX", "SI", "NI", "EO", "EB", "ULD", "BULK"} {
		if strings.HasPrefix(trimmed, prefix) {
			return prefix
		}
	}
	if len(trimmed) >= 2 && trimmed[0] == '-' {
		return "DEST"
	}
	return "OP"
}

func extractFirstAWB(s string) (AWB, bool) {
	m := reAWBExtract.FindStringSubmatch(s)
	if len(m) != 4 {
		return AWB{}, false
	}
	awb, err := ValidateAWB(m[1] + "-" + m[2] + m[3])
	if err != nil {
		return AWB{}, false
	}
	return awb, true
}
