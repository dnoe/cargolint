package cimp

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// Format normalizes CRLF/control characters and optionally wraps lines to the 69-char Type B ceiling.
func Format(raw []byte, wrap69 bool) ([]byte, error) {
	lines := NormalizeLines(raw)
	if _, err := parseEnvelopeLines(lines, len(bytes.TrimSpace(raw)) > 0); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(lines))
	inHeaderAddrs := false
	seenBody := false
	inAckEcho := false

	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		if isTypeBFramingEnd(trimmed) || isTypeBFramingStart(trimmed) {
			inHeaderAddrs = false
			seenBody = false
			inAckEcho = false
			out = append(out, ln)
			continue
		}
		if reTypeBPrio.MatchString(trimmed) && !inAckEcho {
			inHeaderAddrs = true
			seenBody = false
		} else if !seenBody {
			if strings.HasPrefix(trimmed, ".") {
				inHeaderAddrs = false
			} else if isFormatMsgStart(trimmed) {
				inHeaderAddrs = false
				seenBody = true
				if m := reMsgVersioned.FindStringSubmatch(trimmed); len(m) == 3 && (m[1] == "FNA" || m[1] == "FMA") {
					inAckEcho = true
				}
			}
		} else if !inAckEcho && isFormatMsgStart(trimmed) && !opMsgTypes[trimmed] {
			inHeaderAddrs = false
			if m := reMsgVersioned.FindStringSubmatch(trimmed); len(m) == 3 && (m[1] == "FNA" || m[1] == "FMA") {
				inAckEcho = true
			}
		}
		if !wrap69 || len(ln) <= 69 {
			out = append(out, ln)
			continue
		}
		if inHeaderAddrs {
			out = append(out, wrapTypeBAddressLine69(trimmed)...)
			continue
		}
		out = append(out, wrapLine69(ln)...)
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

func isFormatMsgStart(ln string) bool {
	if isMsgStartLine(ln) {
		return true
	}
	return reMsgVersioned.MatchString(ln)
}

// utf8Floor returns the largest valid UTF-8 rune boundary <= maxBytes in s.
// If maxBytes cuts inside a multi-byte rune at the start of s, it returns the full first rune length.
func utf8Floor(s string, maxBytes int) int {
	if maxBytes >= len(s) {
		return len(s)
	}
	if maxBytes <= 0 {
		return 0
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	if i == 0 {
		_, size := utf8.DecodeRuneInString(s)
		if size <= 0 {
			return 1
		}
		return size
	}
	return i
}

// wrapTypeBAddressLine69 wraps space-separated SITA/ARINC Type B recipient address lines at <= 69 chars
// without injecting Cargo-IMP '/' continuation prefixes.
func wrapTypeBAddressLine69(ln string) []string {
	toks := strings.Fields(ln)
	if len(toks) == 0 {
		return nil
	}
	var res []string
	cur := ""
	appendOversized := func(tok string) {
		for pos := 0; pos < len(tok); {
			n := utf8Floor(tok[pos:], 69)
			if n <= 0 {
				n = 1
			}
			res = append(res, tok[pos:pos+n])
			pos += n
		}
	}
	for _, tok := range toks {
		if len(tok) > 69 {
			if cur != "" {
				res = append(res, cur)
				cur = ""
			}
			appendOversized(tok)
			continue
		}
		if cur == "" {
			cur = tok
		} else if len(cur)+1+len(tok) <= 69 {
			cur += " " + tok
		} else {
			res = append(res, cur)
			cur = tok
		}
	}
	if cur != "" {
		res = append(res, cur)
	}
	return res
}

// wrapLine69 wraps a Cargo-IMP line to <= 69 bytes per line in O(N) time and O(N) space,
// preserving valid UTF-8 rune boundaries and /NG/ / /NC/ free-text subfield prefixes.
func wrapLine69(ln string) []string {
	if len(ln) <= 69 {
		return []string{ln}
	}
	var res []string
	var buf strings.Builder
	pos := 0
	prefix := ""

	emit := func(pfx, seg string) {
		buf.Reset()
		buf.WriteString(pfx)
		buf.WriteString(seg)
		res = append(res, buf.String())
	}

	for pos < len(ln) {
		remLen := len(ln) - pos
		if len(prefix)+remLen <= 69 {
			emit(prefix, ln[pos:])
			break
		}

		maxBody := 69 - len(prefix)
		if maxBody <= 0 {
			prefix = "/"
			maxBody = 68
		}
		// Limit window slice strictly to maxBody+1 bytes so every scan is O(1).
		winLen := maxBody + 1
		if winLen > remLen {
			winLen = remLen
		}
		win := ln[pos : pos+winLen]

		// 1. Inside a tagged RTD free-text subfield (/NG/ or /NC/), wrap on whitespace
		//    while keeping the prefix unless a known RTD subfield tag starts within the window.
		if prefix == "/NG/" || prefix == "/NC/" {
			if nextTag := findRTDTagBoundary(win); nextTag >= 0 && nextTag <= maxBody {
				emit(prefix, win[:nextTag])
				pos += nextTag
				prefix = ""
				continue
			}
			cut := strings.LastIndexByte(win, ' ')
			if cut > 0 && cut <= maxBody {
				emit(prefix, strings.TrimRight(win[:cut], " "))
				pos += cut
				for pos < len(ln) && ln[pos] == ' ' {
					pos++
				}
				continue
			}
			cut = utf8Floor(ln[pos:pos+winLen], maxBody)
			if cut <= 0 {
				cut = 1
			}
			emit(prefix, ln[pos:pos+cut])
			pos += cut
			continue
		}
		if prefix == "" {
			if tagPfx, ok := freeTextSubfieldPrefix(ln[pos:]); ok {
				prefix = tagPfx
				pos += len(tagPfx)
				continue
			}
		}

		// 2. Tagged free-text lines (OSI/, SSR/, TXT/) wrap on whitespace with '/'.
		if prefix == "" && isFreeTextTaggedLine(win) {
			spaceCut := strings.LastIndexByte(win, ' ')
			if spaceCut > 4 && spaceCut <= maxBody {
				emit("", strings.TrimRight(win[:spaceCut], " "))
				pos += spaceCut
				for pos < len(ln) && ln[pos] == ' ' {
					pos++
				}
				prefix = "/"
				continue
			}
			cut := utf8Floor(ln[pos:pos+winLen], maxBody)
			if cut <= 0 {
				cut = 1
			}
			emit("", ln[pos:pos+cut])
			pos += cut
			if pos < len(ln) && ln[pos] == '/' {
				prefix = ""
			} else {
				prefix = "/"
			}
			continue
		}

		// 3. Prefer splitting at a '/' subfield boundary at or before column 69.
		//    If '/NG/' or '/NC/' begins within the window before the chosen cut, cut right before
		//    it so step 1 wraps the entire free-text value preserving the tag on continuations.
		//    Likewise, if cutting immediately after '/NG' or '/NC' would orphan the tag from its value,
		//    cut before '/NG/' or '/NC/' instead.
		cut := strings.LastIndexByte(win, '/')
		if cut > maxBody {
			cut = strings.LastIndexByte(win[:maxBody], '/')
		}
		if cut >= 3 && (win[cut-3:cut] == "/NG" || win[cut-3:cut] == "/NC") {
			cut = cut - 3
		}
		if prefix == "" {
			if ngIdx := strings.Index(win, "/NG/"); ngIdx > 4 && ngIdx < cut {
				cut = ngIdx
			} else if ncIdx := strings.Index(win, "/NC/"); ncIdx > 4 && ncIdx < cut {
				cut = ncIdx
			}
		}
		// Never leave prefix + seg exceeding 69 bytes; ensure forward progress.
		minCut := 1
		if prefix == "" && len(win) >= 4 && isAlphaPrefix3(win) && win[3] == '/' {
			minCut = 4
		}
		if cut > minCut && cut <= maxBody {
			emit(prefix, win[:cut])
			pos += cut
			if pos < len(ln) && ln[pos] == '/' {
				prefix = ""
			} else {
				prefix = "/"
			}
			continue
		}

		// 4. Leading-slash free-text continuation lines without '/' boundaries:
		//    prefer breaking on a word boundary before falling back to hard UTF-8 wrap.
		spaceCut := strings.LastIndexByte(win, ' ')
		if spaceCut > minCut && spaceCut <= maxBody {
			emit(prefix, strings.TrimRight(win[:spaceCut], " "))
			pos += spaceCut
			for pos < len(ln) && ln[pos] == ' ' {
				pos++
			}
			prefix = "/"
			continue
		}

		// 5. Unbroken token >69 bytes: hard-wrap on UTF-8 rune boundary.
		hardCut := utf8Floor(ln[pos:pos+winLen], maxBody)
		if hardCut <= 0 {
			hardCut = 1
		}
		emit(prefix, ln[pos:pos+hardCut])
		pos += hardCut
		if pos < len(ln) && ln[pos] == '/' {
			prefix = ""
		} else {
			prefix = "/"
		}
	}
	return res
}

func findRTDTagBoundary(s string) int {
	for i := 0; i+4 <= len(s); i++ {
		if s[i] == '/' && s[i+3] == '/' {
			switch s[i+1 : i+3] {
			case "NC", "ND", "NG", "NH", "NM", "NS", "NV", "NU", "NO", "NW":
				return i
			}
		}
	}
	return -1
}

func isFreeTextTaggedLine(s string) bool {
	return strings.HasPrefix(s, "OSI/") || strings.HasPrefix(s, "SSR/") || strings.HasPrefix(s, "TXT/")
}

func freeTextSubfieldPrefix(s string) (string, bool) {
	if strings.HasPrefix(s, "/NG/") {
		return "/NG/", true
	}
	if strings.HasPrefix(s, "/NC/") {
		return "/NC/", true
	}
	return "", false
}
