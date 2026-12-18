package cimp

import (
	"bytes"
	"strings"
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

	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		if !seenBody {
			if reTypeBPrio.MatchString(trimmed) {
				inHeaderAddrs = true
			} else if strings.HasPrefix(trimmed, ".") || isMsgStartLine(trimmed) {
				inHeaderAddrs = false
				if isMsgStartLine(trimmed) {
					seenBody = true
				}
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

// wrapTypeBAddressLine69 wraps space-separated SITA/ARINC Type B recipient address lines at <= 69 chars
// without injecting Cargo-IMP '/' continuation prefixes.
func wrapTypeBAddressLine69(ln string) []string {
	toks := strings.Fields(ln)
	if len(toks) == 0 {
		return nil
	}
	var res []string
	cur := toks[0]
	for _, tok := range toks[1:] {
		if len(cur)+1+len(tok) <= 69 {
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

func wrapLine69(ln string) []string {
	var res []string
	rem := ln
	for len(rem) > 69 {
		// 1. If this segment is already a tagged RTD free-text subfield (/NG/<text> or /NC/<text>)
		//    whose text extends past col 69 (even if followed by /NH/...), wrap on whitespace preserving /NG/ or /NC/.
		if prefix, ok := freeTextSubfieldPrefix(rem); ok {
			body := rem[len(prefix):]
			nextSlash := strings.IndexByte(body, '/')
			if nextSlash < 0 || len(prefix)+nextSlash > 69 {
				maxBody := 69 - len(prefix)
				cut := strings.LastIndexByte(body[:maxBody+1], ' ')
				if cut <= 0 {
					cut = maxBody
				}
				res = append(res, prefix+strings.TrimRight(body[:cut], " "))
				rest := strings.TrimLeft(body[cut:], " ")
				if rest == "" {
					rem = ""
					break
				}
				rem = prefix + rest
				continue
			}
		}

		// 2. Wrap tagged free-text lines (OSI/, SSR/, TXT/) on whitespace using standard '/'
		//    continuation lines so internal '/' tokens don't produce bare tag lines like "OSI" or "TXT".
		if isFreeTextTaggedLine(rem) {
			windowEnd := 70
			if windowEnd > len(rem) {
				windowEnd = len(rem)
			}
			spaceCut := strings.LastIndexByte(rem[:windowEnd], ' ')
			if spaceCut > 4 {
				res = append(res, strings.TrimRight(rem[:spaceCut], " "))
				rest := strings.TrimLeft(rem[spaceCut:], " ")
				if rest == "" {
					rem = ""
					break
				}
				rem = "/" + rest
				continue
			}
			res = append(res, rem[:69])
			rest := rem[69:]
			if !strings.HasPrefix(rest, "/") {
				rest = "/" + rest
			}
			rem = rest
			continue
		}

		// 3. Prefer splitting at a '/' subfield boundary at or before column 69.
		//    Special case: if cutting immediately after '/NG' or '/NC' would orphan the tag from its value,
		//    cut before '/NG/' or '/NC/' instead so the tag stays attached to its text on the next line.
		windowEnd := 70
		if windowEnd > len(rem) {
			windowEnd = len(rem)
		}
		cut := strings.LastIndexByte(rem[:windowEnd], '/')
		if cut >= 3 && (rem[cut-3:cut] == "/NG" || rem[cut-3:cut] == "/NC") {
			cut = cut - 3
		}
		minCut := 1
		if len(rem) >= 4 && isAlphaPrefix3(rem) && rem[3] == '/' {
			minCut = 4
		}

		if cut > minCut {
			res = append(res, rem[:cut])
			rest := rem[cut:]
			if !strings.HasPrefix(rest, "/") {
				rest = "/" + rest
			}
			rem = rest
			continue
		}

		// 4. Leading-slash free-text continuation lines without '/' boundaries:
		//    prefer breaking on a word boundary (space) before falling back to hard column-69 cut.
		spaceCut := strings.LastIndexByte(rem[:windowEnd], ' ')
		if spaceCut > minCut {
			res = append(res, strings.TrimRight(rem[:spaceCut], " "))
			rest := strings.TrimLeft(rem[spaceCut:], " ")
			if rest == "" {
				rem = ""
				break
			}
			rem = "/" + rest
			continue
		}

		// 5. Unbroken single token >69 chars: hard-wrap at 69 chars to guarantee Type B column limit.
		res = append(res, rem[:69])
		rest := rem[69:]
		if !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		rem = rest
	}
	if rem != "" {
		res = append(res, rem)
	}
	return res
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
