package cimp

import "strings"

// Format normalizes CRLF/control characters and optionally wraps lines to the 69-char Type B ceiling.
func Format(raw []byte, wrap69 bool) ([]byte, error) {
	if _, err := ParseEnvelope(raw); err != nil {
		return nil, err
	}
	lines := NormalizeLines(raw)
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if ln == "" {
			continue
		}
		if !wrap69 || len(ln) <= 69 {
			out = append(out, ln)
			continue
		}
		wrapped := wrapLine69(ln)
		out = append(out, wrapped...)
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

func wrapLine69(ln string) []string {
	var res []string
	rem := ln
	first := true
	for len(rem) > 69 {
		cut := strings.LastIndex(rem[:69], "/")
		if cut <= 1 {
			cut = 69
		}
		res = append(res, rem[:cut])
		rest := rem[cut:]
		if !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		if !first && !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		rem = rest
		first = false
	}
	if rem != "" {
		res = append(res, rem)
	}
	return res
}
