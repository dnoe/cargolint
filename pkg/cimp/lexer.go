package cimp

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
)

var (
	ErrEmptyMessage       = errors.New("empty Cargo-IMP message")
	ErrUnknownMsgHeader   = errors.New("missing or unrecognized Cargo-IMP / Type B message header")
	ErrBatchLimitExceeded = errors.New("batch exceeds maximum of 250 messages")
)

// MaxBatchMessages bounds the maximum number of messages returned from a single Type B batch.
const MaxBatchMessages = 250

var (
	reMsgVersioned   = regexp.MustCompile(`^([A-Z]{3})/([0-9]{1,2})$`)
	reTypeBPrio      = regexp.MustCompile(`^(QK|QU|QD|QN|QS|QP|QX)(?:\s+[A-Z0-9]{7,8})+$`)
	reTypeBAddrRow   = regexp.MustCompile(`^[A-Z0-9]{7,8}(?:\s+[A-Z0-9]{7,8})*$`)
	reTypeBOrigin    = regexp.MustCompile(`^\.[A-Z0-9-]{1,10}(?:/[A-Z0-9-]{1,12})?(?:\s+[A-Z0-9/-]{2,20})*$`)
	reAWBExtract     = regexp.MustCompile(`(?:^|[\s/])([0-9]{3})[- ]?([0-9]{7})([0-9])(?:$|[A-Z/\s])`)
	reOpFlightHeader = regexp.MustCompile(`^[A-Z0-9]{2,3}[0-9]{1,4}/[0-9]{1,2}(?:\.[A-Z0-9-]+)*(?:\.[A-Z]{3})?\b`)
	opMsgTypes       = map[string]bool{"MVT": true, "LDM": true, "UCM": true, "CPM": true, "LIR": true, "FSR": true}
	knownMsgVersions = map[string][2]int{
		"FWB": {1, 17},
		"FHL": {1, 5},
		"FSU": {1, 17},
		"FFM": {1, 9},
		"FFR": {1, 8},
		"FFA": {1, 4},
		"FVA": {1, 2},
		"FVR": {1, 2},
		"FSA": {1, 17},
		"FMA": {1, 2},
		"FNA": {1, 2},
		"FBL": {1, 4},
		"FAD": {1, 2},
		"FZB": {1, 4},
		"FZC": {1, 4},
		"FSR": {1, 2},
	}
)

func isValidMsgTypeVersion(msgType, verStr string) bool {
	bounds, ok := knownMsgVersions[msgType]
	if !ok {
		return false
	}
	v := 0
	for i := 0; i < len(verStr); i++ {
		if verStr[i] < '0' || verStr[i] > '9' {
			return false
		}
		v = v*10 + int(verStr[i]-'0')
	}
	return v >= bounds[0] && v <= bounds[1]
}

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

// SplitMessages splits a multi-message SITA/ARINC Type B digest into individual message buffers,
// capped at MaxBatchMessages.
func SplitMessages(raw []byte) [][]byte {
	msgs, _ := splitMessages(raw, MaxBatchMessages)
	return msgs
}

// SplitMessagesBounded splits a multi-message SITA/ARINC Type B digest into individual message buffers,
// returning ErrBatchLimitExceeded if the digest contains more than maxMessages messages.
func SplitMessagesBounded(raw []byte, maxMessages int) ([][]byte, error) {
	if maxMessages <= 0 {
		maxMessages = MaxBatchMessages
	}
	msgs, exceeded := splitMessages(raw, maxMessages)
	if exceeded {
		return nil, ErrBatchLimitExceeded
	}
	return msgs, nil
}

func splitMessages(raw []byte, maxMessages int) ([][]byte, bool) {
	if maxMessages <= 0 {
		maxMessages = MaxBatchMessages
	}
	b := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	// First split on ASCII ETX (0x03) if present, then feed each frame through the line-based
	// Type B splitter so NNNN/ZCZC/QK spools containing ETX cannot merge messages or bypass maxMessages.
	if bytes.IndexByte(b, 0x03) >= 0 {
		var msgs [][]byte
		rem := b
		for len(rem) > 0 {
			var part []byte
			if idx := bytes.IndexByte(rem, 0x03); idx >= 0 {
				part = rem[:idx]
				rem = rem[idx+1:]
			} else {
				part = rem
				rem = nil
			}
			if len(bytes.TrimSpace(part)) == 0 {
				continue
			}
			budget := maxMessages - len(msgs)
			if budget <= 0 {
				return msgs, true
			}
			subMsgs, exceeded := splitMessagesLineFramed(part, budget)
			msgs = append(msgs, subMsgs...)
			if exceeded {
				return msgs, true
			}
		}
		if len(msgs) > 0 {
			return msgs, false
		}
	}

	return splitMessagesLineFramed(b, maxMessages)
}

func splitMessagesLineFramed(b []byte, maxMessages int) ([][]byte, bool) {

	var msgs [][]byte
	var cur []string
	hasBody := false
	inAckEcho := false
	curMsgType := ""

	flush := func() bool {
		for len(cur) > 0 && strings.TrimSpace(cur[0]) == "" {
			cur = cur[1:]
		}
		for len(cur) > 0 && strings.TrimSpace(cur[len(cur)-1]) == "" {
			cur = cur[:len(cur)-1]
		}
		if len(cur) > 0 {
			if len(msgs) >= maxMessages {
				cur = nil
				hasBody = false
				inAckEcho = false
				curMsgType = ""
				return false
			}
			msgs = append(msgs, []byte(strings.Join(cur, "\n")))
		}
		cur = nil
		hasBody = false
		inAckEcho = false
		curMsgType = ""
		return true
	}

	// Stream lines from b so oversized >maxMessages batches short-circuit in O(1) memory.
	for pos := 0; pos <= len(b); {
		if pos == len(b) {
			// Emit trailing empty line only when b ended with a newline, matching strings.Split;
			// empty trailing lines are no-ops for cur when empty, so we can stop here.
			break
		}
		end := pos
		for end < len(b) && b[end] != '\n' && b[end] != '\r' {
			end++
		}
		rawLine := cleanControlLine(b[pos:end])
		if end < len(b) {
			if b[end] == '\r' && end+1 < len(b) && b[end+1] == '\n' {
				pos = end + 2
			} else {
				pos = end + 1
			}
		} else {
			pos = end
		}

		ln := strings.TrimSpace(rawLine)
		if isTypeBFramingEnd(ln) {
			if len(cur) > 0 {
				if !flush() {
					return msgs, true
				}
			}
			continue
		}
		if isTypeBFramingStart(ln) {
			if hasBody && len(cur) > 0 {
				if !flush() {
					return msgs, true
				}
			}
			cur = append(cur, rawLine)
			continue
		}
		if ln == "" {
			if len(cur) > 0 {
				cur = append(cur, "")
			}
			continue
		}
		if hasBody && !inAckEcho {
			shouldSplit := reTypeBPrio.MatchString(ln) || reTypeBOrigin.MatchString(ln)
			if !shouldSplit && isMsgStartLine(ln) {
				if curMsgType == "FFM" && opMsgTypes[ln] {
					shouldSplit = reOpFlightHeader.MatchString(nextNonBlankLine(b, pos))
				} else {
					shouldSplit = true
				}
			}
			if shouldSplit {
				if !flush() {
					return msgs, true
				}
			}
		}
		if !hasBody {
			if m := reMsgVersioned.FindStringSubmatch(ln); len(m) == 3 && isValidMsgTypeVersion(m[1], m[2]) {
				hasBody = true
				curMsgType = m[1]
				if m[1] == "FNA" || m[1] == "FMA" {
					inAckEcho = true
				}
			} else if opMsgTypes[ln] {
				hasBody = true
				curMsgType = ln
			}
		}
		cur = append(cur, rawLine)
	}
	if len(cur) > 0 {
		if !flush() {
			return msgs, true
		}
	}
	return msgs, false
}

func nextNonBlankLine(b []byte, pos int) string {
	for pos < len(b) {
		end := pos
		for end < len(b) && b[end] != '\n' && b[end] != '\r' {
			end++
		}
		trimmed := strings.TrimSpace(cleanControlLine(b[pos:end]))
		if end < len(b) {
			if b[end] == '\r' && end+1 < len(b) && b[end+1] == '\n' {
				pos = end + 2
			} else {
				pos = end + 1
			}
		} else {
			pos = end
		}
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func cleanControlLine(line []byte) string {
	s := string(line)
	s = strings.Map(func(r rune) rune {
		if r == 0x01 || r == 0x02 || r == 0x03 || r == 0x00 {
			return -1
		}
		return r
	}, s)
	return strings.TrimRight(s, " \t")
}

func isMsgStartLine(ln string) bool {
	if m := reMsgVersioned.FindStringSubmatch(ln); len(m) == 3 {
		return isValidMsgTypeVersion(m[1], m[2])
	}
	return opMsgTypes[ln]
}

// ParseEnvelope parses a single Cargo-IMP or operational Type B message into an Envelope.
func ParseEnvelope(raw []byte) (*Envelope, error) {
	lines := NormalizeLines(raw)
	return parseEnvelopeLines(lines, len(bytes.TrimSpace(raw)) > 0)
}

func parseEnvelopeLines(lines []string, hadNonSpace bool) (*Envelope, error) {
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
		if hadNonSpace {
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
	//   [PDM] Priority + lines of 7-8 char recipient addresses (up to 32), followed by .ORIGIN [DDHHMM[/CSN] [SIG]] [PDM].
	headerStart := idx
	for idx < end && strings.TrimSpace(lines[idx]) == "PDM" {
		idx++
	}
	firstTrim := ""
	if idx < end {
		firstTrim = strings.TrimSpace(lines[idx])
	}
	if reTypeBPrio.MatchString(firstTrim) {
		toks := strings.Fields(firstTrim)
		hdr := &TypeBHeader{
			Priority:   toks[0],
			Recipients: append([]string(nil), toks[1:]...),
		}
		idx++
		// Additional recipient continuation lines (up to 32 total recipients) before .ORIGIN or message start.
		for len(hdr.Recipients) < 32 && idx < end {
			cand := strings.TrimSpace(lines[idx])
			if cand == "" || cand == "PDM" || strings.HasPrefix(cand, ".") || isMsgStartLine(cand) || !reTypeBAddrRow.MatchString(cand) {
				break
			}
			hdr.Recipients = append(hdr.Recipients, strings.Fields(cand)...)
			idx++
		}
		if idx < end && strings.TrimSpace(lines[idx]) == "PDM" {
			idx++
		}
		if idx < end {
			origTrim := strings.TrimSpace(lines[idx])
			if reTypeBOrigin.MatchString(origTrim) {
				parseOriginInto(origTrim, hdr)
				idx++
			}
		}
		if idx < end && strings.TrimSpace(lines[idx]) == "PDM" {
			idx++
		}
		env.Header = hdr
	} else if reTypeBOrigin.MatchString(firstTrim) {
		hdr := &TypeBHeader{}
		parseOriginInto(firstTrim, hdr)
		env.Header = hdr
		idx++
		if idx < end && strings.TrimSpace(lines[idx]) == "PDM" {
			idx++
		}
	}
	if env.Header != nil {
		for hi := headerStart; hi < idx && hi < end; hi++ {
			if strings.TrimSpace(lines[hi]) == "" {
				continue
			}
			env.Header.RawLines = append(env.Header.RawLines, Line{
				Number: hi + 1,
				Raw:    lines[hi],
			})
		}
	}

	for idx < end && strings.TrimSpace(lines[idx]) == "" {
		idx++
	}
	if idx >= end {
		return nil, ErrUnknownMsgHeader
	}

	msgLine := strings.TrimSpace(lines[idx])
	if m := reMsgVersioned.FindStringSubmatch(msgLine); len(m) == 3 {
		if !isValidMsgTypeVersion(m[1], m[2]) {
			return nil, ErrUnknownMsgHeader
		}
		env.MessageType = m[1]
		env.Version = m[2]
	} else if opMsgTypes[msgLine] {
		env.MessageType = msgLine
	} else {
		return nil, ErrUnknownMsgHeader
	}

	var curSection string
	seenFirstBody := false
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
				} else if env.MessageType != "" && !seenFirstBody {
					ln.Section = "AWB"
					curSection = "AWB"
				} else {
					ln.Section = cand
					curSection = cand
				}
			}
		}
		seenFirstBody = true

		if env.AWB == nil && env.MessageType != "MVT" && env.MessageType != "LDM" && env.MessageType != "UCM" &&
			ln.Section != "AGT" && ln.Section != "OCI" && ln.Section != "SHP" && ln.Section != "CNE" &&
			ln.Section != "NFY" && ln.Section != "ANF" && ln.Section != "OSI" && ln.Section != "SSR" && ln.Section != "SI" {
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
