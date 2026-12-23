package cimp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
)

var (
	reRedactedAWBSep  = regexp.MustCompile(`([0-9]{3})([- ])([0-9]{7})([0-9])`)
	reRedactedAWBBare = regexp.MustCompile(`[0-9]{11}`)
	reMonetaryPref    = regexp.MustCompile(`(WT|VC|TX|OC|OA|CT|R|T)((?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+))`)
	reOTHChargePref   = regexp.MustCompile(`([A-Z]{2,3})((?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+))`)
	reAccountSegment  = regexp.MustCompile(`^/(?:[A-Z0-9]{6,20})$`)
	reFSUPiecesWtTok  = regexp.MustCompile(`^[TPS][0-9]+(?:[KL][0-9]+(?:\.[0-9]+)?)?`)
	reFSUTimestampTok = regexp.MustCompile(`^[0-9]{2}(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)[0-9]{4}(?:[0-9]{2})?$`)
)

// Redact deterministically masks shipper/consignee/agent names, addresses, account numbers,
// AWB/HAWB identifiers, declared values, OCI IDs, free-text OSI/SSR/FSU party contacts, and
// monetary totals while preserving valid IATA Modulo-7 AWB check digits and ISU dates/places.
func Redact(raw []byte) ([]byte, error) {
	lines := NormalizeLines(raw)
	if _, err := parseEnvelopeLines(lines, len(bytes.TrimSpace(raw)) > 0); err != nil {
		return nil, err
	}

	curSection := ""
	partyLineIdx := 0
	inHeaderAddrs := false
	seenBody := false
	curMsgType := ""

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}

		if isTypeBFramingStart(trimmed) || isTypeBFramingEnd(trimmed) {
			inHeaderAddrs = false
			seenBody = false
			curSection = ""
			partyLineIdx = 0
			curMsgType = ""
			continue
		}

		if !seenBody {
			if trimmed == "PDM" {
				continue
			}
			if reTypeBPrio.MatchString(trimmed) {
				inHeaderAddrs = true
				continue
			}
			if inHeaderAddrs && reTypeBAddrRow.MatchString(trimmed) && !isMsgStartLine(trimmed) {
				continue
			}
			if reTypeBOrigin.MatchString(trimmed) {
				inHeaderAddrs = false
				continue
			}
			if (reMsgVersioned.MatchString(trimmed) && isMsgStartLine(trimmed)) || opMsgTypes[trimmed] {
				inHeaderAddrs = false
				seenBody = true
				if m := reMsgVersioned.FindStringSubmatch(trimmed); len(m) == 3 {
					curMsgType = m[1]
				} else {
					curMsgType = trimmed
				}
				continue
			}
		}

		isCont := strings.HasPrefix(trimmed, "/")
		if !isCont {
			parts := strings.Split(trimmed, "/")
			if len(parts) > 0 && isSectionTag(parts[0]) {
				curSection = parts[0]
				partyLineIdx = 0
			} else if (curMsgType == "MVT" || curMsgType == "LDM") && strings.HasPrefix(trimmed, "SI ") {
				lines[i] = "SI REDACTED"
				continue
			} else {
				curSection = ""
				partyLineIdx = 0
			}
		} else {
			partyLineIdx++
		}

		line := rawLine
		// Redact AWBs (hyphenated, space-separated, and unhyphenated outside party/OCI/HTS/RTD lines)
		// while preserving original delimiter and valid Mod-7 check digit.
		if curSection != "SHP" && curSection != "CNE" && curSection != "NFY" && curSection != "ANF" && curSection != "ALSO" && curSection != "AGT" && curSection != "OCI" && curSection != "HTS" && curSection != "RTD" {
			line = redactAWBTokens(line)
		}

		switch curSection {
		case "SHP", "CNE", "NFY", "ANF", "ALSO", "AGT":
			line = redactPartyLine(line, curSection, partyLineIdx)
		case "PPD", "COL":
			line = redactMonetaryLine(line)
		case "OTH":
			line = reOTHChargePref.ReplaceAllString(line, "${1}0.00")
		case "RTD":
			line = redactRTDLine(line)
		case "CVD":
			line = redactCVDLine(line)
		case "HBS":
			line = redactHBSLine(line)
		case "ISU":
			line = redactISULine(line)
		case "OSI", "SSR", "ACC", "CER", "TXT", "ACK", "REF", "SRI", "ARD", "COR", "NOM", "COM", "SII":
			line = redactFreeTextControlLine(line, curSection)
		case "SI":
			line = redactFreeTextControlLine(line, "SI")
		case "OCI":
			line = redactOCILine(line, isCont)
		default:
			if _, isFSU := FSUStatuses[curSection]; isFSU {
				line = redactFSULine(line, isCont)
			} else if isCont && (curMsgType == "FSU" || curMsgType == "FSA") {
				line = redactFSULine(line, true)
			}
		}

		lines[i] = line
	}

	out := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return []byte(out), nil
}

func redactMonetaryLine(line string) string {
	locs := reMonetaryPref.FindAllStringSubmatchIndex(line, -1)
	if len(locs) == 0 {
		return line
	}
	var b strings.Builder
	b.Grow(len(line))
	cursor := 0
	for _, loc := range locs {
		s, e := loc[0], loc[1]
		leadOK := s == 0 || line[s-1] == '/' || line[s-1] == ' ' || line[s-1] == '\t'
		trailOK := e == len(line) || line[e] == '/' || line[e] == ' ' || line[e] == '\t'
		b.WriteString(line[cursor:s])
		if leadOK && trailOK {
			tag := line[loc[2]:loc[3]]
			b.WriteString(tag)
			b.WriteString("0.00")
		} else {
			b.WriteString(line[s:e])
		}
		cursor = e
	}
	b.WriteString(line[cursor:])
	return b.String()
}

func redactOCILine(line string, isCont bool) string {
	parts := strings.Split(line, "/")
	if isCont {
		// Continuation lines start with "": /<ISO>/<InfoCode>/<CtrlCode>/<Value>[/<Extra>...]
		if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" && len(parts) == 4 {
			parts[3] = "REDACTED" + deterministicDigits(parts[3], 6)
			return strings.Join(parts, "/")
		}
		for i := 4; i < len(parts); i++ {
			if strings.TrimSpace(parts[i]) != "" {
				parts[i] = "REDACTED" + deterministicDigits(parts[i], 6)
			}
		}
		return strings.Join(parts, "/")
	}
	// OCI/<ISO>/<InfoCode>/<CtrlCode>/<Value>[/<Extra>...]
	// 4-part omitted-party form: OCI/<ISO>/<CtrlCode>/<Value>
	if len(parts) == 4 && strings.TrimSpace(parts[3]) != "" {
		parts[3] = "REDACTED" + deterministicDigits(parts[3], 6)
		return strings.Join(parts, "/")
	}
	// 5+ part form (including 6-part CT/TE/+49..., CT/EM/user@example, RA/00123-01/1225):
	for i := 4; i < len(parts); i++ {
		if strings.TrimSpace(parts[i]) != "" {
			// Preserve short contact-type tags like TE/EM/FX in parts[4] when parts[5] carries the actual contact value.
			if i == 4 && len(parts) >= 6 {
				u := strings.ToUpper(strings.TrimSpace(parts[i]))
				if u == "TE" || u == "EM" || u == "FX" || u == "TL" || u == "CP" || u == "WP" {
					continue
				}
			}
			parts[i] = "REDACTED" + deterministicDigits(parts[i], 6)
		}
	}
	return strings.Join(parts, "/")
}

func redactFSULine(line string, isCont bool) string {
	parts := strings.Split(line, "/")
	if isCont {
		for i := 1; i < len(parts); i++ {
			f := strings.TrimSpace(parts[i])
			if f == "" {
				continue
			}
			if ValidateULD(f) || reFSUTimestampTok.MatchString(f) {
				continue
			}
			if _, isDisc := FSUDiscrepancies[f]; isDisc {
				continue
			}
			parts[i] = "REDACTED"
		}
		return strings.Join(parts, "/")
	}
	seenWt := false
	seenStation := false
	for i := 1; i < len(parts); i++ {
		f := strings.TrimSpace(parts[i])
		if f == "" {
			continue
		}
		if reFSUTimestampTok.MatchString(f) {
			continue
		}
		if !seenWt {
			if reFSUPiecesWtTok.MatchString(f) {
				seenWt = true
				continue
			}
			// On weightless lines (e.g. NFD/09DEC1120/LHR//JOHN SMITH), track 3-letter airport station
			// and redact subsequent party/signatory text.
			if !seenStation && i >= 2 && len(f) == 3 && isAlphaPrefix3(f) {
				seenStation = true
				continue
			}
			if !seenStation {
				continue
			}
		}
		// Preserve valid ULD IDs and discrepancy codes; mask party/signatory text.
		if ValidateULD(f) {
			continue
		}
		if _, isDisc := FSUDiscrepancies[f]; isDisc {
			continue
		}
		parts[i] = "REDACTED"
	}
	return strings.Join(parts, "/")
}

func redactISULine(line string) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "/") {
		return "/REDACTED SIGNATORY"
	}
	// Preserve ISU/<date>/<place> and mask only optional signatory field(s).
	parts := strings.Split(t, "/")
	if len(parts) >= 4 {
		for i := 3; i < len(parts); i++ {
			if strings.TrimSpace(parts[i]) != "" {
				parts[i] = "REDACTED SIGNATORY"
			}
		}
		return strings.Join(parts, "/")
	}
	return line
}

func redactAWBTokens(line string) string {
	line = reRedactedAWBSep.ReplaceAllStringFunc(line, func(match string) string {
		m := reRedactedAWBSep.FindStringSubmatch(match)
		if len(m) != 5 {
			return match
		}
		prefix, sep, serial := m[1], m[2], m[3]
		newSerial := deterministicDigits(prefix+serial, 7)
		chk, err := ComputeAWBCheckDigit(newSerial)
		if err != nil {
			return match
		}
		return prefix + sep + newSerial + string(chk)
	})
	// Scan bare 11-digit AWBs without consuming shared '/' or whitespace delimiters
	// so adjacent AWBs (e.g. REF/17612345675/17676543213) are all redacted.
	locs := reRedactedAWBBare.FindAllStringIndex(line, -1)
	if len(locs) > 0 {
		var b strings.Builder
		b.Grow(len(line))
		cursor := 0
		for _, loc := range locs {
			s, e := loc[0], loc[1]
			leadOK := s == 0 || line[s-1] == '/' || line[s-1] == ' ' || line[s-1] == '\t'
			trailOK := e == len(line) || line[e] == '/' || line[e] == ' ' || line[e] == '\t' || (line[e] >= 'A' && line[e] <= 'Z')
			b.WriteString(line[cursor:s])
			if leadOK && trailOK {
				tok := line[s:e]
				prefix, serial := tok[:3], tok[3:10]
				newSerial := deterministicDigits(prefix+serial, 7)
				if chk, err := ComputeAWBCheckDigit(newSerial); err == nil {
					b.WriteString(prefix)
					b.WriteString(newSerial)
					b.WriteByte(chk)
				} else {
					b.WriteString(tok)
				}
			} else {
				b.WriteString(line[s:e])
			}
			cursor = e
		}
		b.WriteString(line[cursor:])
		line = b.String()
	}
	return line
}

func redactHBSLine(line string) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "/") {
		return line
	}
	parts := strings.Split(t, "/")
	if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
		parts[1] = "HAWB" + deterministicDigits(parts[1], 6)
	}
	return strings.Join(parts, "/")
}

func redactCVDLine(line string) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "/") {
		return line
	}
	// CVD/<Currency>/<ChgCode>/<WTVal>/<Other>/<Carriage>/<Customs>/<Insurance>
	parts := strings.Split(t, "/")
	defaults := map[int]string{5: "NVD", 6: "NCV", 7: "XXX"}
	for idx, repl := range defaults {
		if idx < len(parts) {
			v := strings.TrimSpace(parts[idx])
			if v != "" && v != "NVD" && v != "NCV" && v != "XXX" {
				parts[idx] = repl
			}
		}
	}
	return strings.Join(parts, "/")
}

func redactFreeTextControlLine(line, section string) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "/") {
		return "/REDACTED " + section + " INFO"
	}
	return section + "/REDACTED " + section + " INFO"
}

func redactPartyLine(line, section string, contIdx int) string {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "/") {
		// Header line like SHP/ACCT12345 or AGT//1234567890
		parts := strings.Split(t, "/")
		for j := 1; j < len(parts); j++ {
			if parts[j] != "" {
				parts[j] = "ACCT" + deterministicDigits(parts[j], 6)
			}
		}
		return strings.Join(parts, "/")
	}
	// Only treat a standalone alphanumeric segment as an account line when it contains at least one digit
	// (so single-word company names like /SIEMENS do not shift partyLineIdx).
	if reAccountSegment.MatchString(t) && strings.ContainsAny(t[1:], "0123456789") {
		return "/ACCT" + deterministicDigits(t, 6)
	}
	// Preserve //POSTAL/TE/... structure on non-US contact/postal lines.
	if strings.HasPrefix(t, "//") {
		parts := strings.Split(t[2:], "/")
		if len(parts) >= 1 && parts[0] != "" {
			parts[0] = "00000"
		}
		for i := 1; i < len(parts); i++ {
			u := strings.ToUpper(strings.TrimSpace(parts[i]))
			if u == "TE" || u == "FX" || u == "TL" || u == "EM" {
				if i+1 < len(parts) && parts[i+1] != "" {
					parts[i+1] = "0000000000"
					i++
				}
				continue
			}
			if parts[i] != "" && !isAlphaPrefix2(u) {
				parts[i] = "REDACTED"
			}
		}
		return "//" + strings.Join(parts, "/")
	}
	// Preserve /CITY/CC structure regardless of shifted contIdx (e.g. when an account line preceded name).
	if contIdx >= 3 {
		parts := strings.Split(t[1:], "/")
		if len(parts) == 2 && len(strings.TrimSpace(parts[1])) == 2 && isAlphaPrefix2(strings.ToUpper(strings.TrimSpace(parts[1]))) {
			return "/REDACTED CITY/" + strings.TrimSpace(parts[1])
		}
	}
	switch contIdx {
	case 1:
		return "/REDACTED " + section + " NAME"
	case 2:
		return "/100 REDACTED WAY"
	case 3:
		parts := strings.Split(t[1:], "/")
		if len(parts) >= 2 && len(parts[len(parts)-1]) == 2 {
			return "/REDACTED CITY/" + parts[len(parts)-1]
		}
		return "/REDACTED CITY"
	default:
		parts := strings.Split(t[1:], "/")
		if len(parts) >= 2 && len(parts[0]) == 2 {
			return "/" + parts[0] + "/00000"
		}
		return "/REDACTED"
	}
}

func isAlphaPrefix2(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

func redactRTDLine(line string) string {
	parts := strings.Split(line, "/")
	for i, p := range parts {
		trimP := strings.TrimSpace(p)
		if isRTDDescriptorTag(trimP) {
			// Stop before /NG/, /NC/, /ND/, /NH/, etc. so goods tokens like /NG/MODEL/R200 stay intact.
			break
		}
		if strings.HasPrefix(trimP, "R") && len(trimP) > 1 && isDecimalString(trimP[1:]) {
			parts[i] = "R0.00"
		} else if strings.HasPrefix(trimP, "T") && len(trimP) > 1 && isDecimalString(trimP[1:]) && !strings.Contains(trimP, "K") && !strings.Contains(trimP, "L") {
			parts[i] = "T0.00"
		}
	}
	return strings.Join(parts, "/")
}

func deterministicDigits(seed string, n int) string {
	h := sha256.Sum256([]byte("cargolint-redact:" + seed))
	v := binary.BigEndian.Uint64(h[:8])
	mod := uint64(1)
	for i := 0; i < n; i++ {
		mod *= 10
	}
	fmtStr := fmt.Sprintf("%%0%dd", n)
	return fmt.Sprintf(fmtStr, v%mod)
}
