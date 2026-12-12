package cimp

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
)

var (
	reRedactedAWBSep  = regexp.MustCompile(`([0-9]{3})([- ])([0-9]{7})([0-9])`)
	reRedactedAWBBare = regexp.MustCompile(`(^|[/\s])([0-9]{3})([0-9]{7})([0-9])($|[A-Z/\s])`)
	reMonetaryPref    = regexp.MustCompile(`\b(WT|VC|TX|OC|OA|CT|R|T)([0-9]+\.[0-9]{2}|[0-9]{3,})\b`)
	reOTHChargePref   = regexp.MustCompile(`([A-Z]{2,3})([0-9]+\.[0-9]{2})`)
	reAccountSegment  = regexp.MustCompile(`^/(?:[A-Z0-9]{6,20})$`)
)

// Redact deterministically masks shipper/consignee/agent names, addresses, account numbers,
// AWB/HAWB identifiers, declared values, OCI IDs, free-text OSI/SSR contacts, and monetary totals
// while preserving valid IATA Modulo-7 AWB check digits.
func Redact(raw []byte) ([]byte, error) {
	if _, err := ParseEnvelope(raw); err != nil {
		return nil, err
	}

	lines := NormalizeLines(raw)
	curSection := ""
	partyLineIdx := 0
	inHeaderAddrs := false
	seenBody := false

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}

		if !seenBody {
			if isTypeBFramingStart(trimmed) {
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
			if reMsgVersioned.MatchString(trimmed) || opMsgTypes[trimmed] {
				inHeaderAddrs = false
				seenBody = true
				continue
			}
		} else if isTypeBFramingEnd(trimmed) {
			continue
		}

		isCont := strings.HasPrefix(trimmed, "/")
		if !isCont {
			parts := strings.Split(trimmed, "/")
			if len(parts) > 0 && isSectionTag(parts[0]) {
				curSection = parts[0]
				partyLineIdx = 0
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
		if curSection != "SHP" && curSection != "CNE" && curSection != "NFY" && curSection != "AGT" && curSection != "OCI" && curSection != "HTS" && curSection != "RTD" {
			line = redactAWBTokens(line)
		}

		switch curSection {
		case "SHP", "CNE", "NFY", "AGT":
			line = redactPartyLine(line, curSection, partyLineIdx)
		case "PPD", "COL":
			line = reMonetaryPref.ReplaceAllString(line, "${1}0.00")
		case "OTH":
			line = reOTHChargePref.ReplaceAllString(line, "${1}0.00")
		case "RTD":
			line = redactRTDLine(line)
		case "CVD":
			line = redactCVDLine(line)
		case "HBS":
			line = redactHBSLine(line)
		case "OSI", "SSR", "ACC", "CER", "ISU":
			line = redactFreeTextControlLine(line, curSection)
		case "OCI":
			parts := strings.Split(line, "/")
			// Mask the final identifier field (trader EORI/TIN/RA number) if present.
			if len(parts) >= 5 && strings.TrimSpace(parts[4]) != "" {
				parts[4] = "REDACTED" + deterministicDigits(parts[4], 6)
				line = strings.Join(parts, "/")
			}
		}

		lines[i] = line
	}

	out := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return []byte(out), nil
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
	line = reRedactedAWBBare.ReplaceAllStringFunc(line, func(match string) string {
		m := reRedactedAWBBare.FindStringSubmatch(match)
		if len(m) != 6 {
			return match
		}
		lead, prefix, serial, trail := m[1], m[2], m[3], m[5]
		newSerial := deterministicDigits(prefix+serial, 7)
		chk, err := ComputeAWBCheckDigit(newSerial)
		if err != nil {
			return match
		}
		return lead + prefix + newSerial + string(chk) + trail
	})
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
	if reAccountSegment.MatchString(t) {
		return "/ACCT" + deterministicDigits(t, 6)
	}
	switch contIdx {
	case 1:
		return "/REDACTED " + section + " NAME"
	case 2:
		return "/100 REDACTED WAY"
	case 3:
		// Preserve city/country-ish slash layout when present.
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

func redactRTDLine(line string) string {
	parts := strings.Split(line, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "R") && len(p) > 1 && isDecimalString(p[1:]) {
			parts[i] = "R0.00"
		} else if strings.HasPrefix(p, "T") && len(p) > 1 && isDecimalString(p[1:]) && !strings.Contains(p, "K") && !strings.Contains(p, "L") {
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
