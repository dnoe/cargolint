package cimp

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
)

var (
	reRedactedAWB    = regexp.MustCompile(`([0-9]{3})-([0-9]{7})([0-9])`)
	reMonetaryPref   = regexp.MustCompile(`\b(WT|TX|OC|OA|CT|R|T)([0-9]+\.[0-9]{2}|[0-9]{3,})\b`)
	reAccountSegment = regexp.MustCompile(`^/(?:[A-Z0-9]{6,20})$`)
)

// Redact deterministically masks shipper/consignee/agent names, addresses, account numbers,
// and monetary totals while preserving valid IATA Modulo-7 AWB check digits.
func Redact(raw []byte) ([]byte, error) {
	if _, err := ParseEnvelope(raw); err != nil {
		return nil, err
	}

	lines := NormalizeLines(raw)
	curSection := ""
	partyLineIdx := 0

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}

		// Preserve Type B header priority/origin but mask recipient/origin station tokens slightly? Keep routing codes, mask personal lines.
		if reTypeBPrio.MatchString(trimmed) || reTypeBOrigin.MatchString(trimmed) || reMsgVersioned.MatchString(trimmed) || opMsgTypes[trimmed] {
			continue
		}

		// Redact AWBs deterministically while preserving valid Mod-7 check digit.
		line := reRedactedAWB.ReplaceAllStringFunc(rawLine, func(match string) string {
			m := reRedactedAWB.FindStringSubmatch(match)
			if len(m) != 4 {
				return match
			}
			prefix, serial := m[1], m[2]
			newSerial := deterministicDigits(prefix+serial, 7)
			chk, err := ComputeAWBCheckDigit(newSerial)
			if err != nil {
				return match
			}
			return prefix + "-" + newSerial + string(chk)
		})

		t := strings.TrimSpace(line)
		isCont := strings.HasPrefix(t, "/")
		if !isCont {
			parts := strings.Split(t, "/")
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

		switch curSection {
		case "SHP", "CNE", "NFY", "AGT":
			line = redactPartyLine(line, curSection, partyLineIdx)
		case "PPD", "COL":
			line = reMonetaryPref.ReplaceAllString(line, "${1}0.00")
		case "RTD":
			line = redactRTDLine(line)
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
		} else if strings.HasPrefix(p, "T") && len(p) > 1 && isDecimalString(p[1:]) && !strings.Contains(p, "K") {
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
