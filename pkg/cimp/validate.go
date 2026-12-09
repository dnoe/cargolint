package cimp

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	reAWBClean = regexp.MustCompile(`^([0-9]{3})([0-9]{7})([0-9])$`)
	reULD      = regexp.MustCompile(`^[A-Z]{3}[0-9]{4,5}[A-Z0-9]{2,3}$`)
	reHS6      = regexp.MustCompile(`^[0-9]{6,10}$`)
	reRTDWt    = regexp.MustCompile(`^[KL]([0-9]+(?:\.[0-9]+)?)$`)
	reRTDPcs   = regexp.MustCompile(`^P([0-9]+)$`)
	rePCSWt    = regexp.MustCompile(`^T([0-9]+)[KL]([0-9]+(?:\.[0-9]+)?)`)
)

// ComputeAWBCheckDigit returns the IATA Modulo-7 check digit ('0'..'6') for a 7-digit AWB serial.
func ComputeAWBCheckDigit(serial7 string) (byte, error) {
	if len(serial7) != 7 || !isAllDigits(serial7) {
		return 0, errors.New("AWB serial must be exactly 7 digits")
	}
	n, err := strconv.ParseInt(serial7, 10, 64)
	if err != nil {
		return 0, err
	}
	return byte('0' + (n % 7)), nil
}

// ValidateAWB parses an 11-digit AWB (with optional hyphen or spaces) and checks its Mod-7 digit.
func ValidateAWB(s string) (AWB, error) {
	cleaned := strings.NewReplacer("-", "", " ", "", "\t", "").Replace(strings.TrimSpace(s))
	m := reAWBClean.FindStringSubmatch(cleaned)
	if len(m) != 4 {
		return AWB{}, fmt.Errorf("invalid AWB format %q: expected 3-digit prefix + 7-digit serial + 1 check digit", s)
	}
	prefix, serial, check := m[1], m[2], m[3]
	expected, err := ComputeAWBCheckDigit(serial)
	if err != nil {
		return AWB{}, err
	}
	return AWB{
		Prefix:      prefix,
		Serial:      serial,
		CheckDigit:  check,
		Formatted:   prefix + "-" + serial + check,
		AirlineName: AirlinePrefixes[prefix],
		Valid:       check[0] == expected,
	}, nil
}

// ValidateULD verifies IATA Unit Load Device identifier format (e.g. AKE12345EK, PMC00123FX).
func ValidateULD(code string) bool {
	u := strings.ToUpper(strings.TrimSpace(code))
	return reULD.MatchString(u)
}

// ParseDecimalInt64 parses a non-negative or signed decimal string into exact int64 scaled by 10^scale.
func ParseDecimalInt64(s string, scale int) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty decimal")
	}
	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return 0, errors.New("invalid decimal")
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, fmt.Errorf("invalid decimal %q", s)
	}
	intPart := parts[0]
	fracPart := ""
	if len(parts) == 2 {
		fracPart = parts[1]
	}
	if intPart == "" {
		intPart = "0"
	}
	if !isAllDigits(intPart) || (fracPart != "" && !isAllDigits(fracPart)) {
		return 0, fmt.Errorf("invalid decimal %q", s)
	}
	if len(fracPart) > scale {
		fracPart = fracPart[:scale]
	}
	for len(fracPart) < scale {
		fracPart += "0"
	}
	iv, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return 0, err
	}
	var fv int64
	if fracPart != "" {
		fv, err = strconv.ParseInt(fracPart, 10, 64)
		if err != nil {
			return 0, err
		}
	}
	mult := int64(1)
	for i := 0; i < scale; i++ {
		mult *= 10
	}
	res := iv*mult + fv
	if neg {
		res = -res
	}
	return res, nil
}

// FormatDecimalInt64 formats an int64 scaled by 10^scale as a clean decimal string.
func FormatDecimalInt64(v int64, scale int) string {
	if scale <= 0 {
		return strconv.FormatInt(v, 10)
	}
	mult := int64(1)
	for i := 0; i < scale; i++ {
		mult *= 10
	}
	sign := ""
	if v < 0 {
		sign = "-"
		v = -v
	}
	whole := v / mult
	frac := v % mult
	fmtStr := fmt.Sprintf("%%s%%d.%%0%dd", scale)
	return fmt.Sprintf(fmtStr, sign, whole, frac)
}

// ChargeableWeightHundredthsKg computes exact int64 actual, volumetric, and chargeable weights (in 0.01 kg)
// using IATA volumetric math (default 6000 cm3/kg, rounded up to nearest 0.5 kg = 50 hundredths).
func ChargeableWeightHundredthsKg(actualHundredths int64, dimsCM [][3]int64, pieces []int64, divisor int64) (actual, volumetric, chargeable int64) {
	if divisor <= 0 {
		divisor = 6000
	}
	var totalVolCm3 int64
	for i, d := range dimsCM {
		qty := int64(1)
		if i < len(pieces) && pieces[i] > 0 {
			qty = pieces[i]
		}
		totalVolCm3 += qty * d[0] * d[1] * d[2]
	}
	// Convert cm3 / divisor (kg) into hundredths of kg: (totalVolCm3 * 100 + divisor - 1) / divisor
	volHundredths := int64(0)
	if totalVolCm3 > 0 {
		volHundredths = (totalVolCm3*100 + divisor - 1) / divisor
	}
	rawMax := actualHundredths
	if volHundredths > rawMax {
		rawMax = volHundredths
	}
	if rawMax <= 0 {
		return actualHundredths, volHundredths, 0
	}
	// IATA rounds chargeable weight up to the next 0.5 kg (50 hundredths).
	rem := rawMax % 50
	if rem == 0 {
		chargeable = rawMax
	} else {
		chargeable = rawMax + (50 - rem)
	}
	return actualHundredths, volHundredths, chargeable
}

// Check runs full structural, mathematical (int64), AWB Mod-7, ULD, and EU ICS2 readiness validation.
func Check(raw []byte) (*CheckReport, error) {
	env, err := ParseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	rep := &CheckReport{
		OK:          true,
		MessageType: env.MessageType,
		Version:     env.Version,
		AWB:         env.AWB,
		LineCount:   len(env.Lines),
		ICS2Ready:   true,
	}

	for _, ln := range env.Lines {
		if len(ln.Raw) > rep.MaxLineLen {
			rep.MaxLineLen = len(ln.Raw)
		}
		if len(ln.Raw) > 69 {
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "warning",
				Code:     "WARN_LINE_OVER_69",
				Line:     ln.Number,
				Message:  fmt.Sprintf("line length %d exceeds 69-character SITA/ARINC Type B limit", len(ln.Raw)),
				Hint:     "Run `cargolint fmt --wrap69` before transmitting over Type B.",
			})
		}
	}

	if env.AWB != nil && !env.AWB.Valid {
		exp, _ := ComputeAWBCheckDigit(env.AWB.Serial)
		rep.OK = false
		rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
			Severity: "error",
			Code:     "ERR_AWB_CHECK_DIGIT",
			Message:  fmt.Sprintf("AWB %s failed Modulo-7 check digit (expected %c, got %s)", env.AWB.Formatted, exp, env.AWB.CheckDigit),
			Hint:     "Verify 7-digit serial; check digit must equal serial mod 7.",
		})
	}

	if env.MessageType == "FWB" || env.MessageType == "FHL" || env.MessageType == "FSU" {
		if env.AWB == nil {
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_MISSING_AWB",
				Message:  fmt.Sprintf("%s message missing valid 11-digit AWB identifier", env.MessageType),
			})
		}
	}

	// Check ULD identifiers and FWB/FHL specifics.
	var hdrPieces int64
	var hdrWeightHundredths int64
	hasHdrWt := false
	var rtdPieces int64
	var rtdWeightHundredths int64
	var rtdChargeMinor int64
	hasRTD := false
	var summaryWeightChargeMinor int64
	hasSummaryCharge := false

	hasOCI := false
	hasHS6 := false
	var goodsDescs []string

	for _, ln := range env.Lines {
		if ln.Section == "ULD" || (env.MessageType == "FFM" && strings.HasPrefix(strings.TrimSpace(ln.Raw), "ULD/")) {
			for _, f := range ln.Fields {
				if f == "ULD" || f == "" {
					continue
				}
				cand := strings.TrimSpace(f)
				if len(cand) >= 8 && isAlphaPrefix3(cand) && !ValidateULD(cand) {
					rep.OK = false
					rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
						Severity: "error",
						Code:     "ERR_INVALID_ULD",
						Line:     ln.Number,
						Message:  fmt.Sprintf("invalid IATA ULD identifier %q", cand),
						Hint:     "Expected 3-letter type + 4-5 digits + 2-3 char owner code (e.g. AKE12345EK).",
					})
				}
			}
		}

		if ln.Section == "AWB" {
			for _, f := range ln.Fields {
				if m := rePCSWt.FindStringSubmatch(f); len(m) == 3 {
					pcs, _ := strconv.ParseInt(m[1], 10, 64)
					wt, err := ParseDecimalInt64(m[2], 2)
					if err == nil {
						hdrPieces = pcs
						hdrWeightHundredths = wt
						hasHdrWt = true
					}
				}
			}
		}

		if ln.Section == "OCI" {
			hasOCI = true
		}

		if ln.Section == "HTS" {
			for _, f := range ln.Fields {
				if reHS6.MatchString(strings.TrimSpace(f)) {
					hasHS6 = true
				}
			}
		}

		if ln.Section == "TXT" {
			for _, f := range ln.Fields {
				if f != "TXT" && strings.TrimSpace(f) != "" {
					goodsDescs = append(goodsDescs, strings.TrimSpace(f))
				}
			}
		}

		if ln.Section == "HBS" && len(ln.Fields) >= 6 {
			// Check final field of HBS line if descriptive text is present.
			last := strings.TrimSpace(ln.Fields[len(ln.Fields)-1])
			if last != "" && !strings.HasPrefix(last, "K") && !strings.HasPrefix(last, "T") {
				goodsDescs = append(goodsDescs, last)
			}
		}

		if ln.Section == "RTD" {
			hasRTD = true
			for i := 0; i < len(ln.Fields); i++ {
				f := strings.TrimSpace(ln.Fields[i])
				if m := reRTDPcs.FindStringSubmatch(f); len(m) == 2 {
					p, _ := strconv.ParseInt(m[1], 10, 64)
					rtdPieces += p
				} else if m := reRTDWt.FindStringSubmatch(f); len(m) == 2 {
					w, err := ParseDecimalInt64(m[1], 2)
					if err == nil {
						rtdWeightHundredths += w
					}
				} else if strings.HasPrefix(f, "T") && len(f) > 1 && isDecimalString(f[1:]) && !strings.Contains(f, "K") {
					c, err := ParseDecimalInt64(f[1:], 2)
					if err == nil {
						rtdChargeMinor += c
					}
				} else if f == "NG" && i+1 < len(ln.Fields) {
					goodsDescs = append(goodsDescs, strings.TrimSpace(ln.Fields[i+1]))
				} else if f == "NH" && i+1 < len(ln.Fields) {
					hs := strings.TrimSpace(ln.Fields[i+1])
					if reHS6.MatchString(hs) {
						hasHS6 = true
					}
				}
			}
		}

		if ln.Section == "PPD" || ln.Section == "COL" {
			for _, f := range ln.Fields {
				if strings.HasPrefix(f, "WT") && len(f) > 2 {
					if v, err := ParseDecimalInt64(f[2:], 2); err == nil {
						summaryWeightChargeMinor += v
						hasSummaryCharge = true
					}
				}
			}
		}
	}

	if env.MessageType == "FWB" && hasHdrWt && hasRTD {
		wtOK := hdrWeightHundredths == rtdWeightHundredths && (hdrPieces == 0 || rtdPieces == 0 || hdrPieces == rtdPieces)
		rep.WeightReconciled = &wtOK
		if !wtOK {
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_WEIGHT_MISMATCH",
				Message: fmt.Sprintf("header pieces/weight (T%d K%s) does not match RTD sum (P%d K%s)",
					hdrPieces, FormatDecimalInt64(hdrWeightHundredths, 2),
					rtdPieces, FormatDecimalInt64(rtdWeightHundredths, 2)),
			})
		}
	}

	if env.MessageType == "FWB" && hasSummaryCharge && hasRTD && rtdChargeMinor > 0 {
		chgOK := summaryWeightChargeMinor == rtdChargeMinor
		rep.ChargeReconciled = &chgOK
		if !chgOK {
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_CHARGE_MISMATCH",
				Message: fmt.Sprintf("PPD/COL weight charge (%s) does not match RTD line total (%s)",
					FormatDecimalInt64(summaryWeightChargeMinor, 2),
					FormatDecimalInt64(rtdChargeMinor, 2)),
			})
		}
	}

	// EU ICS2 / US ACAS readiness checks for FWB and FHL.
	if env.MessageType == "FWB" || env.MessageType == "FHL" {
		if !hasOCI {
			rep.ICS2Ready = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "warning",
				Code:     "WARN_ICS2_MISSING_OCI",
				Message:  "no OCI customs/security control segment found (EORI, RA, KC, or SPX recommended for EU ICS2)",
			})
		}
		if !hasHS6 {
			rep.ICS2Ready = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "warning",
				Code:     "WARN_ICS2_MISSING_HS6",
				Message:  "no 6-digit+ Harmonized System code (/NH/ or HTS/) found; EU ICS2 Release 3 requires HS-6 for commercial goods",
			})
		}
		for _, desc := range goodsDescs {
			if isVagueGoodsDescription(desc) {
				rep.ICS2Ready = false
				rep.OK = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "error",
					Code:     "ERR_ICS2_VAGUE_GOODS",
					Message:  fmt.Sprintf("goods description %q is rejected as vague by EU ICS2 stop-word rules", desc),
					Hint:     "Provide specific plain-language description (e.g. 'COTTON KNIT T-SHIRTS' instead of 'APPAREL').",
				})
			}
		}
	}

	return rep, nil
}

func isVagueGoodsDescription(desc string) bool {
	norm := strings.ToLower(strings.TrimSpace(desc))
	norm = strings.Trim(norm, ".,;:-")
	for _, stop := range ICS2VagueDescriptions {
		if norm == stop {
			return true
		}
	}
	return false
}

func isAlphaPrefix3(s string) bool {
	if len(s) < 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

func isDecimalString(s string) bool {
	if s == "" {
		return false
	}
	dots := 0
	digits := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			dots++
			if dots > 1 {
				return false
			}
		} else if s[i] >= '0' && s[i] <= '9' {
			digits++
		} else {
			return false
		}
	}
	return digits > 0
}
