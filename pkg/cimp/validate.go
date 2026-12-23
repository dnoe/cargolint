package cimp

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

var (
	reULD    = regexp.MustCompile(`^[A-Z]{3}[0-9]{4,5}[A-Z0-9]{2,3}$`)
	reHS6    = regexp.MustCompile(`^[0-9]{6,10}$`)
	reRTDWt  = regexp.MustCompile(`^([KL])([0-9]+(?:\.[0-9]+)?)$`)
	reRTDPcs = regexp.MustCompile(`^P([0-9]+)$`)
	rePCSWt  = regexp.MustCompile(`^T([0-9]+)([KL])([0-9]+(?:\.[0-9]+)?)`)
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

// ValidateAWB parses an 11-digit AWB (11 bare digits, NNN-NNNNNNNN, or NNN NNNNNNNN) and checks its Mod-7 digit.
func ValidateAWB(s string) (AWB, error) {
	trimmed := strings.TrimSpace(s)
	var digits string
	switch len(trimmed) {
	case 11:
		digits = trimmed
	case 12:
		if trimmed[3] != '-' && trimmed[3] != ' ' && trimmed[3] != '\t' {
			return AWB{}, fmt.Errorf("invalid AWB format %q: expected NNN-NNNNNNNN or 11 digits", s)
		}
		digits = trimmed[:3] + trimmed[4:]
	default:
		return AWB{}, fmt.Errorf("invalid AWB format %q: expected 3-digit prefix + 7-digit serial + 1 check digit", s)
	}
	if !isAllDigits(digits) {
		return AWB{}, fmt.Errorf("invalid AWB format %q: expected 3-digit prefix + 7-digit serial + 1 check digit", s)
	}
	prefix := digits[0:3]
	if prefix == "000" {
		return AWB{}, fmt.Errorf("invalid AWB prefix %q: 000 is not a valid IATA airline prefix", prefix)
	}
	serial := digits[3:10]
	check := digits[10:11]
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

// CurrencyMinorUnits returns the ISO 4217 decimal minor-unit scale (0, 2, or 3) for currency.
func CurrencyMinorUnits(currency string) int {
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF":
		return 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		return 3
	default:
		return 2
	}
}

// ParseDecimalInt64 parses a non-negative or signed decimal string into exact int64 scaled by 10^scale.
// Non-zero fractional digits beyond scale return an error instead of silently truncating.
func ParseDecimalInt64(s string, scale int) (int64, error) {
	if scale < 0 || scale > 18 {
		return 0, fmt.Errorf("invalid decimal scale %d", scale)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty decimal")
	}
	orig := s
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
		return 0, fmt.Errorf("invalid decimal %q", orig)
	}
	intPart := parts[0]
	fracPart := ""
	if len(parts) == 2 {
		fracPart = parts[1]
	}
	if intPart == "" && fracPart == "" {
		return 0, fmt.Errorf("invalid decimal %q", orig)
	}
	if intPart == "" {
		intPart = "0"
	}
	if !isAllDigits(intPart) || (fracPart != "" && !isAllDigits(fracPart)) {
		return 0, fmt.Errorf("invalid decimal %q", orig)
	}
	if len(fracPart) > scale {
		for _, ch := range fracPart[scale:] {
			if ch != '0' {
				return 0, fmt.Errorf("decimal %q has more than %d fractional digits", orig, scale)
			}
		}
		fracPart = fracPart[:scale]
	}
	for len(fracPart) < scale {
		fracPart += "0"
	}
	if neg && scale == 0 && intPart == "9223372036854775808" {
		return math.MinInt64, nil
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
	if iv > math.MaxInt64/mult {
		return 0, fmt.Errorf("decimal %q overflows int64", orig)
	}
	scaled := iv * mult
	if neg {
		if fv == 0 {
			return -scaled, nil
		}
		if scaled > math.MaxInt64-(fv-1) {
			return 0, fmt.Errorf("decimal %q overflows int64", orig)
		}
		return -scaled - fv, nil
	}
	if scaled > math.MaxInt64-fv {
		return 0, fmt.Errorf("decimal %q overflows int64", orig)
	}
	return scaled + fv, nil
}

// FormatDecimalInt64 formats an int64 scaled by 10^scale as a clean decimal string.
func FormatDecimalInt64(v int64, scale int) string {
	if scale <= 0 {
		return strconv.FormatInt(v, 10)
	}
	if scale > 18 {
		scale = 18
	}
	mult := uint64(1)
	for i := 0; i < scale; i++ {
		mult *= 10
	}
	sign := ""
	var mag uint64
	if v < 0 {
		sign = "-"
		mag = uint64(-(v + 1)) + 1
	} else {
		mag = uint64(v)
	}
	whole := mag / mult
	frac := mag % mult
	fmtStr := fmt.Sprintf("%%s%%d.%%0%dd", scale)
	return fmt.Sprintf(fmtStr, sign, whole, frac)
}

func addInt64Checked(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

// ChargeableWeightHundredthsKg computes exact int64 actual, volumetric, and chargeable weights (in 0.01 kg)
// using IATA volumetric math (default 6000 cm3/kg, rounded up to nearest 0.5 kg = 50 hundredths).
func ChargeableWeightHundredthsKg(actualHundredths int64, dimsCM [][3]int64, pieces []int64, divisor int64) (actual, volumetric, chargeable int64) {
	if divisor <= 0 {
		divisor = 6000
	}
	totalVolCm3 := new(big.Int)
	term := new(big.Int)
	tmp := new(big.Int)
	for i, d := range dimsCM {
		if d[0] <= 0 || d[1] <= 0 || d[2] <= 0 {
			continue
		}
		qty := int64(1)
		if i < len(pieces) && pieces[i] > 0 {
			qty = pieces[i]
		}
		term.SetInt64(qty)
		tmp.SetInt64(d[0])
		term.Mul(term, tmp)
		tmp.SetInt64(d[1])
		term.Mul(term, tmp)
		tmp.SetInt64(d[2])
		term.Mul(term, tmp)
		totalVolCm3.Add(totalVolCm3, term)
	}
	// Convert cm3 / divisor (kg) into hundredths of kg: (totalVolCm3 * 100 + divisor - 1) / divisor
	volHundredths := int64(0)
	if totalVolCm3.Sign() > 0 {
		tmp.SetInt64(100)
		totalVolCm3.Mul(totalVolCm3, tmp)
		tmp.SetInt64(divisor - 1)
		totalVolCm3.Add(totalVolCm3, tmp)
		tmp.SetInt64(divisor)
		totalVolCm3.Div(totalVolCm3, tmp)
		if totalVolCm3.IsInt64() {
			volHundredths = totalVolCm3.Int64()
		} else {
			volHundredths = math.MaxInt64
		}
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
	} else if rawMax > math.MaxInt64-(50-rem) {
		chargeable = math.MaxInt64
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
	return CheckEnvelope(env)
}

// CheckEnvelope runs full structural, mathematical (int64), AWB Mod-7, ULD, and EU ICS2 readiness
// validation on an already-parsed Envelope.
func CheckEnvelope(env *Envelope) (*CheckReport, error) {
	if env == nil {
		return nil, ErrEmptyMessage
	}
	rep := &CheckReport{
		OK:          true,
		MessageType: env.MessageType,
		Version:     env.Version,
		AWB:         env.AWB,
		LineCount:   len(env.Lines),
		ICS2Ready:   true,
	}

	if env.Header != nil {
		for _, ln := range env.Header.RawLines {
			if len(ln.Raw) > rep.MaxLineLen {
				rep.MaxLineLen = len(ln.Raw)
			}
			if len(ln.Raw) > 69 {
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_LINE_OVER_69",
					Line:     ln.Number,
					Message:  fmt.Sprintf("Type B header line length %d exceeds 69-character SITA/ARINC Type B limit", len(ln.Raw)),
					Hint:     "Wrap recipient address lines to 69 characters or fewer before transmitting over Type B.",
				})
			}
		}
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
	var hdrWeightThousandths int64
	var hdrWeightUnit string
	hasHdrWt := false
	var rtdPieces int64
	var rtdWeightThousandths int64
	var rtdWeightUnit string
	rtdMixedUnits := false
	var rtdChargeMinor int64
	hasRTD := false
	var summaryWeightChargeMinor int64
	hasSummaryCharge := false

	// Determine charge scale from CVD ISO currency code (0/2/3 decimals) or max non-zero
	// charge precision (up to 4 decimals) when CVD is absent.
	var cvdCurrency string
	inferredChargeScale := 2
	if env.Header != nil {
		for _, ln := range env.Header.RawLines {
			if len(ln.Raw) > rep.MaxLineLen {
				rep.MaxLineLen = len(ln.Raw)
			}
			if len(ln.Raw) > 69 {
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_LINE_OVER_69",
					Line:     ln.Number,
					Message:  fmt.Sprintf("Type B header line length %d exceeds 69-character SITA/ARINC Type B limit", len(ln.Raw)),
					Hint:     "Wrap recipient address lines to 69 characters or fewer before transmitting over Type B.",
				})
			}
		}
	}
	for _, ln := range env.Lines {
		if ln.Section == "CVD" && len(ln.Fields) >= 2 && cvdCurrency == "" {
			c := strings.ToUpper(strings.TrimSpace(ln.Fields[1]))
			if len(c) == 3 && isAlphaPrefix3(c) {
				cvdCurrency = c
			}
		}
		if env.MessageType == "UCM" && (ln.Section == "IN" || ln.Section == "OUT" || strings.HasPrefix(strings.TrimSpace(ln.Raw), "IN/") || strings.HasPrefix(strings.TrimSpace(ln.Raw), "OUT/")) {
			for _, f := range ln.Fields {
				cand := strings.TrimSpace(f)
				if cand == "" || cand == "IN" || cand == "OUT" {
					continue
				}
				if len(cand) >= 6 && isAlphaPrefix3(cand) && !ValidateULD(cand) {
					rep.OK = false
					rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
						Severity: "error",
						Code:     "ERR_INVALID_ULD",
						Line:     ln.Number,
						Message:  fmt.Sprintf("invalid IATA ULD identifier %q in UCM %s line", cand, ln.Section),
						Hint:     "Expected 3-letter type + 4-5 digits + 2-3 char owner code (e.g. AKE12345EK).",
					})
				}
			}
		}

		if ln.Section == "RTD" {
			allow := !(ln.IsContinuation && len(ln.Fields) > 0 && isRTDDescriptorTag(strings.TrimSpace(ln.Fields[0])))
			for _, rf := range ln.Fields {
				f := strings.TrimSpace(rf)
				if isRTDDescriptorTag(f) {
					allow = false
					continue
				}
				if !allow {
					continue
				}
				if strings.HasPrefix(f, "T") && len(f) > 1 && isDecimalString(f[1:]) && !strings.Contains(f, "K") && !strings.Contains(f, "L") {
					if d := fractionalDigitsUsed(f[1:]); d > inferredChargeScale && d <= 4 {
						inferredChargeScale = d
					}
				}
			}
		}
		if ln.Section == "PPD" || ln.Section == "COL" {
			for _, rf := range ln.Fields {
				f := strings.TrimSpace(rf)
				if len(f) > 2 && isDecimalString(f[2:]) {
					switch f[:2] {
					case "WT", "VC", "TX", "OA", "OC", "CT":
						if d := fractionalDigitsUsed(f[2:]); d > inferredChargeScale && d <= 4 {
							inferredChargeScale = d
						}
					}
				}
			}
		}
	}
	chargeScale := inferredChargeScale
	if cvdCurrency != "" {
		chargeScale = CurrencyMinorUnits(cvdCurrency)
	}
	const weightScale = 3

	hasOCI := false
	hasSHP := false
	hasCNE := false
	hasHS6 := false
	type goodsEntry struct {
		text   string
		fromNC bool
	}
	var goodsDescs []goodsEntry
	var curNG []string
	var curNC []string
	var standaloneTXT []string
	flushStandaloneTXT := func() {
		if len(standaloneTXT) > 0 {
			goodsDescs = append(goodsDescs, goodsEntry{text: strings.Join(standaloneTXT, " ")})
			standaloneTXT = nil
		}
	}
	flushRTDGoods := func() {
		if len(curNG) > 0 {
			goodsDescs = append(goodsDescs, goodsEntry{text: strings.Join(curNG, " ")})
			curNG = nil
		}
		if len(curNC) > 0 {
			goodsDescs = append(goodsDescs, goodsEntry{text: strings.Join(curNC, " "), fromNC: true})
			curNC = nil
		}
	}

	type fhlHouseAudit struct {
		hawb       string
		hasHS6     bool
		hasOCI     bool
		hbsSummary string
		txtParts   []string
	}
	var fhlHouses []fhlHouseAudit
	var curFHLHouse *fhlHouseAudit
	fhlMasterHasOCI := false

	type chargeBucket struct {
		compSum  int64
		hasComp  bool
		ct       int64
		hasCT    bool
		overflow bool
	}
	chargesByMode := map[string]*chargeBucket{}
	reportedFirstBadFFM := env.AWB != nil && !env.AWB.Valid

	for idx, ln := range env.Lines {
		if ln.Section != "RTD" || !ln.IsContinuation {
			flushRTDGoods()
		}
		if ln.Section != "TXT" {
			flushStandaloneTXT()
		}

		if env.MessageType == "FFM" && idx > 0 && ln.Section != "AGT" && ln.Section != "OCI" && ln.Section != "SHP" && ln.Section != "CNE" {
			if awb, ok := extractFirstAWB(strings.TrimSpace(ln.Raw)); ok && !awb.Valid {
				if reportedFirstBadFFM && env.AWB != nil && awb.Formatted == env.AWB.Formatted {
					reportedFirstBadFFM = false
				} else {
					exp, _ := ComputeAWBCheckDigit(awb.Serial)
					rep.OK = false
					rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
						Severity: "error",
						Code:     "ERR_AWB_CHECK_DIGIT",
						Line:     ln.Number,
						Message:  fmt.Sprintf("AWB %s failed Modulo-7 check digit (expected %c, got %s)", awb.Formatted, exp, awb.CheckDigit),
						Hint:     "Verify 7-digit serial; check digit must equal serial mod 7.",
					})
				}
			}
		}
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

		if ln.Section == "AWB" || ln.Section == "MBI" {
			for _, f := range ln.Fields {
				if m := rePCSWt.FindStringSubmatch(f); len(m) == 4 {
					pcs, errPcs := strconv.ParseInt(m[1], 10, 64)
					wt, errWt := ParseDecimalInt64(m[3], weightScale)
					if errPcs != nil || errWt != nil {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("%s pieces/weight %q invalid or overflows int64", ln.Section, f),
						})
					} else {
						hdrPieces = pcs
						hdrWeightThousandths = wt
						hdrWeightUnit = m[2]
						hasHdrWt = true
					}
				}
			}
		}

		if ln.Section == "SHP" {
			hasSHP = true
		}
		if ln.Section == "CNE" {
			hasCNE = true
		}
		if ln.Section == "OCI" {
			hasNonEmptyOCI := false
			for i := 1; i < len(ln.Fields); i++ {
				if strings.TrimSpace(ln.Fields[i]) != "" {
					hasNonEmptyOCI = true
					break
				}
			}
			if hasNonEmptyOCI {
				hasOCI = true
				if curFHLHouse != nil {
					curFHLHouse.hasOCI = true
				} else {
					fhlMasterHasOCI = true
				}
			} else {
				rep.ICS2Ready = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_ICS2_MISSING_OCI",
					Line:     ln.Number,
					Message:  "OCI segment contains no customs/security control values",
				})
			}
		}

		if ln.Section == "HTS" {
			for _, f := range ln.Fields {
				if reHS6.MatchString(strings.TrimSpace(f)) {
					hasHS6 = true
					if curFHLHouse != nil {
						curFHLHouse.hasHS6 = true
					}
				}
			}
		}

		if ln.Section == "TXT" {
			var parts []string
			for _, f := range ln.Fields {
				t := strings.TrimSpace(f)
				if f != "TXT" && t != "" {
					parts = append(parts, t)
				}
			}
			if len(parts) > 0 {
				joined := strings.Join(parts, " ")
				if curFHLHouse != nil {
					curFHLHouse.txtParts = append(curFHLHouse.txtParts, joined)
				} else {
					standaloneTXT = append(standaloneTXT, joined)
				}
			}
		}

		if ln.Section == "HBS" && !ln.IsContinuation {
			hawb := ""
			if len(ln.Fields) >= 2 {
				hawb = strings.TrimSpace(ln.Fields[1])
			}
			fhlHouses = append(fhlHouses, fhlHouseAudit{hawb: hawb})
			curFHLHouse = &fhlHouses[len(fhlHouses)-1]
			// Accumulate HBS house pieces & weight for MBI-vs-HBS reconciliation with overflow checks.
			if env.MessageType == "FHL" && len(ln.Fields) >= 4 {
				f3 := strings.TrimSpace(ln.Fields[3])
				if isAllDigits(f3) {
					pcs, errP := strconv.ParseInt(f3, 10, 64)
					var okP bool
					if errP == nil {
						rtdPieces, okP = addInt64Checked(rtdPieces, pcs)
					}
					if errP != nil || !okP {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("HBS piece count %q overflows int64", f3),
						})
					}
					if len(ln.Fields) >= 5 {
						if mw := reRTDWt.FindStringSubmatch(strings.TrimSpace(ln.Fields[4])); len(mw) == 3 {
							w, errW := ParseDecimalInt64(mw[2], weightScale)
							var okW bool
							if errW == nil {
								hasRTD = true
								rtdWeightThousandths, okW = addInt64Checked(rtdWeightThousandths, w)
							}
							if errW != nil || !okW {
								rep.OK = false
								rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
									Severity: "error",
									Code:     "ERR_NUMERIC_OVERFLOW",
									Line:     ln.Number,
									Message:  fmt.Sprintf("HBS weight %q invalid or overflows int64", ln.Fields[4]),
								})
							} else {
								if rtdWeightUnit == "" {
									rtdWeightUnit = mw[1]
								} else if rtdWeightUnit != mw[1] {
									rtdMixedUnits = true
								}
							}
						}
					}
				} else if mp := rePCSWt.FindStringSubmatch(f3); len(mp) == 4 {
					pcs, errP := strconv.ParseInt(mp[1], 10, 64)
					var okP bool
					if errP == nil {
						rtdPieces, okP = addInt64Checked(rtdPieces, pcs)
					}
					if errP != nil || !okP {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("HBS piece count %q overflows int64", f3),
						})
					}
					w, errW := ParseDecimalInt64(mp[3], weightScale)
					var okW bool
					if errW == nil {
						hasRTD = true
						rtdWeightThousandths, okW = addInt64Checked(rtdWeightThousandths, w)
					}
					if errW != nil || !okW {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("HBS weight %q invalid or overflows int64", f3),
						})
					} else {
						if rtdWeightUnit == "" {
							rtdWeightUnit = mp[2]
						} else if rtdWeightUnit != mp[2] {
							rtdMixedUnits = true
						}
					}
				}
			}
		}
		if ln.Section == "HBS" {
			// Capture HBS manifest goods summary, handling trailing empty slash fields and compact T1K10/GOODS forms.
			endIdx := len(ln.Fields) - 1
			for endIdx >= 0 && strings.TrimSpace(ln.Fields[endIdx]) == "" {
				endIdx--
			}
			minIdx := 4
			if ln.IsContinuation {
				minIdx = 0
			}
			if endIdx >= minIdx {
				last := strings.TrimSpace(ln.Fields[endIdx])
				if last != "" && !isAllDigits(last) && !strings.HasPrefix(last, "SLAC") && !reRTDWt.MatchString(last) && !rePCSWt.MatchString(last) {
					if curFHLHouse != nil && curFHLHouse.hbsSummary == "" {
						curFHLHouse.hbsSummary = last
					} else if curFHLHouse == nil {
						goodsDescs = append(goodsDescs, goodsEntry{text: last})
					}
				}
			}
		}

		if env.MessageType == "UCM" && (ln.Section == "IN" || ln.Section == "OUT" || strings.HasPrefix(strings.TrimSpace(ln.Raw), "IN/") || strings.HasPrefix(strings.TrimSpace(ln.Raw), "OUT/")) {
			for _, f := range ln.Fields {
				cand := strings.TrimSpace(f)
				if cand == "" || cand == "IN" || cand == "OUT" {
					continue
				}
				if len(cand) >= 6 && isAlphaPrefix3(cand) && !ValidateULD(cand) {
					rep.OK = false
					rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
						Severity: "error",
						Code:     "ERR_INVALID_ULD",
						Line:     ln.Number,
						Message:  fmt.Sprintf("invalid IATA ULD identifier %q in UCM %s line", cand, ln.Section),
						Hint:     "Expected 3-letter type + 4-5 digits + 2-3 char owner code (e.g. AKE12345EK).",
					})
				}
			}
		}

		if ln.Section == "RTD" {
			hasRTD = true
			// Only accumulate rate-line P<pcs>, [KL]<wt>, and T<charge> before any descriptor tag
			// (NG, NC, ND, NDA, NH, NV, NS, NU, NB, NA) so dimension weights (/ND/K120.0/...) and
			// slash-containing goods text (/NG/VALVES/P100/T500) never trigger false mismatches.
			allowRateTokens := true
			if ln.IsContinuation && len(ln.Fields) > 0 && isRTDDescriptorTag(strings.TrimSpace(ln.Fields[0])) {
				allowRateTokens = false
			}
			for i := 0; i < len(ln.Fields); i++ {
				f := strings.TrimSpace(ln.Fields[i])
				if isRTDDescriptorTag(f) {
					allowRateTokens = false
					if (f == "NG" || f == "NC") && i+1 < len(ln.Fields) {
						desc := strings.TrimSpace(ln.Fields[i+1])
						if desc != "" && !isRTDDescriptorTag(desc) {
							if f == "NC" {
								curNC = append(curNC, desc)
							} else {
								curNG = append(curNG, desc)
							}
						}
					} else if f == "NH" && i+1 < len(ln.Fields) {
						hs := strings.TrimSpace(ln.Fields[i+1])
						if reHS6.MatchString(hs) {
							hasHS6 = true
						}
					}
					continue
				}
				if !allowRateTokens {
					continue
				}
				if strings.HasPrefix(f, "T") && len(f) > 1 && strings.Contains(f, "K") && !rePCSWt.MatchString(f) {
					rep.OK = false
					rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
						Severity: "error",
						Code:     "ERR_NUMERIC_OVERFLOW",
						Line:     ln.Number,
						Message:  fmt.Sprintf("RTD pieces/weight token %q is invalid", f),
					})
				} else if m := reRTDPcs.FindStringSubmatch(f); len(m) == 2 {
					p, err := strconv.ParseInt(m[1], 10, 64)
					var ok bool
					if err == nil {
						rtdPieces, ok = addInt64Checked(rtdPieces, p)
					}
					if err != nil || !ok {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("RTD piece count %q overflows int64", f),
						})
					}
				} else if m := reRTDWt.FindStringSubmatch(f); len(m) == 3 {
					w, err := ParseDecimalInt64(m[2], weightScale)
					var ok bool
					if err == nil {
						rtdWeightThousandths, ok = addInt64Checked(rtdWeightThousandths, w)
					}
					if err != nil || !ok {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("RTD weight %q invalid or overflows int64", f),
						})
					} else {
						if rtdWeightUnit == "" {
							rtdWeightUnit = m[1]
						} else if rtdWeightUnit != m[1] {
							rtdMixedUnits = true
						}
					}
				} else if strings.HasPrefix(f, "T") && len(f) > 1 && !strings.Contains(f, "K") && !strings.Contains(f, "L") {
					if !isDecimalString(f[1:]) {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("RTD charge %q is not a valid decimal", f),
						})
						continue
					}
					c, err := ParseDecimalInt64(f[1:], chargeScale)
					var ok bool
					if err == nil {
						rtdChargeMinor, ok = addInt64Checked(rtdChargeMinor, c)
					}
					if err != nil || !ok {
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("RTD charge %q invalid or overflows int64", f),
						})
					}
				}
			}
		}

		if ln.Section == "PPD" || ln.Section == "COL" {
			cb := chargesByMode[ln.Section]
			if cb == nil {
				cb = &chargeBucket{}
				chargesByMode[ln.Section] = cb
			}
			for _, rawF := range ln.Fields {
				f := strings.TrimSpace(rawF)
				if len(f) <= 2 {
					continue
				}
				tag := f[:2]
				switch tag {
				case "WT", "VC", "TX", "OA", "OC", "CT":
					if !isDecimalString(f[2:]) {
						cb.overflow = true
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_CHARGE_INVALID",
							Line:     ln.Number,
							Message:  fmt.Sprintf("summary charge %q is not a valid decimal", f),
						})
						continue
					}
				default:
					continue
				}
				switch tag {
				case "WT", "VC", "TX", "OA", "OC":
					v, err := ParseDecimalInt64(f[2:], chargeScale)
					var okSum bool
					if err == nil {
						cb.compSum, okSum = addInt64Checked(cb.compSum, v)
						cb.hasComp = true
					}
					if err != nil || !okSum {
						cb.overflow = true
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("summary charge %q invalid or overflows int64", f),
						})
						continue
					}
					if tag == "WT" {
						var okW bool
						summaryWeightChargeMinor, okW = addInt64Checked(summaryWeightChargeMinor, v)
						if !okW {
							rep.OK = false
							rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
								Severity: "error",
								Code:     "ERR_NUMERIC_OVERFLOW",
								Line:     ln.Number,
								Message:  fmt.Sprintf("summary weight charge %q overflows int64", f),
							})
						} else {
							hasSummaryCharge = true
						}
					}
				case "CT":
					v, err := ParseDecimalInt64(f[2:], chargeScale)
					if err != nil {
						cb.overflow = true
						rep.OK = false
						rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
							Severity: "error",
							Code:     "ERR_NUMERIC_OVERFLOW",
							Line:     ln.Number,
							Message:  fmt.Sprintf("summary grand total %q invalid or overflows int64", f),
						})
					} else {
						cb.ct = v
						cb.hasCT = true
					}
				}
			}
		}
	}
	flushRTDGoods()
	flushStandaloneTXT()
	for _, h := range fhlHouses {
		if len(h.txtParts) > 0 {
			goodsDescs = append(goodsDescs, goodsEntry{text: strings.Join(h.txtParts, " ")})
		} else if h.hbsSummary != "" {
			goodsDescs = append(goodsDescs, goodsEntry{text: h.hbsSummary})
		}
	}

	if (env.MessageType == "FWB" || env.MessageType == "FHL") && hasHdrWt && hasRTD {
		unitMismatch := rtdMixedUnits || (hdrWeightUnit != "" && rtdWeightUnit != "" && hdrWeightUnit != rtdWeightUnit)
		wtOK := !unitMismatch && hdrWeightThousandths == rtdWeightThousandths && (hdrPieces == 0 || rtdPieces == 0 || hdrPieces == rtdPieces)
		rep.WeightReconciled = &wtOK
		if unitMismatch {
			hint := "Use consistent weight units (K for kilograms or L for pounds) across AWB header and RTD rate lines."
			msg := fmt.Sprintf("header weight unit (%s) does not match RTD rate-line weight unit (%s)", hdrWeightUnit, rtdWeightUnit)
			if env.MessageType == "FHL" {
				hint = "Use consistent weight units (K for kilograms or L for pounds) across MBI header and HBS house lines."
				msg = fmt.Sprintf("MBI header weight unit (%s) does not match HBS house weight unit (%s)", hdrWeightUnit, rtdWeightUnit)
			}
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_WEIGHT_UNIT_MISMATCH",
				Message:  msg,
				Hint:     hint,
			})
		} else if !wtOK {
			u := hdrWeightUnit
			if u == "" {
				u = "K"
			}
			sumLabel := "RTD sum"
			if env.MessageType == "FHL" {
				sumLabel = "HBS sum"
			}
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_WEIGHT_MISMATCH",
				Message: fmt.Sprintf("header pieces/weight (T%d %s%s) does not match %s (P%d %s%s)",
					hdrPieces, u, formatWeightThousandths(hdrWeightThousandths),
					sumLabel,
					rtdPieces, u, formatWeightThousandths(rtdWeightThousandths)),
			})
		}
	}

	if env.MessageType == "FWB" && hasSummaryCharge && hasRTD {
		chgOK := summaryWeightChargeMinor == rtdChargeMinor
		rep.ChargeReconciled = &chgOK
		if !chgOK {
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_CHARGE_MISMATCH",
				Message: fmt.Sprintf("PPD/COL weight charge (%s) does not match RTD line total (%s)",
					FormatDecimalInt64(summaryWeightChargeMinor, chargeScale),
					FormatDecimalInt64(rtdChargeMinor, chargeScale)),
			})
		}
	}

	if env.MessageType == "FWB" {
		for _, mode := range []string{"PPD", "COL"} {
			if cb := chargesByMode[mode]; cb != nil && !cb.overflow && cb.hasComp && cb.hasCT && cb.compSum != cb.ct {
				rep.OK = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "error",
					Code:     "ERR_CHARGE_TOTAL_MISMATCH",
					Message: fmt.Sprintf("%s component charges (%s) do not equal CT grand total (%s)",
						mode, FormatDecimalInt64(cb.compSum, chargeScale), FormatDecimalInt64(cb.ct, chargeScale)),
				})
			}
		}
	}

	// EU ICS2 / US ACAS readiness checks for FWB and FHL.
	if env.MessageType == "FWB" || env.MessageType == "FHL" {
		if !hasSHP {
			rep.ICS2Ready = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "warning",
				Code:     "WARN_ICS2_MISSING_SHP",
				Message:  "no SHP shipper segment found (required for EU ICS2 and US CBP ACAS)",
			})
		}
		if !hasCNE {
			rep.ICS2Ready = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "warning",
				Code:     "WARN_ICS2_MISSING_CNE",
				Message:  "no CNE consignee segment found (required for EU ICS2 and US CBP ACAS)",
			})
		}
		if len(goodsDescs) == 0 {
			rep.ICS2Ready = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "warning",
				Code:     "WARN_ICS2_MISSING_GOODS",
				Message:  "no goods description (/NG/, /NC/, TXT/, or HBS summary) found",
			})
		}
		isMasterConsolidation := false
		for _, g := range goodsDescs {
			if env.MessageType == "FWB" && (g.fromNC || isConsolidationMarker(g.text)) {
				isMasterConsolidation = true
			}
		}
		if env.MessageType == "FHL" && len(fhlHouses) > 0 {
			allHaveOCI := fhlMasterHasOCI
			if !allHaveOCI {
				allHaveOCI = true
				for _, h := range fhlHouses {
					if !h.hasOCI {
						allHaveOCI = false
						break
					}
				}
			}
			allHaveHS6 := true
			for _, h := range fhlHouses {
				if !h.hasHS6 {
					allHaveHS6 = false
					break
				}
			}
			if !allHaveOCI {
				rep.ICS2Ready = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_ICS2_MISSING_OCI",
					Message:  "no OCI customs/security control segment found (EORI, RA, KC, or SPX recommended for EU ICS2)",
				})
			}
			if !allHaveHS6 {
				rep.ICS2Ready = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_ICS2_MISSING_HS6",
					Message:  "every FHL house consignment requires a 6-digit+ Harmonized System code (HTS/) for EU ICS2 Release 3",
				})
			}
		} else {
			if !hasOCI {
				rep.ICS2Ready = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_ICS2_MISSING_OCI",
					Message:  "no OCI customs/security control segment found (EORI, RA, KC, or SPX recommended for EU ICS2)",
				})
			}
			if !hasHS6 && !isMasterConsolidation {
				rep.ICS2Ready = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_ICS2_MISSING_HS6",
					Message:  "no 6-digit+ Harmonized System code (/NH/ or HTS/) found; EU ICS2 Release 3 requires HS-6 for commercial goods",
				})
			}
		}
		for _, g := range goodsDescs {
			if env.MessageType == "FWB" && (g.fromNC || isConsolidationMarker(g.text)) && isConsolidationMarker(g.text) {
				rep.ICS2Ready = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "warning",
					Code:     "WARN_ICS2_CONSOLIDATION_REQUIRES_FHL",
					Message:  fmt.Sprintf("consolidated Master FWB (%q) requires associated FHL house manifests with item-level goods descriptions and 6-digit HS codes for EU ICS2", g.text),
					Hint:     "Transmit child FHL/4 or FHL/5 house manifests carrying plain-language goods descriptions and HTS codes.",
				})
				continue
			}
			if isVagueGoodsDescription(g.text) {
				rep.ICS2Ready = false
				rep.OK = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "error",
					Code:     "ERR_ICS2_VAGUE_GOODS",
					Message:  fmt.Sprintf("goods description %q is rejected as vague by EU ICS2 stop-word rules", g.text),
					Hint:     "Provide specific plain-language description (e.g. 'COTTON KNIT T-SHIRTS' instead of 'APPAREL').",
				})
			}
		}
	}

	return rep, nil
}

func isRTDDescriptorTag(tag string) bool {
	switch tag {
	case "NG", "NC", "ND", "NDA", "NH", "NV", "NS", "NU", "NB", "NA":
		return true
	}
	return false
}

func normalizeGoodsDesc(desc string) string {
	norm := strings.ToLower(strings.TrimSpace(desc))
	norm = strings.Map(func(r rune) rune {
		switch r {
		case '.', ',', ';', ':', '-', '/', '"', '\'', '(', ')', '[', ']':
			return ' '
		}
		return r
	}, norm)
	return strings.Join(strings.Fields(norm), " ")
}

func isConsolidationMarker(desc string) bool {
	return IsConsolidationMarker(desc)
}

// IsConsolidationMarker reports whether a goods description indicates a Master FWB consolidation.
func IsConsolidationMarker(desc string) bool {
	norm := normalizeGoodsDesc(desc)
	switch norm {
	case "consol", "consolidated", "consolidation", "consolidated cargo", "consolidated as per manifest", "consol cargo":
		return true
	}
	return false
}

func isVagueGoodsDescription(desc string) bool {
	return IsVagueGoodsDescription(desc)
}

// IsVagueGoodsDescription reports whether a goods description violates EU ICS2 stop-word rules.
func IsVagueGoodsDescription(desc string) bool {
	if strings.TrimSpace(desc) == "" {
		return false
	}
	norm := normalizeGoodsDesc(desc)
	if norm == "" {
		return true
	}
	for _, stop := range ICS2VagueDescriptions {
		if norm == stop {
			return true
		}
	}
	// EU TAXUD unacceptable qualified phrases & generic umbrella prefixes.
	for _, sub := range []string{
		"as per invoice",
		"as per packing list",
		"see invoice",
		"as attached",
		"said to contain",
	} {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	for _, pref := range []string{
		"stc ",
		"s.t.c ",
		"s.t.c.",
		"general cargo ",
		"general merchandise ",
		"consolidated freight",
		"consolidated goods",
		"various goods",
		"miscellaneous goods",
		"assorted goods",
		"personal effects ",
		"spare parts ",
		"auto parts ",
		"parts for ",
		"machinery parts",
	} {
		if strings.HasPrefix(norm, pref) {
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

func fractionalDigitsUsed(s string) int {
	dot := strings.IndexByte(s, '.')
	if dot < 0 {
		return 0
	}
	frac := strings.TrimRight(s[dot+1:], "0")
	return len(frac)
}

func formatWeightThousandths(v int64) string {
	if v%10 == 0 {
		return FormatDecimalInt64(v/10, 2)
	}
	return FormatDecimalInt64(v, 3)
}
