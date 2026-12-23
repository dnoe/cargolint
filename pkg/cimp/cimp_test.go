package cimp

import (
	"bytes"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const sampleValidFWB = `QK DXBFZEK
.FRAFXLH 091230
FWB/16
176-12345675DXBLHR/T10K1250.50
FLT/EK001/09
RTG/DXBEK/LHREK
SHP
/ACME EXPORTS GMBH
/INDUSTRIESTR 42
/FRANKFURT/DE
CNE
/THAMES IMPORTS LTD
/14 DOCKLANDS RD
/LONDON/GB
AGT//20471230012
/GLOBAL FORWARDING FRA
/FRANKFURT
CVD/EUR//PP/PP/NVD/NCV/XXX
RTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00
/NG/COTTON KNIT T-SHIRTS
/NH/610910
/ND/10/CMT100-80-60
PPD/WT2501.00
OCI/DE/SHP/T/DE1234567890123
/DE/ISS/RA/DE-RA-00412
SPH/EAW/SPX
`

const sampleValidFHL = `FHL/4
MBI/176-12345675DXBLHR/T10K1250.50
HBS/HAWB998811/DXBLHR/T10K1250.50/SLAC240/OPTICAL SCANNERS
TXT/OPTICAL LASER SCANNERS
HTS/901380
OCI/DE/SHP/T/DE99887766
SHP
/OPTICS GMBH
/RINGSTR 9
/MUNICH/DE
CNE
/LONDON LABS LTD
/22 FLEET ST
/LONDON/GB
`

const sampleInvalidAWBFWB = `FWB/16
176-12345679DXBLHR/T2K100
RTD/1/P2/K120/CQ/W120/R3.00/T360.00
/NG/APPAREL
PPD/WT400.00
`

const sampleFSU = `QU LAXFXEK
.DXBFZEK 091410
FSU/15
176-12345675DXBLHR/T10K1250.50
RCS/09DEC1120/DXB/T10K1250.50/ACME EXPORTS
DEP/EK001/09DEC1430/DXB/T10K1250.50
DIS/EK001/09DEC2145/LHR/FDCA/T2K180.00
`

const sampleFFM = `FFM/8
1/EK001/09DEC/DXB
LHR
176-12345675DXBLHR/T10K1250.50/COTTON T-SHIRTS/EAW/SPX
ULD/AKE12345EK
176-76543213DXBLHR/T4K420.00/MEDICAL SENSORS
`

const sampleMVT = `MVT
EK001/09.A6EEO.DXB
AD1430/1445 EA2105 LHR
DL21/0015
PX12
SI LATE CARGO DOCS
`

func TestNormalizeLinesAndSplitMessagesEdgeCases(t *testing.T) {
	raw := append([]byte{0xEF, 0xBB, 0xBF, 0x01, 0x02}, []byte("FWB/16  \r\n176-12345675DXBLHR/T1K10\t\r123\x00\x03")...)
	lines := NormalizeLines(raw)
	if len(lines) != 3 || lines[0] != "FWB/16" || lines[1] != "176-12345675DXBLHR/T1K10" || lines[2] != "123" {
		t.Fatalf("unexpected normalized lines: %#v", lines)
	}

	// Split via ETX (0x03)
	etxBatch := []byte("\xEF\xBB\xBF\x02" + sampleValidFWB + "\x03\n\x02" + sampleMVT + "\x03")
	msgs := SplitMessages(etxBatch)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 ETX-split messages, got %d", len(msgs))
	}

	// Split via ==, ====, NNNN and back-to-back bare headers without separators
	sepBatch := strings.Join([]string{
		"",
		sampleValidFWB,
		"====",
		sampleValidFHL,
		"NNNN",
		sampleFSU,
		"==",
		sampleFFM,
		sampleMVT, // back-to-back operational header without separator
		"FFR/8\n176-12345675DXBLHR/T1K10\nFLT/EK001/09\nREF/BK1",
		"LDM\nEK001/09.A6EEO.DXB\n-LHR.12/0/1/0.T1200",
		"UCM\nEK001/09.A6EEO.DXB\nIN/AKE12345EK",
	}, "\n")
	msgs2 := SplitMessages([]byte(sepBatch))
	if len(msgs2) != 8 {
		t.Fatalf("expected 8 split messages, got %d", len(msgs2))
	}
	wantTypes := []string{"FWB", "FHL", "FSU", "FFM", "MVT", "FFR", "LDM", "UCM"}
	for i, m := range msgs2 {
		env, err := ParseEnvelope(m)
		if err != nil {
			t.Fatalf("msg %d ParseEnvelope failed: %v\n%s", i, err, string(m))
		}
		if env.MessageType != wantTypes[i] {
			t.Fatalf("msg %d type=%q want %q", i, env.MessageType, wantTypes[i])
		}
	}

	// Empty & whitespace only
	if empty := SplitMessages([]byte("   \n\t\r\n")); len(empty) != 0 {
		t.Fatalf("expected 0 messages for empty input, got %d", len(empty))
	}
}

func TestParseEnvelopeHeadersSectionsAndAWBSkip(t *testing.T) {
	if _, err := ParseEnvelope([]byte("   \r\n\t\n")); err != ErrEmptyMessage {
		t.Fatalf("expected ErrEmptyMessage, got %v", err)
	}
	if _, err := ParseEnvelope([]byte("QK DXBFZEK\n.FRAFXLH 091230\n")); err != ErrUnknownMsgHeader {
		t.Fatalf("expected ErrUnknownMsgHeader on header-only message, got %v", err)
	}
	if _, err := ParseEnvelope([]byte("UNKNOWN/9\nHELLO")); err != ErrUnknownMsgHeader {
		t.Fatalf("expected ErrUnknownMsgHeader on unknown msg line, got %v", err)
	}

	// Multi-recipient Type B header without origin timestamp
	rawNoTS := "QD DXBFZEK LHRFXLH\n.FRAFXLH\n\nFFA/4\n176-12345675DXBLHR/T1K10\n"
	env, err := ParseEnvelope([]byte(rawNoTS))
	if err != nil {
		t.Fatalf("ParseEnvelope failed: %v", err)
	}
	if env.Header == nil || env.Header.Priority != "QD" || len(env.Header.Recipients) != 2 || env.Header.Origin != "FRAFXLH" || env.Header.OriginTimestamp != "" {
		t.Fatalf("unexpected TypeB header: %+v", env.Header)
	}

	// Origin line without priority line
	rawOrigOnly := ".DXBFZEK 091410\nMVT\nEK001/09.A6EEO.DXB\nED1400\nEA2105\nAA2100\nNI\nEO\nEB\nULD/AKE12345EK\nBULK\n-LHR\nCUSTOMLINE\n"
	envOrig, err := ParseEnvelope([]byte(rawOrigOnly))
	if err != nil {
		t.Fatalf("ParseEnvelope origin-only failed: %v", err)
	}
	if envOrig.Header == nil || envOrig.Header.Origin != "DXBFZEK" || envOrig.Header.OriginTimestamp != "091410" {
		t.Fatalf("unexpected origin-only header: %+v", envOrig.Header)
	}
	seenSections := map[string]bool{}
	for _, ln := range envOrig.Lines {
		seenSections[ln.Section] = true
	}
	for _, want := range []string{"ED", "EA", "AA", "NI", "EO", "EB", "ULD", "BULK", "DEST", "OP"} {
		if !seenSections[want] {
			t.Fatalf("expected MVT/OP section %s in %+v", want, seenSections)
		}
	}

	// Ensure 11-digit codes inside AGT / OCI / SHP / CNE are NOT misidentified as AWB
	skipAWB := "FWB/16\nSHP\n/17612345675 CORP\nAGT//17612345675\nOCI/DE/SHP/T/17612345675\n"
	envSkip, err := ParseEnvelope([]byte(skipAWB))
	if err != nil {
		t.Fatalf("ParseEnvelope skipAWB failed: %v", err)
	}
	if envSkip.AWB != nil {
		t.Fatalf("expected AWB inside SHP/AGT/OCI to be ignored, got %+v", envSkip.AWB)
	}

	// Non-tag fallback line branch in ParseEnvelope
	nonTag := "FWB/16\nNO_SLASH_FIRST\n12345/FIELD\n"
	envNonTag, err := ParseEnvelope([]byte(nonTag))
	if err != nil {
		t.Fatalf("ParseEnvelope nonTag failed: %v", err)
	}
	if len(envNonTag.Lines) != 3 || envNonTag.Lines[1].Section != "AWB" || envNonTag.Lines[2].Section != "12345" {
		t.Fatalf("unexpected nonTag sections: %+v", envNonTag.Lines)
	}
}

func TestValidateAWBAndComputeAllCases(t *testing.T) {
	// All 7 Mod-7 remainders (0..6)
	remainders := map[string]byte{
		"0000000": '0',
		"0000001": '1',
		"0000002": '2',
		"0000003": '3',
		"0000004": '4',
		"0000005": '5',
		"0000006": '6',
		"0000007": '0',
	}
	for serial, want := range remainders {
		got, err := ComputeAWBCheckDigit(serial)
		if err != nil || got != want {
			t.Fatalf("ComputeAWBCheckDigit(%q) = %q, %v; want %q", serial, got, err, want)
		}
	}
	for _, bad := range []string{"", "123456", "12345678", "123456a"} {
		if _, err := ComputeAWBCheckDigit(bad); err == nil {
			t.Fatalf("expected error for serial %q", bad)
		}
	}

	awb, err := ValidateAWB(" 176 12345675\t")
	if err != nil || !awb.Valid || awb.Prefix != "176" || awb.AirlineName != "Emirates SkyCargo" {
		t.Fatalf("unexpected AWB struct: %+v err=%v", awb, err)
	}

	// Unknown prefix with valid check digit
	unk, err := ValidateAWB("998-12345675")
	if err != nil || !unk.Valid || unk.AirlineName != "" {
		t.Fatalf("unexpected unknown-prefix AWB: %+v err=%v", unk, err)
	}

	bad, err := ValidateAWB("17612345679")
	if err != nil || bad.Valid {
		t.Fatalf("expected invalid check digit for 17612345679, got %+v err=%v", bad, err)
	}

	for _, malformed := range []string{"", "176-123", "abc-12345675", "176-123456750"} {
		if _, err := ValidateAWB(malformed); err == nil {
			t.Fatalf("expected ValidateAWB(%q) error", malformed)
		}
	}
}

func TestValidateULD(t *testing.T) {
	for _, valid := range []string{"AKE12345EK", "ake 1234ek"[:3] + "1234EK", "PMC00123FX", "RAP12345LHR", "  pmc9999lh "} {
		if !ValidateULD(valid) {
			t.Fatalf("expected %q to be valid ULD", valid)
		}
	}
	for _, invalid := range []string{"", "BADULD", "AK12345EK", "AKE123EK", "AKE123456EK9", "AKE12345$K"} {
		if ValidateULD(invalid) {
			t.Fatalf("expected %q to be invalid ULD", invalid)
		}
	}
}

func TestDecimalAndVolumetricInt64EdgeCases(t *testing.T) {
	cases := []struct {
		in    string
		scale int
		want  int64
		fmt   string
	}{
		{"1250.5", 2, 125050, "1250.50"},
		{"+42", 2, 4200, "42.00"},
		{"-12.34", 2, -1234, "-12.34"},
		{".5", 2, 50, "0.50"},
		{"7.", 2, 700, "7.00"},
		{"9.8700", 2, 987, "9.87"},
		{"9.876", 3, 9876, "9.876"},
		{"0.8755", 4, 8755, "0.8755"},
		{"15", 0, 15, "15"},
	}
	for _, tc := range cases {
		v, err := ParseDecimalInt64(tc.in, tc.scale)
		if err != nil || v != tc.want {
			t.Fatalf("ParseDecimalInt64(%q, %d) = %d, %v; want %d", tc.in, tc.scale, v, err, tc.want)
		}
		if got := FormatDecimalInt64(v, tc.scale); got != tc.fmt {
			t.Fatalf("FormatDecimalInt64(%d, %d) = %q; want %q", v, tc.scale, got, tc.fmt)
		}
	}

	for _, bad := range []string{"", " ", "-", "+", "1.2.3", "12a.5", "9.876", "99999999999999999999"} {
		if _, err := ParseDecimalInt64(bad, 2); err == nil {
			t.Fatalf("expected ParseDecimalInt64(%q) error", bad)
		}
	}

	act, vol, chg := ChargeableWeightHundredthsKg(5000, [][3]int64{{100, 80, 60}}, []int64{1}, 6000)
	if act != 5000 || vol != 8000 || chg != 8000 {
		t.Fatalf("unexpected volumetric result: act=%d vol=%d chg=%d", act, vol, chg)
	}
	_, vol2, chg2 := ChargeableWeightHundredthsKg(1000, [][3]int64{{50, 40, 35}}, []int64{1}, 0) // divisor<=0 defaults to 6000
	if vol2 != 1167 || chg2 != 1200 {
		t.Fatalf("expected 1167/1200, got vol2=%d chg2=%d", vol2, chg2)
	}
	// Multi-dim with shorter pieces slice, actual weight winning, and 0 weight
	_, vol3, chg3 := ChargeableWeightHundredthsKg(9510, [][3]int64{{20, 20, 20}, {10, 10, 10}}, []int64{2}, 6000)
	if vol3 != 284 || chg3 != 9550 {
		t.Fatalf("expected vol3=284 chg3=9550, got %d/%d", vol3, chg3)
	}
	if a0, v0, c0 := ChargeableWeightHundredthsKg(0, nil, nil, 6000); a0 != 0 || v0 != 0 || c0 != 0 {
		t.Fatalf("expected zeros, got %d %d %d", a0, v0, c0)
	}
}

func TestCheckValidAndErrorBranches(t *testing.T) {
	rep, err := Check([]byte(sampleValidFWB))
	if err != nil || !rep.OK || !rep.ICS2Ready {
		t.Fatalf("Check FWB failed: err=%v rep=%+v", err, rep)
	}
	if rep.WeightReconciled == nil || !*rep.WeightReconciled || rep.ChargeReconciled == nil || !*rep.ChargeReconciled {
		t.Fatalf("expected weight and charge reconciliation: %+v", rep)
	}

	// Valid FHL with HTS/, TXT/, OCI/, and HBS description
	repFHL, err := Check([]byte(sampleValidFHL))
	if err != nil || !repFHL.OK || !repFHL.ICS2Ready {
		t.Fatalf("Check FHL failed: err=%v rep=%+v", err, repFHL)
	}

	// Error paths: >69 char line, missing AWB, invalid ULD in FFM, COL charge mismatch, FHL vague goods with punctuation
	badOver69 := "FWB/16\n176-12345675DXBLHR/T2K100\nRTD/1/P2/K100/CQ/W100/R1.00/T100.00/NG/PRECISION OPTICAL SEMICONDUCTOR LITHOGRAPHY MODULES/NH/900190\nCOL/WT90.00\nOCI/DE/SHP/T/DE123\n"
	repOver, err := Check([]byte(badOver69))
	if err != nil || repOver.OK {
		t.Fatalf("expected Check failure on charge mismatch, got err=%v rep=%+v", err, repOver)
	}
	hasCode := func(r *CheckReport, code string) bool {
		for _, d := range r.Diagnostics {
			if d.Code == code {
				return true
			}
		}
		return false
	}
	if !hasCode(repOver, "WARN_LINE_OVER_69") || !hasCode(repOver, "ERR_CHARGE_MISMATCH") {
		t.Fatalf("expected WARN_LINE_OVER_69 and ERR_CHARGE_MISMATCH, got %+v", repOver.Diagnostics)
	}

	missingAWB := "FSU/15\nRCS/09DEC1120/DXB/T1K10\n"
	repNoAWB, err := Check([]byte(missingAWB))
	if err != nil || repNoAWB.OK || !hasCode(repNoAWB, "ERR_MISSING_AWB") {
		t.Fatalf("expected ERR_MISSING_AWB, got err=%v rep=%+v", err, repNoAWB)
	}

	badFFM := "FFM/8\n1/EK001/09DEC/DXB\nLHR\nULD/AKE123BAD\nULD/12345678\n"
	repFFM, err := Check([]byte(badFFM))
	if err != nil || repFFM.OK || !hasCode(repFFM, "ERR_INVALID_ULD") {
		t.Fatalf("expected ERR_INVALID_ULD, got err=%v rep=%+v", err, repFFM)
	}

	vagueFHL := "FHL/4\nMBI/176-12345675DXBLHR/T1K10\nHBS/HWB1/DXBLHR/T1K10/SLAC1/PARTS.\nHTS/901380\nOCI/DE/SHP/T/DE123\n"
	repVagueFHL, err := Check([]byte(vagueFHL))
	if err != nil || repVagueFHL.OK || repVagueFHL.ICS2Ready || !hasCode(repVagueFHL, "ERR_ICS2_VAGUE_GOODS") {
		t.Fatalf("expected ERR_ICS2_VAGUE_GOODS on FHL HBS, got err=%v rep=%+v", err, repVagueFHL)
	}

	// Clean MVT passes with OK=true and no FWB-specific ICS2 warnings
	repMVT, err := Check([]byte(sampleMVT))
	if err != nil || !repMVT.OK || len(repMVT.Diagnostics) != 0 {
		t.Fatalf("expected clean MVT diagnostics, got err=%v rep=%+v", err, repMVT)
	}
	if _, err := Check([]byte("")); err == nil {
		t.Fatal("expected error for empty Check input")
	}
}

func TestCheckCatchesErrorsAndICS2(t *testing.T) {
	rep, err := Check([]byte(sampleInvalidAWBFWB))
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected OK=false")
	}
	if rep.ICS2Ready {
		t.Fatalf("expected ICS2Ready=false")
	}
	codes := map[string]bool{}
	for _, d := range rep.Diagnostics {
		codes[d.Code] = true
	}
	for _, want := range []string{"ERR_AWB_CHECK_DIGIT", "ERR_WEIGHT_MISMATCH", "ERR_CHARGE_MISMATCH", "ERR_ICS2_VAGUE_GOODS", "WARN_ICS2_MISSING_OCI", "WARN_ICS2_MISSING_HS6"} {
		if !codes[want] {
			t.Fatalf("missing expected diagnostic %s; got %+v", want, rep.Diagnostics)
		}
	}
}

func TestRedactAllSectionsAndDeterminism(t *testing.T) {
	complexFWB := strings.Join([]string{
		"QK DXBFZEK",
		".FRAFXLH 091230",
		"",
		"FWB/16",
		"176-12345675DXBLHR/T10K1250.50",
		"SHP/ACCT998877",
		"/ACME EXPORTS GMBH",
		"/INDUSTRIESTR 42",
		"/FRANKFURT/DE",
		"/99/PHONE12345",
		"CNE",
		"/AB123456",
		"/THAMES IMPORTS LTD",
		"/14 DOCKLANDS RD",
		"/LONDON CITY",
		"/EXTRA LINE",
		"NFY",
		"/NOTIFY CORP",
		"AGT//20471230012",
		"/GLOBAL FORWARDING",
		"/FRANKFURT",
		"RTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00",
		"/NG/COTTON KNIT T-SHIRTS",
		"/NH/610910",
		"PPD/WT2501.00/TX100.00",
		"COL/OC50.00/OA25.00/CT2576.00",
		"OCI/DE/SHP/T/DE1234567890123",
	}, "\n")

	r1, err := Redact([]byte(complexFWB))
	if err != nil {
		t.Fatalf("Redact 1 failed: %v", err)
	}
	r2, err := Redact([]byte(complexFWB))
	if err != nil {
		t.Fatalf("Redact 2 failed: %v", err)
	}
	if !bytes.Equal(r1, r2) {
		t.Fatalf("Redact not deterministic:\n%s\nvs\n%s", string(r1), string(r2))
	}
	s := string(r1)
	for _, secret := range []string{"ACME EXPORTS", "THAMES IMPORTS", "NOTIFY CORP", "GLOBAL FORWARDING", "998877", "20471230012", "2501.00", "2576.00", "DE1234567890123", "PHONE12345", "AB123456"} {
		if strings.Contains(s, secret) {
			t.Fatalf("redaction leaked sensitive value %q:\n%s", secret, s)
		}
	}
	for _, kept := range []string{"R0.00", "T0.00", "WT0.00", "TX0.00", "OC0.00", "OA0.00", "CT0.00", "/REDACTED CITY/DE", "/REDACTED CITY", "/99/00000", "/REDACTED"} {
		if !strings.Contains(s, kept) {
			t.Fatalf("expected %q in redacted output:\n%s", kept, s)
		}
	}

	rep, err := Check(r1)
	if err != nil || !rep.OK || rep.AWB == nil || !rep.AWB.Valid {
		t.Fatalf("expected valid Check after complex Redact: err=%v rep=%+v", err, rep)
	}
	if _, err := Redact([]byte("")); err == nil {
		t.Fatal("expected error for empty Redact input")
	}
}

func TestFormatWrap69AndHardWrap(t *testing.T) {
	// Plain normalization without wrapping (empty lines dropped, CRLF -> LF)
	unwrapped, err := Format([]byte("FWB/16\r\n\r\n176-12345675DXBLHR/T1K10\r\n"), false)
	if err != nil {
		t.Fatalf("Format(false) failed: %v", err)
	}
	if strings.Contains(string(unwrapped), "\r") || strings.Contains(string(unwrapped), "\n\n") {
		t.Fatalf("unexpected CRLF or blank line: %q", string(unwrapped))
	}

	// Slash wrap + token longer than 69 chars without any '/'
	longToken := strings.Repeat("X", 85)
	long := "FWB/16\n176-12345675DXBLHR/T1K10\nRTD/1/P1/K10/CQ/W10/R1.00/T10.00/NG/PRECISION OPTICAL SEMICONDUCTOR LITHOGRAPHY MODULES/" + longToken + "\n"
	out, err := Format([]byte(long), true)
	if err != nil {
		t.Fatalf("Format(true) error: %v", err)
	}
	for _, ln := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		if len(ln) > 69 {
			t.Fatalf("line exceeds 69 chars after wrap: %d (%s)", len(ln), string(ln))
		}
	}
	if _, err := Format([]byte(""), true); err == nil {
		t.Fatal("expected error for empty Format input")
	}
}

func TestExplainAndAllDictionaryInvariants(t *testing.T) {
	if got := Explain("   "); len(got) != 0 {
		t.Fatalf("expected empty Explain for whitespace, got %+v", got)
	}
	if got := Explain("ZZZZZZ"); len(got) != 0 {
		t.Fatalf("expected empty Explain for unknown code, got %+v", got)
	}
	// Invalid Mod-7 AWB & unknown prefix AWB
	badAWB := Explain("998-12345679")
	if len(badAWB) != 1 || badAWB[0].Category != "AWB" || badAWB[0].Name != "Unknown IATA Airline Prefix" || badAWB[0].Extra["valid"] != "false" {
		t.Fatalf("unexpected invalid AWB Explain: %+v", badAWB)
	}

	// Multi-category hit ("01" is not a 3-digit prefix, check "176-12345675" and full dictionaries)
	for code, name := range AirlinePrefixes {
		if len(code) != 3 || !isAllDigits(code) || name == "" {
			t.Fatalf("bad AirlinePrefix entry %q=%q", code, name)
		}
		if res := Explain(code); len(res) == 0 {
			t.Fatalf("Explain(%q) missed AirlinePrefix", code)
		}
	}
	for code, v := range FSUStatuses {
		if len(code) != 3 || v[0] == "" || v[1] == "" {
			t.Fatalf("bad FSUStatus %q=%v", code, v)
		}
		if res := Explain(code); len(res) == 0 {
			t.Fatalf("Explain(%q) missed FSUStatus", code)
		}
	}
	for code, v := range FSUDiscrepancies {
		if len(code) != 4 || v[0] == "" || v[1] == "" {
			t.Fatalf("bad FSUDiscrepancy %q=%v", code, v)
		}
		if res := Explain(code); len(res) == 0 {
			t.Fatalf("Explain(%q) missed FSUDiscrepancy", code)
		}
	}
	for code, v := range SpecialHandlingCodes {
		if len(code) != 3 || v[0] == "" || v[1] == "" {
			t.Fatalf("bad SHC %q=%v", code, v)
		}
		if res := Explain(code); len(res) == 0 {
			t.Fatalf("Explain(%q) missed SHC", code)
		}
	}
	for code, v := range ULDCodes {
		if len(code) != 3 || v[0] == "" || v[1] == "" {
			t.Fatalf("bad ULD %q=%v", code, v)
		}
		if res := Explain(code); len(res) == 0 {
			t.Fatalf("Explain(%q) missed ULD prefix", code)
		}
		if resFull := Explain(code + "12345EK"); len(resFull) == 0 {
			t.Fatalf("Explain(%q) missed full ULD ID", code+"12345EK")
		}
	}
	for code, v := range OCICodes {
		if len(code) < 1 || v[0] == "" || v[1] == "" {
			t.Fatalf("bad OCI %q=%v", code, v)
		}
		if res := Explain(code); len(res) == 0 {
			t.Fatalf("Explain(%q) missed OCI", code)
		}
	}
	for code, v := range MVTDelayCodes {
		if len(code) != 2 || !isAllDigits(code) || v[0] == "" || v[1] == "" {
			t.Fatalf("bad MVTDelayCode %q=%v", code, v)
		}
		if res := Explain(code); len(res) == 0 {
			t.Fatalf("Explain(%q) missed MVT delay", code)
		}
	}
	if len(ICS2VagueDescriptions) == 0 {
		t.Fatal("expected non-empty ICS2VagueDescriptions")
	}
}

func TestProtocolAuditRegressionsCIMP(t *testing.T) {
	// RTD continuations (/ND/K120.0/... and /NG/VALVES/P100/T500) must not corrupt weight/charge sums,
	// and mixed K vs L units must emit ERR_WEIGHT_UNIT_MISMATCH.
	fwbRTDCont := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T10K1250.50",
		"SHP",
		"/ACME EXPORTS",
		"/12 CARGO WAY",
		"/DUBAI/AE",
		"CNE",
		"/EU IMPORTS GMBH",
		"/44 LOGISTICS RD",
		"/FRANKFURT/DE",
		"RTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00",
		"/NG/INDUSTRIAL VALVES/P100/T500",
		"/NH/848180",
		"/ND/K120.0/CMT100-80-60/10",
		"PPD/WT2501.00",
		"OCI/DE/SHP/T/DE1234567890",
	}, "\n")
	repCont, err := Check([]byte(fwbRTDCont))
	if err != nil || !repCont.OK || !repCont.ICS2Ready {
		t.Fatalf("expected clean Check on RTD continuation with /ND/K... and /NG/.../P100/T500, got err=%v rep=%+v", err, repCont)
	}

	mixedUnitsFWB := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T10K100.00",
		"RTD/1/P10/L100.00/CQ/W100.00/R2.00/T200.00",
		"/NG/COTTON KNIT T-SHIRTS",
		"/NH/610910",
		"PPD/WT200.00",
		"OCI/DE/SHP/T/DE1234567890",
	}, "\n")
	repMixed, err := Check([]byte(mixedUnitsFWB))
	if err != nil || repMixed.OK {
		t.Fatalf("expected ERR_WEIGHT_UNIT_MISMATCH on K vs L FWB, got err=%v rep=%+v", err, repMixed)
	}
	foundUnitErr := false
	for _, d := range repMixed.Diagnostics {
		if d.Code == "ERR_WEIGHT_UNIT_MISMATCH" {
			foundUnitErr = true
		}
	}
	if !foundUnitErr {
		t.Fatalf("missing ERR_WEIGHT_UNIT_MISMATCH in %+v", repMixed.Diagnostics)
	}

	// Multi-line SITA/ARINC Type B recipient blocks (7-8 char), ZCZC/NNNN framing, .ORIGIN CSN/double-sig,
	// and segment-aware Format(wrap69=true) preserving /NG/ tags and Type B recipient lines.
	sitaFramed := strings.Join([]string{
		"ZCZC ABC0123 091230",
		"QK FRAFXLH LHRFMBW DXBFMEKX JFKFMAA",
		"SINFSQXX HKGFMCX NRTFMJL ICNFMKE",
		"SYDFMQF MELFMQF",
		".FRAFXLH 091230/0042 ABI",
		"FWB/16",
		"176-12345675DXBLHR/T10K1250.50",
		"RTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00/NG/PRECISION OPTICAL SEMICONDUCTOR LITHOGRAPHY MODULES FOR CLEANROOM WAFER STEPPERS",
		"/NH/901380",
		"TXT/ADDITIONAL PACKAGING NOTES FOR TEMPERATURE CONTROLLED CLEANROOM TRANSPORT CONTAINERS",
		"OSI/PLEASE NOTIFY RECEIVING DOCK SUPERVISOR AT GATE 14 UPON FLIGHT ARRIVAL IN LONDON",
		"PPD/WT2501.00",
		"OCI/DE/SHP/T/DE1234567890",
		"NNNN",
	}, "\n")
	envSita, err := ParseEnvelope([]byte(sitaFramed))
	if err != nil {
		t.Fatalf("ParseEnvelope failed on multi-line SITA framed FWB: %v", err)
	}
	if envSita.Header == nil || len(envSita.Header.Recipients) != 10 || envSita.Header.Origin != "FRAFXLH" || envSita.Header.OriginTimestamp != "091230" {
		t.Fatalf("unexpected multi-line SITA header: %+v", envSita.Header)
	}
	longRecipHdr := "QK FRAFXLH LHRFMBW DXBFMEKX JFKFMAA SINFSQXX HKGFMCX NRTFMJL ICNFMKE SYDFMQF MELFMQF\n.FRAFXLH/99 091230\n" +
		"FWB/16\n176-12345675DXBLHR/T10K1250.50\n" +
		"RTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00/NG/PRECISION OPTICAL SEMICONDUCTOR LITHOGRAPHY MODULES FOR CLEANROOM WAFER STEPPERS\n" +
		"/NC/CONSOLIDATED TECHNICAL SUBASSEMBLIES FOR SEMICONDUCTOR WAFER ALIGNMENT SYSTEMS\n" +
		"TXT/ADDITIONAL PACKAGING NOTES FOR TEMPERATURE CONTROLLED CLEANROOM TRANSPORT CONTAINERS\n" +
		"OSI/PLEASE NOTIFY RECEIVING DOCK SUPERVISOR AT GATE 14 UPON FLIGHT ARRIVAL IN LONDON\n" +
		"/NH/901380\nPPD/WT2501.00\nOCI/DE/SHP/T/DE1234567890\n"
	wrappedSita, err := Format([]byte(longRecipHdr), true)
	if err != nil {
		t.Fatalf("Format(wrap69) failed on long SITA FWB: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(string(wrappedSita)), "\n") {
		if len(ln) > 69 {
			t.Fatalf("wrapped line >69: %d %q", len(ln), ln)
		}
	}
	if !strings.Contains(string(wrappedSita), "\n/NG/FOR CLEANROOM") && !strings.Contains(string(wrappedSita), "/NG/PRECISION") {
		t.Fatalf("expected /NG/ continuation tag preserved in wrapped output:\n%s", string(wrappedSita))
	}
	repWrapped, err := Check(wrappedSita)
	if err != nil || !repWrapped.OK {
		t.Fatalf("expected wrapped SITA FWB to pass Check(), got err=%v rep=%+v\n%s", err, repWrapped, string(wrappedSita))
	}

	// ZCZC-only input should return ErrUnknownMsgHeader, not panic.
	if _, err := ParseEnvelope([]byte("ZCZC\nNNNN\n")); err != ErrUnknownMsgHeader {
		t.Fatalf("expected ErrUnknownMsgHeader on ZCZC/NNNN-only input, got %v", err)
	}
	// ZCZC multi-message batch split
	zczcBatch := sitaFramed + "\n" + "ZCZC DEF0456\nMVT\nEK001/09.A6EEO.DXB\nAD1430/1445 EA2105 LHR\nNNNN\n"
	if split := SplitMessages([]byte(zczcBatch)); len(split) != 2 {
		t.Fatalf("expected 2 ZCZC-split messages, got %d", len(split))
	}

	// EU ICS2 qualified stop-phrases vs Master FWB consolidation warning, plus unhyphenated AWB/HAWB/CVD/OSI Redact().
	consolFWB := strings.Join([]string{
		"FWB/16",
		"17612345675DXBLHR/T10K1250.50",
		"CVD/EUR//PP/PP/25000.00/25000.00/500.00",
		"RTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00",
		"/NC/CONSOLIDATION",
		"PPD/WT2501.00",
		"OCI/DE/SHP/T/DE1234567890",
		"OSI/CTC ALICE SMITH +49-69-5550199",
		"/CALL ON ARRIVAL",
		"SSR/KEEP COOL CONTACT BOB +44-20-79460011",
	}, "\n")
	repConsol, err := Check([]byte(consolFWB))
	if err != nil || !repConsol.OK || repConsol.ICS2Ready {
		t.Fatalf("expected Master FWB consolidation to keep OK=true and ICS2Ready=false, got err=%v rep=%+v", err, repConsol)
	}
	foundConsolWarn := false
	for _, d := range repConsol.Diagnostics {
		if d.Code == "WARN_ICS2_CONSOLIDATION_REQUIRES_FHL" {
			foundConsolWarn = true
		}
	}
	if !foundConsolWarn {
		t.Fatalf("expected WARN_ICS2_CONSOLIDATION_REQUIRES_FHL in %+v", repConsol.Diagnostics)
	}

	for _, phrase := range []string{
		"GENERAL CARGO AS PER INVOICE",
		"SAID TO CONTAIN APPAREL",
		"SPARE PARTS FOR AIRCRAFT",
		"STC ELECTRONICS",
	} {
		if !isVagueGoodsDescription(phrase) {
			t.Fatalf("expected qualified ICS2 phrase %q to be detected as vague", phrase)
		}
	}

	redConsol, err := Redact([]byte(consolFWB))
	if err != nil {
		t.Fatalf("Redact consolFWB failed: %v", err)
	}
	redStr := string(redConsol)
	for _, leaked := range []string{"17612345675", "25000.00", "500.00", "ALICE SMITH", "5550199", "BOB", "79460011"} {
		if strings.Contains(redStr, leaked) {
			t.Fatalf("Redact leaked %q in:\n%s", leaked, redStr)
		}
	}
	if !strings.Contains(redStr, "CVD/EUR//PP/PP/NVD/NCV/XXX") {
		t.Fatalf("expected CVD values masked to NVD/NCV/XXX, got:\n%s", redStr)
	}

	fhlSpaceAWB := "FHL/4\nMBI/176 12345675DXBLHR/T10K1250.50\nHBS/SECRET-HAWB-99/DXBLHR/10/K1250.50/240\nTXT/OPTICAL LASER SCANNERS\nHTS/901380\nOCI/DE/SHP/T/DE99887766\n"
	redFHL, err := Redact([]byte(fhlSpaceAWB))
	if err != nil {
		t.Fatalf("Redact FHL failed: %v", err)
	}
	if strings.Contains(string(redFHL), "12345675") || strings.Contains(string(redFHL), "SECRET-HAWB-99") {
		t.Fatalf("Redact FHL leaked space-AWB or HAWB:\n%s", string(redFHL))
	}
	if repRedFHL, err := Check(redFHL); err != nil || !repRedFHL.OK {
		t.Fatalf("redacted FHL failed Check: err=%v rep=%+v", err, repRedFHL)
	}
}

func TestSplitMessagesBatchCapAndBounded(t *testing.T) {
	var lineBatch strings.Builder
	var etxBatch strings.Builder
	for i := 0; i < MaxBatchMessages+50; i++ {
		lineBatch.WriteString("MVT\nEK001/09.A6EEO.DXB\nAD1430/1445 EA2105 LHR\n")
		if i > 0 {
			etxBatch.WriteByte(0x03)
		}
		etxBatch.WriteString("MVT\nEK001/09.A6EEO.DXB\nAD1430/1445 EA2105 LHR\n")
	}

	msgs := SplitMessages([]byte(lineBatch.String()))
	if len(msgs) != MaxBatchMessages {
		t.Fatalf("SplitMessages line cap = %d, want %d", len(msgs), MaxBatchMessages)
	}
	etxMsgs := SplitMessages([]byte(etxBatch.String()))
	if len(etxMsgs) != MaxBatchMessages {
		t.Fatalf("SplitMessages ETX cap = %d, want %d", len(etxMsgs), MaxBatchMessages)
	}

	if _, err := SplitMessagesBounded([]byte(lineBatch.String()), MaxBatchMessages); !errors.Is(err, ErrBatchLimitExceeded) {
		t.Fatalf("expected ErrBatchLimitExceeded on line batch, got %v", err)
	}
	if _, err := SplitMessagesBounded([]byte(etxBatch.String()), MaxBatchMessages); !errors.Is(err, ErrBatchLimitExceeded) {
		t.Fatalf("expected ErrBatchLimitExceeded on ETX batch, got %v", err)
	}

	var exact strings.Builder
	for i := 0; i < MaxBatchMessages; i++ {
		exact.WriteString("MVT\nEK001/09.A6EEO.DXB\nAD1430/1445 EA2105 LHR\n")
	}
	exactMsgs, err := SplitMessagesBounded([]byte(exact.String()), MaxBatchMessages)
	if err != nil || len(exactMsgs) != MaxBatchMessages {
		t.Fatalf("exact %d batch failed: len=%d err=%v", MaxBatchMessages, len(exactMsgs), err)
	}
}

func TestDecimalAndWeightOverflowGuards(t *testing.T) {
	for _, tc := range []struct {
		s     string
		scale int
	}{
		{"99999999999999999", 2},
		{"92233720368547758.08", 2},
		{"-92233720368547758.09", 2},
		{"1.00", -1},
		{"1.00", 19},
	} {
		if _, err := ParseDecimalInt64(tc.s, tc.scale); err == nil {
			t.Fatalf("expected ParseDecimalInt64(%q, %d) overflow/scale error", tc.s, tc.scale)
		}
	}

	// Exact MinInt64 / MaxInt64 boundaries at scale=2
	maxV, err := ParseDecimalInt64("92233720368547758.07", 2)
	if err != nil || maxV != math.MaxInt64 {
		t.Fatalf("MaxInt64 parse got %d, %v", maxV, err)
	}
	minV, err := ParseDecimalInt64("-92233720368547758.08", 2)
	if err != nil || minV != math.MinInt64 {
		t.Fatalf("MinInt64 parse got %d, %v", minV, err)
	}
	if got := FormatDecimalInt64(math.MinInt64, 2); got != "-92233720368547758.08" {
		t.Fatalf("FormatDecimalInt64(MinInt64, 2) = %q", got)
	}

	// ChargeableWeightHundredthsKg must not wrap negative on huge dims or MaxInt64 actual weight
	_, vol, chg := ChargeableWeightHundredthsKg(math.MaxInt64-10, [][3]int64{{1000000, 1000000, 1000000}}, []int64{1000}, 6000)
	if vol != math.MaxInt64 || chg != math.MaxInt64 {
		t.Fatalf("expected saturated MaxInt64 vol/chg, got vol=%d chg=%d", vol, chg)
	}
	_, volNeg, chgNeg := ChargeableWeightHundredthsKg(100, [][3]int64{{-100, 100, 100}}, []int64{1}, 6000)
	if volNeg != 0 || chgNeg != 100 {
		t.Fatalf("expected negative dim ignored, got vol=%d chg=%d", volNeg, chgNeg)
	}

	// Check() catches int64 overflow in RTD sums
	overFWB := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T1K10.00",
		"RTD/1/P" + strconv.FormatInt(math.MaxInt64, 10) + "/K92233720368547758.00/CQ/W10.00/R1.00/T10.00/NG/OPTICAL SCANNERS",
		"RTD/2/P2/K10.00/CQ/W10.00/R1.00/T10.00",
		"PPD/WT20.00",
		"OCI/DE/SHP/T/DE123456",
	}, "\n")
	rep, err := Check([]byte(overFWB))
	if err != nil {
		t.Fatalf("Check error: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected Check OK=false on int64 overflow")
	}
	hasOverflow := false
	for _, d := range rep.Diagnostics {
		if d.Code == "ERR_NUMERIC_OVERFLOW" {
			hasOverflow = true
		}
	}
	if !hasOverflow {
		t.Fatalf("expected ERR_NUMERIC_OVERFLOW diagnostic, got %+v", rep.Diagnostics)
	}
}

func TestSplitMessagesDoesNotSplitFNAAckEcho(t *testing.T) {
	fnaWithFWBEcho := strings.Join([]string{
		"QK FRAFXLH",
		".DXBFMEKX 091230",
		"FNA/1",
		"ACK/INVALID AWB CHECK DIGIT",
		"FWB/16",
		"176-12345675DXBLHR/T1K10.00",
		"RTD/1/P1/K10.00/CQ/W10.00/R1.00/T10.00/NG/OPTICAL LENSES",
	}, "\n")

	chunks := SplitMessages([]byte(fnaWithFWBEcho))
	if len(chunks) != 1 {
		t.Fatalf("expected FNA/1 echoing FWB/16 to stay 1 chunk, got %d", len(chunks))
	}
	env, err := ParseEnvelope(chunks[0])
	if err != nil {
		t.Fatalf("ParseEnvelope(FNA) failed: %v", err)
	}
	if env.MessageType != "FNA" || env.Version != "1" {
		t.Fatalf("expected FNA/1 envelope, got %s/%s", env.MessageType, env.Version)
	}

	fmaWithFWBEcho := strings.Replace(fnaWithFWBEcho, "FNA/1\nACK/INVALID AWB CHECK DIGIT", "FMA/1\nACK/RECEIVED OK", 1)
	fmaChunks := SplitMessages([]byte(fmaWithFWBEcho))
	if len(fmaChunks) != 1 {
		t.Fatalf("expected FMA/1 echoing FWB/16 to stay 1 chunk, got %d", len(fmaChunks))
	}
	fmaEnv, err := ParseEnvelope(fmaChunks[0])
	if err != nil || fmaEnv.MessageType != "FMA" {
		t.Fatalf("expected FMA envelope, got env=%+v err=%v", fmaEnv, err)
	}

	// Unframed Type B priority header echoed inside FNA/1 must stay inside the FNA chunk
	// so a rejected FWB/16 is never emitted as a live shipment; ZCZC/NNNN framing closes the echo.
	multiTypeB := fnaWithFWBEcho + "\n" + strings.Join([]string{
		"QK DXBFMEKX",
		".FRAFXLH 091235",
		"FWB/16",
		"176-12345675DXBLHR/T2K20.00",
	}, "\n")
	if got := SplitMessages([]byte(multiTypeB)); len(got) != 1 {
		t.Fatalf("expected unframed Type B echo inside FNA to stay 1 chunk, got %d", len(got))
	} else {
		e0, _ := ParseEnvelope(got[0])
		if e0 == nil || e0.MessageType != "FNA" {
			t.Fatalf("unexpected message type: e0=%+v", e0)
		}
	}

	// Same with ZCZC / NNNN framing.
	multiZCZC := "ZCZC ABC0001\n" + fnaWithFWBEcho + "\nNNNN\nZCZC ABC0002\nFWB/16\n176-12345675DXBLHR/T2K20.00\nNNNN\n"
	if got := SplitMessages([]byte(multiZCZC)); len(got) != 2 {
		t.Fatalf("expected 2 ZCZC-framed chunks across FNA + FWB, got %d", len(got))
	}
}

func TestNIT636AndNIT637CimpChecksWrapAndRedact(t *testing.T) {
	// 1. Multi-line /NG/ + /NH/ wrap69 preserves /NG/ prefix on wrapped lines and passes Check() via concatenation.
	fwbWrap := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T10K1250.50",
		"RTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00/NG/OPTICAL LITHOGRAPHY MODULES WITH SPARE ACCESSORIES FOR CLEANROOM WAFER STEPPERS/NH/901380",
		"PPD/WT2501.00/CT2501.00",
		"OCI/DE/SHP/T/DE1234567890",
	}, "\n")
	// Craft a line where "ACCESSORIES" lands on its own /NG/ continuation line when wrapped at 69 cols:
	fwbSplitWord := strings.Replace(
		fwbWrap,
		"/NG/OPTICAL LITHOGRAPHY MODULES WITH SPARE ACCESSORIES FOR CLEANROOM WAFER STEPPERS/NH/901380",
		"/NG/PRECISION SEMICONDUCTOR WAFER ALIGNMENT OPTICS AND CUSTOM SPARE\n/NG/ACCESSORIES\n/NH/901380",
		1,
	)
	repConcat, err := Check([]byte(fwbSplitWord))
	if err != nil || !repConcat.OK {
		t.Fatalf("expected concatenated multi-line /NG/ to pass ICS2 Check(), got err=%v rep=%+v", err, repConcat)
	}
	wrapped, err := Format([]byte(fwbWrap), true)
	if err != nil {
		t.Fatalf("Format(wrap69) failed: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(string(wrapped)), "\n") {
		if len(ln) > 69 {
			t.Fatalf("wrapped line >69: %d %q", len(ln), ln)
		}
	}
	if strings.Contains(string(wrapped), "\n/FOR CLEANROOM") || strings.Contains(string(wrapped), "\n/ACCESSORIES") || strings.Contains(string(wrapped), "\n/CLEANROOM") {
		t.Fatalf("wrapLine69 dropped /NG/ prefix before /NH/:\n%s", string(wrapped))
	}
	repRound, err := Check(wrapped)
	if err != nil || !repRound.OK {
		t.Fatalf("wrapped FWB failed Check(): err=%v rep=%+v\n%s", err, repRound, string(wrapped))
	}

	// 2. 5-line (32-recipient) Type B header + hyphenated .ORIGIN
	addrs32 := make([]string, 32)
	for i := range addrs32 {
		s := strconv.Itoa(i + 1)
		for len(s) < 4 {
			s = "0" + s
		}
		addrs32[i] = "FRA" + s
	}
	hdr32 := "QK " + strings.Join(addrs32, " ") + "\n.LON-AIR1/12 091230\nMVT\nBA117/09.GVIIA.LHR\nAD1200\n"
	wrapped32, err := Format([]byte(hdr32), true)
	if err != nil {
		t.Fatalf("Format(32 recipients) failed: %v", err)
	}
	env32, err := ParseEnvelope(wrapped32)
	if err != nil {
		t.Fatalf("ParseEnvelope(5-line 32 recipients) failed: %v\n%s", err, string(wrapped32))
	}
	if env32.Header == nil || len(env32.Header.Recipients) != 32 || env32.Header.Origin != "LON-AIR1" {
		t.Fatalf("unexpected 32-recipient Type B header: %+v", env32.Header)
	}

	// 3. FFM per-consignment Mod-7 check catches bad AWB on consignment #2+
	ffmBad2 := strings.Join([]string{
		"FFM/8",
		"1/EK001/09/DXB",
		"176-12345675DXBLHR/T1K10.00/OPTICS",
		"176-12345679DXBLHR/T2K20.00/LASERS",
	}, "\n")
	repFFM, err := Check([]byte(ffmBad2))
	if err != nil {
		t.Fatalf("Check(FFM) failed: %v", err)
	}
	if repFFM.OK {
		t.Fatal("expected FFM Check OK=false when consignment #2 has bad check digit")
	}
	foundFFMBad := false
	for _, d := range repFFM.Diagnostics {
		if d.Code == "ERR_AWB_CHECK_DIGIT" && d.Line == 4 {
			foundFFMBad = true
		}
	}
	if !foundFFMBad {
		t.Fatalf("expected ERR_AWB_CHECK_DIGIT on line 4 for consignment #2, got %+v", repFFM.Diagnostics)
	}

	// 4. FHL multi-house ICS2Ready must be false when house #2 lacks HTS/
	fhlMultiMissing := strings.Join([]string{
		"FHL/4",
		"MBI/176-12345675DXBLHR/T2K20.00",
		"HBS/HAWB1/DXBLHR/1/K10.00//OPTICAL SCANNERS",
		"HTS/901380",
		"OCI/DE/SHP/T/DE123456",
		"HBS/HAWB2/DXBLHR/1/K10.00//LASER DIODES",
		"OCI/DE/SHP/T/DE123456",
	}, "\n")
	repFHL, err := Check([]byte(fhlMultiMissing))
	if err != nil {
		t.Fatalf("Check(FHL) failed: %v", err)
	}
	if repFHL.ICS2Ready {
		t.Fatal("expected FHL ICS2Ready=false when house #2 lacks HTS/")
	}

	// 5. PPD/COL CT grand-total mismatch
	fwbBadTotal := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T1K10.00",
		"RTD/1/P1/K10.00/CQ/W10.00/R1.00/T10.00/NG/OPTICAL SCANNERS/NH/901380",
		"PPD/WT10.00/OC5.00/CT99.00",
		"OCI/DE/SHP/T/DE123456",
	}, "\n")
	repTot, err := Check([]byte(fwbBadTotal))
	if err != nil {
		t.Fatalf("Check(bad total) failed: %v", err)
	}
	if repTot.OK {
		t.Fatal("expected OK=false on PPD CT mismatch")
	}
	foundCT := false
	for _, d := range repTot.Diagnostics {
		if d.Code == "ERR_CHARGE_TOTAL_MISMATCH" {
			foundCT = true
		}
	}
	if !foundCT {
		t.Fatalf("expected ERR_CHARGE_TOTAL_MISMATCH, got %+v", repTot.Diagnostics)
	}

	// 6. Redact masks VC, ACC, CER, ISU, OTH and preserves 11-digit SKUs inside RTD /NG/
	fwbRedact := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T1K10.00",
		"RTD/1/P1/K10.00/CQ/W10.00/R1.00/T10.00",
		"/NG/SKU12345678901 OPTICAL MODULE 01234567890",
		"PPD/WT10.00/VC55.50/CT65.50",
		"OTH/P/AWC25.00/MYC12.50",
		"ACC/SECRET ACCOUNT PAYABLE NOTE",
		"CER/ALICE SIGNATORY",
		"ISU/09DEC26/FRANKFURT/HANS MULLER",
	}, "\n")
	redOut, err := Redact([]byte(fwbRedact))
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	rs := string(redOut)
	for _, secret := range []string{"55.50", "25.00", "12.50", "SECRET ACCOUNT", "ALICE SIGNATORY", "HANS MULLER"} {
		if strings.Contains(rs, secret) {
			t.Fatalf("Redact leaked %q:\n%s", secret, rs)
		}
	}
	if !strings.Contains(rs, "SKU12345678901") || !strings.Contains(rs, "01234567890") {
		t.Fatalf("Redact corrupted 11-digit SKU in RTD /NG/:\n%s", rs)
	}
	for _, want := range []string{"VC0.00", "AWC0.00", "MYC0.00", "ACC/REDACTED ACC INFO", "CER/REDACTED CER INFO", "ISU/09DEC26/FRANKFURT/REDACTED SIGNATORY"} {
		if !strings.Contains(rs, want) {
			t.Fatalf("expected %q in redacted output:\n%s", want, rs)
		}
	}
}

func TestCheckEnvelopeMatchesCheck(t *testing.T) {
	if _, err := CheckEnvelope(nil); !errors.Is(err, ErrEmptyMessage) {
		t.Fatalf("expected ErrEmptyMessage for nil envelope, got %v", err)
	}

	samples := [][]byte{
		[]byte(sampleValidFWB),
		[]byte(sampleValidFHL),
		[]byte(sampleInvalidAWBFWB),
		[]byte(sampleFSU),
		[]byte(sampleFFM),
		[]byte(sampleMVT),
	}
	for i, raw := range samples {
		want, err1 := Check(raw)
		if err1 != nil {
			t.Fatalf("sample %d Check failed: %v", i, err1)
		}
		env, err2 := ParseEnvelope(raw)
		if err2 != nil {
			t.Fatalf("sample %d ParseEnvelope failed: %v", i, err2)
		}
		got, err3 := CheckEnvelope(env)
		if err3 != nil {
			t.Fatalf("sample %d CheckEnvelope failed: %v", i, err3)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("sample %d CheckEnvelope != Check:\ngot:  %+v\nwant: %+v", i, got, want)
		}
	}
}

func TestCurrencyMinorUnitsAndThreeDecimalCheckEnvelope(t *testing.T) {
	for cur, want := range map[string]int{
		"USD": 2,
		"EUR": 2,
		"KWD": 3,
		"BHD": 3,
		"OMR": 3,
		"JOD": 3,
		"TND": 3,
		"JPY": 0,
		"KRW": 0,
		"VND": 0,
		"":    2,
	} {
		if got := CurrencyMinorUnits(cur); got != want {
			t.Fatalf("CurrencyMinorUnits(%q) = %d, want %d", cur, got, want)
		}
	}

	// 3-decimal ISO 4217 currency (KWD) + 4-decimal RTD unit rate + 3-decimal weight
	kwdFWB := strings.Join([]string{
		"FWB/16",
		"176-12345675KWILHR/T10K125.755",
		"RTD/1/P10/K125.755/CQ/W126.0/R0.9980/T125.755/NG/OPTICAL SCANNERS/NH/901380",
		"PPD/WT125.755/TX5.125/CT130.880",
		"CVD/KWD//PP/PP/NVD/NCV/XXX",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	repKWD, err := Check([]byte(kwdFWB))
	if err != nil {
		t.Fatalf("Check KWD failed: %v", err)
	}
	if !repKWD.OK {
		t.Fatalf("expected 3-decimal KWD + weight Check OK=true, got diagnostics=%+v", repKWD.Diagnostics)
	}
	if repKWD.ChargeReconciled == nil || !*repKWD.ChargeReconciled {
		t.Fatalf("expected KWD ChargeReconciled=true, got %+v", repKWD.ChargeReconciled)
	}
	if repKWD.WeightReconciled == nil || !*repKWD.WeightReconciled {
		t.Fatalf("expected 3-decimal WeightReconciled=true, got %+v", repKWD.WeightReconciled)
	}

	// 0-decimal JPY
	jpyFWB := strings.Join([]string{
		"FWB/16",
		"176-12345675NRTFRA/T5K100.00",
		"RTD/1/P5/K100.00/CQ/W100.0/R150/T15000/NG/OPTICAL SCANNERS/NH/901380",
		"PPD/WT15000/TX1500/CT16500",
		"CVD/JPY//PP/PP/NVD/NCV/XXX",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	repJPY, err := Check([]byte(jpyFWB))
	if err != nil || !repJPY.OK {
		t.Fatalf("expected JPY Check OK=true, got err=%v rep=%+v", err, repJPY)
	}
}

func TestFormatWrap69FreeTextAndFHLTXTContinuations(t *testing.T) {
	rawFWB := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T2K20.00",
		"RTD/1/P2/K20.00/CQ/W20.0/R1.50/T30.00/NG/OPTICAL SCANNERS/NH/901380",
		"OSI/PLEASE NOTIFY RECEIVING DOCK FOUR UPON ARRIVAL AT LONDON HEATHROW TERMINAL TWO",
		"SSR/HANDLE WITH EXTREME CARE AND KEEP REFRIGERATED BETWEEN TWO AND EIGHT DEGREES CELSIUS",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	formatted, err := Format([]byte(rawFWB), true)
	if err != nil {
		t.Fatalf("Format(wrap69) failed: %v", err)
	}
	fStr := string(formatted)
	for _, ln := range strings.Split(strings.TrimSpace(fStr), "\n") {
		if len(ln) > 69 {
			t.Fatalf("wrapped line >69 (%d): %q", len(ln), ln)
		}
		if ln == "OSI" || ln == "SSR" || ln == "TXT" {
			t.Fatalf("Format(wrap69) emitted bare tag line %q in:\n%s", ln, fStr)
		}
	}

	rawFHL := strings.Join([]string{
		"FHL/4",
		"MBI/176-12345675DXBFRA/T1K10.00",
		"HBS/HAWB100/DXBFRA/1/K10.00/1/PRECISION OPTIC",
		"TXT/PRECISION INDUSTRIAL LASER ALIGNMENT OPTICAL MODULES WITH CALIBRATION ACCESSORIES",
		"HTS/901380",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	fmtFHL, err := Format([]byte(rawFHL), true)
	if err != nil {
		t.Fatalf("Format(FHL wrap69) failed: %v", err)
	}
	fhlStr := string(fmtFHL)
	for _, ln := range strings.Split(strings.TrimSpace(fhlStr), "\n") {
		if len(ln) > 69 {
			t.Fatalf("wrapped FHL line >69 (%d): %q", len(ln), ln)
		}
		if ln == "TXT" {
			t.Fatalf("Format(wrap69) emitted bare TXT line in:\n%s", fhlStr)
		}
	}
	if strings.Count(fhlStr, "TXT/") != 1 || !strings.Contains(fhlStr, "\n/CALIBRATION ACCESSORIES") {
		t.Fatalf("FHL TXT continuation should start with '/', not repeated TXT/:\n%s", fhlStr)
	}
	repFHL, err := Check(fmtFHL)
	if err != nil {
		t.Fatalf("Check(fmtFHL) error: %v", err)
	}
	if !repFHL.OK {
		t.Fatalf("expected wrapped FHL TXT continuation to pass Check(), got %+v\n%s", repFHL.Diagnostics, fhlStr)
	}
}
