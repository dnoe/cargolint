package cimp

import (
	"bytes"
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

func TestValidateAWBAndCompute(t *testing.T) {
	chk, err := ComputeAWBCheckDigit("1234567")
	if err != nil {
		t.Fatalf("ComputeAWBCheckDigit error: %v", err)
	}
	if chk != '5' {
		t.Fatalf("expected check digit '5', got %q", chk)
	}

	awb, err := ValidateAWB("176-12345675")
	if err != nil {
		t.Fatalf("ValidateAWB error: %v", err)
	}
	if !awb.Valid || awb.Prefix != "176" || awb.AirlineName != "Emirates SkyCargo" {
		t.Fatalf("unexpected AWB struct: %+v", awb)
	}

	bad, err := ValidateAWB("17612345679")
	if err != nil {
		t.Fatalf("ValidateAWB error on bad digit: %v", err)
	}
	if bad.Valid {
		t.Fatalf("expected invalid check digit for 17612345679")
	}
}

func TestValidateULD(t *testing.T) {
	if !ValidateULD("AKE12345EK") {
		t.Fatalf("expected AKE12345EK to be valid")
	}
	if !ValidateULD("PMC00123FX") {
		t.Fatalf("expected PMC00123FX to be valid")
	}
	if ValidateULD("BADULD") {
		t.Fatalf("expected BADULD to be invalid")
	}
}

func TestDecimalAndVolumetricInt64(t *testing.T) {
	v, err := ParseDecimalInt64("1250.5", 2)
	if err != nil || v != 125050 {
		t.Fatalf("got %d, %v", v, err)
	}
	if got := FormatDecimalInt64(v, 2); got != "1250.50" {
		t.Fatalf("got %q", got)
	}
	act, vol, chg := ChargeableWeightHundredthsKg(5000, [][3]int64{{100, 80, 60}}, []int64{1}, 6000)
	// 100*80*60 / 6000 = 80.00 kg -> 8000 hundredths
	if act != 5000 || vol != 8000 || chg != 8000 {
		t.Fatalf("unexpected volumetric result: act=%d vol=%d chg=%d", act, vol, chg)
	}
	_, vol2, chg2 := ChargeableWeightHundredthsKg(1000, [][3]int64{{50, 40, 35}}, []int64{1}, 6000)
	// 70000 / 6000 = 11.6666... kg -> 1167 hundredths -> rounds up to 12.00 kg = 1200
	if vol2 != 1167 || chg2 != 1200 {
		t.Fatalf("expected 1167/1200, got vol2=%d chg2=%d", vol2, chg2)
	}
}

func TestCheckValidFWB(t *testing.T) {
	rep, err := Check([]byte(sampleValidFWB))
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !rep.OK {
		t.Fatalf("expected OK=true, diagnostics=%+v", rep.Diagnostics)
	}
	if !rep.ICS2Ready {
		t.Fatalf("expected ICS2Ready=true, diagnostics=%+v", rep.Diagnostics)
	}
	if rep.WeightReconciled == nil || !*rep.WeightReconciled {
		t.Fatalf("expected WeightReconciled=true")
	}
	if rep.ChargeReconciled == nil || !*rep.ChargeReconciled {
		t.Fatalf("expected ChargeReconciled=true")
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

func TestSplitMessagesAndEnvelopes(t *testing.T) {
	batch := sampleValidFWB + "\n=\n" + sampleFSU + "\n=\n" + sampleFFM + "\n=\n" + sampleMVT
	msgs := SplitMessages([]byte(batch))
	if len(msgs) != 4 {
		t.Fatalf("expected 4 split messages, got %d", len(msgs))
	}
	wantTypes := []string{"FWB", "FSU", "FFM", "MVT"}
	for i, m := range msgs {
		env, err := ParseEnvelope(m)
		if err != nil {
			t.Fatalf("msg %d ParseEnvelope failed: %v", i, err)
		}
		if env.MessageType != wantTypes[i] {
			t.Fatalf("msg %d type=%q want %q", i, env.MessageType, wantTypes[i])
		}
	}
}

func TestRedactPreservesValidity(t *testing.T) {
	redacted, err := Redact([]byte(sampleValidFWB))
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	s := string(redacted)
	if strings.Contains(s, "ACME EXPORTS") || strings.Contains(s, "THAMES IMPORTS") || strings.Contains(s, "2501.00") || strings.Contains(s, "DE1234567890123") {
		t.Fatalf("redaction leaked sensitive value:\n%s", s)
	}
	rep, err := Check(redacted)
	if err != nil {
		t.Fatalf("Check after Redact failed: %v", err)
	}
	if rep.AWB == nil || !rep.AWB.Valid {
		t.Fatalf("expected valid Mod-7 AWB after redaction, got %+v", rep.AWB)
	}
	if !rep.OK {
		t.Fatalf("expected redacted message to pass Check: %+v", rep.Diagnostics)
	}
}

func TestFormatWrap69(t *testing.T) {
	long := "FWB/16\n176-12345675DXBLHR/T1K10\nRTD/1/P1/K10/CQ/W10/R1.00/T10.00/NG/PRECISION OPTICAL SEMICONDUCTOR LITHOGRAPHY MODULES\n"
	out, err := Format([]byte(long), true)
	if err != nil {
		t.Fatalf("Format error: %v", err)
	}
	for _, ln := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		if len(ln) > 69 {
			t.Fatalf("line exceeds 69 chars after wrap: %d (%s)", len(ln), string(ln))
		}
	}
}

func TestExplainDictionaries(t *testing.T) {
	cases := []string{"176", "176-12345675", "FDCA", "ELI", "AKE", "AKE12345EK", "21", "RCS", "RA"}
	for _, q := range cases {
		res := Explain(q)
		if len(res) == 0 {
			t.Fatalf("Explain(%q) returned 0 entries", q)
		}
	}
}
