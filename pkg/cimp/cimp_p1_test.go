package cimp

import (
	"math"
	"strings"
	"testing"
)

func TestP1FHLHBSOverflowDoesNotWrapToZero(t *testing.T) {
	fhl := strings.Join([]string{
		"FHL/4",
		"MBI/176-12345675DXBLHR/5/K10.00",
		"HBS/HAWB1/DXBLHR/9223372036854775807/K9000000000000000.00/SLAC1/COTTON SHIRTS",
		"HBS/HAWB2/DXBLHR/1/K1.00/SLAC1/COTTON SHIRTS",
		"SHP",
		"/ACME EXPORTS",
		"/12 CARGO WAY",
		"/DUBAI/AE",
		"CNE",
		"/EU IMPORTS GMBH",
		"/44 LOGISTICS RD",
		"/FRANKFURT/DE",
		"HTS/610910",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	rep, err := Check([]byte(fhl))
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected OK=false on overflowing HBS summation, got %+v", rep)
	}
	foundOverflow := false
	for _, d := range rep.Diagnostics {
		if d.Code == "ERR_NUMERIC_OVERFLOW" {
			foundOverflow = true
		}
	}
	if !foundOverflow {
		t.Fatalf("expected ERR_NUMERIC_OVERFLOW diagnostic, got %+v", rep.Diagnostics)
	}
}

func TestP1BlankLineAfterFWBStillReconcilesAWB(t *testing.T) {
	fwb := strings.Join([]string{
		"FWB/16",
		"",
		"176-12345675DXBLHR/T10K99999.00",
		"SHP",
		"/ACME EXPORTS",
		"/12 CARGO WAY",
		"/DUBAI/AE",
		"CNE",
		"/EU IMPORTS GMBH",
		"/44 LOGISTICS RD",
		"/FRANKFURT/DE",
		"RTD/1/P10/K10.00/CQ/W10.00/R2.00/T20.00/NG/COTTON SHIRTS/NH/610910",
		"PPD/WT20.00",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	rep, err := Check([]byte(fwb))
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected OK=false for mismatched AWB weight after blank line, got %+v", rep)
	}
	if rep.WeightReconciled == nil || *rep.WeightReconciled {
		t.Fatalf("expected WeightReconciled=false, got %+v", rep.WeightReconciled)
	}
}

func TestP1ParseDecimalAndValidateAWBStrictness(t *testing.T) {
	for _, bad := range []string{".", "-.", "+."} {
		if _, err := ParseDecimalInt64(bad, 2); err == nil {
			t.Fatalf("ParseDecimalInt64(%q, 2) should fail", bad)
		}
	}
	got, err := ParseDecimalInt64("-9223372036854775808", 0)
	if err != nil || got != math.MinInt64 {
		t.Fatalf("ParseDecimalInt64(MinInt64, 0) = (%d, %v), want (%d, nil)", got, err, int64(math.MinInt64))
	}
	for _, badAWB := range []string{"1-7-6-1-2-3-4-5-6-7-5", "000-12345675", "17612-345675"} {
		if _, err := ValidateAWB(badAWB); err == nil {
			t.Fatalf("ValidateAWB(%q) should fail", badAWB)
		}
	}
	if awb, err := ValidateAWB("176-12345675"); err != nil || !awb.Valid {
		t.Fatalf("ValidateAWB(176-12345675) failed: %+v, %v", awb, err)
	}
}

func TestP1TypeBHeadersUnknownVersionsAndDicts(t *testing.T) {
	for _, bad := range []string{"FOO/1\nBAR\n", "RTD/1\nFOO\n", "FWB/99\n176-12345675DXBLHR\n"} {
		if _, err := ParseEnvelope([]byte(bad)); err == nil {
			t.Fatalf("expected ParseEnvelope(%q) to reject unknown type/version", bad)
		}
	}

	// QX priority, PDM pilot line, 1-char .ORIGIN, and >6 recipient rows (16 total).
	msg := strings.Join([]string{
		"PDM",
		"QX DXBFFEK DXBFZEK",
		"LHRAFEK LHRFZEK",
		"FRAAFEK FRAFZEK",
		"JFKAFEK JFKFZEK",
		"AMSAFEK AMSFZEK",
		"CDGAFEK CDGFZEK",
		"HKGAFEK HKGFZEK",
		"SINAFEK SINFZEK",
		".A 091410",
		"FSR",
		"176-12345675DXBLHR",
	}, "\n")
	env, err := ParseEnvelope([]byte(msg))
	if err != nil {
		t.Fatalf("expected valid QX/PDM/FSR envelope, got %v", err)
	}
	if env.Header == nil || env.Header.Priority != "QX" || len(env.Header.Recipients) != 16 || env.Header.Origin != "A" {
		t.Fatalf("unexpected header: %+v", env.Header)
	}
	if env.MessageType != "FSR" {
		t.Fatalf("expected FSR message type, got %q", env.MessageType)
	}

	// Origin-only split in SplitMessages.
	spool := ".DXBFZEK 091410\nMVT\nEK001/09.A6EEU.DXB\nAD091405\n.LHRFZEK 091500\nMVT\nEK002/09.A6EEV.LHR\nAA091510\n"
	parts := SplitMessages([]byte(spool))
	if len(parts) != 2 {
		t.Fatalf("expected 2 split messages for origin-only headers, got %d", len(parts))
	}

	// Airline prefix & FPS status checks.
	if _, ok := FSUStatuses["FPS"]; !ok {
		t.Fatal("missing FPS status in FSUStatuses")
	}
	wants := map[string]string{
		"044": "Aerolíneas Argentinas",
		"061": "Air Seychelles",
		"134": "Avianca Cargo",
		"239": "Air Mauritius",
		"288": "AHK Air Hong Kong",
		"643": "Air Malta",
		"656": "Air Niugini",
		"876": "Sichuan Airlines Cargo",
		"932": "Virgin Atlantic",
		"936": "DHL Aero Expreso",
	}
	for p, want := range wants {
		if got := AirlinePrefixes[p]; got != want {
			t.Fatalf("AirlinePrefixes[%q] = %q, want %q", p, got, want)
		}
	}
}

func TestP1CheckEnvelopeICS2AndUCMValidation(t *testing.T) {
	// FAK and punctuation-only descriptions must be flagged vague.
	for _, desc := range []string{"FAK", "Freight All Kinds", "---", "...", "SPARE-PARTS", "(PARTS)"} {
		if !IsVagueGoodsDescription(desc) {
			t.Fatalf("IsVagueGoodsDescription(%q) = false, want true", desc)
		}
	}

	// Charge typo WT25O1.00 and RTD T0.00 vs PPD/WT2501.00 must fail.
	typoFWB := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T10K100.00",
		"SHP\n/ACME\n/1 RD\n/DXB/AE",
		"CNE\n/EU CO\n/2 RD\n/FRA/DE",
		"RTD/1/P10/K100.00/CQ/W100.00/R2.00/T0.00/NG/COTTON SHIRTS/NH/610910",
		"PPD/WT25O1.00",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	if rep, err := Check([]byte(typoFWB)); err != nil || rep.OK {
		t.Fatalf("expected OK=false on PPD typo, got err=%v rep=%+v", err, rep)
	}

	zeroRTD := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T10K100.00",
		"SHP\n/ACME\n/1 RD\n/DXB/AE",
		"CNE\n/EU CO\n/2 RD\n/FRA/DE",
		"RTD/1/P10/K100.00/CQ/W100.00/R2.00/T0.00/NG/COTTON SHIRTS/NH/610910",
		"PPD/WT2501.00",
		"OCI/DE/CNE/T/DE1234567890",
	}, "\n")
	if rep, err := Check([]byte(zeroRTD)); err != nil || rep.OK {
		t.Fatalf("expected OK=false on RTD T0.00 vs PPD/WT2501.00, got err=%v rep=%+v", err, rep)
	}

	// UCM invalid ULD in IN/ line.
	ucm := "UCM\nEK001/09.A6EEU.DXB\nIN/BADULD1\n"
	if rep, err := Check([]byte(ucm)); err != nil || rep.OK {
		t.Fatalf("expected OK=false on invalid UCM IN ULD, got err=%v rep=%+v", err, rep)
	}
}

func TestP1RedactZeroLeaksAndStructuralCheck(t *testing.T) {
	msg := strings.Join([]string{
		"FWB/16",
		"176-12345675DXBLHR/T10K100.00",
		"SHP",
		"/SIEMENS",
		"/100 SECRET ST",
		"/BERLIN/DE",
		"//10115/TE/4930123456",
		"CNE",
		"/SECRET BUYER GMBH",
		"/200 PRIVAT RD",
		"/MUNICH/DE",
		"ANF",
		"/ALSO NOTIFY PERSON",
		"/300 HIDDEN AVE",
		"/LONDON/GB",
		"RTD/1/P10/K100.00/CQ/W100.00/R.50/T50.00/NG/COTTON SHIRTS/NH/610910",
		"PPD/WT50.00/CT50.00",
		"OCI/DE/T/DE123456789",
		"/DE/CNE/CT/TE/+49695550199",
		"/DE/CNE/CT/EM/JANE@ACME.DE",
		"TXT/CONFIDENTIAL BUYER NOTE",
		"REF/17612345675/17676543213",
		"ACK/ECHOED SECRET ACCOUNT 998877",
	}, "\n")
	red, err := Redact([]byte(msg))
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	s := string(red)
	for _, leak := range []string{
		"SIEMENS",
		"SECRET BUYER",
		"ALSO NOTIFY PERSON",
		"DE123456789",
		"+49695550199",
		"JANE@ACME.DE",
		"CONFIDENTIAL BUYER NOTE",
		"17612345675",
		"17676543213",
		"998877",
		"4930123456",
	} {
		if strings.Contains(s, leak) {
			t.Fatalf("Redact leaked %q in:\n%s", leak, s)
		}
	}
	if !strings.Contains(s, "/BERLIN/DE") && !strings.Contains(s, "/REDACTED CITY/DE") {
		t.Fatalf("Redact destroyed country code structure:\n%s", s)
	}
	rep, err := Check(red)
	if err != nil || !rep.OK {
		t.Fatalf("Check(Redact(x)) failed: err=%v rep=%+v\nredacted:\n%s", err, rep, s)
	}

	// FSU weightless and continuation lines must redact signatory names.
	fsu := strings.Join([]string{
		"FSU/15",
		"176-12345675DXBLHR/T10K100.00",
		"NFD/09DEC1120/LHR//JOHN SMITH",
		"DLV/09DEC1530/LHR/T10K100.00",
		"/SIGNED BY ALICE JONES",
	}, "\n")
	redFSU, err := Redact([]byte(fsu))
	if err != nil {
		t.Fatalf("Redact FSU failed: %v", err)
	}
	fs := string(redFSU)
	for _, leak := range []string{"JOHN SMITH", "ALICE JONES"} {
		if strings.Contains(fs, leak) {
			t.Fatalf("Redact FSU leaked %q in:\n%s", leak, fs)
		}
	}
}
