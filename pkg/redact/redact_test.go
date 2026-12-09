package redact_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/redact"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read fail") }

func TestRedactPreservesChecksumsAndScrubsPII(t *testing.T) {
	validBAI2 := []string{
		"01_bai2_jpm_valid.bai",
		"02_bai2_bofa_wf_multi_account.bai",
		"03_bai2_missing_slash_crlf.bai",
		"08_bai2_unknown_code_negative.bai",
		"13_bai2_citi_jpy_zero_decimal.bai",
		"14_bai2_pnc_funds_v_s_d_complex.bai",
		"15_bai2_hsbc_multi_group_negative_balances.bai",
		"16_bai2_utf8_bom_tight80_col_wrap.bai",
	}
	for _, name := range validBAI2 {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			var out bytes.Buffer
			fmtType, err := redact.RedactAuto(bytes.NewReader(raw), &out, redact.Options{Seed: "test-seed"})
			if err != nil {
				t.Fatalf("redact: %v", err)
			}
			if fmtType != redact.FormatBAI2 {
				t.Fatalf("expected bai2, got %s", fmtType)
			}
			rep, err := audit.AuditBAI2(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatalf("audit redacted: %v", err)
			}
			if !rep.Valid || !rep.Reconciled {
				t.Fatalf("redacted BAI2 failed audit: errors=%+v checks=%+v", rep.Errors, rep.Checks)
			}
			for _, ln := range strings.Split(strings.ReplaceAll(out.String(), "\r\n", "\n"), "\n") {
				if len(ln) > 80 {
					t.Fatalf("line exceeded column 80 (%d): %s", len(ln), ln)
				}
			}
		})
	}

	// Verify explicit PII strings are removed from JPM fixture and seed changes tokens.
	jpmRaw, _ := os.ReadFile(filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai"))
	var jpmOut, jpmDefault bytes.Buffer
	if err := redact.RedactBAI2(bytes.NewReader(jpmRaw), &jpmOut, redact.Options{Seed: "s1"}); err != nil {
		t.Fatalf("redact jpm: %v", err)
	}
	if err := redact.RedactBAI2(bytes.NewReader(jpmRaw), &jpmDefault, redact.Options{}); err != nil {
		t.Fatalf("redact jpm default seed: %v", err)
	}
	if jpmOut.String() == jpmDefault.String() {
		t.Fatalf("expected distinct seeds to produce different redaction tokens")
	}
	for _, secret := range []string{"000012345678", "ACME HOLDINGS", "NORTHSTAR CAPITAL", "PACIFIC LOGISTICS", "JPMREF001"} {
		if strings.Contains(jpmOut.String(), secret) {
			t.Fatalf("redacted output still contains PII %q", secret)
		}
	}

	// Verify MT940 redaction preserves :60F:/:61:/:62F: reconciliation and strips IBAN/names.
	for _, name := range []string{
		"09_mt940_sepa_valid.sta",
		"10_mt940_reversal_valid.sta",
		"19_mt940_deutsche_bank_multipage_60m_62m.sta",
		"20_mt940_jpy_kwd_multicurrency_batch.sta",
		"21_mt940_barclays_debit_overdraft_valid.sta",
		"22_mt940_utf8_bom_crlf_bare.sta",
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			var out bytes.Buffer
			fmtType, err := redact.RedactAuto(bytes.NewReader(raw), &out, redact.Options{Seed: "mt-seed"})
			if err != nil {
				t.Fatalf("redact: %v", err)
			}
			if fmtType != redact.FormatMT940 {
				t.Fatalf("expected mt940, got %s", fmtType)
			}
			rep, err := audit.AuditMT940(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatalf("audit redacted mt940: %v", err)
			}
			if !rep.Valid || !rep.Reconciled {
				t.Fatalf("redacted MT940 failed audit: errors=%+v checks=%+v", rep.Errors, rep.Checks)
			}
			if strings.Contains(out.String(), "DE89370400440532013000") || strings.Contains(out.String(), "HELIOS") {
				t.Fatalf("redacted MT940 retained PII:\n%s", out.String())
			}
		})
	}
}

func TestSniffAndRedactEdgeCases(t *testing.T) {
	if redact.SniffFormat([]byte("\xEF\xBB\xBF{4:\n:20:A")) != redact.FormatMT940 {
		t.Fatalf("expected MT940 for {4: with BOM")
	}
	if redact.SniffFormat([]byte("HEADER\n:60F:C261208EUR10,00")) != redact.FormatMT940 {
		t.Fatalf("expected MT940 for \\n:60F:")
	}
	if redact.SniffFormat([]byte("random bytes")) != redact.FormatBAI2 {
		t.Fatalf("expected fallback to BAI2")
	}

	if _, err := redact.RedactAuto(errReader{}, &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected RedactAuto reader error")
	}
	if err := redact.RedactBAI2(errReader{}, &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected RedactBAI2 reader error")
	}
	if err := redact.RedactMT940(errReader{}, &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected RedactMT940 reader error")
	}

	// BAI2 >80 char line truncation, empty 88 continuation, and V-funds preservation.
	longBAI2 := strings.Join([]string{
		"01,SENDER,RCV,261208,0800,1,,,2/",
		"02,RCV,ORG,1,261208,2359,USD,2/",
		"03,1234567890,USD,010,1000,,Z,015,1500,,Z/",
		"16,165,500,V,261208,0900,BANKREF_LONG,CUSTREF_LONG,VERY_LONG_TEXT_0123456789_0123456789_0123456789_0123456789/",
		"88,   /",
		"49,3000,4/",
		"98,3000,1,6/",
		"99,3000,1,8/",
	}, "\n") + "\n"
	var outBAI bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(longBAI2), &outBAI, redact.Options{}); err != nil {
		t.Fatalf("RedactBAI2 long: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(outBAI.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("line > 80 chars (%d): %s", len(ln), ln)
		}
	}

	// MT940 :21:, :61: RC/RD + funds code + multi-line + no-ref tail + short :61:.
	mtEdge := strings.Join([]string{
		":20:T1",
		":21:RELREF99",
		":25:IBAN123",
		":60F:C261208EUR100,00",
		":61:2612081208RC20,00NTRFBANKREF\nEXTRA",
		":61:2612081208RDE10,00NMSC",
		":61:SHORT",
		":86:NARRATIVE SECRET",
		":62F:C261208EUR90,00",
	}, "\n") + "\n"
	var outMT bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mtEdge), &outMT, redact.Options{}); err != nil {
		t.Fatalf("RedactMT940 edge: %v", err)
	}
	s := outMT.String()
	for _, secret := range []string{"RELREF99", "IBAN123", "BANKREF", "NARRATIVE SECRET"} {
		if strings.Contains(s, secret) {
			t.Fatalf("MT940 edge leaked %q:\n%s", secret, s)
		}
	}
	if !strings.Contains(s, ":21:REL_") || !strings.Contains(s, "2612081208RDE10,00NMSC") {
		t.Fatalf("unexpected redacted MT940 output:\n%s", s)
	}
	if strings.Contains(s, "SHORT") {
		t.Fatalf("short malformed :61: was not redacted:\n%s", s)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write fail") }

func TestRedactReviewRegressionsAndFuzzCoverage(t *testing.T) {
	// Critical regression: col-80 fit MUST NEVER truncate 03 summary monetary amounts,
	// nor chop off trailing fields on 01/02/16!
	tight80 := strings.Join([]string{
		"01,S1,R1,261208,0800,10000000000000000000000000000000000000000000000000000,,,2/", // 79 chars; short S1/R1
		"02,R1,O1,1,261208,2359,USD,2,0000000000000000000000000000000000000000000000000/", // 80 chars; short R1/O1
		"03,1234,USD,010,10000,,Z,015,25000,,Z,100,15000,1,Z,400,0,0,Z,045,25000,,Z/",     // 77 chars; short acct 1234
		"16,165,15000,D,6,1,1,2,2,3,3,4,4,5,5,6,6,BANKREF01234,CUSTREF01234,X/",           // 69 chars -> TXT partially trimmed to fit col-80
		"16,165,0,D,7,1,10000,2,20000,3,30000,4,40000,5,50000,6,60000,7,70000,B,C,X/",     // 75 chars -> TXT emptied, BRF+CRF fitted
		"49,90000,4/",
		"98,90000,1,6/",
		"99,90000,1,8/",
	}, "\n") + "\n"

	var red bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(tight80), &red, redact.Options{Seed: "s"}); err != nil {
		t.Fatalf("RedactBAI2 tight80: %v", err)
	}
	for i, ln := range strings.Split(strings.TrimSpace(red.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("line %d exceeded 80 chars (%d): %s", i+1, len(ln), ln)
		}
	}
	rep, err := audit.AuditBAI2(bytes.NewReader(red.Bytes()))
	if err != nil || !rep.Valid || !rep.Reconciled {
		t.Fatalf("tight80 checksum corrupted after redaction! valid=%v recon=%v errs=%+v\n%s",
			rep.Valid, rep.Reconciled, rep.Errors, red.String())
	}

	// Single-char field fitToken (maxLen == 1) on 03 and 01, plus already >80 03 preserves sums.
	fit1 := strings.Join([]string{
		"01,S,R,261208,0800,1000000000000000000000000000000000000000000000000000000,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,7,USD,010,10000,,Z,015,25000,,Z,100,15000,1,Z,400,0,0,Z,045,25000,,Z/",
		"16,165,15000,Z,B1,C1,SHORT/",
		"49,90000,3/",
		"98,90000,1,5/",
		"99,90000,1,7/",
	}, "\n") + "\n"
	var fit1Out bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(fit1), &fit1Out, redact.Options{}); err != nil {
		t.Fatalf("RedactBAI2 fit1: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(fit1Out.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("fit1 line > 80 chars: %s", ln)
		}
	}
	if repFit1, err := audit.AuditBAI2(bytes.NewReader(fit1Out.Bytes())); err != nil || !repFit1.Valid || !repFit1.Reconciled {
		t.Fatalf("fit1 failed audit: %+v", repFit1.Errors)
	}

	// 16 without text field but short BRF/CRF forcing BRF+CRF fit under col-80.
	fitNoTxt := "01,SND,RCV,261208,0800,1,,,2/\n02,RCV,ORG,1,261208,2359,USD,2/\n03,ACT,USD,010,0,,Z/\n" +
		"16,165,0,D,3,1,10,2,20,3,30,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,B,C/\n49,0,3/\n98,0,1,5/\n99,0,1,7/\n"
	var fitNoTxtOut bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(fitNoTxt), &fitNoTxtOut, redact.Options{}); err != nil {
		t.Fatalf("RedactBAI2 fitNoTxt: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(fitNoTxtOut.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("fitNoTxt line > 80: %s", ln)
		}
	}

	// SniffFormat: UTF-8 BOM & >512 bytes fallback.
	if got := redact.SniffFormat([]byte("\xEF\xBB\xBF:20:REF\n:60F:C261208EUR10,00\n")); got != redact.FormatMT940 {
		t.Fatalf("SniffFormat BOM MT940 got %q", got)
	}
	if got := redact.SniffFormat(append([]byte("   "), bytes.Repeat([]byte("A"), 600)...)); got != redact.FormatBAI2 {
		t.Fatalf("SniffFormat >512 default got %q", got)
	}

	// MT940: standalone {1: and {4: header lines, multi-statement missing '-' trailer,
	// bad polarity :61: scrubbed, and short txType :61: (no tail ref).
	mtMulti := strings.Join([]string{
		"{1:F01TESTBANK}",
		"{4:",
		":20:STMT1",
		":25:DEUTDEFF/111111",
		":60F:C261208EUR100,00",
		":61:2612081208Z99,00SECRET_LEAK",
		":61:261208C10,00NT",
		":62F:C261208EUR110,00",
		"{1:F01TESTBANK2}{4::20:STMT2",
		":25:DEUTDEFF/222222",
		":60F:C261208EUR0,00",
		":62F:C261208EUR0,00",
		"-}",
	}, "\n") + "\n"
	var mtOut bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mtMulti), &mtOut, redact.Options{}); err != nil {
		t.Fatalf("RedactMT940 multi: %v", err)
	}
	if strings.Contains(mtOut.String(), "SECRET_LEAK") || strings.Contains(mtOut.String(), "111111") {
		t.Fatalf("MT940 leaked PII:\n%s", mtOut.String())
	}
	if !strings.Contains(mtOut.String(), "261208C10,00NT\n") || !strings.Contains(mtOut.String(), "\n-\n") {
		t.Fatalf("expected synthetic '-' and short txType preserved:\n%s", mtOut.String())
	}

	// Write error propagation
	if err := redact.RedactBAI2(strings.NewReader(fitNoTxt), errWriter{}, redact.Options{}); err == nil {
		t.Fatalf("expected write error from RedactBAI2")
	}
	if err := redact.RedactMT940(strings.NewReader(mtMulti), errWriter{}, redact.Options{}); err == nil {
		t.Fatalf("expected write error from RedactMT940")
	}
}

func FuzzAuditAndRedactBAI2(f *testing.F) {
	f.Add([]byte("01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,010,100,,Z/\n16,165,100,Z,BR,CR,TXT/\n49,200,2/\n98,200,1,4/\n99,200,1,6/\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rep, err := audit.AuditBAI2(bytes.NewReader(data))
		var out bytes.Buffer
		_ = redact.RedactBAI2(bytes.NewReader(data), &out, redact.Options{Seed: "fuzz"})
		if err == nil && rep != nil && rep.Valid && rep.Reconciled {
			rep2, err2 := audit.AuditBAI2(bytes.NewReader(out.Bytes()))
			if err2 != nil || !rep2.Valid || !rep2.Reconciled {
				t.Fatalf("redaction broke valid reconciled BAI2: valid=%v recon=%v errs=%+v", rep2.Valid, rep2.Reconciled, rep2.Errors)
			}
		}
	})
}

func FuzzAuditAndRedactMT940(f *testing.F) {
	f.Add([]byte(":20:R1\n:25:A1\n:60F:C261208EUR100,00\n:61:2612081208D10,00NTRFREF\n:86:DESC\n:62F:C261208EUR90,00\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rep, err := audit.AuditMT940(bytes.NewReader(data))
		var out bytes.Buffer
		_ = redact.RedactMT940(bytes.NewReader(data), &out, redact.Options{Seed: "fuzz"})
		if err == nil && rep != nil && rep.Valid && rep.Reconciled {
			rep2, err2 := audit.AuditMT940(bytes.NewReader(out.Bytes()))
			if err2 != nil || !rep2.Valid || !rep2.Reconciled {
				t.Fatalf("redaction broke valid reconciled MT940: valid=%v recon=%v errs=%+v", rep2.Valid, rep2.Reconciled, rep2.Errors)
			}
		}
	})
}
