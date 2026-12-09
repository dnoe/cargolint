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
	for _, name := range []string{"09_mt940_sepa_valid.sta", "10_mt940_reversal_valid.sta"} {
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
}
