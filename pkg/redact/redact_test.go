package redact_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/isomerica/r88lint/pkg/audit"
	"github.com/isomerica/r88lint/pkg/redact"
)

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

	// Verify explicit PII strings are removed from JPM fixture.
	jpmRaw, _ := os.ReadFile(filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai"))
	var jpmOut bytes.Buffer
	if err := redact.RedactBAI2(bytes.NewReader(jpmRaw), &jpmOut, redact.Options{Seed: "s1"}); err != nil {
		t.Fatalf("redact jpm: %v", err)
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
