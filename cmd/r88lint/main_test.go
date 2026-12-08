package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	jpm := filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai")
	corrupt := filepath.Join("..", "..", "testdata", "04_bai2_corrupt_49_total.bai")

	if code := run([]string{"check", "--json", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check valid failed (%d): %s", code, errBuf.String())
	}
	var chk map[string]any
	if err := json.Unmarshal(out.Bytes(), &chk); err != nil {
		t.Fatalf("invalid check json: %v", err)
	}
	if chk["reconciled"] != true {
		t.Fatalf("expected reconciled=true, got %v", chk["reconciled"])
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", corrupt}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on corrupt file, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"explain", "165"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("explain 165 failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Preauthorized ACH Credit") {
		t.Fatalf("unexpected explain output: %s", out.String())
	}

	// Redact -> pipe back into check.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("redact failed (%d): %s", code, errBuf.String())
	}
	redacted := out.String()
	out.Reset()
	if code := run([]string{"check", "-"}, strings.NewReader(redacted), &out, &errBuf); code != 0 {
		t.Fatalf("check redacted stdin failed (%d): %s", code, errBuf.String())
	}

	// Preview must NOT emit normalized transactions.
	out.Reset()
	if code := run([]string{"preview", "--json", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("preview failed (%d)", code)
	}
	if strings.Contains(out.String(), "\"transactions\"") || strings.Contains(out.String(), "ACME") {
		t.Fatalf("preview leaked transaction or PII details: %s", out.String())
	}
}
