package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func runBin(bin string, stdin []byte, args ...string) (int, string, string, error) {
	cmd := exec.Command(bin, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
			err = nil
		}
	}
	return code, outBuf.String(), errBuf.String(), err
}

func TestCompiledBinaryCLIE2E(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "r88lint")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build r88lint failed: %v\n%s", err, out)
	}

	validFixtures := []string{
		"01_bai2_jpm_valid.bai",
		"02_bai2_bofa_wf_multi_account.bai",
		"03_bai2_missing_slash_crlf.bai",
		"08_bai2_unknown_code_negative.bai",
		"09_mt940_sepa_valid.sta",
		"10_mt940_reversal_valid.sta",
		"13_bai2_citi_jpy_zero_decimal.bai",
		"14_bai2_pnc_funds_v_s_d_complex.bai",
		"15_bai2_hsbc_multi_group_negative_balances.bai",
		"16_bai2_utf8_bom_tight80_col_wrap.bai",
		"19_mt940_deutsche_bank_multipage_60m_62m.sta",
		"20_mt940_jpy_kwd_multicurrency_batch.sta",
		"21_mt940_barclays_debit_overdraft_valid.sta",
		"22_mt940_utf8_bom_crlf_bare.sta",
	}
	corruptFixtures := []string{
		"04_bai2_corrupt_49_total.bai",
		"05_bai2_corrupt_98_group_total.bai",
		"06_bai2_corrupt_99_record_count.bai",
		"07_bai2_unclosed_account.bai",
		"11_mt940_corrupt_closing.sta",
		"12_mt940_missing_60f.sta",
		"17_bai2_corrupt_98_account_count.bai",
		"18_bai2_corrupt_16_invalid_amount.bai",
		"23_mt940_corrupt_currency_mismatch.sta",
		"24_mt940_corrupt_one_cent_off.sta",
	}

	forbiddenOSSKeys := []string{
		"transactions", "counterparty", "iban", "account_number", "subfields", "record_88",
	}

	for _, name := range validFixtures {
		path := filepath.Join("..", "..", "testdata", name)

		// 1. check --json -> exit 0, valid=true, reconciled=true, hard boundary respected.
		code, stdout, stderr, err := runBin(bin, nil, "check", "--json", path)
		if err != nil || code != 0 || stderr != "" {
			t.Fatalf("check --json %s: code=%d err=%v stderr=%q", name, code, err, stderr)
		}
		var rep map[string]any
		if uErr := json.Unmarshal([]byte(stdout), &rep); uErr != nil {
			t.Fatalf("check --json %s invalid json: %v\n%s", name, uErr, stdout)
		}
		if rep["valid"] != true || rep["reconciled"] != true {
			t.Fatalf("check --json %s got valid=%v reconciled=%v", name, rep["valid"], rep["reconciled"])
		}
		for _, k := range forbiddenOSSKeys {
			if _, has := rep[k]; has {
				t.Fatalf("check --json %s leaked paid field %q", name, k)
			}
		}

		// 2. redact <fixture> | check - -> both exit 0 and redacted checksum passes.
		rCode, redactedOut, rErrStr, rErr := runBin(bin, nil, "redact", "--seed", "e2e-seed", path)
		if rErr != nil || rCode != 0 || rErrStr != "" {
			t.Fatalf("redact %s: code=%d err=%v stderr=%q", name, rCode, rErr, rErrStr)
		}
		c2Code, c2Out, c2ErrStr, c2Err := runBin(bin, []byte(redactedOut), "check", "--json", "-")
		if c2Err != nil || c2Code != 0 || c2ErrStr != "" {
			t.Fatalf("redact|check %s: code=%d err=%v stderr=%q out=%s", name, c2Code, c2Err, c2ErrStr, c2Out)
		}

		// 3. preview --json <fixture> -> exit 0 and notice present.
		pCode, pOut, pErrStr, pErr := runBin(bin, nil, "preview", "--json", path)
		if pErr != nil || pCode != 0 || pErrStr != "" {
			t.Fatalf("preview %s: code=%d err=%v stderr=%q", name, pCode, pErr, pErrStr)
		}
		var prev map[string]any
		if uErr := json.Unmarshal([]byte(pOut), &prev); uErr != nil {
			t.Fatalf("preview %s invalid json: %v", name, uErr)
		}
		if notice, _ := prev["notice"].(string); !strings.Contains(notice, "record88.dev") {
			t.Fatalf("preview %s missing boundary notice: %q", name, notice)
		}
		for _, k := range forbiddenOSSKeys {
			if _, has := prev[k]; has {
				t.Fatalf("preview %s leaked paid field %q", name, k)
			}
		}
	}

	// Ensure PII strings from fixture 01 are scrubbed in E2E redact stdout.
	jpmPath := filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai")
	_, jpmRed, _, _ := runBin(bin, nil, "redact", jpmPath)
	for _, secret := range []string{"000012345678", "ACME HOLDINGS", "NORTHSTAR CAPITAL", "JPMREF001"} {
		if strings.Contains(jpmRed, secret) {
			t.Fatalf("E2E redact leaked PII %q", secret)
		}
	}

	// Ensure write -o works end-to-end.
	outFile := filepath.Join(t.TempDir(), "redacted.bai")
	wCode, _, wErrStr, wErr := runBin(bin, nil, "redact", "-o", outFile, jpmPath)
	if wErr != nil || wCode != 0 || wErrStr != "" {
		t.Fatalf("redact -o: code=%d err=%v stderr=%q", wCode, wErr, wErrStr)
	}
	if _, statErr := os.Stat(outFile); statErr != nil {
		t.Fatalf("expected output file written: %v", statErr)
	}

	for _, name := range corruptFixtures {
		path := filepath.Join("..", "..", "testdata", name)
		code, stdout, _, err := runBin(bin, nil, "check", "--json", path)
		if err != nil || code != 1 {
			t.Fatalf("corrupt check --json %s: got exit=%d err=%v, want exit=1", name, code, err)
		}
		var rep map[string]any
		if uErr := json.Unmarshal([]byte(stdout), &rep); uErr != nil {
			t.Fatalf("corrupt %s invalid json: %v", name, uErr)
		}
		if rep["valid"] != false {
			t.Fatalf("corrupt %s expected valid=false, got %v", name, rep["valid"])
		}
	}

	// explain, version, and invalid CLI invocation exit codes.
	if code, out, _, err := runBin(bin, nil, "explain", "--json", "--list"); err != nil || code != 0 || !strings.Contains(out, `"165"`) {
		t.Fatalf("explain --json --list failed: code=%d err=%v", code, err)
	}
	if code, out, _, err := runBin(bin, nil, "explain", "950"); err != nil || code != 0 || !strings.Contains(out, "custom 900-series") {
		t.Fatalf("explain 950 failed: code=%d err=%v out=%s", code, err, out)
	}
	if code, _, _, err := runBin(bin, nil, "explain", "000"); err != nil || code != 1 {
		t.Fatalf("explain 000 exit=%d err=%v, want 1", code, err)
	}
	if code, out, _, err := runBin(bin, nil, "version"); err != nil || code != 0 || !strings.Contains(out, "r88lint") {
		t.Fatalf("version failed: code=%d err=%v out=%s", code, err, out)
	}
	if code, _, _, err := runBin(bin, nil, "unknown-subcmd"); err != nil || code != 2 {
		t.Fatalf("unknown-subcmd exit=%d err=%v, want 2", code, err)
	}
}
