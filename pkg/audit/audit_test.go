package audit_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("io error") }

func TestTortureFixturesAudit(t *testing.T) {
	tests := []struct {
		file       string
		mt940      bool
		wantValid  bool
		wantRecon  bool
		wantErrMin int
		wantWrnMin int
	}{
		{"01_bai2_jpm_valid.bai", false, true, true, 0, 0},
		{"02_bai2_bofa_wf_multi_account.bai", false, true, true, 0, 0},
		{"03_bai2_missing_slash_crlf.bai", false, true, true, 0, 2},
		{"04_bai2_corrupt_49_total.bai", false, false, false, 1, 0},
		{"05_bai2_corrupt_98_group_total.bai", false, false, false, 1, 0},
		{"06_bai2_corrupt_99_record_count.bai", false, false, false, 1, 0},
		{"07_bai2_unclosed_account.bai", false, false, false, 1, 0},
		{"08_bai2_unknown_code_negative.bai", false, true, true, 0, 1},
		{"09_mt940_sepa_valid.sta", true, true, true, 0, 0},
		{"10_mt940_reversal_valid.sta", true, true, true, 0, 0},
		{"11_mt940_corrupt_closing.sta", true, false, false, 1, 0},
		{"12_mt940_missing_60f.sta", true, false, false, 1, 0},
	}

	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			f, err := os.Open(filepath.Join("..", "..", "testdata", tc.file))
			if err != nil {
				t.Fatalf("open fixture: %v", err)
			}
			defer f.Close()

			var rep *audit.Report
			if tc.mt940 {
				rep, err = audit.AuditMT940(f)
			} else {
				rep, err = audit.AuditBAI2(f)
			}
			if err != nil {
				t.Fatalf("audit error: %v", err)
			}
			if rep.Valid != tc.wantValid || rep.Reconciled != tc.wantRecon {
				t.Fatalf("got valid=%t reconciled=%t (errors=%+v), want valid=%t reconciled=%t",
					rep.Valid, rep.Reconciled, rep.Errors, tc.wantValid, tc.wantRecon)
			}
			if len(rep.Errors) < tc.wantErrMin {
				t.Fatalf("got %d errors, want >= %d", len(rep.Errors), tc.wantErrMin)
			}
			if len(rep.Warnings) < tc.wantWrnMin {
				t.Fatalf("got %d warnings, want >= %d", len(rep.Warnings), tc.wantWrnMin)
			}
		})
	}
}

func hasErrCode(rep *audit.Report, code string) bool {
	for _, e := range rep.Errors {
		if e.Code == code {
			return true
		}
	}
	return false
}

func hasWarnCode(rep *audit.Report, code string) bool {
	for _, w := range rep.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func TestBAI2EdgeAndErrorPaths(t *testing.T) {
	if _, err := audit.AuditBAI2(errReader{}); err == nil {
		t.Fatalf("expected AuditBAI2 reader error")
	}

	// Out-of-order, duplicate 01/99, orphans, malformed trailers, 03 summary warnings/errors.
	malformed := strings.Join([]string{
		"02,R,O,1,261208,2359,USD,2/",          // 02 before 01
		"03,A0,USD,010,100,0,Z/",               // 03 outside group? No, group opened above
		"01,S,R,261208,0800,1,,,2/",            // 01 inside open group/account
		"01,S,R,261208,0800,1,,,2/",            // duplicate 01
		"02,R,O,1,261208,2359,USD,2/",          // unclosed group before second 02
		"03,A1,USD,001,100,notanint,V,261208/", // unknown code 001 + non-int count + truncated V funds
		"03,A2,USD,010,notamt/",                // unclosed account + invalid 03 summary amount
		"16,002,100,Z,B,C,UNKNOWN CODE/",       // unknown detail code 002
		"16,165/",                              // malformed 16
		"16,165,badamt,Z,B,C,BAD AMT/",         // invalid 16 amount
		"49,badtot,badcnt/",                    // invalid 49 total and count
		"49,100,1/",                            // orphan 49
		"98,badtot,badacct,badrec/",            // invalid 98 fields
		"98,100,1,1/",                          // orphan 98
		"99,badtot,badgrp,badrec/",             // invalid 99 fields
		"99,0,0,1/",                            // duplicate 99
	}, "\n")

	rep, err := audit.AuditBAI2(strings.NewReader(malformed))
	if err != nil {
		t.Fatalf("AuditBAI2 malformed: %v", err)
	}
	if rep.Valid || rep.Reconciled {
		t.Fatalf("expected invalid/unreconciled report")
	}
	for _, code := range []string{
		"BAI2_MISSING_01",
		"BAI2_OUT_OF_ORDER_01",
		"BAI2_DUPLICATE_01",
		"BAI2_UNCLOSED_GROUP",
		"BAI2_UNCLOSED_ACCOUNT",
		"BAI2_03_SUMMARY_ERROR",
		"BAI2_MALFORMED_16",
		"BAI2_INVALID_AMOUNT",
		"BAI2_INVALID_49_TOTAL",
		"BAI2_INVALID_49_COUNT",
		"BAI2_ORPHAN_49",
		"BAI2_INVALID_98_TOTAL",
		"BAI2_INVALID_98_ACCOUNTS",
		"BAI2_INVALID_98_RECORDS",
		"BAI2_ORPHAN_98",
		"BAI2_INVALID_99_TOTAL",
		"BAI2_INVALID_99_GROUPS",
		"BAI2_INVALID_99_RECORDS",
		"BAI2_DUPLICATE_99",
	} {
		if !hasErrCode(rep, code) {
			t.Errorf("expected error code %s in %+v", code, rep.Errors)
		}
	}
	for _, wcode := range []string{"BAI2_03_SUMMARY_WARN", "BAI2_UNKNOWN_TYPE_CODE"} {
		if !hasWarnCode(rep, wcode) {
			t.Errorf("expected warning code %s in %+v", wcode, rep.Warnings)
		}
	}

	// Count mismatch, 98 account mismatch, missing 01/99, short 49/98/99, detail outside account, truncated 03 triplet.
	shortTrailers := strings.Join([]string{
		"16,165,100,Z,B,C,OUTSIDE/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,A1,USD,010/", // truncated 03 triplet
		"49,100/",        // malformed 49
		"03,A2,USD,010,100,,Z/",
		"49,100,99/", // 49 count mismatch
		"98,100/",    // malformed 98 (closes group)
		"02,R,O,1,261208,2359,USD,2/",
		"03,A3,USD/",   // short 03
		"98,100,99,1/", // 98 encountered while 03 unclosed + count mismatch
		"99,100/",      // malformed 99
	}, "\n")
	rep2, err := audit.AuditBAI2(strings.NewReader(shortTrailers))
	if err != nil {
		t.Fatalf("AuditBAI2 shortTrailers: %v", err)
	}
	for _, code := range []string{
		"BAI2_DETAIL_OUTSIDE_ACCOUNT",
		"BAI2_MALFORMED_49",
		"BAI2_49_COUNT_MISMATCH",
		"BAI2_MALFORMED_98",
		"BAI2_98_ACCOUNT_COUNT_MISMATCH",
		"BAI2_98_RECORD_COUNT_MISMATCH",
		"BAI2_MALFORMED_99",
	} {
		if !hasErrCode(rep2, code) {
			t.Errorf("expected error code %s in %+v", code, rep2.Errors)
		}
	}

	// File missing 99 and leaving group/account open, plus 99 group count mismatch.
	unclosed := "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,A,USD,010,100,,Z/\n"
	rep3, _ := audit.AuditBAI2(strings.NewReader(unclosed))
	for _, code := range []string{"BAI2_UNCLOSED_ACCOUNT", "BAI2_UNCLOSED_GROUP", "BAI2_MISSING_99"} {
		if !hasErrCode(rep3, code) {
			t.Errorf("expected %s in %+v", code, rep3.Errors)
		}
	}

	// Overflow test in 16 / 03 / 49 / 98 / 99
	ovf := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,A,USD,010,9223372036854775807,,Z,015,10,,Z/",
		"16,165,9223372036854775807,Z,B,C,OVF/",
		"49,9223372036854775807,3/",
		"03,B,USD,010,100,,Z/",
		"49,100,2/",
		"98,100,2,6/",
		"99,100,9,8/", // wrong group count
	}, "\n")
	rep4, _ := audit.AuditBAI2(strings.NewReader(ovf))
	if !hasErrCode(rep4, "BAI2_INT64_OVERFLOW") || !hasErrCode(rep4, "BAI2_99_GROUP_COUNT_MISMATCH") {
		t.Fatalf("expected overflow and group count mismatch, got %+v", rep4.Errors)
	}
}

func TestMT940EdgeAndErrorPaths(t *testing.T) {
	if _, err := audit.AuditMT940(errReader{}); err == nil {
		t.Fatalf("expected AuditMT940 reader error")
	}

	// Missing :20:, missing :25:, missing :62F:, valid :60M:
	missingTags := ":60M:C261208EUR100,00\n"
	rep1, err := audit.AuditMT940(strings.NewReader(missingTags))
	if err != nil {
		t.Fatalf("AuditMT940 missingTags: %v", err)
	}
	if !hasWarnCode(rep1, "MT940_MISSING_20") || !hasErrCode(rep1, "MT940_MISSING_25") || !hasErrCode(rep1, "MT940_MISSING_62F") {
		t.Fatalf("missing expected diagnostics: warns=%+v errs=%+v", rep1.Warnings, rep1.Errors)
	}

	// Currency mismatch
	ccyMismatch := ":20:R1\n:25:A1\n:60F:C261208EUR100,00\n:62F:C261208USD100,00\n"
	rep2, _ := audit.AuditMT940(strings.NewReader(ccyMismatch))
	if !hasErrCode(rep2, "MT940_CURRENCY_MISMATCH") {
		t.Fatalf("expected MT940_CURRENCY_MISMATCH, got %+v", rep2.Errors)
	}

	// Invalid :60F:, :61:, :62F:
	badValues := strings.Join([]string{
		":20:R2",
		":25:A2",
		":60F:X261208EUR10,00",
		":61:BAD",
		":61:2612081208Z10,00NTRF",
		":61:2612081208CD10,00NTRFREF\nCONT",
		":62F:SHORT",
	}, "\n")
	rep3, _ := audit.AuditMT940(strings.NewReader(badValues))
	if !hasErrCode(rep3, "MT940_INVALID_OPENING_BAL") || !hasErrCode(rep3, "MT940_INVALID_61") || !hasErrCode(rep3, "MT940_INVALID_CLOSING_BAL") {
		t.Fatalf("expected invalid balance/61 errors, got %+v", rep3.Errors)
	}

	// Valid :61: with optional funds code + multi-line continuation
	validFunds := ":20:R3\n:25:A3\n:60F:C261208EUR100,00\n:61:2612081208CE25,50NTRFNONREF//BK1\nSUPP\n:62F:C261208EUR125,50\n"
	rep4, _ := audit.AuditMT940(strings.NewReader(validFunds))
	if !rep4.Valid || !rep4.Reconciled {
		t.Fatalf("expected validFunds reconciled, got %+v", rep4.Errors)
	}

	// Direct parser edge cases
	if _, err := audit.ParseMT940Balance("60F", "C26XX08EUR10,00"); err == nil {
		t.Fatalf("expected invalid date error")
	}
	if _, err := audit.ParseMT940Balance("60F", "C261208EUR-10,00"); err == nil {
		t.Fatalf("expected negative magnitude error")
	}
	if _, err := audit.ParseMT940Tx61(1, "26XX08C10,00NTRF", 2); err == nil {
		t.Fatalf("expected invalid :61: date error")
	}
	if _, err := audit.ParseMT940Tx61(1, "261208CXYZ", 2); err == nil {
		t.Fatalf("expected missing :61: amount error")
	}
}
