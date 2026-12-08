package audit_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/isomerica/r88lint/pkg/audit"
)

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
