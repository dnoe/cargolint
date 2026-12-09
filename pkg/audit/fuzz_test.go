package audit_test

import (
	"bytes"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
)

func FuzzAuditBAI2NoPanic(f *testing.F) {
	f.Add([]byte("01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,010,100,,Z/\n16,165,100,Z,B,C,T/\n49,200,2/\n98,200,1,4/\n99,200,1,6/\n"))
	f.Add([]byte("01,S,R/\n03,A/\n99,0,0,2/\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rep, err := audit.AuditBAI2(bytes.NewReader(data))
		if err != nil || rep == nil {
			return
		}
		if rep.Valid && rep.Reconciled {
			if len(rep.Errors) > 0 {
				t.Fatalf("Valid && Reconciled report still had errors: %+v", rep.Errors)
			}
			for _, c := range rep.Checks {
				if !c.Matched {
					t.Fatalf("Valid && Reconciled report had unmatched check: %+v", c)
				}
			}
		}
	})
}

func FuzzAuditMT940NoPanic(f *testing.F) {
	f.Add([]byte("{1:F01TEST}{4:\n:20:R1\n:25:A1\n:60F:C261208EUR100,00\n:61:2612081208C10,00NTRFREF\n:62F:C261208EUR110,00\n-}\n"))
	f.Add([]byte(":20:X\n:60M:D261208JPY100,\n:62M:D261208JPY100,\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rep, err := audit.AuditMT940(bytes.NewReader(data))
		if err != nil || rep == nil {
			return
		}
		if rep.Valid && rep.Reconciled {
			if len(rep.Errors) > 0 {
				t.Fatalf("Valid && Reconciled MT940 report still had errors: %+v", rep.Errors)
			}
			for _, c := range rep.Checks {
				if !c.Matched {
					t.Fatalf("Valid && Reconciled MT940 report had unmatched check: %+v", c)
				}
			}
		}
	})
}
