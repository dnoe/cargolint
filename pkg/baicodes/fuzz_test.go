package baicodes_test

import (
	"math/big"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/baicodes"
)

func FuzzParseImpliedMinorUnits(f *testing.F) {
	f.Add("12500")
	f.Add("-1425075")
	f.Add("25000-")
	f.Add("+999")
	f.Add("9223372036854775807")
	f.Add("-9223372036854775808")
	f.Add("9223372036854775808")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := baicodes.ParseImpliedMinorUnits(s)
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			if err != nil || got != 0 {
				t.Fatalf("empty trimmed %q returned (%d, %v)", s, got, err)
			}
			return
		}
		if err != nil {
			return
		}
		// Any successful parse must normalize cleanly against big.Int.
		neg := false
		digits := trimmed
		if strings.HasPrefix(digits, "-") {
			neg = true
			digits = digits[1:]
		} else if strings.HasPrefix(digits, "+") {
			digits = digits[1:]
		} else if strings.HasSuffix(digits, "-") {
			neg = true
			digits = digits[:len(digits)-1]
		} else if strings.HasSuffix(digits, "+") {
			digits = digits[:len(digits)-1]
		}
		bi, ok := new(big.Int).SetString(digits, 10)
		if !ok {
			t.Fatalf("ParseImpliedMinorUnits(%q) succeeded with non-digit body %q", s, digits)
		}
		if neg {
			bi.Neg(bi)
		}
		if bi.Int64() != got {
			t.Fatalf("mismatch for %q: got %d, big.Int %s", s, got, bi.String())
		}
	})
}

func FuzzParseDecimalMinorUnits(f *testing.F) {
	f.Add("1234.56", 2)
	f.Add("-1234,56", 2)
	f.Add("15000,", 0)
	f.Add("100,250", 3)
	f.Add("92233720368547758.07", 2)
	f.Add("-92233720368547758.08", 2)
	f.Add("12.34+", 2)
	f.Add("bad", 2)
	f.Fuzz(func(t *testing.T, s string, dec int) {
		if dec < 0 {
			dec = -dec
		}
		dec = dec % 7
		got, err := baicodes.ParseDecimalMinorUnits(s, dec)
		if err != nil {
			return
		}
		// Formatting and re-parsing any accepted int64 must round-trip identically.
		reformatted := baicodes.FormatMinorUnits(got, dec)
		got2, err2 := baicodes.ParseDecimalMinorUnits(reformatted, dec)
		if err2 != nil || got2 != got {
			t.Fatalf("round-trip mismatch for (%q, %d): got=%d reformatted=%q got2=(%d,%v)",
				s, dec, got, reformatted, got2, err2)
		}
	})
}
