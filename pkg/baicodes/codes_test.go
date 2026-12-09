package baicodes

import (
	"math"
	"testing"
)

func TestDictionaryCoverageAndLookup(t *testing.T) {
	if got := Count(); got < 165 {
		t.Fatalf("expected at least 165 standard BAI2 codes, got %d", got)
	}
	all := All()
	if len(all) != Count() {
		t.Fatalf("All() len %d != Count() %d", len(all), Count())
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].Code >= all[i].Code {
			t.Fatalf("All() not strictly sorted at %d: %s >= %s", i, all[i-1].Code, all[i].Code)
		}
	}

	cases := []struct {
		code string
		pol  Polarity
		lvl  Level
	}{
		{"010", PolarityInfo, LevelStatus},
		{"165", PolarityCredit, LevelDetail},
		{"195", PolarityCredit, LevelDetail},
		{"400", PolarityDebit, LevelSummary},
		{"475", PolarityDebit, LevelDetail},
		{"698", PolarityDebit, LevelDetail},
	}
	for _, tc := range cases {
		info, ok := Lookup(tc.code)
		if !ok {
			t.Fatalf("expected code %s to exist", tc.code)
		}
		if info.Polarity != tc.pol || info.Level != tc.lvl {
			t.Fatalf("code %s got (%s,%s), want (%s,%s)", tc.code, info.Polarity, info.Level, tc.pol, tc.lvl)
		}
	}

	customCr, ok := Lookup("925")
	if !ok || !customCr.Custom || customCr.Polarity != PolarityCredit || !IsCustomCode("925") {
		t.Fatalf("expected custom 925 credit code, got %+v ok=%v", customCr, ok)
	}
	customDb, ok := Lookup("975")
	if !ok || !customDb.Custom || customDb.Polarity != PolarityDebit || !IsCustomCode("975") {
		t.Fatalf("expected custom 975 debit code, got %+v ok=%v", customDb, ok)
	}
	if IsCustomCode("165") || IsCustomCode("99X") {
		t.Fatalf("IsCustomCode false positive")
	}
	if _, ok := Lookup("99X"); ok {
		t.Fatalf("invalid code 99X must not match")
	}
	if _, ok := Lookup("001"); ok {
		t.Fatalf("unknown non-custom code 001 must not match")
	}
}

func TestCurrencyDecimals(t *testing.T) {
	for _, c := range []string{"JPY", "krw", " VND "} {
		if got := CurrencyDecimals(c); got != 0 {
			t.Fatalf("CurrencyDecimals(%q) = %d, want 0", c, got)
		}
	}
	for _, c := range []string{"KWD", "bhd", "OMR"} {
		if got := CurrencyDecimals(c); got != 3 {
			t.Fatalf("CurrencyDecimals(%q) = %d, want 3", c, got)
		}
	}
	for _, c := range []string{"USD", "EUR", "", "GBP"} {
		if got := CurrencyDecimals(c); got != 2 {
			t.Fatalf("CurrencyDecimals(%q) = %d, want 2", c, got)
		}
	}
}

func TestMinorUnitArithmeticAndFormatting(t *testing.T) {
	if got := FormatMinorUnits(-1425075, 2); got != "-14250.75" {
		t.Fatalf("got %q, want -14250.75", got)
	}
	if got := FormatMinorUnits(5, 2); got != "0.05" {
		t.Fatalf("got %q, want 0.05", got)
	}
	if got := FormatMinorUnits(-5, 2); got != "-0.05" {
		t.Fatalf("got %q, want -0.05", got)
	}
	if got := FormatMinorUnits(1000, 0); got != "1000" {
		t.Fatalf("got %q, want 1000", got)
	}
	if got := FormatMinorUnits(1005, 3); got != "1.005" {
		t.Fatalf("got %q, want 1.005", got)
	}
	if got := FormatMinorUnits(math.MinInt64, 2); got != "-92233720368547758.08" {
		t.Fatalf("MinInt64 format got %q", got)
	}

	// ParseImpliedMinorUnits coverage
	if v, err := ParseImpliedMinorUnits("  "); err != nil || v != 0 {
		t.Fatalf("empty implied got (%d,%v)", v, err)
	}
	if v, err := ParseImpliedMinorUnits("+42"); err != nil || v != 42 {
		t.Fatalf("+42 got (%d,%v)", v, err)
	}
	if v, err := ParseImpliedMinorUnits("-42"); err != nil || v != -42 {
		t.Fatalf("-42 got (%d,%v)", v, err)
	}
	if v, err := ParseImpliedMinorUnits("42+"); err != nil || v != 42 {
		t.Fatalf("42+ got (%d,%v)", v, err)
	}
	if v, err := ParseImpliedMinorUnits("125000-"); err != nil || v != -125000 {
		t.Fatalf("125000- got (%d,%v)", v, err)
	}
	if v, err := ParseImpliedMinorUnits("-9223372036854775808"); err != nil || v != math.MinInt64 {
		t.Fatalf("MinInt64 implied got (%d,%v)", v, err)
	}
	for _, bad := range []string{"-", "12a", "9223372036854775808", "-9223372036854775809", "99999999999999999999"} {
		if _, err := ParseImpliedMinorUnits(bad); err == nil {
			t.Fatalf("expected error for implied %q", bad)
		}
	}

	// ParseDecimalMinorUnits coverage
	if v, err := ParseDecimalMinorUnits("-14250,75", 2); err != nil || v != -1425075 {
		t.Fatalf("comma got (%d,%v)", v, err)
	}
	if v, err := ParseDecimalMinorUnits("+100.500", 2); err != nil || v != 10050 {
		t.Fatalf("+100.500 trailing zero got (%d,%v)", v, err)
	}
	if v, err := ParseDecimalMinorUnits("12.5-", 2); err != nil || v != -1250 {
		t.Fatalf("12.5- got (%d,%v)", v, err)
	}
	if v, err := ParseDecimalMinorUnits("100", 2); err != nil || v != 10000 {
		t.Fatalf("100 got (%d,%v)", v, err)
	}
	if v, err := ParseDecimalMinorUnits("-92233720368547758.08", 2); err != nil || v != math.MinInt64 {
		t.Fatalf("MinInt64 decimal got (%d,%v)", v, err)
	}
	for _, tc := range []struct {
		s   string
		dec int
	}{
		{"10.00", -1},
		{"10.00", 7},
		{"", 2},
		{"-", 2},
		{"10.1.2", 2},
		{"10.1x", 2},
		{".", 2},
		{"10.123", 2},
		{"92233720368547758.08", 2},
		{"-92233720368547758.09", 2},
		{"9999999999999999999999", 2},
	} {
		if _, err := ParseDecimalMinorUnits(tc.s, tc.dec); err == nil {
			t.Fatalf("expected error for ParseDecimalMinorUnits(%q, %d)", tc.s, tc.dec)
		}
	}

	// SafeAdd / SafeSub / SafeNeg
	if v, err := SafeAddInt64(10, -3); err != nil || v != 7 {
		t.Fatalf("SafeAddInt64 got (%d,%v)", v, err)
	}
	if _, err := SafeAddInt64(math.MaxInt64, 1); err == nil {
		t.Fatalf("expected SafeAddInt64 positive overflow")
	}
	if _, err := SafeAddInt64(math.MinInt64, -1); err == nil {
		t.Fatalf("expected SafeAddInt64 negative overflow")
	}
	if v, err := SafeSubInt64(10, 3); err != nil || v != 7 {
		t.Fatalf("SafeSubInt64 got (%d,%v)", v, err)
	}
	if _, err := SafeSubInt64(math.MinInt64, 1); err == nil {
		t.Fatalf("expected SafeSubInt64 underflow")
	}
	if _, err := SafeSubInt64(math.MaxInt64, -1); err == nil {
		t.Fatalf("expected SafeSubInt64 overflow")
	}
	if v, err := SafeNegInt64(-42); err != nil || v != 42 {
		t.Fatalf("SafeNegInt64 got (%d,%v)", v, err)
	}
	if _, err := SafeNegInt64(math.MinInt64); err == nil {
		t.Fatalf("expected SafeNegInt64 MinInt64 overflow")
	}
}
