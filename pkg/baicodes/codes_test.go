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

	custom, ok := Lookup("925")
	if !ok || !custom.Custom || custom.Polarity != PolarityCredit {
		t.Fatalf("expected custom 925 credit code, got %+v ok=%v", custom, ok)
	}
	if _, ok := Lookup("99X"); ok {
		t.Fatalf("invalid code 99X must not match")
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

	v, err := ParseImpliedMinorUnits("125000-")
	if err != nil || v != -125000 {
		t.Fatalf("ParseImpliedMinorUnits trailing minus got (%d,%v)", v, err)
	}
	v, err = ParseDecimalMinorUnits("-14250,75", 2)
	if err != nil || v != -1425075 {
		t.Fatalf("ParseDecimalMinorUnits comma got (%d,%v)", v, err)
	}
	v, err = ParseDecimalMinorUnits("100", 2)
	if err != nil || v != 10000 {
		t.Fatalf("ParseDecimalMinorUnits integer got (%d,%v)", v, err)
	}
	if _, err := ParseDecimalMinorUnits("10.123", 2); err == nil {
		t.Fatalf("expected precision overflow error for 10.123 with 2 decimals")
	}
	if _, err := SafeAddInt64(math.MaxInt64, 1); err == nil {
		t.Fatalf("expected SafeAddInt64 overflow error")
	}
	if _, err := SafeSubInt64(math.MinInt64, 1); err == nil {
		t.Fatalf("expected SafeSubInt64 overflow error")
	}
}
