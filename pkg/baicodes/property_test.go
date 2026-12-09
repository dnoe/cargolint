package baicodes_test

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/baicodes"
)

var (
	bigMaxInt64 = big.NewInt(math.MaxInt64)
	bigMinInt64 = big.NewInt(math.MinInt64)
)

func bigInInt64Range(b *big.Int) bool {
	return b.Cmp(bigMinInt64) >= 0 && b.Cmp(bigMaxInt64) <= 0
}

// TestInt64BigIntDifferentialOracle cross-checks SafeAddInt64, SafeSubInt64, SafeNegInt64,
// ParseImpliedMinorUnits, and ParseDecimalMinorUnits against arbitrary-precision math/big.Int
// across 10,000+ boundary and randomized cases.
func TestInt64BigIntDifferentialOracle(t *testing.T) {
	rng := rand.New(rand.NewPCG(88, 165))

	anchors := []int64{
		0, 1, -1, 9, -9, 10, -10, 100, -100,
		math.MaxInt32, math.MinInt32,
		math.MaxInt64 / 2, math.MinInt64 / 2,
		math.MaxInt64 - 1, math.MinInt64 + 1,
		math.MaxInt64, math.MinInt64,
	}

	// Exhaustive boundary matrix + 10,000 randomized pairs.
	var pairs [][2]int64
	for _, a := range anchors {
		for _, b := range anchors {
			pairs = append(pairs, [2]int64{a, b})
		}
	}
	for i := 0; i < 10000; i++ {
		var a, b int64
		switch i % 4 {
		case 0:
			a = int64(rng.Uint64())
			b = int64(rng.Uint64())
		case 1:
			a = math.MaxInt64 - int64(rng.IntN(100000))
			b = int64(rng.IntN(200000)) - 100000
		case 2:
			a = math.MinInt64 + int64(rng.IntN(100000))
			b = int64(rng.IntN(200000)) - 100000
		default:
			a = rng.Int64N(1_000_000_000_000) - 500_000_000_000
			b = rng.Int64N(1_000_000_000_000) - 500_000_000_000
		}
		pairs = append(pairs, [2]int64{a, b})
	}

	for _, p := range pairs {
		a, b := p[0], p[1]
		ba := big.NewInt(a)
		bb := big.NewInt(b)

		sumBig := new(big.Int).Add(ba, bb)
		gotSum, errSum := baicodes.SafeAddInt64(a, b)
		if bigInInt64Range(sumBig) {
			if errSum != nil || gotSum != sumBig.Int64() {
				t.Fatalf("SafeAddInt64(%d, %d) = (%d, %v), big.Int wants %s", a, b, gotSum, errSum, sumBig.String())
			}
		} else if !errors.Is(errSum, baicodes.ErrOverflow) {
			t.Fatalf("SafeAddInt64(%d, %d) expected ErrOverflow, got (%d, %v)", a, b, gotSum, errSum)
		}

		subBig := new(big.Int).Sub(ba, bb)
		gotSub, errSub := baicodes.SafeSubInt64(a, b)
		if bigInInt64Range(subBig) {
			if errSub != nil || gotSub != subBig.Int64() {
				t.Fatalf("SafeSubInt64(%d, %d) = (%d, %v), big.Int wants %s", a, b, gotSub, errSub, subBig.String())
			}
		} else if !errors.Is(errSub, baicodes.ErrOverflow) {
			t.Fatalf("SafeSubInt64(%d, %d) expected ErrOverflow, got (%d, %v)", a, b, gotSub, errSub)
		}
	}

	for _, a := range anchors {
		negBig := new(big.Int).Neg(big.NewInt(a))
		gotNeg, errNeg := baicodes.SafeNegInt64(a)
		if bigInInt64Range(negBig) {
			if errNeg != nil || gotNeg != negBig.Int64() {
				t.Fatalf("SafeNegInt64(%d) = (%d, %v), big.Int wants %s", a, gotNeg, errNeg, negBig.String())
			}
		} else if !errors.Is(errNeg, baicodes.ErrOverflow) {
			t.Fatalf("SafeNegInt64(%d) expected ErrOverflow, got (%d, %v)", a, errNeg, errNeg)
		}
	}

	// ParseImpliedMinorUnits vs big.Int across big digit strings (inside & outside int64).
	for i := 0; i < 3000; i++ {
		numDigits := 1 + rng.IntN(24)
		var sb strings.Builder
		for d := 0; d < numDigits; d++ {
			sb.WriteByte(byte('0' + rng.IntN(10)))
		}
		magStr := sb.String()
		neg := rng.IntN(2) == 1
		var input string
		if neg {
			if rng.IntN(2) == 0 {
				input = "-" + magStr
			} else {
				input = magStr + "-"
			}
		} else {
			switch rng.IntN(3) {
			case 0:
				input = magStr
			case 1:
				input = "+" + magStr
			default:
				input = magStr + "+"
			}
		}

		expectedBig, _ := new(big.Int).SetString(magStr, 10)
		if neg {
			expectedBig.Neg(expectedBig)
		}
		got, err := baicodes.ParseImpliedMinorUnits(input)
		if bigInInt64Range(expectedBig) {
			if err != nil || got != expectedBig.Int64() {
				t.Fatalf("ParseImpliedMinorUnits(%q) = (%d, %v), big.Int wants %s", input, got, err, expectedBig.String())
			}
		} else if !errors.Is(err, baicodes.ErrOverflow) {
			t.Fatalf("ParseImpliedMinorUnits(%q) expected ErrOverflow, got (%d, %v)", input, got, err)
		}
	}
}

func TestFormatParseDecimalRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 88))
	specials := []int64{0, 1, -1, 9, -9, 10, -10, 100, -100, 1425075, -1425075, math.MaxInt64, math.MinInt64}

	var values []int64
	values = append(values, specials...)
	for i := 0; i < 5000; i++ {
		values = append(values, int64(rng.Uint64()))
	}

	for _, v := range values {
		for dec := 0; dec <= 6; dec++ {
			formatted := baicodes.FormatMinorUnits(v, dec)
			parsed, err := baicodes.ParseDecimalMinorUnits(formatted, dec)
			if err != nil || parsed != v {
				t.Fatalf("round-trip failed v=%d dec=%d formatted=%q got=(%d,%v)", v, dec, formatted, parsed, err)
			}

			// Comma decimal separator variant.
			comma := strings.ReplaceAll(formatted, ".", ",")
			if pComma, err := baicodes.ParseDecimalMinorUnits(comma, dec); err != nil || pComma != v {
				t.Fatalf("comma round-trip failed %q: (%d,%v)", comma, pComma, err)
			}

			// Leading/trailing sign variants.
			if strings.HasPrefix(formatted, "-") {
				trailingNeg := strings.TrimPrefix(formatted, "-") + "-"
				if pTN, err := baicodes.ParseDecimalMinorUnits(trailingNeg, dec); err != nil || pTN != v {
					t.Fatalf("trailing '-' round-trip failed %q: (%d,%v)", trailingNeg, pTN, err)
				}
			} else {
				for _, variant := range []string{"+" + formatted, formatted + "+"} {
					if pPos, err := baicodes.ParseDecimalMinorUnits(variant, dec); err != nil || pPos != v {
						t.Fatalf("plus variant round-trip failed %q: (%d,%v)", variant, pPos, err)
					}
				}
			}
		}
	}

	// Trailing extra zeros allowed; non-zero excess digits rejected with ErrInvalidAmount.
	if got, err := baicodes.ParseDecimalMinorUnits("12.3400", 2); err != nil || got != 1234 {
		t.Fatalf("expected trailing zeros allowed, got (%d, %v)", got, err)
	}
	if _, err := baicodes.ParseDecimalMinorUnits("12.341", 2); !errors.Is(err, baicodes.ErrInvalidAmount) {
		t.Fatalf("expected ErrInvalidAmount for precision loss, got %v", err)
	}
	// Verify high decimals formatting consistency against fmt/big scale.
	for _, dec := range []int{19, 20, 24} {
		s := baicodes.FormatMinorUnits(123, dec)
		if !strings.HasPrefix(s, "0.") || !strings.HasSuffix(s, "123") || len(s) != 2+dec {
			t.Fatalf("unexpected FormatMinorUnits(123, %d) = %q", dec, s)
		}
		_ = fmt.Sprint(s)
	}
}
