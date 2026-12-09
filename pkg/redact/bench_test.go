package redact_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/dnoe/r88lint/pkg/redact"
)

func buildRedactBenchBAI2(nTx int) []byte {
	var buf bytes.Buffer
	buf.WriteString("01,BENCH88,CORP88,261208,0800,001,,,2/\n")
	buf.WriteString("02,CORP88,BENCH88,1,261207,2359,USD,2/\n")
	buf.WriteString("03,1122334455,USD,010,100000,,Z/\n")
	var sum int64 = 100000
	lines := 1
	for i := 0; i < nTx; i++ {
		amt := int64((i%50 + 1) * 100)
		sum += amt
		fmt.Fprintf(&buf, "16,165,%d,Z,BR%06d,CR%06d,BENCH TX %d/\n", amt, i, i, i)
		lines++
	}
	lines++
	fmt.Fprintf(&buf, "49,%d,%d/\n", sum, lines)
	fmt.Fprintf(&buf, "98,%d,1,%d/\n", sum, lines+2)
	fmt.Fprintf(&buf, "99,%d,1,%d/\n", sum, lines+4)
	return buf.Bytes()
}

func buildRedactBenchMT940(nTx int) []byte {
	var buf bytes.Buffer
	buf.WriteString("{1:F01BENCHXXXX0000000001}{4:\n:20:BENCHMT940\n:25:DE89370400440532013000\n:60F:C261207EUR0,00\n")
	for i := 0; i < nTx; i++ {
		fmt.Fprintf(&buf, ":61:2612081208C10,00NTRFREF%06d\n:86:BENCHMARK NARRATIVE %d\n", i, i)
	}
	fmt.Fprintf(&buf, ":62F:C261208EUR%d,00\n-}\n", nTx*10)
	return buf.Bytes()
}

func BenchmarkRedactBAI2_1000Tx(b *testing.B) {
	payload := buildRedactBenchBAI2(1000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	var out bytes.Buffer
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out.Reset()
		if err := redact.RedactBAI2(bytes.NewReader(payload), &out, redact.Options{Seed: "bench"}); err != nil {
			b.Fatalf("RedactBAI2: %v", err)
		}
	}
}

func BenchmarkRedactMT940_1000Tx(b *testing.B) {
	payload := buildRedactBenchMT940(1000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	var out bytes.Buffer
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out.Reset()
		if err := redact.RedactMT940(bytes.NewReader(payload), &out, redact.Options{Seed: "bench"}); err != nil {
			b.Fatalf("RedactMT940: %v", err)
		}
	}
}
