package baicodes_test

import (
	"testing"

	"github.com/dnoe/r88lint/pkg/baicodes"
)

func BenchmarkLookup(b *testing.B) {
	codes := []string{"010", "165", "195", "475", "495", "915", "999"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = baicodes.Lookup(codes[i%len(codes)])
	}
}

func BenchmarkParseImpliedMinorUnits(b *testing.B) {
	inputs := []string{"1250000", "-45025", "999999-", "+8750"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = baicodes.ParseImpliedMinorUnits(inputs[i%len(inputs)])
	}
}

func BenchmarkParseDecimalMinorUnits(b *testing.B) {
	inputs := []string{"12500,50", "-450.25", "1000000,00"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = baicodes.ParseDecimalMinorUnits(inputs[i%len(inputs)], 2)
	}
}

func BenchmarkFormatMinorUnits(b *testing.B) {
	vals := []int64{0, 1250050, -1425075, 92233720368547758}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = baicodes.FormatMinorUnits(vals[i%len(vals)], 2)
	}
}
