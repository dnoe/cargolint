package cimp

import (
	"bytes"
	"testing"
)

func FuzzParseEnvelope(f *testing.F) {
	f.Add([]byte(sampleValidFWB))
	f.Add([]byte(sampleValidFHL))
	f.Add([]byte(sampleFSU))
	f.Add([]byte(sampleFFM))
	f.Add([]byte(sampleMVT))
	f.Add([]byte("\xEF\xBB\xBF\x02QK DXBFZEK\r\n.FRAFXLH 091230\r\nFWB/16\r\n\x03"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := ParseEnvelope(data)
		if err != nil {
			return
		}
		if env.MessageType == "" || len(env.Lines) == 0 {
			t.Fatalf("ParseEnvelope succeeded with empty type/lines: %+v", env)
		}
	})
}

func FuzzCheck(f *testing.F) {
	f.Add([]byte(sampleValidFWB))
	f.Add([]byte(sampleInvalidAWBFWB))
	f.Add([]byte(sampleValidFHL))
	f.Add([]byte(sampleFSU))
	f.Add([]byte(sampleFFM))
	f.Add([]byte(sampleMVT))
	f.Fuzz(func(t *testing.T, data []byte) {
		rep, err := Check(data)
		if err != nil {
			return
		}
		if rep.MessageType == "" || rep.LineCount <= 0 {
			t.Fatalf("Check succeeded with invalid report: %+v", rep)
		}
	})
}

func FuzzRedact(f *testing.F) {
	f.Add([]byte(sampleValidFWB))
	f.Add([]byte(sampleValidFHL))
	f.Add([]byte(sampleFSU))
	f.Fuzz(func(t *testing.T, data []byte) {
		envIn, errIn := ParseEnvelope(data)
		red, err := Redact(data)
		if err != nil {
			return
		}
		envOut, errOut := ParseEnvelope(red)
		if errOut != nil {
			t.Fatalf("Redacted output failed ParseEnvelope: %v\ninput:\n%s\nredacted:\n%s", errOut, string(data), string(red))
		}
		if errIn == nil && envIn.AWB != nil && envIn.AWB.Valid && (envOut.AWB == nil || !envOut.AWB.Valid) {
			t.Fatalf("Redact broke valid Mod-7 AWB: in=%+v out=%+v", envIn.AWB, envOut.AWB)
		}
	})
}

func FuzzFormat(f *testing.F) {
	f.Add([]byte(sampleValidFWB))
	f.Add([]byte("FWB/16\n176-12345675DXBLHR/T1K10\nRTD/1/P1/K10/NG/" + string(bytes.Repeat([]byte("A"), 90)) + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := Format(data, true)
		if err != nil {
			return
		}
		for _, ln := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
			if len(ln) > 69 {
				t.Fatalf("Format(wrap69=true) produced line of len %d > 69: %q", len(ln), string(ln))
			}
		}
	})
}

func FuzzValidateAWB(f *testing.F) {
	f.Add("176-12345675")
	f.Add("020 87654323")
	f.Add("17612345679")
	f.Add("bad")
	f.Fuzz(func(t *testing.T, s string) {
		awb, err := ValidateAWB(s)
		if err != nil {
			return
		}
		if len(awb.Prefix) != 3 || len(awb.Serial) != 7 || len(awb.CheckDigit) != 1 {
			t.Fatalf("unexpected AWB parts: %+v", awb)
		}
	})
}

func FuzzSplitMessages(f *testing.F) {
	f.Add([]byte(sampleValidFWB + "\n=\n" + sampleFSU + "\nNNNN\n" + sampleMVT))
	f.Add([]byte("\x02" + sampleValidFHL + "\x03\x02" + sampleFFM + "\x03"))
	f.Fuzz(func(t *testing.T, data []byte) {
		msgs := SplitMessages(data)
		for _, m := range msgs {
			if len(bytes.TrimSpace(m)) == 0 {
				t.Fatalf("SplitMessages returned empty slice element")
			}
		}
	})
}

func FuzzParseDecimalInt64(f *testing.F) {
	f.Add("1250.50", 2)
	f.Add("-0.05", 2)
	f.Add(".5", 2)
	f.Add("100.", 0)
	f.Fuzz(func(t *testing.T, s string, scale int) {
		if scale < 0 || scale > 6 {
			return
		}
		_, _ = ParseDecimalInt64(s, scale)
	})
}

func BenchmarkParseEnvelope(b *testing.B) {
	raw := []byte(sampleValidFWB)
	for b.Loop() {
		if _, err := ParseEnvelope(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	raw := []byte(sampleValidFWB)
	for b.Loop() {
		if _, err := Check(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRedact(b *testing.B) {
	raw := []byte(sampleValidFWB)
	for b.Loop() {
		if _, err := Redact(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFormat(b *testing.B) {
	raw := []byte(sampleValidFWB)
	for b.Loop() {
		if _, err := Format(raw, true); err != nil {
			b.Fatal(err)
		}
	}
}
