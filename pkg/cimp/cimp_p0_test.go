package cimp

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSplitMessagesFFMLIROffloadAndFNAEcho(t *testing.T) {
	ffmWithLIR := strings.Join([]string{
		"FFM/8",
		"1/EK201/09DEC/DXB/A6EGA",
		"LIR",
		"176-12345675LIRDXB/T10K100.00/OPTICAL EQUIPMENT",
		"LHR",
		"176-12345675LHRDXB/T5K50.00/SPARE PARTS",
	}, "\n")

	msgs := SplitMessages([]byte(ffmWithLIR))
	if len(msgs) != 1 {
		t.Fatalf("expected FFM/8 with LIR offload airport to stay 1 message, got %d: %q", len(msgs), msgs)
	}

	fnaEcho := strings.Join([]string{
		"FNA/1",
		"ACK/MISSING RTD",
		"QK FRAFXLH",
		".DXBFZEK 091200",
		"FWB/16",
		"176-12345675DXBLHR/T10K1250.50",
		"NNNN",
		"QK DXBFZEK",
		".FRAFXLH 091205",
		"FWB/16",
		"176-12345675FRADXB/T1K10.00",
	}, "\n")

	msgs = SplitMessages([]byte(fnaEcho))
	if len(msgs) != 2 {
		t.Fatalf("expected FNA/1 echo + NNNN-framed FWB/16 to split into 2 messages, got %d: %q", len(msgs), msgs)
	}
	if !strings.HasPrefix(string(msgs[0]), "FNA/1") {
		t.Fatalf("expected first message to be FNA/1, got %q", msgs[0])
	}
	if !strings.Contains(string(msgs[0]), "FWB/16") {
		t.Fatalf("expected echoed FWB/16 to stay inside FNA/1, got %q", msgs[0])
	}
	if !strings.Contains(string(msgs[1]), "176-12345675FRADXB") {
		t.Fatalf("expected second message to be standalone FWB/16, got %q", msgs[1])
	}
}

func TestFormatWrap69InvariantsAndUTF8(t *testing.T) {
	// 1. Unknown versioned message header (FBL/4) ends Type B header address mode.
	fbl := "QK DXBFZEK\nFBL/4\n" + strings.Repeat("A", 70) + "\n"
	got, err := Format([]byte(fbl), true)
	if err != nil {
		t.Fatalf("Format FBL/4 failed: %v", err)
	}
	for i, ln := range strings.Split(strings.TrimSuffix(string(got), "\n"), "\n") {
		if len(ln) > 69 {
			t.Fatalf("line %d exceeds 69 bytes (%d): %q", i+1, len(ln), ln)
		}
	}

	// 2. Multi-byte UTF-8 runes crossing column 69 remain valid UTF-8 and idempotent.
	utf8Msg := "FWB/16\n176-12345675DXBLHR/T10K100\nOSI/" + strings.Repeat("é", 60) + "\n"
	pass1, err := Format([]byte(utf8Msg), true)
	if err != nil {
		t.Fatalf("Format UTF-8 pass 1 failed: %v", err)
	}
	if !utf8.Valid(pass1) {
		t.Fatalf("Format UTF-8 produced invalid UTF-8: %q", pass1)
	}
	pass2, err := Format(pass1, true)
	if err != nil {
		t.Fatalf("Format UTF-8 pass 2 failed: %v", err)
	}
	if !bytes.Equal(pass1, pass2) {
		t.Fatalf("Format UTF-8 is not idempotent:\npass1=%q\npass2=%q", pass1, pass2)
	}

	// 3. /NG/ subfield with internal '/' preserves /NG/ across wraps and stops at /NH/.
	rtdLine := "1/P10/K1250.5/CQ/W1250.5/R2.45/T3063.73/NG/INDUSTRIAL MODEL/T500/SERIES VALVES FOR HIGH PRESSURE HYDRAULIC SYSTEMS/NH/848180"
	wrapped := wrapLine69(rtdLine)
	for i, ln := range wrapped {
		if len(ln) > 69 {
			t.Fatalf("RTD wrapped line %d exceeds 69 bytes (%d): %q", i+1, len(ln), ln)
		}
	}
	joined := strings.Join(wrapped, "\n")
	if strings.Count(joined, "/NG/") < 2 {
		t.Fatalf("expected /NG/ prefix to be preserved across wraps, got:\n%s", joined)
	}
	if !strings.Contains(joined, "/NH/848180") {
		t.Fatalf("expected /NH/848180 to stay intact, got:\n%s", joined)
	}

	// 4. Multi-message spool resets seenBody at NNNN so Message 2 QK header wraps with spaces.
	spool := strings.Join([]string{
		"QK DXBFZEK",
		".FRAFXLH 091200",
		"FWB/16",
		"176-12345675DXBLHR/T10K100",
		"NNNN",
		"QK " + strings.Repeat("FRAFXLH ", 10) + "LHRFXLH",
		".DXBFZEK 091205",
		"FWB/16",
		"176-12345675DXBLHR/T10K100",
	}, "\n")
	gotSpool, err := Format([]byte(spool), true)
	if err != nil {
		t.Fatalf("Format spool failed: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(gotSpool), "\n"), "\n")
	for i, ln := range lines {
		if len(ln) > 69 {
			t.Fatalf("spool line %d exceeds 69 bytes (%d): %q", i+1, len(ln), ln)
		}
		if strings.HasPrefix(ln, "/FRAFXLH") {
			t.Fatalf("Message 2 Type B address line wrapped with '/': %q", ln)
		}
	}
}

func TestFormat20MiBLineIsLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 20 MiB Format performance test in -short mode")
	}
	huge := "FWB/16\n176-12345675DXBLHR/T10K100\nOSI/" + strings.Repeat("X", 20<<20) + "\n"
	start := time.Now()
	out, err := Format([]byte(huge), true)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Format 20 MiB failed: %v", err)
	}
	if len(out) < (20 << 20) {
		t.Fatalf("unexpectedly short output: %d bytes", len(out))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Format 20 MiB took too long: %s", elapsed)
	}
}
