package lexer_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/lexer"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("boom read error")
}

func TestTokenizeBAI2(t *testing.T) {
	if _, err := lexer.TokenizeBAI2(errReader{}); err == nil {
		t.Fatalf("expected error from failing reader")
	}

	// Empty input -> BAI2_EMPTY_INPUT error.
	emptyStream, err := lexer.TokenizeBAI2(strings.NewReader("   \n\r\n"))
	if err != nil {
		t.Fatalf("TokenizeBAI2 empty: %v", err)
	}
	if len(emptyStream.Errors) == 0 || emptyStream.Errors[0].Code != "BAI2_EMPTY_INPUT" {
		t.Fatalf("expected BAI2_EMPTY_INPUT error, got %+v", emptyStream.Errors)
	}

	// UTF-8 BOM, CRLF, missing '/', unknown code, orphan 88.
	input := "\xEF\xBB\xBF" +
		"88,ORPHAN/\r\n" +
		"01,SND,RCV,261208,0800,1,,,2/\r\n" +
		"\r\n" +
		"99,0,0,2\r\n" +
		"77,UNKNOWN/\r\n" +
		"16,165,100,Z,B1,C1,TXT/\r\n" +
		"88,CONT1/\r\n"

	st, err := lexer.TokenizeBAI2(strings.NewReader(input))
	if err != nil {
		t.Fatalf("TokenizeBAI2: %v", err)
	}
	if st.LineEnd != "\r\n" {
		t.Fatalf("expected CRLF, got %q", st.LineEnd)
	}
	if len(st.Warnings) != 1 || st.Warnings[0].Code != "BAI2_MISSING_TERMINATOR" {
		t.Fatalf("expected missing terminator warning, got %+v", st.Warnings)
	}
	if len(st.Errors) != 2 {
		t.Fatalf("expected orphan 88 + unknown code errors, got %+v", st.Errors)
	}
	// Last record (16) should have 1 continuation.
	last := st.Records[len(st.Records)-1]
	if last.Code != "16" || len(last.Continuations) != 1 {
		t.Fatalf("unexpected last record: %+v", last)
	}
}

func TestBAI2HelpersAndConsumeFundsFields(t *testing.T) {
	if got := lexer.SplitRecordFields(""); got != nil {
		t.Fatalf("expected nil for empty body, got %v", got)
	}
	if got := lexer.ContinuationPayload("88,abc,def"); got != "abc,def" {
		t.Fatalf("ContinuationPayload 88,: %q", got)
	}
	if got := lexer.ContinuationPayload("88"); got != "" {
		t.Fatalf("ContinuationPayload 88: %q", got)
	}
	if got := lexer.ContinuationPayload("16,foo"); got != "16,foo" {
		t.Fatalf("ContinuationPayload non-88: %q", got)
	}

	cases := []struct {
		name     string
		fields   []string
		idx      int
		wantFT   string
		wantNext int
		wantWarn bool
	}{
		{"oob", []string{"16"}, 1, "", 1, false},
		{"Z", []string{"16", "165", "100", "Z", "BR"}, 3, "Z", 4, false},
		{"empty", []string{"16", "165", "100", "", "BR"}, 3, "", 4, false},
		{"V_ok", []string{"V", "261208", "0900", "BR"}, 0, "V", 3, false},
		{"V_trunc", []string{"V", "261208"}, 0, "V", 2, true},
		{"S_ok", []string{"S", "10", "20", "30", "BR"}, 0, "S", 4, false},
		{"S_trunc", []string{"S", "10"}, 0, "S", 2, true},
		{"D_ok", []string{"D", "2", "10", "1", "20", "2", "BR"}, 0, "D", 6, false},
		{"D_missing_cnt", []string{"D"}, 0, "D", 1, true},
		{"D_bad_cnt", []string{"D", "abc", "10"}, 0, "D", 2, true},
		{"D_trunc", []string{"D", "2", "10", "1"}, 0, "D", 4, true},
		{"unknown", []string{"X", "BR"}, 0, "X", 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ft, next, warn := lexer.ConsumeFundsFields(tc.fields, tc.idx)
			if ft != tc.wantFT || next != tc.wantNext || (warn != "") != tc.wantWarn {
				t.Fatalf("got (%q,%d,%q), want (%q,%d,warn=%t)", ft, next, warn, tc.wantFT, tc.wantNext, tc.wantWarn)
			}
		})
	}
}

func TestTokenizeMT940(t *testing.T) {
	if _, err := lexer.TokenizeMT940(errReader{}); err == nil {
		t.Fatalf("expected error from failing reader")
	}

	emptySt, err := lexer.TokenizeMT940(strings.NewReader("\n   \n"))
	if err != nil {
		t.Fatalf("TokenizeMT940 empty: %v", err)
	}
	if len(emptySt.Errors) == 0 || emptySt.Errors[0].Code != "MT940_NO_STATEMENTS" {
		t.Fatalf("expected MT940_NO_STATEMENTS, got %+v", emptySt.Errors)
	}

	// Single-line {4::20:... header, orphan line, multi-line :61: and :86:, and second bare statement.
	raw := "\xEF\xBB\xBF" +
		"PREAMBLE ORPHAN LINE\r\n" +
		"{1:F01TEST}{2:O940TEST}{3:{108:1}}{4::20:STMT1\r\n" +
		":25:ACCT1\r\n" +
		":28C:1/1\r\n" +
		":60F:C261208EUR100,00\r\n" +
		":61:2612081208C50,00NTRFNONREF\r\n" +
		"//EXTRA61\r\n" +
		":86:LINE1\r\n" +
		"LINE2\r\n" +
		":62F:C261208EUR150,00\r\n" +
		"-}\r\n" +
		":20:STMT2\r\n" +
		":25:ACCT2\r\n" +
		":60M:C261208USD10,00\r\n" +
		":62M:C261208USD10,00\r\n" +
		"-}{5:{CHK:123}}\r\n"

	st, err := lexer.TokenizeMT940(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("TokenizeMT940: %v", err)
	}
	if st.LineEnd != "\r\n" {
		t.Fatalf("expected CRLF, got %q", st.LineEnd)
	}
	if len(st.Warnings) != 1 || st.Warnings[0].Code != "MT940_ORPHAN_LINE" {
		t.Fatalf("expected MT940_ORPHAN_LINE warning, got %+v", st.Warnings)
	}
	if len(st.Statements) != 2 {
		t.Fatalf("expected 2 statements, got %d", len(st.Statements))
	}
	if !strings.Contains(st.Statements[0].Tags[4].Value, "//EXTRA61") {
		t.Fatalf("expected multi-line :61: joined, got %q", st.Statements[0].Tags[4].Value)
	}
	if !strings.Contains(st.Statements[0].Tags[5].Value, "LINE2") {
		t.Fatalf("expected multi-line :86: joined, got %q", st.Statements[0].Tags[5].Value)
	}
}
