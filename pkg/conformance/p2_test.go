package conformance

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestCompareJSONRejectsOversizedExponentAndTrailingData(t *testing.T) {
	if err := CompareJSON([]byte(`{"n":1}`), []byte(`{"n":1e999999999}`)); err == nil {
		t.Fatal("expected oversized exponent to fail comparison")
	}
	if err := CompareJSON([]byte(`{"n":1}`), []byte(`{"n":1}{"extra":2}`)); err == nil {
		t.Fatal("expected trailing JSON data to fail comparison")
	}
	if err := CompareJSON([]byte(`{"n":320.5}`), []byte(`{"n":320.50}`)); err != nil {
		t.Fatalf("expected equal decimal numbers to pass: %v", err)
	}
}

func TestSendSMTPMailRespectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := sendSMTPMail(ctx, &SMTPConfig{Addr: "127.0.0.1:2525"}, "ops@example.com", []string{"in@example.com"}, []byte("test"))
	if err == nil {
		t.Fatal("expected canceled context to fail sendSMTPMail")
	}
}

func TestParsePositiveIntHeaderAndReadBodyLimited(t *testing.T) {
	h := http.Header{}
	h.Set("X-Zero", "0")
	h.Set("X-Neg", "-5")
	h.Set("X-Pos", "42")
	if _, ok := parsePositiveIntHeader(h, "X-Zero"); ok {
		t.Fatal("expected 0 to be rejected")
	}
	if _, ok := parsePositiveIntHeader(h, "X-Neg"); ok {
		t.Fatal("expected -5 to be rejected")
	}
	if n, ok := parsePositiveIntHeader(h, "X-Pos"); !ok || n != 42 {
		t.Fatalf("expected 42, ok=true; got %d, %v", n, ok)
	}

	oversized := bytes.NewReader([]byte(strings.Repeat("a", maxConformanceBodyBytes+1)))
	if _, err := readBodyLimited(oversized); err == nil {
		t.Fatal("expected oversized body to return error")
	}
}
