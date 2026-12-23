package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCmdAWBRejectsExtraArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cmdAWB([]string{"176-12345675", "176-12345674"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 on extra arg, got %d (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
}

func TestSniffConvertContentTypeStripsBOM(t *testing.T) {
	if got := sniffConvertContentType([]byte("\xEF\xBB\xBF<?xml version=\"1.0\"?><x/>")); got != "application/xml" {
		t.Fatalf("expected application/xml, got %q", got)
	}
	if got := sniffConvertContentType([]byte("\xEF\xBB\xBF  {\"a\":1}")); got != "application/json" {
		t.Fatalf("expected application/json, got %q", got)
	}
	if got := sniffConvertContentType([]byte("FWB/16\n176-12345675")); got != "text/plain; charset=utf-8" {
		t.Fatalf("expected text/plain, got %q", got)
	}
}

func TestCmdMCPJSONRPC2AndSpoolCompliance(t *testing.T) {
	in := strings.Join([]string{
		// Invalid id type (bool) -> -32600
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		// Invalid id type (object) -> -32600
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		// Malformed notification without id -> no reply
		`{"jsonrpc":"1.0","method":"foo"}`,
		// Request with id and notifications/ prefix -> reply with -32601 (not dropped)
		`{"jsonrpc":"2.0","id":7,"method":"notifications/custom"}`,
		// tools/call with params: null -> -32602
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":null}`,
		// cargolint_explain with 0 matches -> "[]" not "null"
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"cargolint_explain","arguments":{"code":"ZZZZNOPE"}}}`,
		// cargolint_check on multi-message Type-B spool
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"cargolint_check","arguments":{"payload":"QD FRAKLLH\n.AMSZZKL 121000\nFWB/16\n176-12345675\n\nQD AMSZZKL\n.FRAKLLH 121001\nFWB/16\n176-12345674\n"}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := cmdMCP(strings.NewReader(in), &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("cmdMCP returned %d (stderr=%s)", code, stderr.String())
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses (malformed notification omitted), got %d:\n%s", len(lines), stdout.String())
	}

	var r map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &r); err != nil {
		t.Fatal(err)
	}
	if errObj, _ := r["error"].(map[string]any); errObj["code"] != float64(-32600) {
		t.Fatalf("line 0 expected -32600, got %v", r)
	}
	if err := json.Unmarshal([]byte(lines[1]), &r); err != nil {
		t.Fatal(err)
	}
	if errObj, _ := r["error"].(map[string]any); errObj["code"] != float64(-32600) {
		t.Fatalf("line 1 expected -32600, got %v", r)
	}
	if err := json.Unmarshal([]byte(lines[2]), &r); err != nil {
		t.Fatal(err)
	}
	if r["id"] != float64(7) {
		t.Fatalf("line 2 expected id=7, got %v", r)
	}
	if errObj, _ := r["error"].(map[string]any); errObj["code"] != float64(-32601) {
		t.Fatalf("line 2 expected -32601, got %v", r)
	}
	if err := json.Unmarshal([]byte(lines[3]), &r); err != nil {
		t.Fatal(err)
	}
	if errObj, _ := r["error"].(map[string]any); errObj["code"] != float64(-32602) {
		t.Fatalf("line 3 expected -32602, got %v", r)
	}
	// Explain with 0 matches returns "[]"
	if !strings.Contains(lines[4], `"text":"[]"`) {
		t.Fatalf("line 4 expected text=[], got %s", lines[4])
	}
	// Multi-message spool check returns results array with 2 messages and ok=false
	if !strings.Contains(lines[5], `\"results\"`) || !strings.Contains(lines[5], `"isError":true`) {
		t.Fatalf("line 5 expected multi-message results with isError=true, got %s", lines[5])
	}
}
