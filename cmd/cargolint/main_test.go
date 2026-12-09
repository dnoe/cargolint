package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testFWB = "FWB/16\n176-12345675DXBLHR/T10K1250.50\nSHP\n/ACME EXPORTS\n/123 MAIN ST\n/FRANKFURT/DE\nRTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00\n/NG/COTTON KNIT T-SHIRTS\n/NH/610910\nPPD/WT2501.00\nOCI/DE/SHP/T/DE1234567890\n"

func TestCLICheckAndExplainAndAWB(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--json", "-"}, strings.NewReader(testFWB), &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("check failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("unexpected check output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"explain", "FDCA"}, nil, &out, &errBuf, nil)
	if code != 0 || !strings.Contains(out.String(), "Found Cargo") {
		t.Fatalf("explain failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"awb", "176-12345675"}, nil, &out, &errBuf, nil)
	if code != 0 || !strings.Contains(out.String(), "Emirates") {
		t.Fatalf("awb failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"awb", "176-12345679"}, nil, &out, &errBuf, nil)
	if code != 1 {
		t.Fatalf("expected invalid AWB exit code 1, got %d", code)
	}
}

func TestCLIRedactPipeCheck(t *testing.T) {
	var redOut, errBuf bytes.Buffer
	code := run([]string{"redact", "-"}, strings.NewReader(testFWB), &redOut, &errBuf, nil)
	if code != 0 {
		t.Fatalf("redact failed: %s", errBuf.String())
	}
	var chkOut bytes.Buffer
	code = run([]string{"check", "-"}, bytes.NewReader(redOut.Bytes()), &chkOut, &errBuf, nil)
	if code != 0 {
		t.Fatalf("check after redact failed: %s %s", chkOut.String(), errBuf.String())
	}
}

func TestCLIAPICallsAndMCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ch_test_123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"path":"` + r.URL.Path + `"}`))
	}))
	defer srv.Close()

	t.Setenv("CARGOHOOK_API_KEY", "ch_test_123")
	var out, errBuf bytes.Buffer
	code := run([]string{"parse", "--api", "--endpoint", srv.URL, "-"}, strings.NewReader(testFWB), &out, &errBuf, srv.Client())
	if code != 0 || !strings.Contains(out.String(), `/v1/parse`) {
		t.Fatalf("parse --api failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"convert", "--api", "--to", "xml", "--endpoint", srv.URL, "-"}, strings.NewReader(testFWB), &out, &errBuf, srv.Client())
	if code != 0 || !strings.Contains(out.String(), `/v1/convert`) {
		t.Fatalf("convert --api failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// MCP server round-trip
	mcpIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cargolint_explain","arguments":{"code":"176"}}}`,
	}, "\n") + "\n"
	out.Reset()
	errBuf.Reset()
	code = run([]string{"mcp"}, strings.NewReader(mcpIn), &out, &errBuf, srv.Client())
	if code != 0 {
		t.Fatalf("mcp failed code=%d err=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses, got %d: %s", len(lines), out.String())
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &resp); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	if !strings.Contains(lines[2], "Emirates SkyCargo") {
		t.Fatalf("expected Emirates SkyCargo in MCP explain response: %s", lines[2])
	}
}
