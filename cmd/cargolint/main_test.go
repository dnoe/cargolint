package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testFWB = "FWB/16\n176-12345675DXBLHR/T10K1250.50\nSHP\n/ACME EXPORTS\n/123 MAIN ST\n/FRANKFURT/DE\nRTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00\n/NG/COTTON KNIT T-SHIRTS\n/NH/610910\nPPD/WT2501.00\nOCI/DE/SHP/T/DE1234567890\n"

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom read") }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("boom write") }

type roundTripErr struct{}

func (roundTripErr) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network unreachable")
}

func TestCLIBasicsAndUsage(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(nil, nil, &out, &errBuf, nil); code != 2 || !strings.Contains(errBuf.String(), "Usage:") {
		t.Fatalf("empty args expected exit 2 + usage, got code=%d err=%s", code, errBuf.String())
	}

	for _, arg := range []string{"-v", "--version", "version"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{arg}, nil, &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), "cargolint ") {
			t.Fatalf("%s failed: code=%d out=%s", arg, code, out.String())
		}
	}

	for _, arg := range []string{"-h", "--help", "help"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{arg}, nil, &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("%s failed: code=%d out=%s", arg, code, out.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"nope"}, nil, &out, &errBuf, nil); code != 2 || !strings.Contains(errBuf.String(), "unknown subcommand") {
		t.Fatalf("unknown subcommand expected exit 2, got code=%d err=%s", code, errBuf.String())
	}
}

func TestCLICheckAndExplainAndAWB(t *testing.T) {
	dir := t.TempDir()
	fwbPath := filepath.Join(dir, "sample.fwb")
	if err := os.WriteFile(fwbPath, []byte(testFWB), 0o600); err != nil {
		t.Fatal(err)
	}

	// check file text + stdin JSON
	var out, errBuf bytes.Buffer
	code := run([]string{"check", fwbPath}, nil, &out, &errBuf, nil)
	if code != 0 || !strings.Contains(out.String(), "PASS") || !strings.Contains(out.String(), "Emirates SkyCargo") {
		t.Fatalf("check file failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--json", "-"}, strings.NewReader(testFWB), &out, &errBuf, nil)
	if code != 0 || !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("check --json failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// check failure with both line-numbered warning and non-line error
	badFWB := "FWB/16\n176-12345679DXBLHR/T1K10\nRTD/1/P1/K10/CQ/W10/R1.00/T10.00/NG/PRECISION OPTICAL SEMICONDUCTOR LITHOGRAPHY MODULES/NH/900190\nPPD/WT10.00\nOCI/DE/SHP/T/DE1234\n"
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "-"}, strings.NewReader(badFWB), &out, &errBuf, nil)
	if code != 1 || !strings.Contains(out.String(), "FAIL") || !strings.Contains(out.String(), "ERR_AWB_CHECK_DIGIT") || !strings.Contains(out.String(), "line 3 WARN_LINE_OVER_69") {
		t.Fatalf("expected FAIL with line + non-line diagnostics, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// check empty/invalid input text + json
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"check", "-"}, strings.NewReader(""), &out, &errBuf, nil); code != 1 {
		t.Fatalf("expected exit 1 on empty check text, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"check", "--json", "-"}, strings.NewReader(""), &out, &errBuf, nil); code != 1 || !strings.Contains(out.String(), `"ok":false`) {
		t.Fatalf("expected exit 1 + json error, got code=%d out=%s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"check", filepath.Join(dir, "missing.fwb")}, nil, &out, &errBuf, nil); code != 2 {
		t.Fatalf("expected exit 2 on missing file, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"check", "--bad-flag"}, nil, &out, &errBuf, nil); code != 2 {
		t.Fatalf("expected exit 2 on bad check flag, got %d", code)
	}

	// explain: text hit, --json hit, unknown code text + json, missing args, bad flag
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"explain", "FDCA"}, nil, &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), "Found Cargo") {
		t.Fatalf("explain failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"explain", "--json", "FDCA"}, nil, &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), `"FDCA"`) {
		t.Fatalf("explain --json failed code=%d out=%s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"explain", "--json", "NOPE99"}, nil, &out, &errBuf, nil); code != 1 {
		t.Fatalf("explain --json miss expected exit 1, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"explain", "NOPE99"}, nil, &out, &errBuf, nil); code != 1 {
		t.Fatalf("explain miss expected exit 1, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"explain"}, nil, &out, &errBuf, nil); code != 2 {
		t.Fatalf("explain missing arg expected exit 2, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"explain", "--bad-flag"}, nil, &out, &errBuf, nil); code != 2 {
		t.Fatalf("explain bad flag expected exit 2, got %d", code)
	}

	// awb: 7-digit serial text & --json, valid/unknown/invalid 11-digit text & --json, errors
	for _, tc := range []struct {
		args []string
		want int
		sub  string
	}{
		{[]string{"awb", "1234567"}, 0, "check_digit=5"},
		{[]string{"awb", "--json", "1234567"}, 0, `"check_digit":"5"`},
		{[]string{"awb", "123456a"}, 2, ""},
		{[]string{"awb", "176-12345675"}, 0, "Emirates"},
		{[]string{"awb", "998-12345675"}, 0, "airline=Unknown"},
		{[]string{"awb", "--json", "176-12345675"}, 0, `"valid":true`},
		{[]string{"awb", "176-12345679"}, 1, "expected_check=5"},
		{[]string{"awb", "--json", "176-12345679"}, 1, `"valid":false`},
		{[]string{"awb", "bad"}, 2, ""},
		{[]string{"awb"}, 2, ""},
		{[]string{"awb", "--bad-flag"}, 2, ""},
	} {
		out.Reset()
		errBuf.Reset()
		got := run(tc.args, nil, &out, &errBuf, nil)
		if got != tc.want {
			t.Fatalf("awb %v got exit %d want %d (out=%s err=%s)", tc.args, got, tc.want, out.String(), errBuf.String())
		}
		if tc.sub != "" && !strings.Contains(out.String(), tc.sub) {
			t.Fatalf("awb %v output missing %q: %s", tc.args, tc.sub, out.String())
		}
	}
}

func TestCLIFmtAndRedactPipeCheck(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "long.fwb")
	longFWB := "FWB/16\r\n176-12345675DXBLHR/T1K10\r\nRTD/1/P1/K10/CQ/W10/R1.00/T10.00/NG/PRECISION OPTICAL SEMICONDUCTOR LITHOGRAPHY MODULES/NH/900190\r\n"
	if err := os.WriteFile(inPath, []byte(longFWB), 0o600); err != nil {
		t.Fatal(err)
	}

	fmtOutPath := filepath.Join(dir, "wrapped.fwb")
	var out, errBuf bytes.Buffer
	code := run([]string{"fmt", "--wrap69", "-o", fmtOutPath, inPath}, nil, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("fmt --wrap69 failed: code=%d err=%s", code, errBuf.String())
	}
	wrapped, err := os.ReadFile(fmtOutPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range bytes.Split(bytes.TrimSpace(wrapped), []byte("\n")) {
		if len(ln) > 69 {
			t.Fatalf("wrapped line >69 chars: %d %q", len(ln), string(ln))
		}
	}

	// fmt error paths
	if c := run([]string{"fmt", "--bad-flag"}, nil, &out, &errBuf, nil); c != 2 {
		t.Fatalf("fmt bad flag expected 2, got %d", c)
	}
	if c := run([]string{"fmt", "-"}, errReader{}, &out, &errBuf, nil); c != 2 {
		t.Fatalf("fmt read err expected 2, got %d", c)
	}
	if c := run([]string{"fmt", "-"}, strings.NewReader("BAD"), &out, &errBuf, nil); c != 1 {
		t.Fatalf("fmt invalid input expected 1, got %d", c)
	}
	if c := run([]string{"fmt", "-o", filepath.Join(dir, "missing", "out.fwb"), "-"}, strings.NewReader(testFWB), &out, &errBuf, nil); c != 2 {
		t.Fatalf("fmt write err expected 2, got %d", c)
	}

	// redact -> stdout & check pipe + write to file + error paths
	var redOut bytes.Buffer
	errBuf.Reset()
	if code = run([]string{"redact", "-"}, strings.NewReader(testFWB), &redOut, &errBuf, nil); code != 0 {
		t.Fatalf("redact failed: %s", errBuf.String())
	}
	var chkOut bytes.Buffer
	if code = run([]string{"check", "-"}, bytes.NewReader(redOut.Bytes()), &chkOut, &errBuf, nil); code != 0 {
		t.Fatalf("check after redact failed: %s %s", chkOut.String(), errBuf.String())
	}
	redFile := filepath.Join(dir, "redacted.fwb")
	if code = run([]string{"redact", "-o", redFile, inPath}, nil, &out, &errBuf, nil); code != 0 {
		t.Fatalf("redact -o failed: %s", errBuf.String())
	}
	if c := run([]string{"redact", "--bad-flag"}, nil, &out, &errBuf, nil); c != 2 {
		t.Fatalf("redact bad flag expected 2, got %d", c)
	}
	if c := run([]string{"redact", "-"}, errReader{}, &out, &errBuf, nil); c != 2 {
		t.Fatalf("redact read err expected 2, got %d", c)
	}
	if c := run([]string{"redact", "-"}, strings.NewReader("BAD"), &out, &errBuf, nil); c != 1 {
		t.Fatalf("redact invalid input expected 1, got %d", c)
	}
	if c := run([]string{"redact", "-"}, strings.NewReader(testFWB), errWriter{}, &errBuf, nil); c != 2 {
		t.Fatalf("redact stdout write err expected 2, got %d", c)
	}
}

func TestCLIAPICallsAllCommandsAndStatuses(t *testing.T) {
	var lastCT, lastSpendCap, lastPath, lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastCT = r.Header.Get("Content-Type")
		lastSpendCap = r.Header.Get("X-Spend-Cap-USD")
		lastPath = r.URL.Path
		lastQuery = r.URL.RawQuery

		auth := r.Header.Get("Authorization")
		switch auth {
		case "Bearer ch_401":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		case "Bearer ch_429":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"cap"}`))
			return
		case "Bearer ch_500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		case "Bearer ch_test_123":
		default:
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Intentionally omit trailing newline to exercise newline insertion in callCargoHookAPI.
		_, _ = w.Write([]byte(`{"ok":true,"path":"` + r.URL.Path + `"}`))
	}))
	defer srv.Close()

	// Missing --api / missing key / bad flag checks
	var out, errBuf bytes.Buffer
	for _, args := range [][]string{
		{"parse", "-"},
		{"convert", "-"},
		{"generate", "-"},
		{"parse", "--bad-flag"},
		{"convert", "--bad-flag"},
		{"generate", "--bad-flag"},
	} {
		if c := run(args, nil, &out, &errBuf, srv.Client()); c != 2 {
			t.Fatalf("%v expected exit 2, got %d", args, c)
		}
	}

	t.Setenv("CARGOHOOK_API_KEY", "")
	for _, args := range [][]string{
		{"parse", "--api", "-"},
		{"convert", "--api", "-"},
		{"generate", "--api", "-"},
	} {
		if c := run(args, nil, &out, &errBuf, srv.Client()); c != 3 {
			t.Fatalf("%v without key expected exit 3, got %d", args, c)
		}
	}

	// Success paths with CARGOHOOK_ENDPOINT env fallback & explicit --endpoint
	t.Setenv("CARGOHOOK_API_KEY", "ch_test_123")
	t.Setenv("CARGOHOOK_ENDPOINT", srv.URL+"/")

	out.Reset()
	errBuf.Reset()
	if c := run([]string{"parse", "--api", "--batch", "--spend-cap", "25", "-"}, strings.NewReader(testFWB), &out, &errBuf, srv.Client()); c != 0 || lastPath != "/v1/parse" || lastQuery != "batch=true" || lastSpendCap != "25" || !strings.HasSuffix(out.String(), "\n") {
		t.Fatalf("parse --api --batch failed: c=%d path=%s q=%s cap=%s out=%q err=%s", c, lastPath, lastQuery, lastSpendCap, out.String(), errBuf.String())
	}

	// convert XML/JSON/IMP Content-Type auto-detection
	for _, tc := range []struct {
		body   string
		to     string
		wantCT string
	}{
		{testFWB, "xml", "text/plain; charset=utf-8"},
		{"<Waybill/>", "imp", "application/xml"},
		{`{"message_type":"FWB"}`, "onerecord", "application/json"},
	} {
		out.Reset()
		errBuf.Reset()
		if c := run([]string{"convert", "--api", "--to", tc.to, "--endpoint", srv.URL, "-"}, strings.NewReader(tc.body), &out, &errBuf, srv.Client()); c != 0 || lastPath != "/v1/convert" || lastCT != tc.wantCT {
			t.Fatalf("convert(%s) failed: c=%d ct=%q want %q", tc.to, c, lastCT, tc.wantCT)
		}
	}

	// generate --api
	out.Reset()
	errBuf.Reset()
	if c := run([]string{"generate", "--api", "--spend-cap", "10", "-"}, strings.NewReader(`{"message_type":"FWB"}`), &out, &errBuf, srv.Client()); c != 0 || lastPath != "/v1/generate" || lastCT != "application/json" || lastSpendCap != "10" {
		t.Fatalf("generate --api failed: c=%d path=%s ct=%s err=%s", c, lastPath, lastCT, errBuf.String())
	}

	// Read error branches
	for _, cmd := range []string{"parse", "convert", "generate"} {
		if c := run([]string{cmd, "--api", "-"}, errReader{}, &out, &errBuf, srv.Client()); c != 2 {
			t.Fatalf("%s read error expected 2, got %d", cmd, c)
		}
	}

	// HTTP 401 -> exit 3, 429 -> exit 3, 500 -> exit 1, transport err -> exit 2
	for _, tc := range []struct {
		key  string
		want int
	}{
		{"ch_401", 3},
		{"ch_429", 3},
		{"ch_500", 1},
	} {
		t.Setenv("CARGOHOOK_API_KEY", tc.key)
		if c := run([]string{"parse", "--api", "--endpoint", srv.URL, "-"}, strings.NewReader(testFWB), &out, &errBuf, srv.Client()); c != tc.want {
			t.Fatalf("key %s expected exit %d, got %d", tc.key, tc.want, c)
		}
	}

	errCli := &http.Client{Transport: roundTripErr{}}
	t.Setenv("CARGOHOOK_API_KEY", "ch_test_123")
	if c := run([]string{"parse", "--api", "--endpoint", srv.URL, "-"}, strings.NewReader(testFWB), &out, &errBuf, errCli); c != 2 {
		t.Fatalf("transport error expected exit 2, got %d", c)
	}
	if code := callCargoHookAPI(nil, "://bad-url", "k", "text/plain", "", nil, io.Discard, &errBuf); code != 2 {
		t.Fatalf("invalid URL expected exit 2, got %d", code)
	}
}

func TestCLIMCPAllToolsAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/parse" && r.URL.RawQuery == "batch=true" && r.Header.Get("Authorization") == "Bearer ch_fail" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad batch"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"endpoint":"` + r.URL.Path + `","query":"` + r.URL.RawQuery + `","ct":"` + r.Header.Get("Content-Type") + `"}`))
	}))
	defer srv.Close()

	t.Setenv("CARGOHOOK_ENDPOINT", srv.URL)
	t.Setenv("CARGOHOOK_API_KEY", "ch_test_mcp")

	reqs := []string{
		``,
		`{bad json`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":"not-an-object"}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"cargolint_check","arguments":{"payload":` + mustJSON(t, testFWB) + `}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"cargolint_check","arguments":{"payload":"BAD"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"cargolint_explain","arguments":{"code":"176"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"cargolint_validate_awb","arguments":{"awb":"176-12345675"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"cargolint_validate_awb","arguments":{"awb":"bad"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"cargolint_redact","arguments":{"payload":` + mustJSON(t, testFWB) + `}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"cargolint_redact","arguments":{"payload":""}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"cargohook_parse","arguments":{"payload":` + mustJSON(t, testFWB) + `,"batch":true}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"cargohook_convert","arguments":{"payload":"<Waybill/>","to":"imp"}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"cargohook_convert","arguments":{"payload":"{}"}}}`,
		`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"cargohook_generate","arguments":{"json_payload":"{\"message_type\":\"FWB\"}"}}}`,
		`{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}`,
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"mcp"}, strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out, &errBuf, srv.Client())
	if code != 0 {
		t.Fatalf("mcp exited %d: %s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 18 {
		t.Fatalf("expected 18 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	if !strings.Contains(lines[0], `-32700`) || !strings.Contains(lines[0], `"id":null`) || !strings.Contains(lines[4], `-32601`) || !strings.Contains(lines[5], `-32602`) {
		t.Fatalf("expected JSON-RPC error codes -32700 (with id:null), -32601, -32602 in:\n%s\n%s\n%s", lines[0], lines[4], lines[5])
	}
	if !strings.Contains(lines[3], `"cargohook_generate"`) || !strings.Contains(lines[8], "Emirates SkyCargo") || !strings.Contains(lines[14], `/v1/convert`) || !strings.Contains(lines[16], `/v1/generate`) {
		t.Fatalf("unexpected MCP tool outputs:\n%s\n%s\n%s\n%s", lines[3], lines[8], lines[14], lines[16])
	}

	// JSON-RPC 2.0 invalid requests (-32600), null id, notifications/*, and batch arrays
	edgeReqs := []string{
		`{}`,
		`{"jsonrpc":"1.0","id":99,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		`[]`,
		`[bad`,
		`[123, {"jsonrpc":"2.0","method":"notifications/initialized"}, {"jsonrpc":"2.0","id":"b1","method":"ping"}]`,
		`[{"jsonrpc":"2.0","method":"notifications/initialized"}]`,
		`"primitive"`,
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mcp"}, strings.NewReader(strings.Join(edgeReqs, "\n")+"\n"), &out, &errBuf, srv.Client()); code != 0 {
		t.Fatalf("mcp edge cases exited %d: %s", code, errBuf.String())
	}
	edgeLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(edgeLines) != 7 {
		t.Fatalf("expected 7 edge JSON-RPC responses (notifications suppressed), got %d:\n%s", len(edgeLines), out.String())
	}
	for i, want := range []string{`-32600`, `"id":99`, `"id":null`, `-32600`, `-32700`, `"id":"b1"`, `-32600`} {
		if !strings.Contains(edgeLines[i], want) {
			t.Fatalf("edge response %d missing %q: %s", i, want, edgeLines[i])
		}
	}

	// Missing CARGOHOOK_API_KEY and API failure inside executeMCPTool
	t.Setenv("CARGOHOOK_API_KEY", "")
	resNoKey := executeMCPTool("cargohook_parse", map[string]any{"payload": testFWB}, srv.Client())
	if isErr, _ := resNoKey["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true when API key unset, got %+v", resNoKey)
	}
	t.Setenv("CARGOHOOK_API_KEY", "ch_fail")
	resFail := executeMCPTool("cargohook_parse", map[string]any{"payload": testFWB, "batch": true}, srv.Client())
	if isErr, _ := resFail["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true on HTTP 400, got %+v", resFail)
	}

	// Scanner read error in cmdMCP
	out.Reset()
	errBuf.Reset()
	if c := cmdMCP(errReader{}, &out, &errBuf, srv.Client()); c != 2 {
		t.Fatalf("mcp stdin read error expected 2, got %d", c)
	}
}

func TestCLIHardeningSizeAndQueryEscape(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	t.Setenv("CARGOHOOK_API_KEY", "ch_test_123")
	var out, errBuf bytes.Buffer
	if c := run([]string{"convert", "--api", "--to", "xml&extra=1", "--endpoint", srv.URL, "-"}, strings.NewReader(testFWB), &out, &errBuf, srv.Client()); c != 0 {
		t.Fatalf("convert failed: %d %s", c, errBuf.String())
	}
	if gotQuery != "to=xml%26extra%3D1" {
		t.Fatalf("expected escaped query, got %q", gotQuery)
	}

	if _, err := readLimited(bytes.NewReader(make([]byte, 1024)), 512); err == nil {
		t.Fatalf("expected size limit error")
	}
}

func TestMCPConvertJSONAndGenerateObjectPayload(t *testing.T) {
	var seen []struct {
		query string
		ct    string
		body  string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = append(seen, struct {
			query string
			ct    string
			body  string
		}{query: r.URL.RawQuery, ct: r.Header.Get("Content-Type"), body: string(b)})
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	t.Setenv("CARGOHOOK_ENDPOINT", srv.URL)
	t.Setenv("CARGOHOOK_API_KEY", "ch_test_mcp2")

	// Schema exposes to="json" and object payloads for cargohook_convert / cargohook_generate
	listResp := handleMCPRequest(rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"}, srv.Client())
	listBytes, _ := json.Marshal(listResp)
	if !strings.Contains(string(listBytes), `"json"`) {
		t.Fatalf("expected tools/list cargohook_convert enum to include json: %s", string(listBytes))
	}

	resConv := executeMCPTool("cargohook_convert", map[string]any{
		"payload": testFWB,
		"to":      "json",
	}, srv.Client())
	if isErr, _ := resConv["isError"].(bool); isErr {
		t.Fatalf("cargohook_convert to=json failed: %+v", resConv)
	}

	resGen := executeMCPTool("cargohook_generate", map[string]any{
		"json_payload": map[string]any{"message_type": "FWB", "version": "16"},
	}, srv.Client())
	if isErr, _ := resGen["isError"].(bool); isErr {
		t.Fatalf("cargohook_generate object json_payload failed: %+v", resGen)
	}

	if len(seen) != 2 || seen[0].query != "to=json" || !strings.Contains(seen[1].body, `"message_type":"FWB"`) {
		t.Fatalf("unexpected backend requests from MCP tools: %+v", seen)
	}
}

func mustJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
