package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dnoe/cargolint/pkg/cimp"
)

var (
	version = "dev"
	commit  = "dev"
)

func resolvedVersion() string {
	v := strings.TrimSpace(version)
	if v != "" && v != "dev" {
		return strings.TrimPrefix(v, "v")
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	if v != "" {
		return v
	}
	return "dev"
}

const (
	defaultAPIBase    = "https://api.cargohook.dev"
	maxCLIInputBytes  = 20 << 20
	defaultHTTPClient = 30 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, &http.Client{Timeout: defaultHTTPClient}))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "cargolint %s (%s)\n", resolvedVersion(), commit)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "check":
		return cmdCheck(rest, stdin, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "awb":
		return cmdAWB(rest, stdout, stderr)
	case "fmt":
		return cmdFmt(rest, stdin, stdout, stderr)
	case "redact":
		return cmdRedact(rest, stdin, stdout, stderr)
	case "parse":
		return cmdParseAPI(rest, stdin, stdout, stderr, client)
	case "convert":
		return cmdConvertAPI(rest, stdin, stdout, stderr, client)
	case "generate":
		return cmdGenerateAPI(rest, stdin, stdout, stderr, client)
	case "mcp":
		return cmdMCP(stdin, stdout, stderr, client)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `cargolint — Offline IATA Cargo-IMP / Type B linter, AWB & ICS2 checker, redactor & MCP server

Usage:
  cargolint check [--json] [file]               Verify Cargo-IMP/Type B or Cargo-XML (XFWB/XFHL/XFZB/XFSU), AWB Mod-7 & EU ICS2
  cargolint explain [--json] <code>             Explain airline prefix, FSU status/discrepancy, SHC, ULD, OCI or MVT delay code
  cargolint awb [--json] <awb>                  Validate 11-digit AWB Modulo-7 check digit or compute digit for 7-digit serial
  cargolint fmt [--wrap69] [-o out] [file]      Normalize CRLF/ETX and optionally wrap at 69 Type B chars
  cargolint redact [-o out] [file]              Scrub SHP/CNE/AGT PII, OCI IDs and rates (preserves Mod-7 AWB validity)
  cargolint parse --api [--batch] [file]        Parse to Domain JSON via api.cargohook.dev ($CARGOHOOK_API_KEY)
  cargolint convert --api --to xml|imp|onerecord [file]  Convert via api.cargohook.dev ($CARGOHOOK_API_KEY)
  cargolint generate --api [file.json]          Generate Cargo-IMP from Domain JSON via api.cargohook.dev
  cargolint mcp                                 Run JSON-RPC 2.0 Model Context Protocol stdio server
  cargolint --version                           Print version`)
}

func readLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("input exceeds maximum size of %d bytes", maxBytes)
	}
	return data, nil
}

func readInput(args []string, stdin io.Reader) ([]byte, error) {
	if len(args) == 0 || args[0] == "-" {
		return readLimited(stdin, maxCLIInputBytes)
	}
	f, err := os.Open(args[0])
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, maxCLIInputBytes)
}

func writeOutput(outPath string, data []byte, stdout io.Writer) error {
	if outPath == "" || outPath == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(outPath, data, 0o644)
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON report")
	batch := fs.Bool("batch", false, "split multi-message Type B spools into individual reports")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}

	type checkItem struct {
		File   string            `json:"file,omitempty"`
		Index  int               `json:"index,omitempty"`
		Report *cimp.CheckReport `json:"report,omitempty"`
		Error  string            `json:"error,omitempty"`
	}
	var items []checkItem
	anyFail := false

	for _, path := range files {
		raw, err := readInput([]string{path}, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "read error (%s): %v\n", path, err)
			return 2
		}
		if cimp.IsCargoXML(raw) {
			docs, err := cimp.SplitCargoXMLBounded(raw, cimp.MaxBatchMessages)
			if err != nil {
				anyFail = true
				items = append(items, checkItem{File: path, Error: err.Error()})
				continue
			}
			if len(docs) <= 1 && !*batch {
				target := raw
				if len(docs) == 1 {
					target = docs[0]
				}
				rep, err := cimp.CheckCargoXML(target)
				if err != nil {
					anyFail = true
					items = append(items, checkItem{File: path, Error: err.Error()})
					continue
				}
				if !rep.OK {
					anyFail = true
				}
				items = append(items, checkItem{File: path, Report: rep})
				continue
			}
			for idx, doc := range docs {
				rep, err := cimp.CheckCargoXML(doc)
				if err != nil {
					anyFail = true
					items = append(items, checkItem{File: path, Index: idx + 1, Error: err.Error()})
					continue
				}
				if !rep.OK {
					anyFail = true
				}
				items = append(items, checkItem{File: path, Index: idx + 1, Report: rep})
			}
			continue
		}
		msgs, err := cimp.SplitMessagesBounded(raw, cimp.MaxBatchMessages)
		if err != nil {
			anyFail = true
			items = append(items, checkItem{File: path, Error: err.Error()})
			continue
		}
		if len(msgs) <= 1 && !*batch {
			target := raw
			if len(msgs) == 1 {
				target = msgs[0]
			}
			rep, err := cimp.Check(target)
			if err != nil {
				anyFail = true
				items = append(items, checkItem{File: path, Error: err.Error()})
				continue
			}
			if !rep.OK {
				anyFail = true
			}
			items = append(items, checkItem{File: path, Report: rep})
			continue
		}
		for idx, msg := range msgs {
			rep, err := cimp.Check(msg)
			if err != nil {
				anyFail = true
				items = append(items, checkItem{File: path, Index: idx + 1, Error: err.Error()})
				continue
			}
			if !rep.OK {
				anyFail = true
			}
			items = append(items, checkItem{File: path, Index: idx + 1, Report: rep})
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		if len(items) == 1 {
			it := items[0]
			if it.Error != "" {
				_ = enc.Encode(map[string]any{"ok": false, "error": it.Error})
			} else {
				enc.SetIndent("", "  ")
				_ = enc.Encode(it.Report)
			}
		} else {
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"ok":      !anyFail,
				"count":   len(items),
				"results": items,
			})
		}
	} else {
		for _, it := range items {
			if it.Error != "" {
				if len(files) > 1 || it.Index > 0 {
					fmt.Fprintf(stderr, "ERROR [%s#%d]: %v\n", it.File, it.Index, it.Error)
				} else {
					fmt.Fprintf(stderr, "ERROR: %v\n", it.Error)
				}
				continue
			}
			rep := it.Report
			awbStr := "-"
			if rep.AWB != nil {
				awbStr = rep.AWB.Formatted
				if rep.AWB.AirlineName != "" {
					awbStr += " (" + rep.AWB.AirlineName + ")"
				}
			}
			status := "PASS"
			if !rep.OK {
				status = "FAIL"
			}
			prefix := ""
			if len(files) > 1 {
				prefix = it.File + "  "
			}
			if it.Index > 0 {
				prefix += fmt.Sprintf("#%d  ", it.Index)
			}
			fmt.Fprintf(stdout, "%s%s  type=%s/%s  awb=%s  lines=%d  max_len=%d  ics2_ready=%v\n",
				prefix, status, rep.MessageType, rep.Version, awbStr, rep.LineCount, rep.MaxLineLen, rep.ICS2Ready)
			for _, d := range rep.Diagnostics {
				if d.Line > 0 {
					fmt.Fprintf(stdout, "  [%s] line %d %s: %s\n", strings.ToUpper(d.Severity), d.Line, d.Code, d.Message)
				} else {
					fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(d.Severity), d.Code, d.Message)
				}
			}
		}
	}
	if anyFail {
		return 1
	}
	return 0
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: cargolint explain [--json] <code>")
		return 2
	}
	query := strings.Join(fs.Args(), " ")
	entries := cimp.Explain(query)
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"query": query, "matches": entries})
		if len(entries) == 0 {
			return 1
		}
		return 0
	}
	if len(entries) == 0 {
		fmt.Fprintf(stderr, "no IATA Cargo-IMP code matched %q\n", query)
		return 1
	}
	for _, e := range entries {
		fmt.Fprintf(stdout, "[%s] %s — %s\n  %s\n", e.Category, e.Code, e.Name, e.Description)
	}
	return 0
}

func cmdAWB(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("awb", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: cargolint awb [--json] <176-12345675 | 1234567> [...]")
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: cargolint awb [--json] <176-12345675 | 1234567>")
		return 2
	}
	arg := strings.TrimSpace(fs.Arg(0))
	clean := strings.NewReplacer("-", "", " ", "").Replace(arg)
	if len(clean) == 7 {
		chk, err := cimp.ComputeAWBCheckDigit(clean)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"serial":      clean,
				"check_digit": string(chk),
				"sample_awb":  clean + string(chk),
			})
		} else {
			fmt.Fprintf(stdout, "serial=%s  check_digit=%c  full=%s%c\n", clean, chk, clean, chk)
		}
		return 0
	}
	awb, err := cimp.ValidateAWB(arg)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(awb)
	} else {
		exp, _ := cimp.ComputeAWBCheckDigit(awb.Serial)
		airline := awb.AirlineName
		if airline == "" {
			airline = "Unknown"
		}
		fmt.Fprintf(stdout, "awb=%s  valid=%v  expected_check=%c  airline=%s\n",
			awb.Formatted, awb.Valid, exp, airline)
	}
	if !awb.Valid {
		return 1
	}
	return 0
}

func cmdFmt(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fmt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wrap69 := fs.Bool("wrap69", false, "wrap lines at 69 characters for Type B teletype")
	outPath := fs.String("o", "", "output file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: cargolint fmt [--wrap69] [-o out] [file]")
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	formatted, err := cimp.Format(raw, *wrap69)
	if err != nil {
		fmt.Fprintf(stderr, "format error: %v\n", err)
		return 1
	}
	if err := writeOutput(*outPath, formatted, stdout); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: cargolint redact [-o out] [file]")
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	redacted, err := cimp.Redact(raw)
	if err != nil {
		fmt.Fprintf(stderr, "redact error: %v\n", err)
		return 1
	}
	if err := writeOutput(*outPath, redacted, stdout); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	return 0
}

func apiEndpoint(override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimRight(strings.TrimSpace(override), "/")
	}
	if env := strings.TrimSpace(os.Getenv("CARGOHOOK_ENDPOINT")); env != "" {
		return strings.TrimRight(env, "/")
	}
	return defaultAPIBase
}

func cmdParseAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "call hosted cargohook.dev parse API")
	batch := fs.Bool("batch", false, "split multi-message Type B digest")
	endpoint := fs.String("endpoint", "", "API base URL override")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "parse requires --api (use 'cargolint check' for offline validation)")
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("CARGOHOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "CARGOHOOK_API_KEY is not set. Get a free 250-unit/mo sandbox key at https://cargohook.dev")
		return 3
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	u := apiEndpoint(*endpoint) + "/v1/parse"
	if *batch {
		u += "?batch=true"
	}
	return callCargoHookAPI(client, u, apiKey, "text/plain; charset=utf-8", *spendCap, raw, stdout, stderr)
}

func cmdConvertAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "call hosted cargohook.dev convert API")
	toFmt := fs.String("to", "xml", "target format: xml | imp | onerecord")
	endpoint := fs.String("endpoint", "", "API base URL override")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "convert requires --api (visit https://cargohook.dev)")
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("CARGOHOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "CARGOHOOK_API_KEY is not set. Get a free 250-unit/mo sandbox key at https://cargohook.dev")
		return 3
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	u := apiEndpoint(*endpoint) + "/v1/convert?to=" + url.QueryEscape(strings.ToLower(strings.TrimSpace(*toFmt)))
	ct := sniffConvertContentType(raw)
	return callCargoHookAPI(client, u, apiKey, ct, *spendCap, raw, stdout, stderr)
}

func sniffConvertContentType(raw []byte) string {
	trim := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	trim = bytes.TrimSpace(trim)
	if bytes.HasPrefix(trim, []byte("<")) {
		return "application/xml"
	}
	if bytes.HasPrefix(trim, []byte("{")) {
		return "application/json"
	}
	return "text/plain; charset=utf-8"
}

func cmdGenerateAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "call hosted cargohook.dev generate API")
	endpoint := fs.String("endpoint", "", "API base URL override")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "generate requires --api")
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("CARGOHOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "CARGOHOOK_API_KEY is not set. Get a free 250-unit/mo sandbox key at https://cargohook.dev")
		return 3
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	u := apiEndpoint(*endpoint) + "/v1/generate"
	return callCargoHookAPI(client, u, apiKey, "application/json", *spendCap, raw, stdout, stderr)
}

func callCargoHookAPI(client *http.Client, targetURL, apiKey, contentType, spendCap string, body []byte, stdout, stderr io.Writer) int {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPClient}
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(stderr, "request build error: %v\n", err)
		return 2
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "cargolint/"+resolvedVersion())
	if spendCap != "" {
		req.Header.Set("X-Spend-Cap-USD", spendCap)
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "API error: %v\n", err)
		return 2
	}
	defer resp.Body.Close()
	respBody, err := readLimited(resp.Body, maxCLIInputBytes)
	if err != nil {
		fmt.Fprintf(stderr, "response read error: %v\n", err)
		return 2
	}

	switch resp.StatusCode {
	case http.StatusOK:
		_, _ = stdout.Write(respBody)
		if len(respBody) > 0 && respBody[len(respBody)-1] != '\n' {
			_, _ = stdout.Write([]byte{'\n'})
		}
		return 0
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
		return 3
	default:
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
		return 1
	}
}

// --- Pure stdlib JSON-RPC 2.0 MCP Server ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func normRPCID(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	return trimmed
}

func isValidRPCID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	switch trimmed[0] {
	case '"':
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		return json.Unmarshal(trimmed, &n) == nil
	default:
		return false
	}
}

func evalMCPItem(rawObj json.RawMessage, client *http.Client) (*rpcResponse, bool) {
	trimmed := bytes.TrimSpace(rawObj)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		resp := rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "invalid request"},
		}
		return &resp, true
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		resp := rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}
		return &resp, true
	}
	idRaw, hasID := fields["id"]
	if hasID && !isValidRPCID(idRaw) {
		resp := rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "invalid request id"},
		}
		return &resp, true
	}
	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil || req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		if !hasID && strings.TrimSpace(req.Method) != "" {
			return nil, false
		}
		resp := rpcResponse{
			JSONRPC: "2.0",
			ID:      normRPCID(idRaw),
			Error:   &rpcError{Code: -32600, Message: "invalid request"},
		}
		return &resp, true
	}
	if !hasID {
		return nil, false
	}
	resp := handleMCPRequest(req, client)
	resp.ID = normRPCID(req.ID)
	return &resp, true
}

func cmdMCP(stdin io.Reader, stdout io.Writer, stderr io.Writer, client *http.Client) int {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPClient}
	}
	reader := bufio.NewReaderSize(stdin, 64*1024)
	enc := json.NewEncoder(stdout)
	const maxMCPLineBytes = 20 * 1024 * 1024

	for {
		var line []byte
		tooLong := false
		for {
			part, isPrefix, err := reader.ReadLine()
			if err != nil {
				if errors.Is(err, io.EOF) {
					if len(line) == 0 && !tooLong {
						return 0
					}
					break
				}
				fmt.Fprintf(stderr, "mcp stdin error: %v\n", err)
				return 2
			}
			if !tooLong {
				if len(line)+len(part) > maxMCPLineBytes {
					tooLong = true
					line = nil
				} else {
					line = append(line, part...)
				}
			}
			if !isPrefix {
				break
			}
		}
		if tooLong {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: "request exceeds maximum line size"},
			})
			continue
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if line[0] == '[' {
			var batch []json.RawMessage
			if err := json.Unmarshal(line, &batch); err != nil {
				_ = enc.Encode(rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32700, Message: "parse error"},
				})
				continue
			}
			if len(batch) == 0 {
				_ = enc.Encode(rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32600, Message: "invalid request"},
				})
				continue
			}
			var resps []rpcResponse
			for _, item := range batch {
				if r, ok := evalMCPItem(item, client); ok && r != nil {
					resps = append(resps, *r)
				}
			}
			if len(resps) > 0 {
				_ = enc.Encode(resps)
			}
			continue
		}
		var probe any
		if err := json.Unmarshal(line, &probe); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		if resp, ok := evalMCPItem(json.RawMessage(line), client); ok && resp != nil {
			_ = enc.Encode(*resp)
		}
	}
}

func handleMCPRequest(req rpcRequest, client *http.Client) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "cargolint",
					"version": resolvedVersion(),
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []map[string]any{
					{
						"name":        "cargolint_check",
						"description": "Offline validation of IATA Cargo-IMP (FWB, FHL, FSU, FFM, MVT): Type B framing, Mod-7 AWB check digit, ULD IDs, int64 weight/charge reconciliation, and EU ICS2 readiness.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"payload": map[string]any{"type": "string", "description": "Raw Cargo-IMP or Type B message text"},
							},
							"required": []string{"payload"},
						},
					},
					{
						"name":        "cargolint_explain",
						"description": "Offline lookup for IATA AWB airline prefixes, FSU status/discrepancy codes, Special Handling Codes (SHC), ULD types, OCI codes, and MVT delay codes.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"code": map[string]any{"type": "string", "description": "Code or AWB (e.g. 176, FDCA, ELI, AKE, 21, 176-12345675)"},
							},
							"required": []string{"code"},
						},
					},
					{
						"name":        "cargolint_validate_awb",
						"description": "Validate an 11-digit AWB Modulo-7 check digit and look up the airline prefix offline.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"awb": map[string]any{"type": "string", "description": "11-digit AWB (e.g. 176-12345675)"},
							},
							"required": []string{"awb"},
						},
					},
					{
						"name":        "cargolint_redact",
						"description": "Mask shipper/consignee/agent PII, OCI IDs, and monetary rates offline while keeping AWB Modulo-7 check digits valid.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"payload": map[string]any{"type": "string", "description": "Raw Cargo-IMP message"},
							},
							"required": []string{"payload"},
						},
					},
					{
						"name":        "cargohook_parse",
						"description": "Call api.cargohook.dev to translate Cargo-IMP into strict Domain JSON. Requires CARGOHOOK_API_KEY. Free sandbox key at https://cargohook.dev (hosted Cargo-IMP/XML/ONE Record API & @in.cargohook.dev intake).",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"payload": map[string]any{"type": "string"},
								"batch":   map[string]any{"type": "boolean"},
							},
							"required": []string{"payload"},
						},
					},
					{
						"name":        "cargohook_convert",
						"description": "Call api.cargohook.dev to convert Cargo-IMP, Cargo-XML, or JSON to 'xml' (XFWB/XFHL/XFSU), 'imp', 'onerecord' (IATA ONE Record JSON-LD), or 'json'. Requires CARGOHOOK_API_KEY. Free sandbox key at https://cargohook.dev (hosted Cargo-IMP/XML/ONE Record API & @in.cargohook.dev intake).",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"payload": map[string]any{"type": []string{"string", "object"}},
								"to":      map[string]any{"type": "string", "enum": []string{"xml", "imp", "onerecord", "json"}},
							},
							"required": []string{"payload", "to"},
						},
					},
					{
						"name":        "cargohook_generate",
						"description": "Call api.cargohook.dev to generate 69-char wrapped Cargo-IMP from Domain JSON. Requires CARGOHOOK_API_KEY. Free sandbox key at https://cargohook.dev (hosted Cargo-IMP/XML/ONE Record API & @in.cargohook.dev intake).",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"json_payload": map[string]any{"type": []string{"string", "object"}},
							},
							"required": []string{"json_payload"},
						},
					},
				},
			},
		}
	case "tools/call":
		trimmedParams := bytes.TrimSpace(req.Params)
		if len(trimmedParams) == 0 || bytes.Equal(trimmedParams, []byte("null")) || trimmedParams[0] != '{' {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		dec := json.NewDecoder(bytes.NewReader(trimmedParams))
		dec.UseNumber()
		if err := dec.Decode(&p); err != nil || strings.TrimSpace(p.Name) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: executeMCPTool(p.Name, p.Arguments, client)}
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

func mcpTextResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

func executeMCPTool(name string, args map[string]any, client *http.Client) map[string]any {
	str := func(k string) string {
		v, ok := args[k]
		if !ok || v == nil {
			return ""
		}
		if s, ok := v.(string); ok {
			return s
		}
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
	switch name {
	case "cargolint_check":
		raw := []byte(str("payload"))
		if cimp.IsCargoXML(raw) {
			docs, err := cimp.SplitCargoXMLBounded(raw, cimp.MaxBatchMessages)
			if err != nil {
				return mcpTextResult("error: "+err.Error(), true)
			}
			if len(docs) <= 1 {
				target := raw
				if len(docs) == 1 {
					target = docs[0]
				}
				rep, err := cimp.CheckCargoXML(target)
				if err != nil {
					return mcpTextResult("error: "+err.Error(), true)
				}
				b, _ := json.MarshalIndent(rep, "", "  ")
				return mcpTextResult(string(b), !rep.OK)
			}
			type checkItem struct {
				Index  int               `json:"index"`
				Report *cimp.CheckReport `json:"report,omitempty"`
				Error  string            `json:"error,omitempty"`
			}
			results := make([]checkItem, 0, len(docs))
			allOK := true
			for idx, doc := range docs {
				rep, err := cimp.CheckCargoXML(doc)
				if err != nil {
					allOK = false
					results = append(results, checkItem{Index: idx + 1, Error: err.Error()})
					continue
				}
				if !rep.OK {
					allOK = false
				}
				results = append(results, checkItem{Index: idx + 1, Report: rep})
			}
			b, _ := json.MarshalIndent(map[string]any{"ok": allOK, "results": results}, "", "  ")
			return mcpTextResult(string(b), !allOK)
		}
		msgs, err := cimp.SplitMessagesBounded(raw, cimp.MaxBatchMessages)
		if err != nil {
			return mcpTextResult("error: "+err.Error(), true)
		}
		if len(msgs) <= 1 {
			target := raw
			if len(msgs) == 1 {
				target = msgs[0]
			}
			rep, err := cimp.Check(target)
			if err != nil {
				return mcpTextResult("error: "+err.Error(), true)
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			return mcpTextResult(string(b), !rep.OK)
		}
		type checkItem struct {
			Index  int               `json:"index"`
			Report *cimp.CheckReport `json:"report,omitempty"`
			Error  string            `json:"error,omitempty"`
		}
		results := make([]checkItem, 0, len(msgs))
		allOK := true
		for idx, m := range msgs {
			rep, err := cimp.Check(m)
			if err != nil {
				allOK = false
				results = append(results, checkItem{Index: idx + 1, Error: err.Error()})
				continue
			}
			if !rep.OK {
				allOK = false
			}
			results = append(results, checkItem{Index: idx + 1, Report: rep})
		}
		b, _ := json.MarshalIndent(map[string]any{"ok": allOK, "results": results}, "", "  ")
		return mcpTextResult(string(b), !allOK)
	case "cargolint_explain":
		entries := cimp.Explain(str("code"))
		if entries == nil {
			entries = []cimp.ExplainEntry{}
		}
		b, _ := json.MarshalIndent(entries, "", "  ")
		return mcpTextResult(string(b), len(entries) == 0)
	case "cargolint_validate_awb":
		awb, err := cimp.ValidateAWB(str("awb"))
		if err != nil {
			return mcpTextResult("error: "+err.Error(), true)
		}
		b, _ := json.MarshalIndent(awb, "", "  ")
		return mcpTextResult(string(b), !awb.Valid)
	case "cargolint_redact":
		out, err := cimp.Redact([]byte(str("payload")))
		if err != nil {
			return mcpTextResult("error: "+err.Error(), true)
		}
		return mcpTextResult(string(out), false)
	case "cargohook_parse", "cargohook_convert", "cargohook_generate":
		apiKey := strings.TrimSpace(os.Getenv("CARGOHOOK_API_KEY"))
		if apiKey == "" {
			return mcpTextResult("CARGOHOOK_API_KEY is not set. Get a free 250-unit/mo sandbox key at https://cargohook.dev", true)
		}
		var outBuf, errBuf bytes.Buffer
		var code int
		switch name {
		case "cargohook_parse":
			u := apiEndpoint("") + "/v1/parse"
			if b, ok := args["batch"].(bool); ok && b {
				u += "?batch=true"
			}
			code = callCargoHookAPI(client, u, apiKey, "text/plain; charset=utf-8", "", []byte(str("payload")), &outBuf, &errBuf)
		case "cargohook_convert":
			to := str("to")
			if to == "" {
				to = "xml"
			}
			u := apiEndpoint("") + "/v1/convert?to=" + url.QueryEscape(to)
			payload := []byte(str("payload"))
			ct := sniffConvertContentType(payload)
			code = callCargoHookAPI(client, u, apiKey, ct, "", payload, &outBuf, &errBuf)
		case "cargohook_generate":
			u := apiEndpoint("") + "/v1/generate"
			code = callCargoHookAPI(client, u, apiKey, "application/json", "", []byte(str("json_payload")), &outBuf, &errBuf)
		}
		if code != 0 {
			return mcpTextResult(strings.TrimSpace(errBuf.String()), true)
		}
		return mcpTextResult(outBuf.String(), false)
	default:
		return mcpTextResult("unknown tool: "+name, true)
	}
}
