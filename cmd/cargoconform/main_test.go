package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dnoe/cargolint/pkg/conformance"
)

func TestCargoConformCLIModes(t *testing.T) {
	// 0. --version
	var out, errBuf bytes.Buffer
	if code := run([]string{"-version"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("version run failed code=%d err=%s", code, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "cargoconform ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	// 1. Offline mode (text & JSON output)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-offline", "-case", "01_fwb16"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("offline run failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "mode=offline") || !strings.Contains(out.String(), "[PASS]") {
		t.Fatalf("unexpected offline output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-offline", "-json", "-case", "awb"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("offline json failed code=%d err=%s", code, errBuf.String())
	}
	var rep conformance.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || !rep.OK() || rep.Mode != "offline" {
		t.Fatalf("unexpected offline json report: err=%v rep=%+v", err, rep)
	}

	// 2. Bad flag -> exit 2
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-unknown-flag"}, &out, &errBuf, nil); code != 2 {
		t.Fatalf("expected exit 2 on bad flag, got %d", code)
	}

	// 3. Mock target returning failure -> exit 1 + [FAIL]
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"mock fail"}`))
	}))
	defer failSrv.Close()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-url", failSrv.URL, "-case", "healthz"}, &out, &errBuf, failSrv.Client()); code != 1 {
		t.Fatalf("expected exit 1 on failed live check, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "[FAIL]") {
		t.Fatalf("expected [FAIL] in output:\n%s", out.String())
	}

	// 4. Mock target passing healthz -> exit 0
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer okSrv.Close()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-url", okSrv.URL, "-case", "healthz"}, &out, &errBuf, okSrv.Client()); code != 0 {
		t.Fatalf("expected exit 0 on healthz mock, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
}
