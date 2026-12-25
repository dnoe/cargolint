package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCmdCheckCargoXML(t *testing.T) {
	in := `<?xml version="1.0"?><StatusMessage><BusinessHeaderDocument><ID>176-12345675</ID></BusinessHeaderDocument><StatusEvent><StatusCode>RCS</StatusCode></StatusEvent></StatusMessage>`
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--json"}, strings.NewReader(in), &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json output: %v raw=%s", err, out.String())
	}
	if rep["ok"] != true || rep["message_type"] != "XFSU" {
		t.Fatalf("unexpected check report: %+v", rep)
	}
}
