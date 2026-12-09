package conformance_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/cargolint/pkg/conformance"
)

func TestOfflineConformance(t *testing.T) {
	rep, err := conformance.RunOffline(conformance.Config{
		CaseFilter: os.Getenv("CARGOHOOK_E2E_CASE"),
	})
	if err != nil {
		t.Fatalf("RunOffline error: %v", err)
	}
	for _, res := range rep.Results {
		res := res
		t.Run(res.Name, func(t *testing.T) {
			if !res.Passed && !res.Skipped {
				t.Fatalf("[%s] FAILED (%dms): %s", res.Category, res.DurationMs, res.Detail)
			}
		})
	}
	if !rep.OK() {
		t.Fatalf("offline conformance failed: passed=%d failed=%d", rep.Passed, rep.Failed)
	}
}

func TestLiveConformance(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv("CARGOHOOK_E2E_URL"))
	if baseURL == "" {
		t.Skip("set CARGOHOOK_E2E_URL=https://cargohook.dev to run live E2E conformance")
	}

	updateDir := ""
	if v := strings.TrimSpace(os.Getenv("CARGOHOOK_UPDATE_GOLDEN")); v == "1" || strings.EqualFold(v, "true") {
		updateDir = "testdata"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	rep, err := conformance.Run(ctx, conformance.Config{
		BaseURL:         baseURL,
		APIKey:          os.Getenv("CARGOHOOK_API_KEY"),
		CaseFilter:      os.Getenv("CARGOHOOK_E2E_CASE"),
		UpdateGoldenDir: updateDir,
	})
	if err != nil {
		t.Fatalf("conformance.Run error: %v", err)
	}
	for _, res := range rep.Results {
		res := res
		t.Run(res.Name, func(t *testing.T) {
			if res.Skipped {
				t.Skip(res.Detail)
			}
			if !res.Passed {
				t.Fatalf("[%s] FAILED (%dms): %s", res.Category, res.DurationMs, res.Detail)
			}
		})
	}
	if !rep.OK() {
		t.Fatalf("live conformance (%s) failed: passed=%d failed=%d", rep.Mode, rep.Passed, rep.Failed)
	}
}

func TestJSONAndTextComparisonHelpers(t *testing.T) {
	// Numerical equality via big.Rat (320.5 == 320.50) while rejecting string vs number mismatch.
	if err := conformance.CompareJSON([]byte(`{"v":320.5,"s":"ok"}`), []byte(`{"s":"ok","v":320.50}`)); err != nil {
		t.Fatalf("expected equivalent float/decimal JSON to match: %v", err)
	}
	if err := conformance.CompareJSON([]byte(`{"v":320.5}`), []byte(`{"v":"320.5"}`)); err == nil {
		t.Fatal("expected CompareJSON to reject string vs json.Number")
	}
	if err := conformance.CompareJSON([]byte(`{"a":[1,2]}`), []byte(`{"a":[1]}`)); err == nil {
		t.Fatal("expected CompareJSON to reject array length mismatch")
	}
	if err := conformance.CompareText([]byte("FWB/16\r\nOK\r\n"), []byte("FWB/16\nOK\n")); err != nil {
		t.Fatalf("expected CRLF/LF equivalence: %v", err)
	}
	if err := conformance.CompareText([]byte("A\nB"), []byte("A\nC")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("expected line 2 diff, got %v", err)
	}
}
