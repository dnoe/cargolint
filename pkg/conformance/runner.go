package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/dnoe/cargolint/pkg/cimp"
)

// Config controls which conformance tiers execute.
type Config struct {
	BaseURL         string
	APIKey          string
	CaseFilter      string
	HTTPClient      *http.Client
	UpdateGoldenDir string
	SMTP            *SMTPConfig
}

// CheckResult captures a single conformance check outcome.
type CheckResult struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
}

// Report summarizes an end-to-end conformance run.
type Report struct {
	TargetURL string        `json:"target_url,omitempty"`
	Mode      string        `json:"mode"`
	Passed    int           `json:"passed"`
	Failed    int           `json:"failed"`
	Skipped   int           `json:"skipped"`
	Results   []CheckResult `json:"results"`
}

// OK returns true when at least one check ran and zero checks failed.
func (r *Report) OK() bool {
	return r != nil && r.Failed == 0 && r.Passed > 0
}

// Run executes offline cimp checks plus public demo, authenticated API, and SMTP E2E checks
// depending on Config.BaseURL, Config.APIKey, and Config.SMTP.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	corpus, err := LoadCorpus(nil)
	if err != nil {
		return nil, err
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	apiKey := strings.TrimSpace(cfg.APIKey)
	mode := "offline"
	if baseURL != "" {
		if apiKey != "" {
			mode = "full"
		} else {
			mode = "public"
		}
		if cfg.SMTP != nil && strings.TrimSpace(cfg.SMTP.Addr) != "" {
			mode += "+smtp"
		}
	} else if cfg.SMTP != nil && strings.TrimSpace(cfg.SMTP.Addr) != "" {
		mode = "offline+smtp"
	}

	rep := &Report{
		TargetURL: baseURL,
		Mode:      mode,
	}
	record := func(res CheckResult) {
		rep.Results = append(rep.Results, res)
		switch {
		case res.Skipped:
			rep.Skipped++
		case res.Passed:
			rep.Passed++
		default:
			rep.Failed++
		}
	}

	runOfflineChecks(corpus, cfg, record)
	if baseURL != "" {
		client := cfg.HTTPClient
		if client == nil {
			client = newDefaultClient()
		}
		runPublicLiveChecks(ctx, client, baseURL, corpus, cfg, record)
		if apiKey != "" {
			runAuthenticatedAPIChecks(ctx, client, baseURL, apiKey, corpus, cfg, record)
		}
	}
	if cfg.SMTP != nil && strings.TrimSpace(cfg.SMTP.Addr) != "" {
		runSMTPChecks(ctx, corpus, cfg.SMTP, record)
	}

	return rep, nil
}

// RunOffline runs the embedded golden conformance corpus strictly offline with zero network calls.
func RunOffline(cfg Config) (*Report, error) {
	cfg.BaseURL = ""
	cfg.APIKey = ""
	cfg.SMTP = nil
	return Run(context.Background(), cfg)
}

func matchesFilter(name, filter string) bool {
	f := strings.TrimSpace(filter)
	if f == "" {
		return true
	}
	return strings.Contains(strings.ToLower(name), strings.ToLower(f))
}

func timedCheck(name, category string, fn func() error) CheckResult {
	start := time.Now()
	err := fn()
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return CheckResult{
			Name:       name,
			Category:   category,
			Passed:     false,
			DurationMs: dur,
			Detail:     err.Error(),
		}
	}
	return CheckResult{
		Name:       name,
		Category:   category,
		Passed:     true,
		DurationMs: dur,
	}
}

func runOfflineChecks(corpus *Corpus, cfg Config, record func(CheckResult)) {
	for _, gc := range corpus.Cases {
		if !matchesFilter(gc.Name, cfg.CaseFilter) {
			continue
		}
		gc := gc
		record(timedCheck("offline/cimp/"+gc.Name, "offline", func() error {
			env, err := cimp.ParseEnvelope(gc.InputIMP)
			if err != nil {
				return fmt.Errorf("ParseEnvelope: %w", err)
			}
			chk, err := cimp.Check(gc.InputIMP)
			if err != nil {
				return fmt.Errorf("Check: %w", err)
			}
			actCheckBytes, err := json.Marshal(chk)
			if err != nil {
				return err
			}
			if len(gc.ExpectedCheck) > 0 {
				if cfg.UpdateGoldenDir != "" {
					canon, err := CanonicalJSON(actCheckBytes)
					if err != nil {
						return err
					}
					if err := writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.check.json"), canon); err != nil {
						return err
					}
				} else if err := CompareJSON(gc.ExpectedCheck, actCheckBytes); err != nil {
					return fmt.Errorf("expected.check.json: %w", err)
				}
			}

			wrapped, err := cimp.Format(gc.InputIMP, true)
			if err != nil {
				return fmt.Errorf("Format(wrap69): %w", err)
			}
			if err := checkLine69(wrapped); err != nil {
				return fmt.Errorf("Format(wrap69): %w", err)
			}
			if _, err := cimp.ParseEnvelope(wrapped); err != nil {
				return fmt.Errorf("re-ParseEnvelope after Format(wrap69): %w", err)
			}

			redacted, err := cimp.Redact(gc.InputIMP)
			if err != nil {
				return fmt.Errorf("Redact: %w", err)
			}
			if chk.OK {
				redChk, err := cimp.Check(redacted)
				if err != nil {
					return fmt.Errorf("Check after Redact: %w", err)
				}
				if !redChk.OK {
					return fmt.Errorf("Check after Redact OK=false: %+v", redChk.Diagnostics)
				}
				if env.AWB != nil && env.AWB.Valid && (redChk.AWB == nil || !redChk.AWB.Valid) {
					return fmt.Errorf("Check after Redact lost valid Mod-7 AWB: %+v", redChk.AWB)
				}
			}
			return nil
		}))
	}

	for _, bc := range corpus.BatchCases {
		if !matchesFilter(bc.Name, cfg.CaseFilter) {
			continue
		}
		bc := bc
		record(timedCheck("offline/batch/"+bc.Name, "offline", func() error {
			msgs := cimp.SplitMessages(bc.InputIMP)
			if len(msgs) != bc.Expected.Count {
				return fmt.Errorf("SplitMessages count want %d, got %d", bc.Expected.Count, len(msgs))
			}
			for i, m := range msgs {
				env, err := cimp.ParseEnvelope(m)
				if err != nil {
					return fmt.Errorf("msg[%d] ParseEnvelope: %w", i, err)
				}
				if i < len(bc.Expected.MessageTypes) && env.MessageType != bc.Expected.MessageTypes[i] {
					return fmt.Errorf("msg[%d] type want %q, got %q", i, bc.Expected.MessageTypes[i], env.MessageType)
				}
				gotAWB := ""
				if env.AWB != nil {
					gotAWB = env.AWB.Formatted
				}
				if i < len(bc.Expected.AWBs) && gotAWB != bc.Expected.AWBs[i] {
					return fmt.Errorf("msg[%d] AWB want %q, got %q", i, bc.Expected.AWBs[i], gotAWB)
				}
			}
			return nil
		}))
	}

	if cfg.CaseFilter == "" || matchesFilter("awb", cfg.CaseFilter) {
		record(timedCheck("offline/awb_matrix", "offline", func() error {
			for _, tc := range corpus.AWBCases {
				awb, err := cimp.ValidateAWB(tc.Input)
				if tc.ExpectError {
					if err == nil {
						return fmt.Errorf("%s (%q): expected error, got %+v", tc.Name, tc.Input, awb)
					}
					continue
				}
				if err != nil {
					return fmt.Errorf("%s (%q): unexpected error %w", tc.Name, tc.Input, err)
				}
				if awb.Valid != tc.Valid {
					return fmt.Errorf("%s: valid=%v, want %v", tc.Name, awb.Valid, tc.Valid)
				}
				if awb.Formatted != tc.Formatted {
					return fmt.Errorf("%s: formatted=%q, want %q", tc.Name, awb.Formatted, tc.Formatted)
				}
				if awb.AirlineName != tc.AirlineName {
					return fmt.Errorf("%s: airline=%q, want %q", tc.Name, awb.AirlineName, tc.AirlineName)
				}
				chk, _ := cimp.ComputeAWBCheckDigit(awb.Serial)
				if string(chk) != tc.ExpectedCheckDigit {
					return fmt.Errorf("%s: expected_check_digit=%q, want %q", tc.Name, string(chk), tc.ExpectedCheckDigit)
				}
			}
			return nil
		}))
	}
}

func runPublicLiveChecks(ctx context.Context, client *http.Client, baseURL string, corpus *Corpus, cfg Config, record func(CheckResult)) {
	if matchesFilter("healthz", cfg.CaseFilter) {
		record(timedCheck("live/public/healthz", "public", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodGet, baseURL+"/healthz", nil, "")
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("status=%d body=%s", status, string(body))
			}
			var m map[string]any
			if err := json.Unmarshal(body, &m); err != nil || m["ok"] != true {
				return fmt.Errorf("expected ok:true, got %s", string(body))
			}
			return nil
		}))
	}

	if matchesFilter("openapi", cfg.CaseFilter) {
		record(timedCheck("live/public/openapi", "public", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodGet, baseURL+"/openapi.json", nil, "")
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("status=%d", status)
			}
			var doc struct {
				Paths map[string]any `json:"paths"`
			}
			if err := json.Unmarshal(body, &doc); err != nil {
				return err
			}
			for _, p := range []string{"/v1/parse", "/v1/convert", "/v1/generate", "/v1/routes"} {
				if _, ok := doc.Paths[p]; !ok {
					return fmt.Errorf("openapi missing path %q", p)
				}
			}
			return nil
		}))
	}

	if matchesFilter("auth_fail_closed", cfg.CaseFilter) {
		record(timedCheck("live/public/unauth_parse_401", "public", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/parse", nil, "text/plain", "FWB/16\n176-12345675DXBLHR/T1K10\n")
			if err != nil {
				return err
			}
			if status != http.StatusUnauthorized || !bytes.Contains(body, []byte("ERR_UNAUTHORIZED")) {
				return fmt.Errorf("expected 401 ERR_UNAUTHORIZED, got %d %s", status, string(body))
			}
			return nil
		}))
	}

	if cfg.CaseFilter == "" || matchesFilter("awb", cfg.CaseFilter) {
		record(timedCheck("live/public/demo_awb", "public", func() error {
			for _, tc := range corpus.AWBCases {
				reqBody, _ := json.Marshal(map[string]string{"awb": tc.Input})
				status, _, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/demo/awb", nil, "application/json", string(reqBody))
				if err != nil {
					return fmt.Errorf("%s: %w", tc.Name, err)
				}
				if tc.ExpectError {
					if status != http.StatusUnprocessableEntity {
						return fmt.Errorf("%s: expected 422, got %d %s", tc.Name, status, string(body))
					}
					continue
				}
				if status != http.StatusOK {
					return fmt.Errorf("%s: status=%d body=%s", tc.Name, status, string(body))
				}
				var resp struct {
					AWB                cimp.AWB `json:"awb"`
					ExpectedCheckDigit string   `json:"expected_check_digit"`
				}
				if err := json.Unmarshal(body, &resp); err != nil {
					return err
				}
				if resp.AWB.Valid != tc.Valid || resp.AWB.Formatted != tc.Formatted || resp.ExpectedCheckDigit != tc.ExpectedCheckDigit || resp.AWB.AirlineName != tc.AirlineName {
					return fmt.Errorf("%s: mismatch got %+v expected_check=%q", tc.Name, resp.AWB, resp.ExpectedCheckDigit)
				}
			}
			return nil
		}))
	}

	for _, gc := range corpus.Cases {
		if !matchesFilter(gc.Name, cfg.CaseFilter) {
			continue
		}
		gc := gc
		record(timedCheck("live/public/demo_inspect/"+gc.Name, "public", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/demo/inspect", nil, "text/plain; charset=utf-8", string(gc.InputIMP))
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("status=%d body=%s", status, string(body))
			}
			var resp struct {
				Check     json.RawMessage `json:"check"`
				Message   json.RawMessage `json:"message"`
				CargoXML  string          `json:"cargo_xml"`
				OneRecord json.RawMessage `json:"one_record"`
			}
			if err := json.Unmarshal(body, &resp); err != nil {
				return err
			}
			if len(gc.ExpectedCheck) > 0 && cfg.UpdateGoldenDir == "" {
				if err := CompareJSON(gc.ExpectedCheck, resp.Check); err != nil {
					return fmt.Errorf("demo check mismatch: %w", err)
				}
			}
			if len(gc.ExpectedMessage) > 0 {
				if cfg.UpdateGoldenDir != "" {
					canon, err := prettyRawJSON(resp.Message)
					if err != nil {
						return err
					}
					if err := writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.message.json"), canon); err != nil {
						return err
					}
				} else if err := CompareJSON(gc.ExpectedMessage, resp.Message); err != nil {
					return fmt.Errorf("demo message mismatch: %w", err)
				}
			}
			if len(gc.ExpectedXML) > 0 {
				if cfg.UpdateGoldenDir != "" {
					if resp.CargoXML == "" {
						return fmt.Errorf("expected cargo_xml in /v1/demo/inspect for %s", gc.Name)
					}
					if err := writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.xml"), []byte(resp.CargoXML)); err != nil {
						return err
					}
				} else if err := CompareText(gc.ExpectedXML, []byte(resp.CargoXML)); err != nil {
					return fmt.Errorf("demo cargo_xml mismatch: %w", err)
				}
			}
			if len(gc.ExpectedONE) > 0 {
				if cfg.UpdateGoldenDir != "" {
					canon, err := prettyRawJSON(resp.OneRecord)
					if err != nil {
						return err
					}
					if err := writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.onerecord.json"), canon); err != nil {
						return err
					}
				} else if err := CompareJSON(gc.ExpectedONE, resp.OneRecord); err != nil {
					return fmt.Errorf("demo one_record mismatch: %w", err)
				}
			}
			return nil
		}))
	}

	if len(corpus.MalformedIMP) > 0 && matchesFilter("malformed", cfg.CaseFilter) {
		record(timedCheck("live/public/demo_inspect_malformed_422", "public", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/demo/inspect", nil, "text/plain", string(corpus.MalformedIMP))
			if err != nil {
				return err
			}
			if status != http.StatusUnprocessableEntity {
				return fmt.Errorf("expected 422, got %d %s", status, string(body))
			}
			return nil
		}))
	}
}

func runAuthenticatedAPIChecks(ctx context.Context, client *http.Client, baseURL, apiKey string, corpus *Corpus, cfg Config, record func(CheckResult)) {
	authHeaders := map[string]string{"Authorization": "Bearer " + apiKey}

	var unitsBefore int64
	var haveUsageBefore bool
	var expectedBilled int64

	record(timedCheck("live/api/usage_before", "api", func() error {
		status, _, body, err := doWithRetry(ctx, client, http.MethodGet, baseURL+"/v1/usage", authHeaders, "")
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("GET /v1/usage status=%d body=%s", status, string(body))
		}
		var u struct {
			UnitsUsed int64 `json:"units_used"`
		}
		if err := json.Unmarshal(body, &u); err != nil {
			return err
		}
		unitsBefore = u.UnitsUsed
		haveUsageBefore = true
		return nil
	}))

	// 1. /v1/parse, /v1/convert?to=xml, /v1/convert?to=onerecord, /v1/generate for golden cases
	for _, gc := range corpus.Cases {
		if !matchesFilter(gc.Name, cfg.CaseFilter) {
			continue
		}
		gc := gc
		var parsedMsgRaw []byte

		record(timedCheck("live/api/parse/"+gc.Name, "api", func() error {
			status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/parse", authHeaders, "text/plain; charset=utf-8", string(gc.InputIMP))
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("status=%d body=%s", status, string(body))
			}
			billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed")
			if !ok || billed != 1 {
				return fmt.Errorf("expected X-CargoHook-Units-Billed=1, got %q", hdr.Get("X-CargoHook-Units-Billed"))
			}
			expectedBilled += billed
			parsedMsgRaw = copyBytes(body)

			if len(gc.ExpectedMessage) > 0 {
				if cfg.UpdateGoldenDir != "" {
					canon, err := CanonicalJSON(body)
					if err != nil {
						return err
					}
					if err := writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.message.json"), canon); err != nil {
						return err
					}
				} else if err := CompareJSON(gc.ExpectedMessage, body); err != nil {
					return err
				}
			}
			return nil
		}))

		if len(gc.ExpectedXML) > 0 {
			record(timedCheck("live/api/convert_xml/"+gc.Name, "api", func() error {
				status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=xml", authHeaders, "text/plain; charset=utf-8", string(gc.InputIMP))
				if err != nil {
					return err
				}
				if status != http.StatusOK {
					return fmt.Errorf("status=%d body=%s", status, string(body))
				}
				if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
					expectedBilled += billed
				}
				if cfg.UpdateGoldenDir != "" {
					return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.xml"), body)
				}
				return CompareText(gc.ExpectedXML, body)
			}))
		}

		if len(gc.ExpectedONE) > 0 {
			record(timedCheck("live/api/convert_onerecord/"+gc.Name, "api", func() error {
				status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=onerecord", authHeaders, "text/plain; charset=utf-8", string(gc.InputIMP))
				if err != nil {
					return err
				}
				if status != http.StatusOK {
					return fmt.Errorf("status=%d body=%s", status, string(body))
				}
				if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
					expectedBilled += billed
				}
				if cfg.UpdateGoldenDir != "" {
					canon, err := CanonicalJSON(body)
					if err != nil {
						return err
					}
					return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.onerecord.json"), canon)
				}
				return CompareJSON(gc.ExpectedONE, body)
			}))
		}

		if len(gc.ExpectedGenIMP) > 0 {
			record(timedCheck("live/api/generate/"+gc.Name, "api", func() error {
				payload := gc.ExpectedMessage
				if len(parsedMsgRaw) > 0 {
					payload = parsedMsgRaw
				}
				status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/generate", authHeaders, "application/json", string(payload))
				if err != nil {
					return err
				}
				if status != http.StatusOK {
					return fmt.Errorf("status=%d body=%s", status, string(body))
				}
				if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
					expectedBilled += billed
				}
				if err := checkLine69(body); err != nil {
					return err
				}
				chk, err := cimp.Check(body)
				if err != nil || !chk.OK {
					return fmt.Errorf("generated IMP failed Check: err=%v chk=%+v", err, chk)
				}
				if cfg.UpdateGoldenDir != "" {
					return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("cases", gc.Name, "expected.generated.imp"), body)
				}
				return CompareText(gc.ExpectedGenIMP, body)
			}))
		}
	}

	// 2. /v1/parse?batch=true
	for _, bc := range corpus.BatchCases {
		if !matchesFilter(bc.Name, cfg.CaseFilter) {
			continue
		}
		bc := bc
		record(timedCheck("live/api/batch/"+bc.Name, "api", func() error {
			status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/parse?batch=true", authHeaders, "text/plain; charset=utf-8", string(bc.InputIMP))
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("status=%d body=%s", status, string(body))
			}
			billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed")
			if !ok || billed != int64(bc.Expected.Count) {
				return fmt.Errorf("expected X-CargoHook-Units-Billed=%d, got %q", bc.Expected.Count, hdr.Get("X-CargoHook-Units-Billed"))
			}
			expectedBilled += billed

			var resp struct {
				Count    int `json:"count"`
				Messages []struct {
					MessageType string    `json:"message_type"`
					AWB         *cimp.AWB `json:"awb"`
				} `json:"messages"`
			}
			if err := json.Unmarshal(body, &resp); err != nil {
				return err
			}
			if resp.Count != bc.Expected.Count || len(resp.Messages) != bc.Expected.Count {
				return fmt.Errorf("batch count want %d, got %d (len=%d)", bc.Expected.Count, resp.Count, len(resp.Messages))
			}
			for i, m := range resp.Messages {
				if m.MessageType != bc.Expected.MessageTypes[i] {
					return fmt.Errorf("msg[%d] type want %q, got %q", i, bc.Expected.MessageTypes[i], m.MessageType)
				}
				gotAWB := ""
				if m.AWB != nil {
					gotAWB = m.AWB.Formatted
				}
				if gotAWB != bc.Expected.AWBs[i] {
					return fmt.Errorf("msg[%d] awb want %q, got %q", i, bc.Expected.AWBs[i], gotAWB)
				}
			}
			return nil
		}))
	}

	// 3. Bidirectional Cargo-XML & ONE Record conversion vectors
	for _, cc := range corpus.ConvertCases {
		if !matchesFilter(cc.Name, cfg.CaseFilter) {
			continue
		}
		cc := cc
		if len(cc.InputXML) > 0 {
			if len(cc.ExpectedMessage) > 0 {
				record(timedCheck("live/api/convert_xml_to_json/"+cc.Name, "api", func() error {
					status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=json", authHeaders, "application/xml", string(cc.InputXML))
					if err != nil {
						return err
					}
					if status != http.StatusOK {
						return fmt.Errorf("status=%d body=%s", status, string(body))
					}
					if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
						expectedBilled += billed
					}
					if cfg.UpdateGoldenDir != "" {
						canon, err := CanonicalJSON(body)
						if err != nil {
							return err
						}
						return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("convert", cc.Name, "expected.message.json"), canon)
					}
					return CompareJSON(cc.ExpectedMessage, body)
				}))
			}
			if len(cc.ExpectedIMP) > 0 {
				record(timedCheck("live/api/convert_xml_to_imp/"+cc.Name, "api", func() error {
					status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=imp", authHeaders, "application/xml", string(cc.InputXML))
					if err != nil {
						return err
					}
					if status != http.StatusOK {
						return fmt.Errorf("status=%d body=%s", status, string(body))
					}
					if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
						expectedBilled += billed
					}
					if cfg.UpdateGoldenDir != "" {
						return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("convert", cc.Name, "expected.imp"), body)
					}
					return CompareText(cc.ExpectedIMP, body)
				}))
			}
			if len(cc.ExpectedONE) > 0 {
				record(timedCheck("live/api/convert_xml_to_onerecord/"+cc.Name, "api", func() error {
					status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=onerecord", authHeaders, "application/xml", string(cc.InputXML))
					if err != nil {
						return err
					}
					if status != http.StatusOK {
						return fmt.Errorf("status=%d body=%s", status, string(body))
					}
					if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
						expectedBilled += billed
					}
					if cfg.UpdateGoldenDir != "" {
						canon, err := CanonicalJSON(body)
						if err != nil {
							return err
						}
						return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("convert", cc.Name, "expected.onerecord.json"), canon)
					}
					return CompareJSON(cc.ExpectedONE, body)
				}))
			}
		}

		if len(cc.InputONERecord) > 0 {
			if len(cc.ExpectedIMP) > 0 {
				record(timedCheck("live/api/convert_onerecord_to_imp/"+cc.Name, "api", func() error {
					status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=imp", authHeaders, "application/ld+json", string(cc.InputONERecord))
					if err != nil {
						return err
					}
					if status != http.StatusOK {
						return fmt.Errorf("status=%d body=%s", status, string(body))
					}
					if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
						expectedBilled += billed
					}
					if cfg.UpdateGoldenDir != "" {
						return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("convert", cc.Name, "expected.imp"), body)
					}
					return CompareText(cc.ExpectedIMP, body)
				}))
			}
			if len(cc.ExpectedXML) > 0 {
				record(timedCheck("live/api/convert_onerecord_to_xml/"+cc.Name, "api", func() error {
					status, hdr, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=xml", authHeaders, "application/ld+json", string(cc.InputONERecord))
					if err != nil {
						return err
					}
					if status != http.StatusOK {
						return fmt.Errorf("status=%d body=%s", status, string(body))
					}
					if billed, ok := parsePositiveIntHeader(hdr, "X-CargoHook-Units-Billed"); ok {
						expectedBilled += billed
					}
					if cfg.UpdateGoldenDir != "" {
						return writeGoldenFile(cfg.UpdateGoldenDir, filepath.Join("convert", cc.Name, "expected.xml"), body)
					}
					return CompareText(cc.ExpectedXML, body)
				}))
			}
		}
	}

	// 4. Live round-trip invariants (IMP -> XML -> JSON, and IMP -> ONE Record -> IMP) for 01_fwb16 & 08_fhl4
	for _, gc := range corpus.Cases {
		if !matchesFilter(gc.Name, cfg.CaseFilter) {
			continue
		}
		if !strings.HasPrefix(gc.Name, "01_") && !strings.HasPrefix(gc.Name, "08_") {
			continue
		}
		gc := gc
		record(timedCheck("live/api/roundtrip/"+gc.Name, "api", func() error {
			// IMP -> XML
			st1, h1, xmlBody, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=xml", authHeaders, "text/plain", string(gc.InputIMP))
			if err != nil || st1 != http.StatusOK {
				return fmt.Errorf("IMP->XML failed: status=%d err=%v body=%s", st1, err, string(xmlBody))
			}
			if b, ok := parsePositiveIntHeader(h1, "X-CargoHook-Units-Billed"); ok {
				expectedBilled += b
			}
			// XML -> JSON
			st2, h2, jsonBody, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=json", authHeaders, "application/xml", string(xmlBody))
			if err != nil || st2 != http.StatusOK {
				return fmt.Errorf("XML->JSON failed: status=%d err=%v body=%s", st2, err, string(jsonBody))
			}
			if b, ok := parsePositiveIntHeader(h2, "X-CargoHook-Units-Billed"); ok {
				expectedBilled += b
			}
			var rt struct {
				MessageType string    `json:"message_type"`
				AWB         *cimp.AWB `json:"awb"`
				FWB         *struct {
					Pieces int64 `json:"pieces"`
					Rates  []struct {
						Dimensions []any `json:"dimensions"`
					} `json:"rate_lines"`
				} `json:"fwb"`
				FHL *struct {
					Houses []struct {
						SLAC int64 `json:"slac"`
					} `json:"houses"`
				} `json:"fhl"`
			}
			if err := json.Unmarshal(jsonBody, &rt); err != nil {
				return err
			}
			if rt.AWB == nil || rt.AWB.Formatted != "176-12345675" {
				return fmt.Errorf("round-trip lost AWB: %+v", rt.AWB)
			}
			if rt.MessageType == "FWB" && (rt.FWB == nil || rt.FWB.Pieces != 10 || len(rt.FWB.Rates) == 0 || len(rt.FWB.Rates[0].Dimensions) != 1) {
				return fmt.Errorf("FWB round-trip dropped pieces or dimensions: %+v", rt.FWB)
			}
			if rt.MessageType == "FHL" && (rt.FHL == nil || len(rt.FHL.Houses) == 0 || rt.FHL.Houses[0].SLAC != 240) {
				return fmt.Errorf("FHL round-trip dropped SLAC: %+v", rt.FHL)
			}

			// IMP -> ONE Record -> IMP -> Check()
			st3, h3, oneBody, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=onerecord", authHeaders, "text/plain", string(gc.InputIMP))
			if err != nil || st3 != http.StatusOK {
				return fmt.Errorf("IMP->ONE failed: status=%d err=%v", st3, err)
			}
			if b, ok := parsePositiveIntHeader(h3, "X-CargoHook-Units-Billed"); ok {
				expectedBilled += b
			}
			st4, h4, impBody, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=imp", authHeaders, "application/ld+json", string(oneBody))
			if err != nil || st4 != http.StatusOK {
				return fmt.Errorf("ONE->IMP failed: status=%d err=%v body=%s", st4, err, string(impBody))
			}
			if b, ok := parsePositiveIntHeader(h4, "X-CargoHook-Units-Billed"); ok {
				expectedBilled += b
			}
			chk, err := cimp.Check(impBody)
			if err != nil || !chk.OK {
				return fmt.Errorf("ONE->IMP failed Check: err=%v chk=%+v\n%s", err, chk, string(impBody))
			}
			return nil
		}))
	}

	// 5. XXE/DTD rejection + malformed error checks (zero units billed)
	if len(corpus.XXEDoctype) > 0 && matchesFilter("xxe", cfg.CaseFilter) {
		record(timedCheck("live/api/errors/xxe_422", "api", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/convert?to=json", authHeaders, "application/xml", string(corpus.XXEDoctype))
			if err != nil {
				return err
			}
			if status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("ERR_XML_DOCTYPE_FORBIDDEN")) {
				return fmt.Errorf("expected 422 ERR_XML_DOCTYPE_FORBIDDEN, got %d %s", status, string(body))
			}
			return nil
		}))
	}
	if len(corpus.MalformedIMP) > 0 && matchesFilter("malformed", cfg.CaseFilter) {
		record(timedCheck("live/api/errors/malformed_422", "api", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodPost, baseURL+"/v1/parse", authHeaders, "text/plain", string(corpus.MalformedIMP))
			if err != nil {
				return err
			}
			if status != http.StatusUnprocessableEntity {
				return fmt.Errorf("expected 422, got %d %s", status, string(body))
			}
			return nil
		}))
	}

	// 6. Verify exact metered usage delta
	if haveUsageBefore {
		record(timedCheck("live/api/usage_reconciled", "api", func() error {
			status, _, body, err := doWithRetry(ctx, client, http.MethodGet, baseURL+"/v1/usage", authHeaders, "")
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("GET /v1/usage status=%d body=%s", status, string(body))
			}
			var u struct {
				UnitsUsed int64 `json:"units_used"`
			}
			if err := json.Unmarshal(body, &u); err != nil {
				return err
			}
			delta := u.UnitsUsed - unitsBefore
			if delta != expectedBilled {
				return fmt.Errorf("metered usage delta=%d, want exact %d (before=%d after=%d)", delta, expectedBilled, unitsBefore, u.UnitsUsed)
			}
			return nil
		}))
	}
}
