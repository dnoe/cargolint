package conformance

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func doWithRetry(ctx context.Context, client *http.Client, method, url string, headers map[string]string, contentType string, bodyParts ...string) (int, http.Header, []byte, error) {
	var bodyStr string
	if len(bodyParts) > 0 {
		bodyStr = bodyParts[0]
	}

	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var req *http.Request
		var err error
		if bodyStr != "" || method == http.MethodPost || method == http.MethodPut {
			req, err = http.NewRequestWithContext(ctx, method, url, strings.NewReader(bodyStr))
		} else {
			req, err = http.NewRequestWithContext(ctx, method, url, nil)
		}
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("User-Agent", "cargolint-conformance/1.0")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		respBody, readErr := readBodyLimited(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return 0, nil, nil, readErr
		}

		if resp.StatusCode != http.StatusTooManyRequests || attempt == maxAttempts-1 {
			return resp.StatusCode, resp.Header, respBody, nil
		}

		waitDur := time.Second
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if sec, convErr := strconv.Atoi(ra); convErr == nil && sec > 0 {
				waitDur = time.Duration(sec) * time.Second
			}
		}
		if waitDur > 5*time.Second {
			waitDur = 5 * time.Second
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return resp.StatusCode, resp.Header, respBody, ctx.Err()
		case <-timer.C:
		}
	}
	return 0, nil, nil, nil
}
