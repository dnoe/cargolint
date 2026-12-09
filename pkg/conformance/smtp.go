package conformance

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/smtp"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"crypto/sha256"
	"encoding/hex"
)

// ReceivedWebhook represents a webhook payload observed by a test harness during SMTP E2E verification.
type ReceivedWebhook struct {
	Signature string
	Event     string
	Body      []byte
}

// SMTPConfig configures optional live/in-process RFC 5321 SMTP-to-webhook protocol E2E verification.
type SMTPConfig struct {
	Addr               string
	PrimaryRecipient   string
	SecondaryRecipient string
	MailFrom           string
	MaxMessageBytes    int
	WebhookSecret      string
	WebhookWaiter      func(ctx context.Context, expectedCount int) ([]ReceivedWebhook, error)
}

func runSMTPChecks(ctx context.Context, corpus *Corpus, cfg *SMTPConfig, record func(CheckResult)) {
	if cfg == nil || strings.TrimSpace(cfg.Addr) == "" {
		return
	}
	mailFrom := strings.TrimSpace(cfg.MailFrom)
	if mailFrom == "" {
		mailFrom = "ops@sita.example"
	}

	// 1. Protocol state machine checks: RCPT before MAIL (503), oversized ESMTP SIZE= (552), unknown route (550).
	record(timedCheck("smtp_state_machine_and_size", "smtp", func() error {
		c, err := smtp.Dial(cfg.Addr)
		if err != nil {
			return fmt.Errorf("smtp dial %s: %w", cfg.Addr, err)
		}
		defer c.Close()
		if err := c.Hello("mta.partner.example"); err != nil {
			return fmt.Errorf("EHLO failed: %w", err)
		}
		// Skip StartTLS if server doesn't advertise it, otherwise ignore cert if self-signed in test.
		if ok, _ := c.Extension("STARTTLS"); ok {
			_ = c.StartTLS(&tls.Config{InsecureSkipVerify: true})
		}
		if id, err := c.Text.Cmd("RCPT TO:<%s>", cfg.PrimaryRecipient); err == nil {
			c.Text.StartResponse(id)
			_, _, rerr := c.Text.ReadResponse(503)
			c.Text.EndResponse(id)
			if rerr != nil {
				return fmt.Errorf("expected 503 when RCPT precedes MAIL: %w", rerr)
			}
		} else {
			return err
		}
		oversize := 99999999
		if cfg.MaxMessageBytes > 0 {
			oversize = cfg.MaxMessageBytes + 1024
		}
		if id, err := c.Text.Cmd("MAIL FROM:<%s> SIZE=%d", mailFrom, oversize); err == nil {
			c.Text.StartResponse(id)
			_, _, rerr := c.Text.ReadResponse(552)
			c.Text.EndResponse(id)
			if rerr != nil {
				return fmt.Errorf("expected 552 on oversized ESMTP SIZE=%d: %w", oversize, rerr)
			}
		} else {
			return err
		}
		if err := c.Mail(mailFrom); err != nil {
			return fmt.Errorf("MAIL FROM failed: %w", err)
		}
		if err := c.Rcpt("nonexistentroute@in.cargohook.dev"); err == nil || !strings.Contains(err.Error(), "550") {
			return fmt.Errorf("expected 550 for unknown recipient, got %v", err)
		}
		return c.Quit()
	}))

	// 2. Base64 MIME Cargo-IMP single-recipient SMTP delivery + webhook HMAC-SHA256 verification.
	var fwbInput []byte
	for _, c := range corpus.Cases {
		if strings.HasPrefix(c.Name, "01_") {
			fwbInput = c.InputIMP
			break
		}
	}
	deliveredTotal := 0
	record(timedCheck("smtp_single_recipient_mime_webhook", "smtp", func() error {
		if len(fwbInput) == 0 {
			return fmt.Errorf("missing 01_ FWB corpus case")
		}
		b64 := base64.StdEncoding.EncodeToString(fwbInput)
		msg := strings.Join([]string{
			"From: Dispatch <" + mailFrom + ">",
			"To: <" + cfg.PrimaryRecipient + ">",
			"Subject: FWB 176-12345675 conformance",
			"Message-ID: <conformance-single-1@example.com>",
			"MIME-Version: 1.0",
			"Content-Type: multipart/mixed; boundary=\"CONFORM42\"",
			"",
			"--CONFORM42",
			"Content-Type: application/octet-stream; name=\"awb.fwb\"",
			"Content-Disposition: attachment; filename=\"awb.fwb\"",
			"Content-Transfer-Encoding: base64",
			"",
			b64,
			"--CONFORM42--",
		}, "\r\n")
		if err := smtp.SendMail(cfg.Addr, nil, mailFrom, []string{cfg.PrimaryRecipient}, []byte(msg)); err != nil {
			return fmt.Errorf("SendMail failed: %w", err)
		}
		deliveredTotal++
		if cfg.WebhookWaiter != nil {
			hooks, err := cfg.WebhookWaiter(ctx, deliveredTotal)
			if err != nil {
				return fmt.Errorf("wait webhook: %w", err)
			}
			last := hooks[len(hooks)-1]
			if err := verifyWebhookEnvelope(last, cfg.WebhookSecret, "176-12345675", "FWB"); err != nil {
				return err
			}
		}
		return nil
	}))

	// 3. Multi-recipient MIME Cargo-XML (<rsm:Waybill>) delivery verifying both recipients receive signed webhooks.
	if strings.TrimSpace(cfg.SecondaryRecipient) != "" {
		var xmlInput []byte
		for _, cc := range corpus.ConvertCases {
			if len(cc.InputXML) > 0 {
				xmlInput = cc.InputXML
				break
			}
		}
		record(timedCheck("smtp_multi_recipient_prefixed_xml", "smtp", func() error {
			if len(xmlInput) == 0 {
				return fmt.Errorf("missing XML convert corpus case")
			}
			msg := strings.Join([]string{
				"From: Dispatch <" + mailFrom + ">",
				"To: <" + cfg.PrimaryRecipient + ">, <" + cfg.SecondaryRecipient + ">",
				"Subject: Prefixed XFWB conformance",
				"Message-ID: <conformance-multi-2@example.com>",
				"MIME-Version: 1.0",
				"Content-Type: application/xml",
				"",
				string(xmlInput),
			}, "\r\n")
			if err := smtp.SendMail(cfg.Addr, nil, mailFrom, []string{cfg.PrimaryRecipient, cfg.SecondaryRecipient}, []byte(msg)); err != nil {
				return fmt.Errorf("multi-recipient SendMail failed: %w", err)
			}
			deliveredTotal += 2
			if cfg.WebhookWaiter != nil {
				hooks, err := cfg.WebhookWaiter(ctx, deliveredTotal)
				if err != nil {
					return fmt.Errorf("wait multi webhooks: %w", err)
				}
				if len(hooks) < deliveredTotal {
					return fmt.Errorf("expected %d webhooks, got %d", deliveredTotal, len(hooks))
				}
				for idx := len(hooks) - 2; idx < len(hooks); idx++ {
					if err := verifyWebhookEnvelope(hooks[idx], cfg.WebhookSecret, "176-12345675", "FWB"); err != nil {
						return fmt.Errorf("recipient webhook %d: %w", idx, err)
					}
				}
			}
			return nil
		}))
	}
}

func verifyWebhookEnvelope(hook ReceivedWebhook, secret, wantAWB, wantType string) error {
	if secret != "" {
		if err := verifyCargoHookHMAC(secret, hook.Signature, hook.Body); err != nil {
			return err
		}
	}
	var env map[string]any
	if err := json.Unmarshal(hook.Body, &env); err != nil {
		return fmt.Errorf("invalid webhook JSON: %w", err)
	}
	if env["awb"] != wantAWB {
		return fmt.Errorf("webhook awb=%v, want %q", env["awb"], wantAWB)
	}
	if env["message_type"] != wantType {
		return fmt.Errorf("webhook message_type=%v, want %q", env["message_type"], wantType)
	}
	return nil
}

func verifyCargoHookHMAC(secret, header string, body []byte) error {
	if header == "" {
		return fmt.Errorf("missing X-CargoHook-Signature header")
	}
	var ts, v1 string
	for _, p := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			v1 = v
		}
	}
	if ts == "" || v1 == "" {
		return fmt.Errorf("malformed X-CargoHook-Signature %q", header)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(v1)) {
		return fmt.Errorf("HMAC mismatch: want %s, got %s", expected, v1)
	}
	return nil
}

func writeGoldenFile(dir, rel string, content []byte) error {
	if dir == "" {
		return nil
	}
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, content, 0o644)
}

func copyBytes(b []byte) []byte {
	return append([]byte(nil), b...)
}

func newDefaultClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

func checkLine69(raw []byte) error {
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for idx, ln := range strings.Split(strings.TrimRight(norm, "\n"), "\n") {
		if len(ln) > 69 {
			return fmt.Errorf("line %d exceeds 69 chars (%d): %q", idx+1, len(ln), ln)
		}
	}
	return nil
}

func readBodyLimited(r io.Reader) []byte {
	b, _ := io.ReadAll(io.LimitReader(r, 8<<20))
	return b
}

func parsePositiveIntHeader(h http.Header, name string) (int64, bool) {
	v := strings.TrimSpace(h.Get(name))
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func prettyRawJSON(raw json.RawMessage) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("empty JSON payload")
	}
	return CanonicalJSON(raw)
}
