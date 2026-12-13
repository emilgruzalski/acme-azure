package notify

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/emilgruzalski/acme-az-aca/internal/config"
)

func TestNotifierSendsOnlyOnChange(t *testing.T) {
	n := New(config.Config{NotifyEnabled: true})
	var sent []string
	n.send = func(subject, _ string) error { sent = append(sent, subject); return nil }

	domains := []string{"example.com"}
	n.Cycle(domains, nil)                       // healthy from the start: nothing
	n.Cycle(domains, errors.New("dns timeout")) // first failure
	n.Cycle(domains, errors.New("dns timeout")) // same failure on retry: nothing
	n.Cycle(domains, errors.New("rate limit"))  // different failure
	n.Cycle(domains, nil)                       // recovery
	n.Cycle(domains, nil)                       // still healthy: nothing

	want := []string{"Certificate renewal failing", "Certificate renewal failing", "Certificate renewal recovered"}
	if strings.Join(sent, "|") != strings.Join(want, "|") {
		t.Errorf("sent %q, want %q", sent, want)
	}
}

func TestNotifierDisabled(t *testing.T) {
	n := New(config.Config{NotifyEnabled: false})
	n.send = func(string, string) error { t.Error("sent while disabled"); return nil }
	n.Cycle([]string{"example.com"}, errors.New("boom"))
}

func TestSendMail_IncompleteConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
	}{
		{"missing host", config.Config{SMTPUsername: "u", SMTPPassword: "p"}},
		{"missing username", config.Config{SMTPHost: "host", SMTPPassword: "p"}},
		{"missing password", config.Config{SMTPHost: "host", SMTPUsername: "u"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := sendMail(tc.cfg, "subject", "body"); err == nil {
				t.Error("expected error for incomplete SMTP config")
			}
		})
	}
}

func TestMessageHeaders(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	msg := string(message("acme@example.com", "ops@example.com", "Subj", "line1\nline2", now))
	for _, want := range []string{
		"Date: Sun, 13 Dec 2026 12:00:00 +0000\r\n",
		"@example.com>\r\n",
		"Subject: [acme-az-aca] Subj\r\n",
		"\r\n\r\nline1\r\nline2\r\n",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if !strings.HasPrefix(msg, "Date: ") || !strings.Contains(msg, "Message-ID: <") {
		t.Errorf("missing Date or Message-ID:\n%s", msg)
	}
}
