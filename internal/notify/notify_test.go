package notify

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/emilgruzalski/acme-az-aca/internal/config"
)

func TestNotifierMailsStreaksNotAttempts(t *testing.T) {
	n := New(config.Config{NotifyEnabled: true})
	clock := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	n.now = func() time.Time { return clock }
	var sent []string
	n.send = func(subject, body string) error {
		sent = append(sent, subject)
		if subject == "Certificate renewal failing" && !strings.Contains(body, "attempts)") {
			t.Errorf("failure mail lacks the attempt count:\n%s", body)
		}
		return nil
	}
	step := func(after time.Duration, err error) {
		clock = clock.Add(after)
		n.Cycle([]string{"example.com"}, err)
	}
	// Each attempt fails with a different text, as real validation errors do.
	fail := func(token string) error {
		return errors.New("invalid response from /.well-known/acme-challenge/" + token)
	}

	step(0, nil)                    // healthy from the start: nothing
	step(0, fail("aaa"))            // first failure: mail
	step(time.Hour, fail("bbb"))    // retry, other text: nothing
	step(2*time.Hour, fail("ccc"))  // nothing
	step(4*time.Hour, fail("ddd"))  // nothing
	step(17*time.Hour, fail("eee")) // 24h after the first mail: reminder
	step(time.Hour, fail("fff"))    // nothing
	step(time.Hour, nil)            // recovery: mail
	step(24*time.Hour, nil)         // still healthy: nothing
	step(time.Hour, fail("ggg"))    // a new streak: mail straight away

	want := []string{
		"Certificate renewal failing", "Certificate renewal failing",
		"Certificate renewal recovered", "Certificate renewal failing",
	}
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
