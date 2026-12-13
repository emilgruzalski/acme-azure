// Package notify sends error notifications over SMTP.
package notify

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/emilgruzalski/acme-az-aca/internal/config"
)

// smtpTimeout bounds the whole SMTP session; notifications are sent from the
// renewal loop, so a hung server must not stall certificate processing.
const smtpTimeout = 30 * time.Second

// reminderEvery is how often a failure streak is mailed again after its
// first message.
const reminderEvery = 24 * time.Hour

// Notifier mails the outcome of renewal cycles without repeating itself: the
// first failure of a streak, a reminder at most once a day while the streak
// lasts, and the recovery. Retries in between send nothing.
//
// The streak is tracked by count and time, not by comparing error texts:
// those differ from one attempt to the next (a failed validation quotes the
// challenge token), so two failures with the same cause rarely look equal.
type Notifier struct {
	cfg  config.Config
	send func(subject, body string) error
	now  func() time.Time

	failures int       // length of the current failure streak
	since    time.Time // when the streak began
	lastSent time.Time // when the streak was last mailed
}

// New returns a Notifier; it sends nothing when NOTIFY_EMAIL_ENABLED is off.
func New(cfg config.Config) *Notifier {
	n := &Notifier{cfg: cfg, now: time.Now}
	n.send = func(subject, body string) error { return sendMail(n.cfg, subject, body) }
	return n
}

// Cycle reports the outcome of one renewal cycle. Delivery failures are
// logged, never returned: a broken mail server must not fail renewals.
func (n *Notifier) Cycle(domains []string, err error) {
	now := n.now()
	var subject, body string
	switch {
	case err != nil:
		n.failures++
		if n.failures == 1 {
			n.since = now
		} else if now.Sub(n.lastSent) < reminderEvery {
			return
		}
		n.lastSent = now
		subject = "Certificate renewal failing"
		body = fmt.Sprintf("Domains: %v\nFailing since: %s (%d attempts)\n\nLast error:\n%v\n\n"+
			"The cycle is retried with backoff. You will get a reminder once a day while it keeps failing, and a message when it recovers.",
			domains, n.since.UTC().Format(time.RFC1123), n.failures, err)
	case n.failures > 0:
		subject = "Certificate renewal recovered"
		body = fmt.Sprintf("Domains: %v\n\nThe last renewal cycle succeeded, after %d failed attempts since %s.",
			domains, n.failures, n.since.UTC().Format(time.RFC1123))
		n.failures = 0
	default:
		return
	}
	if !n.cfg.NotifyEnabled {
		return
	}
	if err := n.send(subject, body); err != nil {
		slog.Error("notification failed", "error", err)
	}
}

// sendMail speaks SMTP by hand instead of smtp.SendMail because SendMail
// dials and reads with no timeout. Port 465 uses implicit TLS (SMTPS); any
// other port upgrades with STARTTLS when the server offers it.
func sendMail(cfg config.Config, subject, body string) error {
	if cfg.SMTPHost == "" || cfg.SMTPUsername == "" || cfg.SMTPPassword == "" {
		return fmt.Errorf("incomplete SMTP configuration")
	}

	addr := net.JoinHostPort(cfg.SMTPHost, cfg.SMTPPort)
	tlsCfg := &tls.Config{ServerName: cfg.SMTPHost}
	dialer := &net.Dialer{Timeout: smtpTimeout}
	var conn net.Conn
	var err error
	if cfg.SMTPPort == "465" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connecting to SMTP server: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(smtpTimeout)); err != nil {
		return fmt.Errorf("setting SMTP deadline: %w", err)
	}

	client, err := smtp.NewClient(conn, cfg.SMTPHost)
	if err != nil {
		return fmt.Errorf("SMTP handshake: %w", err)
	}
	defer func() { _ = client.Close() }()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}

	auth := smtp.PlainAuth("", cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPHost)
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("SMTP auth: %w", err)
	}
	if err := client.Mail(cfg.SMTPFrom); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(cfg.SMTPTo); err != nil {
		return fmt.Errorf("SMTP RCPT TO: %w", err)
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := wc.Write(message(cfg.SMTPFrom, cfg.SMTPTo, subject, body, time.Now())); err != nil {
		return fmt.Errorf("writing message: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("finishing message: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("SMTP QUIT: %w", err)
	}

	slog.Info("notification email sent", "to", cfg.SMTPTo, "subject", subject)
	return nil
}

// message builds an RFC 5322 message. Date and Message-ID are set here
// because not every relay adds them, and spam filters penalize their absence.
func message(from, to, subject, body string, now time.Time) []byte {
	domain := "acme-az-aca.invalid"
	if at := strings.LastIndex(from, "@"); at >= 0 && at < len(from)-1 {
		domain = from[at+1:]
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	return []byte("Date: " + now.Format(time.RFC1123Z) + "\r\n" +
		"Message-ID: <" + hex.EncodeToString(id) + "@" + domain + ">\r\n" +
		"From: " + from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: [acme-az-aca] " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"\r\n" +
		strings.ReplaceAll(body, "\n", "\r\n") + "\r\n")
}
