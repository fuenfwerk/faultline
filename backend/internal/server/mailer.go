package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strings"
	"time"

	"faultline/internal/config"
)

// mailer sends notification e-mails via SMTP (nil when SMTP is not configured).
type mailer struct {
	cfg config.SMTP
}

func newMailer(cfg config.SMTP) *mailer {
	if cfg.Host == "" {
		return nil
	}
	return &mailer{cfg: cfg}
}

// send delivers a multipart (text + html) message to each recipient separately, so recipients never see each
// other's addresses. A failed recipient does not stop delivery to the others.
func (m *mailer) send(to []string, subject, text, htmlBody string) error {
	var errs []error
	for _, t := range to {
		if err := m.sendOne(t, subject, text, htmlBody); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t, err))
		}
	}
	return errors.Join(errs...)
}

func (m *mailer) sendOne(to, subject, text, htmlBody string) error {
	boundary := "faultline-" + randomHex(8)
	domain := "faultline"
	if i := strings.LastIndex(m.cfg.From, "@"); i >= 0 {
		domain = strings.Trim(m.cfg.From[i+1:], "<> ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", m.cfg.From)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", randomHex(16), domain)
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n", boundary)
	writePart(&b, boundary, "text/plain", text)
	writePart(&b, boundary, "text/html", htmlBody)
	fmt.Fprintf(&b, "--%s--\r\n", boundary)

	addr := net.JoinHostPort(m.cfg.Host, fmt.Sprint(m.cfg.Port))
	var auth smtp.Auth
	if m.cfg.User != "" {
		auth = smtp.PlainAuth("", m.cfg.User, m.cfg.Password, m.cfg.Host)
	}
	from := m.cfg.From
	if i := strings.LastIndex(from, "<"); i >= 0 {
		from = strings.Trim(from[i:], "<>")
	}
	msg := []byte(b.String())
	if m.cfg.TLS == "tls" { // implicit TLS (port 465)
		conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: m.cfg.Host})
		if err != nil {
			return err
		}
		c, err := smtp.NewClient(conn, m.cfg.Host)
		if err != nil {
			return err
		}
		defer c.Close()
		if auth != nil {
			if err := c.Auth(auth); err != nil {
				return err
			}
		}
		if err := c.Mail(from); err != nil {
			return err
		}
		if err := c.Rcpt(to); err != nil {
			return err
		}
		wc, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := wc.Write(msg); err != nil {
			return err
		}
		if err := wc.Close(); err != nil {
			return err
		}
		return c.Quit()
	}
	// smtp.SendMail upgrades via STARTTLS when the server offers it.
	return smtp.SendMail(addr, auth, from, []string{to}, msg)
}

func (m *mailer) sendAsync(to []string, subject, text, htmlBody string) {
	go func() {
		if err := m.send(to, subject, text, htmlBody); err != nil {
			slog.Error("sending mail failed", "to", to, "subject", subject, "err", err)
		}
	}()
}

// writePart adds a quoted-printable MIME part. Without a transfer encoding, mail servers break lines longer than
// 998 bytes wherever they like, which garbles HTML.
func writePart(b *strings.Builder, boundary, contentType, body string) {
	fmt.Fprintf(b, "--%s\r\nContent-Type: %s; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, contentType)
	w := quotedprintable.NewWriter(b)
	w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")))
	w.Close()
	b.WriteString("\r\n")
}

func (m *mailer) sendInvite(to, orgName, link string) {
	subject := fmt.Sprintf("You have been invited to %s on Faultline", orgName)
	text := fmt.Sprintf("You have been invited to join %s on Faultline.\n\nAccept the invitation: %s\n\nIf you did not expect this invitation, you can ignore this e-mail.\n", orgName, link)
	doc := mailDoc{
		Preheader:  "Accept the invitation to see " + orgName + "'s errors and vulnerabilities.",
		Heading:    "Join " + orgName + " on Faultline",
		BodyHTML:   mailParagraph("You have been invited to join " + orgName + ". Accept the invitation to create your account or sign in."),
		Button:     "Accept invitation",
		URL:        link,
		FooterHTML: "If you did not expect this invitation, you can ignore this e-mail.",
	}
	if err := m.send([]string{to}, subject, text, doc.render()); err != nil {
		slog.Error("sending invite failed", "to", to, "err", err)
	}
}
