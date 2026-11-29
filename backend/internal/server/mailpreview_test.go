package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMailPreview writes every kind of e-mail as HTML into $FAULTLINE_MAIL_PREVIEW, for looking at them in a browser.
func TestMailPreview(t *testing.T) {
	dir := os.Getenv("FAULTLINE_MAIL_PREVIEW")
	if dir == "" {
		t.Skip("set FAULTLINE_MAIL_PREVIEW to a directory")
	}
	e := newEnv(t)
	e.seedAdvisories()
	ctx := context.Background()
	write := func(name, html string) {
		e.must(os.WriteFile(filepath.Join(dir, name+".html"), []byte(html), 0o644))
	}
	htmlPart := func() string {
		data := receive(t, e.smtp.msgs).data
		return data[strings.Index(data, "<!doctype"):]
	}

	for i := range 40 {
		e.send(ev{fingerprint: "checkout", level: "error", release: "web@2.4.1", environment: "production", user: fmt.Sprint("u", i%7)})
	}
	// Spread the events over the day so the charts have a shape.
	e.exec(`UPDATE events SET received_at = now() - ((id * 7) % 23) * interval '1 hour' - interval '5 minutes'`)
	issueID, _ := e.send(ev{fingerprint: "payment-timeout", level: "warning", release: "web@2.4.1", environment: "production"})
	e.upload(e.token(e.owner, false), "/api/0/projects/acme/web/sbom/?version=1.0", []byte(bom("4.17.20", "1.2.5")))

	d, err := e.s.buildDigest(ctx, e.owner, time.Now().Add(-24*time.Hour), "daily")
	e.must(err)
	write("digest", d.html)

	is := e.issue(issueID)
	e.must(e.s.sendChannel(ctx, "email", map[string]any{"to": "dev@example.com"}, alertMessage{
		RuleName: "New errors in production", Reason: "New issue", Title: is.Title, Culprit: "app/checkout/payment.ts in submitPayment", ShortID: is.ShortID,
		Level: "error", Project: "Web", Environment: "production", Release: "web@2.4.1", Count: 12, Users: 4,
		URL: "http://faultline.test/o/acme/issues/1",
	}))
	write("alert", htmlPart())

	e.s.mailer.sendInvite("new@example.com", "Acme", "http://faultline.test/invite/abc")
	write("invite", htmlPart())

	e.s.notifyAssigned(ctx, issueID, e.member.ID, e.owner)
	write("assigned", htmlPart())
	e.s.notifyMention(ctx, is, e.owner, *e.member, "@max can you look at this? Happens since the 2.4.1 deploy.")
	write("mention", htmlPart())
}
