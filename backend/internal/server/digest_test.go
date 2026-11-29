package server

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDigestDue(t *testing.T) {
	loc := time.UTC
	at := func(s string) time.Time {
		tm, _ := time.ParseInLocation("2006-01-02 15:04", s, loc)
		return tm
	}
	cases := []struct {
		freq, now, want string
	}{
		{"daily", "2026-10-28 08:00", "2026-10-28 07:00"},
		{"daily", "2026-10-28 06:59", "2026-10-27 07:00"},
		{"weekly", "2026-10-28 08:00", "2026-10-26 07:00"}, // Wednesday -> Monday
		{"weekly", "2026-10-26 06:00", "2026-10-19 07:00"}, // Monday before the hour
		{"weekly", "2026-10-26 07:30", "2026-10-26 07:00"},
	}
	for _, c := range cases {
		if got := digestDue(c.freq, 7, at(c.now)); !got.Equal(at(c.want)) {
			t.Errorf("%s at %s: %s, want %s", c.freq, c.now, got, c.want)
		}
	}
}

func TestDigestMail(t *testing.T) {
	e := newEnv(t)
	e.seedAdvisories()
	owner := e.session(e.owner)
	member := e.session(e.member)

	if rec := e.call("PUT", "/ui-api/me/digest", owner, map[string]string{"frequency": "hourly"}); rec.Code != 400 {
		t.Fatalf("bad frequency: %d", rec.Code)
	}
	for _, s := range []string{owner, member} {
		if rec := e.call("PUT", "/ui-api/me/digest", s, map[string]string{"frequency": "daily"}); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"frequency":"daily"`) {
			t.Fatalf("enable: %d %s", rec.Code, rec.Body)
		}
	}
	// Activity after enabling: an error and an SBOM with vulnerabilities.
	e.exec(`UPDATE user_digests SET sent_at = now() - interval '2 days'`)
	e.send(ev{fingerprint: "digest-error"})
	e.upload(e.token(e.owner, false), "/api/0/projects/acme/web/sbom/?version=1.0", []byte(bom("4.17.20", "1.2.5")))

	e.s.sendDueDigests(context.Background(), time.Now())
	msg := receive(t, e.smtp.msgs)
	if len(msg.to) != 1 || msg.to[0] != e.owner.Email {
		t.Fatalf("recipients %v", msg.to)
	}
	for _, want := range []string{"Daily summary", "boom digest-error", "1 new issue", "+1 vs. the day before", "events per hour", "1 critical", "CVE-2021-44906", "EXPLOITED", "2 open vulnerabilities"} {
		if !strings.Contains(msg.data, want) {
			t.Errorf("digest lacks %q:\n%s", want, msg.data)
		}
	}
	// The member sees no project: nothing to report, no mail. Nothing is sent twice.
	expectNone(t, e.smtp.msgs)
	e.s.sendDueDigests(context.Background(), time.Now())
	expectNone(t, e.smtp.msgs)

	if rec := e.call("PUT", "/ui-api/me/digest", owner, map[string]string{"frequency": "off"}); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"frequency":"off"`) {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	if rec := e.call("POST", "/ui-api/me/digest/test", owner, nil); rec.Code != 204 {
		t.Fatalf("test mail: %d %s", rec.Code, rec.Body)
	}
	if msg := receive(t, e.smtp.msgs); !strings.Contains(msg.data, "Weekly summary") {
		t.Fatalf("test mail content:\n%s", msg.data)
	}
}
