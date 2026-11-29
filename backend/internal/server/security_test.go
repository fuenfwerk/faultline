package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"faultline/internal/config"
)

// ---------- M3: SSRF via alert webhooks ----------

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true,
		"127.0.0.1": false, "::1": false, "10.0.0.5": false, "172.16.3.4": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "fc00::1": false, "fe80::1": false, "0.0.0.0": false,
		"::": false, "224.0.0.1": false, "ff02::1": false, "::ffff:127.0.0.1": false, "::ffff:10.1.2.3": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: got %v, want %v", addr, got, want)
		}
	}
}

func TestAlertBlocksPrivateTargets(t *testing.T) {
	url, hooks := newReceiver(t)
	s := &Server{alertClient: newAlertClient(false)}
	localhost := strings.Replace(url, "127.0.0.1", "localhost", 1) // resolved by DNS, then checked
	for _, typ := range []string{"webhook", "slack", "mattermost", "teams", "discord"} {
		for _, u := range []string{url, localhost} {
			err := s.sendChannel(context.Background(), typ, map[string]any{"url": u, "webhookUrl": u}, sampleAlert)
			if err == nil || err.Error() != "delivery failed: target address not allowed" {
				t.Fatalf("%s %s: err = %v", typ, u, err)
			}
		}
	}
	expectNone(t, hooks)

	// The UI test button returns the generic message only.
	e := newEnv(t)
	e.s.alertClient = newAlertClient(false)
	rec := e.call("POST", "/ui-api/orgs/acme/alerts/channels/test", e.session(e.owner),
		map[string]any{"name": "x", "type": "webhook", "config": map[string]any{"url": url}})
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "127.0.0.1") {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	expectNone(t, hooks)
}

func TestAlertDoesNotFollowRedirects(t *testing.T) {
	url, hooks := newReceiver(t)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", url)
		w.WriteHeader(http.StatusFound)
		w.Write([]byte("secret internal data"))
	}))
	defer redirect.Close()
	s := &Server{alertClient: newAlertClient(true)}
	err := s.sendChannel(context.Background(), "webhook", map[string]any{"url": redirect.URL}, sampleAlert)
	if err == nil || err.Error() != "delivery failed: HTTP 302" {
		t.Fatalf("err = %v", err)
	}
	expectNone(t, hooks)

	// Only the generic message ends up in the delivery history.
	e := newEnv(t)
	cfg, _ := json.Marshal(map[string]any{"url": redirect.URL})
	var id int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO alert_channels (org_id, name, type, config) VALUES ($1, 'hook', 'webhook', $2) RETURNING id`,
		e.org.ID, cfg).Scan(&id))
	res := e.s.deliver(context.Background(), e.org.ID, []int64{id}, sampleAlert)
	if len(res) != 1 || res[0].OK || res[0].Error != "delivery failed: HTTP 302" {
		t.Fatalf("results %+v", res)
	}
	expectNone(t, hooks)
}

// ---------- M5 / N5: OIDC account linking and creation ----------

func TestOIDCLinkByEmail(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.OIDC.LinkByEmail = true
	ctx := context.Background()
	claims := func(email string) map[string]any { return map[string]any{"email": email, "email_verified": true} }

	// Plain SSO-style accounts are linked.
	id, err := e.s.oidcUser(ctx, "https://idp", "sub-member", claims("member@example.com"))
	if err != nil || id != e.member.ID {
		t.Fatalf("link member: %d %v", id, err)
	}

	// Accounts with a password or admin rights are never linked.
	admin := e.user("admin@example.com", "Admin", "owner")
	e.exec(`UPDATE users SET is_admin=true WHERE id=$1`, admin.ID)
	e.exec(`UPDATE users SET password_hash='x' WHERE id=$1`, e.owner.ID)
	for _, email := range []string{"admin@example.com", "owner@example.com"} {
		if _, err := e.s.oidcUser(ctx, "https://idp", "sub-"+email, claims(email)); err == nil || !strings.Contains(err.Error(), "password") {
			t.Fatalf("%s: err = %v", email, err)
		}
	}
	var linked int
	e.must(e.s.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE oidc_subject IS NOT NULL`).Scan(&linked))
	if linked != 1 {
		t.Fatalf("%d linked accounts, want 1", linked)
	}

	// Without LinkByEmail nothing is linked.
	e.s.cfg.OIDC.LinkByEmail = false
	e.exec(`UPDATE users SET oidc_subject=NULL, oidc_issuer=NULL`)
	if _, err := e.s.oidcUser(ctx, "https://idp", "sub-member", claims("member@example.com")); err != errNoAccount {
		t.Fatalf("err = %v", err)
	}
}

func TestOIDCAutoCreateRequiresVerifiedEmail(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.OIDC.AutoCreate = true
	ctx := context.Background()
	_, err := e.s.oidcUser(ctx, "https://idp", "sub-1", map[string]any{"email": "colleague@example.com", "email_verified": false})
	if err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("err = %v", err)
	}
	var n int
	e.must(e.s.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email='colleague@example.com'`).Scan(&n))
	if n != 0 {
		t.Fatal("account with unverified email created")
	}
	id, err := e.s.oidcUser(ctx, "https://idp", "sub-1", map[string]any{"email": "colleague@example.com", "email_verified": true})
	if err != nil || id == 0 {
		t.Fatalf("verified: %d %v", id, err)
	}
}

// ---------- N1: open redirect after SSO ----------

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/o/acme/issues?query=is:unresolved": "/o/acme/issues?query=is:unresolved",
		"/":                                  "/",
		"":                                   "/",
		"//evil.example":                     "/",
		"/\t/evil.example":                   "/",
		"/\n/evil.example":                   "/",
		"/ /evil.example":                    "/",
		"/\\evil.example":                    "/",
		"https://evil.example":               "/",
		"evil.example":                       "/",
		"javascript:alert(1)":                "/",
		"/\x00/evil.example":                 "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------- M6: login rate limit ----------

func TestClientIP(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.2:1234"
	r.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.7")
	if got := s.clientIP(r); got != "10.0.0.2" {
		t.Fatalf("untrusted proxy: %s", got)
	}
	s.cfg.TrustProxy = true
	if got := s.clientIP(r); got != "203.0.113.7" {
		t.Fatalf("x-forwarded-for: %s", got)
	}
	r.Header.Del("X-Forwarded-For")
	r.Header.Set("X-Real-IP", "203.0.113.8")
	if got := s.clientIP(r); got != "203.0.113.8" {
		t.Fatalf("x-real-ip: %s", got)
	}
	r.Header.Set("X-Real-IP", "garbage")
	if got := s.clientIP(r); got != "10.0.0.2" {
		t.Fatalf("invalid header: %s", got)
	}
}

func TestLoginRateLimitBehindProxy(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.LocalLogin, e.s.cfg.TrustProxy = true, true
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.MinCost)
	e.exec(`UPDATE users SET password_hash=$2 WHERE id=$1`, e.member.ID, string(hash))
	login := func(email, pw, xff string) int {
		return e.call("POST", "/ui-api/auth/login", "", map[string]string{"email": email, "password": pw}, "X-Forwarded-For", xff).Code
	}
	// Forging the left part of X-Forwarded-For does not reset the counter.
	for i := range loginMaxPerIP {
		if code := login("nobody@example.com", "wrong", itoa(int64(i))+".0.0.1, 203.0.113.1"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if code := login("member@example.com", "correct horse", "9.9.9.9, 203.0.113.1"); code != http.StatusTooManyRequests {
		t.Fatalf("blocked client: %d", code)
	}
	// Other clients behind the same proxy are not affected.
	if code := login("member@example.com", "correct horse", "203.0.113.2"); code != http.StatusOK {
		t.Fatalf("other client: %d", code)
	}
}

func TestLoginLimiterPerAccountAndEviction(t *testing.T) {
	l := newLoginLimiter()
	for i := range loginMaxPerUser {
		l.fail("198.51.100."+itoa(int64(i)), "Victim@example.com")
	}
	if !l.blocked("198.51.100.200", "victim@example.com") {
		t.Fatal("account not limited across IPs")
	}
	if l.blocked("198.51.100.200", "other@example.com") {
		t.Fatal("other account limited")
	}

	// Expired entries are dropped on the next failure.
	old := time.Now().Add(-2 * loginWindow)
	for k := range l.failures {
		l.failures[k] = []time.Time{old}
	}
	l.lastSweep = time.Time{}
	l.fail("192.0.2.1", "x@example.com")
	if len(l.failures) != 2 {
		t.Fatalf("%d entries after sweep, want 2", len(l.failures))
	}
}

// ---------- N4: live stream re-checks access ----------

// openLive connects to the SSE endpoint through the full handler and returns
// a channel that is closed when the server ends the stream.
func (e *env) openLive(session string) <-chan struct{} {
	e.t.Helper()
	srv := httptest.NewServer(e.s.Handler())
	req, _ := http.NewRequest("GET", srv.URL+"/ui-api/orgs/acme/live", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := http.DefaultClient.Do(req)
	e.must(err)
	e.t.Cleanup(func() {
		resp.Body.Close()
		srv.Close()
	})
	if resp.StatusCode != 200 {
		e.t.Fatalf("status %d", resp.StatusCode)
	}
	done := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
		}
		close(done)
	}()
	return done
}

func TestLiveStreamEndsWhenAccessIsRevoked(t *testing.T) {
	old := livePing
	livePing = 50 * time.Millisecond
	t.Cleanup(func() { livePing = old })
	e := newEnv(t)
	waitClosed := func(name string, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: stream still open", name)
		}
	}

	stays := e.openLive(e.session(e.owner))

	sess := e.session(e.member)
	done := e.openLive(sess)
	e.exec(`DELETE FROM sessions WHERE token_hash=$1`, hashToken(sess))
	waitClosed("logged out", done)

	done = e.openLive(e.session(e.member))
	e.exec(`DELETE FROM org_members WHERE user_id=$1`, e.member.ID)
	waitClosed("removed from org", done)

	select {
	case <-stays:
		t.Fatal("stream of a user with access was closed")
	case <-time.After(200 * time.Millisecond):
	}
}

// ---------- N6: invites ----------

func TestInviteExistingUserIsUniform(t *testing.T) {
	e := newEnv(t)
	var outsider int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO users (email, name) VALUES ('outsider@example.com', 'O') RETURNING id`).Scan(&outsider))
	sess := e.session(e.owner)
	shape := func(email string) string {
		t.Helper()
		rec := e.call("POST", "/ui-api/orgs/acme/invites", sess, map[string]any{"email": email})
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status %d %s", email, rec.Code, rec.Body)
		}
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		iv := out["invite"].(map[string]any)
		// With SMTP the link goes only into the mail.
		if _, hasLink := iv["link"]; iv["email"] != email || hasLink {
			t.Fatalf("invite %v", iv)
		}
		msg := receive(t, e.smtp.msgs)
		if msg.to[0] != email {
			t.Fatalf("mail to %v", msg.to)
		}
		keys := []string{}
		for k := range out {
			keys = append(keys, k)
		}
		return strings.Join(keys, ",")
	}
	if a, b := shape("outsider@example.com"), shape("unknown@example.com"); a != b || a != "invite" {
		t.Fatalf("responses differ: %q vs %q", a, b)
	}
	var member bool
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM org_members WHERE user_id=$1)`, outsider).Scan(&member))
	if member {
		t.Fatal("existing user added without accepting the invite")
	}
}

// ---------- N7: sessions after password changes ----------

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	e := newEnv(t)
	current, other := e.session(e.member), e.session(e.member)
	rec := e.call("POST", "/ui-api/me/password", current, map[string]string{"current": "", "new": "a new password"})
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if e.call("GET", "/ui-api/me", current, nil).Code != 200 {
		t.Fatal("current session ended")
	}
	if e.call("GET", "/ui-api/me", other, nil).Code != http.StatusUnauthorized {
		t.Fatal("other session still valid")
	}
}

func TestAdminResetEndsSessions(t *testing.T) {
	e := newEnv(t)
	e.exec(`UPDATE users SET is_admin=true WHERE id=$1`, e.owner.ID)
	admin := e.session(e.owner)
	e.session(e.member)
	e.session(e.member)
	if rec := e.call("PUT", "/ui-api/users/"+itoa(e.member.ID), admin, map[string]any{"name": "Max"}); rec.Code != 200 || e.sessionCount(e.member) != 2 {
		t.Fatalf("plain update: status %d, %d sessions", rec.Code, e.sessionCount(e.member))
	}
	if rec := e.call("PUT", "/ui-api/users/"+itoa(e.member.ID), admin, map[string]any{"password": "reset password"}); rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if n := e.sessionCount(e.member); n != 0 {
		t.Fatalf("%d sessions after reset", n)
	}
	e.session(e.member)
	e.call("PUT", "/ui-api/users/"+itoa(e.member.ID), admin, map[string]any{"isActive": false})
	if n := e.sessionCount(e.member); n != 0 {
		t.Fatalf("%d sessions after deactivation", n)
	}
	// Resetting one's own password keeps the current session.
	e.call("PUT", "/ui-api/users/"+itoa(e.owner.ID), admin, map[string]any{"password": "reset password"})
	if e.call("GET", "/ui-api/me", admin, nil).Code != 200 {
		t.Fatal("admin logged out by own reset")
	}
}

// ---------- N8: security headers ----------

func TestSPASecurityHeaders(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	e.must(os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html>"), 0o644))
	e.must(os.MkdirAll(filepath.Join(dir, "assets"), 0o755))
	e.must(os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("1"), 0o644))
	e.s.cfg.StaticDir = dir
	for _, path := range []string{"/", "/o/acme/issues", "/assets/app.js"} {
		h := e.call("GET", path, "", nil).Header()
		if h.Get("X-Frame-Options") != "DENY" || !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "same-origin" {
			t.Fatalf("%s: headers %v", path, h)
		}
	}
}
