package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// crossSiteForm posts what an HTML form with enctype=text/plain on another
// site can send: a JSON body, no custom headers.
func crossSiteForm(e *env, path, session, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "https://evil.example")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestCSRFPublicRoutes(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.LocalLogin, e.s.cfg.SessionTTL = true, time.Hour
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.MinCost)
	e.exec(`UPDATE users SET password_hash=$2 WHERE id=$1`, e.member.ID, string(hash))
	sessions := func() int {
		var n int
		e.must(e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM sessions`).Scan(&n))
		return n
	}

	login := `{"email":"member@example.com","password":"correct horse"}`
	rec := crossSiteForm(e, "/ui-api/auth/login", "", login)
	if rec.Code != 403 || authCookie(rec, sessionCookie) != nil || sessions() != 0 {
		t.Fatalf("cross-site login: %d, %d sessions", rec.Code, sessions())
	}
	if rec := e.call("POST", "/ui-api/auth/login", "", map[string]string{"email": "member@example.com", "password": "correct horse"}); rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}

	sess := e.session(e.member)
	before := sessions()
	if rec := crossSiteForm(e, "/ui-api/auth/logout", sess, ""); rec.Code != 403 || sessions() != before {
		t.Fatalf("cross-site logout: %d", rec.Code)
	}

	tok := randomToken(16)
	e.exec(`INSERT INTO invites (org_id, email, role, team_ids, token_hash, expires_at) VALUES ($1, 'new@example.com', 'member', '{}', $2, now() + interval '1 day')`,
		e.org.ID, hashToken(tok))
	if rec := crossSiteForm(e, "/ui-api/invites/"+tok+"/register", "", `{"name":"New","password":"correct horse"}`); rec.Code != 403 {
		t.Fatalf("cross-site register: %d %s", rec.Code, rec.Body)
	}

	e.exec(`DELETE FROM users`)
	e.exec(`DELETE FROM organizations`)
	e.s.PrepareSetup(context.Background())
	setup := `{"email":"attacker@example.com","name":"A","password":"correct horse","orgName":"Evil","token":"` + e.s.setupToken + `"}`
	if rec := crossSiteForm(e, "/ui-api/setup", "", setup); rec.Code != 403 {
		t.Fatalf("cross-site setup: %d %s", rec.Code, rec.Body)
	}
	var users int
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM users`).Scan(&users))
	if users != 0 {
		t.Fatal("cross-site request changed state")
	}
}

var uiRouteRe = regexp.MustCompile(`"(POST|PUT|PATCH|DELETE) (/ui-api/[^"]*)"`)
var pathParamRe = regexp.MustCompile(`\{[^}]+\}`)

// Every state changing UI route must reject requests without the CSRF header,
// with and without a session.
func TestCSRFAllUIRoutes(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.LocalLogin = true
	e.exec(`UPDATE users SET is_admin=true WHERE id=$1`, e.owner.ID)
	sess := e.session(e.owner)
	files, _ := filepath.Glob("*.go")
	routes := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		e.must(err)
		for _, m := range uiRouteRe.FindAllStringSubmatch(string(src), -1) {
			routes++
			path := pathParamRe.ReplaceAllString(m[2], "1")
			for _, s := range []string{sess, ""} {
				req := httptest.NewRequest(m[1], path, strings.NewReader(`{}`))
				req.Header.Set("Content-Type", "text/plain")
				if s != "" {
					req.AddCookie(&http.Cookie{Name: sessionCookie, Value: s})
				}
				rec := httptest.NewRecorder()
				e.s.Handler().ServeHTTP(rec, req)
				if rec.Code != 403 && !(s == "" && rec.Code == 401 && strings.Contains(rec.Body.String(), "authentication required")) {
					t.Errorf("%s %s (session %v): %d %s", m[1], m[2], s != "", rec.Code, rec.Body)
				}
			}
		}
	}
	if routes < 50 {
		t.Fatalf("found only %d routes", routes)
	}
}
