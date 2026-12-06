package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/config"
)

func authCount(e *env, sql string, args ...any) int {
	e.t.Helper()
	var n int
	e.must(e.s.pool.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

func authCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestConfig(t *testing.T) {
	e := newEnv(t)
	cfg := decode[map[string]any](t, e.call("GET", "/ui-api/config", "", nil))
	if cfg["baseUrl"] != "http://faultline.test" || cfg["smtp"] != true || cfg["oidc"] != false || cfg["needsSetup"] != false || cfg["localLogin"] != false {
		t.Fatalf("config %v", cfg)
	}

	e.s.cfg.LocalLogin = true
	e.s.cfg.OIDC = config.OIDC{Issuer: "https://idp.example", Name: "Corp SSO"}
	e.exec(`DELETE FROM users`)
	cfg = decode[map[string]any](t, e.call("GET", "/ui-api/config", "", nil))
	if cfg["needsSetup"] != true || cfg["localLogin"] != true || cfg["oidc"] != true || cfg["oidcName"] != "Corp SSO" {
		t.Fatalf("empty instance config %v", cfg)
	}
}

func TestLogout(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.owner)
	other := e.session(e.owner)

	rec := e.call("POST", "/ui-api/auth/logout", sess, nil)
	if rec.Code != 200 {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
	if c := authCookie(rec, sessionCookie); c == nil || c.Value != "" || c.MaxAge >= 0 {
		t.Fatalf("session cookie not cleared: %+v", c)
	}
	if n := e.sessionCount(e.owner); n != 1 {
		t.Fatalf("%d sessions left, want only the other one", n)
	}
	if rec := e.call("GET", "/ui-api/me", sess, nil); rec.Code != 401 {
		t.Fatalf("old session still works: %d", rec.Code)
	}
	if rec := e.call("GET", "/ui-api/me", other, nil); rec.Code != 200 {
		t.Fatalf("other session was logged out: %d", rec.Code)
	}
	if rec := e.call("POST", "/ui-api/auth/logout", "", nil); rec.Code != 200 {
		t.Fatalf("logout without session: %d", rec.Code)
	}
}

func TestSetup(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.SessionTTL = time.Hour
	valid := map[string]any{"email": " first@example.com ", "name": " First ", "password": "correct horse", "orgName": "Initech Corp"}

	if rec := e.call("POST", "/ui-api/setup", "", valid); rec.Code != 403 {
		t.Fatalf("setup with local login disabled: %d", rec.Code)
	}
	e.s.cfg.LocalLogin = true
	if rec := e.call("POST", "/ui-api/setup", "", valid); rec.Code != 409 {
		t.Fatalf("setup with existing users: %d %s", rec.Code, rec.Body)
	}

	e.exec(`DELETE FROM users`)
	e.exec(`DELETE FROM organizations WHERE slug='acme'`)

	// Without the token from the log nobody can claim the instance.
	if rec := e.call("POST", "/ui-api/setup", "", valid); rec.Code != 403 {
		t.Fatalf("setup before PrepareSetup: %d %s", rec.Code, rec.Body)
	}
	e.s.PrepareSetup(context.Background())
	tok := e.s.setupToken
	if e.s.PrepareSetup(context.Background()); e.s.setupToken != tok {
		t.Fatal("PrepareSetup replaced the token")
	}
	if len(tok) < 20 {
		t.Fatalf("setup token %q", tok)
	}
	for _, bad := range []string{"", "wrong", tok[:len(tok)-1]} {
		in := maps.Clone(valid)
		in["token"] = bad
		if rec := e.call("POST", "/ui-api/setup", "", in); rec.Code != 403 {
			t.Fatalf("setup with token %q: %d", bad, rec.Code)
		}
	}
	valid["token"] = tok
	for _, in := range []map[string]any{
		{"email": "nope", "password": "correct horse", "token": tok},
		{"email": "@", "password": "correct horse", "token": tok},
		{"email": "Jane <a@example.com>", "password": "correct horse", "token": tok},
		{"email": strings.Repeat("a", 250) + "@example.com", "password": "correct horse", "token": tok},
		{"email": "a@example.com", "name": strings.Repeat("ä", 201), "password": "correct horse", "token": tok},
		{"email": "a@example.com", "orgName": strings.Repeat("x", 201), "password": "correct horse", "token": tok},
		{"email": "a@example.com", "name": "Ja\x00ne", "password": "correct horse", "token": tok},
		{"email": "a@example.com", "orgName": "Ini\x00tech", "password": "correct horse", "token": tok},
		{"email": "a@example.com", "orgName": "Ini\ntech", "password": "correct horse", "token": tok},
		{"email": "a\x00@example.com", "password": "correct horse", "token": tok},
		{"email": "a@example.com", "password": "short", "token": tok},
		{"email": "a@example.com", "password": strings.Repeat("x", 73), "token": tok},
	} {
		if rec := e.call("POST", "/ui-api/setup", "", in); rec.Code != 400 {
			t.Fatalf("setup %v: %d %s", in, rec.Code, rec.Body)
		}
	}
	if n := authCount(e, `SELECT count(*) FROM users`); n != 0 {
		t.Fatalf("invalid setup created %d users", n)
	}

	rec := e.call("POST", "/ui-api/setup", "", valid)
	if rec.Code != 200 {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	c := authCookie(rec, sessionCookie)
	if c == nil || c.Value == "" {
		t.Fatal("setup did not log the user in")
	}
	me := decode[User](t, e.call("GET", "/ui-api/me", c.Value, nil))
	if me.Email != "first@example.com" || me.Name != "First" || !me.IsAdmin || !me.HasPassword {
		t.Fatalf("first user %+v", me)
	}
	var slug, name, role string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT o.slug, o.name, m.role FROM organizations o
		JOIN org_members m ON m.org_id=o.id WHERE m.user_id=$1`, me.ID).Scan(&slug, &name, &role))
	if slug != "initech-corp" || name != "Initech Corp" || role != "owner" {
		t.Fatalf("org %s/%s role %s", slug, name, role)
	}
	if n := authCount(e, `SELECT count(*) FROM team_members tm JOIN teams t ON t.id=tm.team_id WHERE tm.user_id=$1 AND t.slug='default'`, me.ID); n != 1 {
		t.Fatal("first user not in the default team")
	}

	if e.s.setupToken != "" {
		t.Fatal("setup token still valid after setup")
	}
	again := map[string]any{"email": "second@example.com", "password": "correct horse", "token": tok}
	if rec := e.call("POST", "/ui-api/setup", "", again); rec.Code != 409 {
		t.Fatalf("second setup: %d", rec.Code)
	}
	if n := authCount(e, `SELECT count(*) FROM users`); n != 1 {
		t.Fatalf("%d users after second setup", n)
	}
}

func TestUpdateMe(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.member)

	if rec := e.call("PUT", "/ui-api/me", "", map[string]any{"name": "X"}); rec.Code != 401 {
		t.Fatalf("unauthenticated: %d", rec.Code)
	}
	req := httptest.NewRequest("PUT", "/ui-api/me", strings.NewReader(`{"name":"X"}`))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("without csrf header: %d", rec.Code)
	}
	if rec := e.call("PUT", "/ui-api/me", "", nil, "Authorization", "Bearer "+e.token(e.member, true)); rec.Code != 403 {
		t.Fatalf("read-only token: %d", rec.Code)
	}

	got := decode[User](t, e.call("PUT", "/ui-api/me", sess, map[string]any{"name": "  Maxine  ", "theme": "dark"}))
	if got.ID != e.member.ID || got.Name != "Maxine" || got.Theme != "dark" {
		t.Fatalf("updated %+v", got)
	}
	got = decode[User](t, e.call("PUT", "/ui-api/me", sess, map[string]any{"theme": "light"}))
	if got.Name != "Maxine" || got.Theme != "light" || got.FullWidth {
		t.Fatalf("partial update %+v", got)
	}
	got = decode[User](t, e.call("PUT", "/ui-api/me", sess, map[string]any{"fullWidth": true}))
	if got.Theme != "light" || !got.FullWidth {
		t.Fatalf("partial update %+v", got)
	}

	for _, body := range []any{map[string]any{"theme": "neon"}, "not an object"} {
		if rec := e.call("PUT", "/ui-api/me", sess, body); rec.Code != 400 {
			t.Fatalf("PUT %v: %d %s", body, rec.Code, rec.Body)
		}
	}
	var name, theme string
	var fullWidth bool
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT name, theme, full_width FROM users WHERE id=$1`, e.member.ID).Scan(&name, &theme, &fullWidth))
	if name != "Maxine" || theme != "light" || !fullWidth {
		t.Fatalf("stored %q %q %v", name, theme, fullWidth)
	}
	var ownerName string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT name FROM users WHERE id=$1`, e.owner.ID).Scan(&ownerName))
	if ownerName != "Olivia Owner" {
		t.Fatalf("other user renamed to %q", ownerName)
	}
}

type apiToken struct {
	ID       int64
	Name     string
	Prefix   string
	ReadOnly bool
}

func TestAPITokens(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.member)
	ownerSess := e.session(e.owner)

	for _, c := range []struct{ method, path string }{{"GET", "/ui-api/tokens"}, {"POST", "/ui-api/tokens"}, {"DELETE", "/ui-api/tokens/1"}} {
		if rec := e.call(c.method, c.path, "", map[string]any{"name": "x"}); rec.Code != 401 {
			t.Fatalf("%s %s unauthenticated: %d", c.method, c.path, rec.Code)
		}
	}
	for _, body := range []any{map[string]any{"name": "  "}, map[string]any{}, "x"} {
		if rec := e.call("POST", "/ui-api/tokens", sess, body); rec.Code != 400 {
			t.Fatalf("create %v: %d", body, rec.Code)
		}
	}

	rec := e.call("POST", "/ui-api/tokens", sess, map[string]any{"name": " deploy ", "readOnly": true})
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	created := decode[struct {
		ID    int64
		Token string
	}](t, rec)
	if !strings.HasPrefix(created.Token, "flt_") || len(created.Token) != 4+64 {
		t.Fatalf("token %q", created.Token)
	}
	ownerTok := decode[struct{ ID int64 }](t, e.call("POST", "/ui-api/tokens", ownerSess, map[string]any{"name": "owner"}))

	list := decode[[]apiToken](t, e.call("GET", "/ui-api/tokens", sess, nil))
	if len(list) != 1 || list[0].ID != created.ID || list[0].Name != "deploy" || !list[0].ReadOnly || list[0].Prefix != created.Token[:12] {
		t.Fatalf("list %+v", list)
	}
	if strings.Contains(e.call("GET", "/ui-api/tokens", sess, nil).Body.String(), created.Token) {
		t.Fatal("token list leaks the secret")
	}

	bearer := []string{"Authorization", "Bearer " + created.Token}
	me := decode[User](t, e.call("GET", "/ui-api/me", "", nil, bearer...))
	if me.ID != e.member.ID {
		t.Fatalf("token authenticates as %d", me.ID)
	}
	if rec := e.call("POST", "/ui-api/tokens", "", map[string]any{"name": "more"}, bearer...); rec.Code != 403 {
		t.Fatalf("read-only token created a token: %d", rec.Code)
	}

	if rec := e.call("DELETE", "/ui-api/tokens/"+itoa(ownerTok.ID), sess, nil); rec.Code != 204 {
		t.Fatalf("delete foreign token: %d", rec.Code)
	}
	if n := authCount(e, `SELECT count(*) FROM api_tokens WHERE id=$1`, ownerTok.ID); n != 1 {
		t.Fatal("member deleted the owner's token")
	}
	if rec := e.call("DELETE", "/ui-api/tokens/"+itoa(created.ID), sess, nil); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if n := authCount(e, `SELECT count(*) FROM api_tokens WHERE user_id=$1`, e.member.ID); n != 0 {
		t.Fatalf("%d tokens left", n)
	}
	if rec := e.call("GET", "/ui-api/me", "", nil, bearer...); rec.Code != 401 {
		t.Fatalf("deleted token still works: %d", rec.Code)
	}
}

func TestAdminUsers(t *testing.T) {
	e := newEnv(t)
	e.exec(`UPDATE users SET is_admin=true WHERE id=$1`, e.owner.ID)
	admin := e.session(e.owner)
	member := e.session(e.member)

	for _, c := range []struct{ method, path string }{{"GET", "/ui-api/users"}, {"POST", "/ui-api/users"}, {"DELETE", "/ui-api/users/" + itoa(e.member.ID)}} {
		if rec := e.call(c.method, c.path, "", map[string]any{"email": "x@example.com"}); rec.Code != 401 {
			t.Fatalf("%s %s unauthenticated: %d", c.method, c.path, rec.Code)
		}
		if rec := e.call(c.method, c.path, member, map[string]any{"email": "x@example.com"}); rec.Code != 403 {
			t.Fatalf("%s %s as non-admin: %d", c.method, c.path, rec.Code)
		}
	}
	if n := authCount(e, `SELECT count(*) FROM users`); n != 2 {
		t.Fatalf("%d users after rejected requests", n)
	}

	list := decode[[]User](t, e.call("GET", "/ui-api/users", admin, nil))
	if len(list) != 2 || list[0].Email != "member@example.com" || list[1].Email != "owner@example.com" || !list[1].IsAdmin {
		t.Fatalf("users %+v", list)
	}
	if strings.Contains(strings.ToLower(e.call("GET", "/ui-api/users", admin, nil).Body.String()), "password_hash") {
		t.Fatal("user list exposes password hashes")
	}

	for _, in := range []map[string]any{
		{"email": "invalid"},
		{"email": "short@example.com", "password": "short"},
		{"email": "MEMBER@example.com"},
	} {
		if rec := e.call("POST", "/ui-api/users", admin, in); rec.Code != 400 {
			t.Fatalf("create %v: %d %s", in, rec.Code, rec.Body)
		}
	}

	rec := e.call("POST", "/ui-api/users", admin, map[string]any{"email": " new@example.com ", "name": " Nina ", "password": "correct horse",
		"isAdmin": true, "org": "acme", "role": "bogus"})
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	nu := decode[User](t, rec)
	if nu.Email != "new@example.com" || nu.Name != "Nina" || !nu.IsAdmin || !nu.HasPassword || !nu.IsActive {
		t.Fatalf("created %+v", nu)
	}
	var role string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT role FROM org_members WHERE org_id=$1 AND user_id=$2`, e.org.ID, nu.ID).Scan(&role))
	if role != "member" {
		t.Fatalf("role %q, want member for an unknown role", role)
	}

	plain := decode[User](t, e.call("POST", "/ui-api/users", admin, map[string]any{"email": "sso@example.com", "org": "acme", "role": "admin"}))
	if plain.HasPassword || plain.IsAdmin {
		t.Fatalf("passwordless user %+v", plain)
	}
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT role FROM org_members WHERE org_id=$1 AND user_id=$2`, e.org.ID, plain.ID).Scan(&role))
	if role != "admin" {
		t.Fatalf("role %q, want admin", role)
	}

	if rec := e.call("DELETE", "/ui-api/users/"+itoa(e.owner.ID), admin, nil); rec.Code != 400 {
		t.Fatalf("delete self: %d", rec.Code)
	}
	if rec := e.call("DELETE", "/ui-api/users/999999", admin, nil); rec.Code != 404 {
		t.Fatalf("delete unknown: %d", rec.Code)
	}
	if rec := e.call("DELETE", "/ui-api/users/"+itoa(e.member.ID), admin, nil); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if n := authCount(e, `SELECT count(*) FROM users WHERE id=$1`, e.member.ID); n != 0 {
		t.Fatal("user not deleted")
	}
	if n := e.sessionCount(e.member); n != 0 {
		t.Fatalf("%d sessions of the deleted user remain", n)
	}
	if rec := e.call("GET", "/ui-api/me", member, nil); rec.Code != 401 {
		t.Fatalf("deleted user's session still works: %d", rec.Code)
	}
}

// ---------- OIDC ----------

func TestOIDCNotConfigured(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/auth/oidc/login", "/auth/oidc/callback?code=x&state=y"} {
		rec := e.call("GET", path, "", nil)
		if rec.Code != 302 || rec.Header().Get("Location") != "/login?error=SSO+is+not+configured" {
			t.Fatalf("%s: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}

	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	e.s.oidc = &oidcClient{cfg: config.OIDC{Issuer: down.URL, ClientID: "faultline"}}
	for _, path := range []string{"/auth/oidc/login", "/auth/oidc/callback?code=x&state=y"} {
		rec := e.call("GET", path, "", nil)
		if rec.Code != 302 || rec.Header().Get("Location") != "/login?error=SSO+provider+unavailable" {
			t.Fatalf("%s with IdP down: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
		if authCookie(rec, oidcStateCookie) != nil {
			t.Fatalf("%s set a state cookie although the IdP is down", path)
		}
	}
}

// fakeIdP is a minimal OpenID provider that issues RS256 id tokens.
type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any // id token claims; "nonce" is taken from the last authorize request unless set
	nonce  string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{key: key, claims: map[string]any{}}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	b64 := base64.RawURLEncoding.EncodeToString
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize", "token_endpoint": p.srv.URL + "/token",
			"jwks_uri": p.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code") != "good-code" || r.FormValue("code_verifier") == "" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims := map[string]any{"iss": p.srv.URL, "aud": "faultline", "sub": "sub-1",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": p.nonce}
		for k, v := range p.claims {
			claims[k] = v
		}
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
		payload, _ := json.Marshal(claims)
		signed := b64(header) + "." + b64(payload)
		sum := sha256.Sum256([]byte(signed))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": signed + "." + b64(sig)})
	})
	return p
}

// oidcEnv configures SSO against a fake IdP and starts a login, returning the
// state cookie and the state parameter sent to the IdP.
func oidcEnv(t *testing.T) (*env, *fakeIdP) {
	e := newEnv(t)
	p := newFakeIdP(t)
	e.s.cfg.SessionTTL = time.Hour
	e.s.cfg.DefaultOrg = "acme"
	e.s.cfg.OIDC = config.OIDC{Issuer: p.srv.URL, ClientID: "faultline", ClientSecret: "secret",
		RedirectURL: "http://faultline.test/auth/oidc/callback", Scopes: []string{"openid", "email"}, AutoCreate: true}
	e.s.oidc = &oidcClient{cfg: e.s.cfg.OIDC}
	return e, p
}

func oidcStart(t *testing.T, e *env, p *fakeIdP, next string) (*http.Cookie, string) {
	t.Helper()
	rec := e.call("GET", "/auth/oidc/login?next="+url.QueryEscape(next), "", nil)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 302 || err != nil || !strings.HasPrefix(loc.String(), p.srv.URL+"/authorize?") {
		t.Fatalf("login: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	q := loc.Query()
	c := authCookie(rec, oidcStateCookie)
	if c == nil || !c.HttpOnly || c.Path != "/auth/oidc/" {
		t.Fatalf("state cookie %+v", c)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(c.Value)
	var st oidcState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if q.Get("state") != st.State || q.Get("nonce") != st.Nonce || q.Get("client_id") != "faultline" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("redirect_uri") != "http://faultline.test/auth/oidc/callback" {
		t.Fatalf("authorize query %v for state %+v", q, st)
	}
	p.nonce = st.Nonce
	return c, st.State
}

func oidcCallbackReq(e *env, query string, c *http.Cookie) *httptest.ResponseRecorder {
	var hdr []string
	if c != nil {
		hdr = []string{"Cookie", c.Name + "=" + c.Value}
	}
	return e.call("GET", "/auth/oidc/callback?"+query, "", nil, hdr...)
}

func loginErrorOf(rec *httptest.ResponseRecorder) string {
	loc, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 302 || err != nil || loc.Path != "/login" {
		return ""
	}
	return loc.Query().Get("error")
}

func TestOIDCLogin(t *testing.T) {
	e, p := oidcEnv(t)
	p.claims = map[string]any{"email": "sso@example.com", "email_verified": true, "name": "Sam SSO"}
	c, state := oidcStart(t, e, p, "/issues?project=web")

	rec := oidcCallbackReq(e, "code=good-code&state="+url.QueryEscape(state), c)
	if rec.Code != 302 || rec.Header().Get("Location") != "/issues?project=web" {
		t.Fatalf("callback: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if sc := authCookie(rec, oidcStateCookie); sc == nil || sc.MaxAge >= 0 {
		t.Fatal("state cookie not cleared")
	}
	sess := authCookie(rec, sessionCookie)
	if sess == nil || sess.Value == "" {
		t.Fatal("no session cookie")
	}
	me := decode[User](t, e.call("GET", "/ui-api/me", sess.Value, nil))
	if me.Email != "sso@example.com" || me.Name != "Sam SSO" || !me.SSO || me.HasPassword || me.IsAdmin {
		t.Fatalf("sso user %+v", me)
	}
	var issuer, subject, role string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT u.oidc_issuer, u.oidc_subject, m.role FROM users u
		JOIN org_members m ON m.user_id=u.id AND m.org_id=$2 WHERE u.id=$1`, me.ID, e.org.ID).Scan(&issuer, &subject, &role))
	if issuer != p.srv.URL || subject != "sub-1" || role != "member" {
		t.Fatalf("stored %s %s %s", issuer, subject, role)
	}

	c, state = oidcStart(t, e, p, "//evil.example/x")
	rec = oidcCallbackReq(e, "code=good-code&state="+url.QueryEscape(state), c)
	if rec.Code != 302 || rec.Header().Get("Location") != "/" {
		t.Fatalf("second login with unsafe next: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if n := authCount(e, `SELECT count(*) FROM users WHERE oidc_subject='sub-1'`); n != 1 {
		t.Fatalf("%d users for one subject", n)
	}
}

func TestOIDCCallbackRejects(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		setup  func(e *env, p *fakeIdP)
		query  func(state string) string
		cookie func(c *http.Cookie) *http.Cookie
		want   string
	}{
		{name: "idp error", query: func(string) string { return "error=access_denied" }, want: "SSO error: access_denied"},
		{name: "no state cookie", cookie: func(*http.Cookie) *http.Cookie { return nil }, want: "SSO session expired, please try again"},
		{name: "state mismatch", query: func(string) string { return "code=good-code&state=forged" }, want: "invalid SSO state"},
		{name: "empty state", query: func(string) string { return "code=good-code" }, want: "invalid SSO state"},
		{name: "garbage cookie", cookie: func(c *http.Cookie) *http.Cookie { return &http.Cookie{Name: c.Name, Value: "!!!"} }, want: "invalid SSO state"},
		{name: "cookie without state", cookie: func(c *http.Cookie) *http.Cookie {
			return &http.Cookie{Name: c.Name, Value: base64.RawURLEncoding.EncodeToString([]byte(`{"n":"x"}`))}
		}, query: func(string) string { return "code=good-code&state=" }, want: "invalid SSO state"},
		{name: "bad code", query: func(s string) string { return "code=bad&state=" + url.QueryEscape(s) }, want: "SSO login failed"},
		{name: "nonce mismatch", setup: func(_ *env, p *fakeIdP) { p.claims["nonce"] = "replayed" }, want: "SSO login failed"},
		{name: "wrong audience", setup: func(_ *env, p *fakeIdP) { p.claims["aud"] = "other-client" }, want: "SSO login failed"},
		{name: "expired id token", setup: func(_ *env, p *fakeIdP) { p.claims["exp"] = time.Now().Add(-time.Hour).Unix() }, want: "SSO login failed"},
		{name: "no account", setup: func(e *env, _ *fakeIdP) { e.s.cfg.OIDC.AutoCreate = false }, want: errNoAccount.Error()},
		{name: "unverified email", claims: map[string]any{"email": "x@example.com", "email_verified": false},
			want: "your SSO provider has not verified your email address; ask an admin to create your account"},
		{name: "not in allowed group", claims: map[string]any{"groups": []string{"other"}},
			setup: func(e *env, _ *fakeIdP) { e.s.cfg.OIDC.GroupsClaim, e.s.cfg.OIDC.AllowedGroup = "groups", "faultline" },
			want:  "you are not allowed to access Faultline"},
		{name: "password account not linked", claims: map[string]any{"email": "pw@example.com", "email_verified": true},
			setup: func(e *env, _ *fakeIdP) {
				e.s.cfg.OIDC.LinkByEmail = true
				e.exec(`INSERT INTO users (email, name, password_hash) VALUES ('pw@example.com', 'PW', 'x')`)
			},
			want: "an account with this email already exists and cannot be linked to SSO automatically; sign in with your password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, p := oidcEnv(t)
			for k, v := range tc.claims {
				p.claims[k] = v
			}
			if tc.setup != nil {
				tc.setup(e, p)
			}
			users := authCount(e, `SELECT count(*) FROM users`)
			c, state := oidcStart(t, e, p, "/")
			query := "code=good-code&state=" + url.QueryEscape(state)
			if tc.query != nil {
				query = tc.query(state)
			}
			if tc.cookie != nil {
				c = tc.cookie(c)
			}
			rec := oidcCallbackReq(e, query, c)
			if got := loginErrorOf(rec); got != tc.want {
				t.Fatalf("error %q, want %q (%d %q)", got, tc.want, rec.Code, rec.Header().Get("Location"))
			}
			if authCookie(rec, sessionCookie) != nil {
				t.Fatal("rejected login set a session cookie")
			}
			if n := authCount(e, `SELECT count(*) FROM sessions`); n != 0 {
				t.Fatalf("%d sessions after rejected login", n)
			}
			if n := authCount(e, `SELECT count(*) FROM users`); n != users {
				t.Fatalf("users %d -> %d", users, n)
			}
		})
	}
}

func TestPrepareSetupWithoutToken(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.LocalLogin = true
	ctx := context.Background()

	// Users exist: no token, no setup.
	e.s.PrepareSetup(ctx)
	if e.s.setupToken != "" {
		t.Fatal("setup token created although users exist")
	}

	// FAULTLINE_ADMIN_* creates the admin on startup, before PrepareSetup.
	e.exec(`DELETE FROM users`)
	e.s.cfg.AdminEmail, e.s.cfg.AdminPassword = "admin@example.com", "correct horse"
	e.must(e.s.Bootstrap(ctx))
	e.s.PrepareSetup(ctx)
	if e.s.setupToken != "" {
		t.Fatal("setup token created although the admin was bootstrapped")
	}
	if cfg := decode[map[string]any](t, e.call("GET", "/ui-api/config", "", nil)); cfg["needsSetup"] != false {
		t.Fatalf("config %v", cfg)
	}
	if rec := e.call("POST", "/ui-api/setup", "", map[string]any{"email": "x@example.com", "password": "correct horse"}); rec.Code != 409 {
		t.Fatalf("setup after bootstrap: %d", rec.Code)
	}

	// Local login disabled (OIDC only): no setup, no token.
	e.exec(`DELETE FROM users`)
	e.s.cfg.LocalLogin = false
	e.s.PrepareSetup(ctx)
	if e.s.setupToken != "" {
		t.Fatal("setup token created with local login disabled")
	}
}

// The setup token is single-use: concurrent requests with the same token
// create exactly one admin, also when the token check alone would let them all
// through (the advisory lock in insertFirstAdmin).
func TestSetupConcurrent(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.LocalLogin = true
	e.exec(`DELETE FROM users`)
	e.exec(`DELETE FROM organizations WHERE slug='acme'`)
	e.s.PrepareSetup(context.Background())
	tok := e.s.setupToken

	const n = 8
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in := map[string]any{"email": fmt.Sprintf("admin%d@example.com", i), "password": "correct horse", "token": tok}
			codes[i] = e.call("POST", "/ui-api/setup", "", in).Code
		}()
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		switch c {
		case 200:
			ok++
		case 409:
		default:
			t.Fatalf("codes %v", codes)
		}
	}
	if ok != 1 {
		t.Fatalf("%d successful setups (codes %v)", ok, codes)
	}
	if n := authCount(e, `SELECT count(*) FROM users`); n != 1 {
		t.Fatalf("%d users after concurrent setup", n)
	}
	if n := authCount(e, `SELECT count(*) FROM org_members WHERE role='owner'`); n != 1 {
		t.Fatalf("%d owners after concurrent setup", n)
	}

	// Without the token check, the insert itself admits only one admin.
	e.exec(`DELETE FROM users`)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = e.s.insertFirstAdmin(context.Background(), fmt.Sprintf("raw%d@example.com", i), "", "x")
		}()
	}
	wg.Wait()
	ok = 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
	}
	if ok != 1 || authCount(e, `SELECT count(*) FROM users`) != 1 {
		t.Fatalf("%d concurrent inserts succeeded", ok)
	}
}

// A setup that fails does not use up the token.
func TestSetupTokenSurvivesFailure(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.LocalLogin = true
	e.exec(`DELETE FROM users`)
	e.s.PrepareSetup(context.Background())
	tok := e.s.setupToken

	if rec := e.call("POST", "/ui-api/setup", "", map[string]any{"email": "a@example.com", "password": "short", "token": tok}); rec.Code != 400 {
		t.Fatalf("invalid setup: %d", rec.Code)
	}
	// A database error after the token was claimed.
	e.exec(`ALTER TABLE users ADD CONSTRAINT setup_test CHECK (email <> 'fail@example.com')`)
	if rec := e.call("POST", "/ui-api/setup", "", map[string]any{"email": "fail@example.com", "password": "correct horse", "token": tok}); rec.Code != 500 {
		t.Fatalf("failing setup: %d %s", rec.Code, rec.Body)
	}
	if e.s.setupToken != tok || e.s.setupBusy {
		t.Fatal("failed setup used up the token")
	}
	if rec := e.call("POST", "/ui-api/setup", "", map[string]any{"email": "a@example.com", "password": "correct horse", "token": tok}); rec.Code != 200 {
		t.Fatalf("setup after failures: %d %s", rec.Code, rec.Body)
	}
	if e.s.setupToken != "" {
		t.Fatal("token still valid after setup")
	}
}

// Users deleted at runtime (or a failed check on startup): the setup page
// still works, the token is created and logged when it is opened.
func TestSetupTokenOnDemand(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.LocalLogin = true
	e.s.PrepareSetup(context.Background())
	if e.s.setupToken != "" {
		t.Fatal("token although users exist")
	}
	e.exec(`DELETE FROM users`)
	e.exec(`DELETE FROM organizations WHERE slug='acme'`)
	if cfg := decode[map[string]any](t, e.call("GET", "/ui-api/config", "", nil)); cfg["needsSetup"] != true {
		t.Fatalf("config %v", cfg)
	}
	tok := e.s.setupToken
	if len(tok) < 20 {
		t.Fatalf("no token on demand: %q", tok)
	}
	e.call("GET", "/ui-api/config", "", nil)
	if e.s.setupToken != tok {
		t.Fatal("config replaced the token")
	}
	if rec := e.call("POST", "/ui-api/setup", "", map[string]any{"email": "a@example.com", "password": "correct horse", "token": tok}); rec.Code != 200 {
		t.Fatalf("setup with on-demand token: %d %s", rec.Code, rec.Body)
	}

	// Database unreachable: no setup offered, nothing logged as a token.
	e.exec(`DELETE FROM users`)
	e.s.setupToken = ""
	e.s.pool.Close()
	e.s.PrepareSetup(context.Background())
	if cfg := decode[map[string]any](t, e.call("GET", "/ui-api/config", "", nil)); cfg["needsSetup"] != false || e.s.setupToken != "" {
		t.Fatalf("config without database %v, token %q", cfg, e.s.setupToken)
	}
}

func TestVersionOnlyForSignedInUsers(t *testing.T) {
	e := newEnv(t)
	e.s.cfg.Version = "v1.2.3"
	if rec := e.call("GET", "/ui-api/version", "", nil); rec.Code != 401 {
		t.Fatalf("version without session: %d", rec.Code)
	}
	rec := e.call("GET", "/ui-api/version", e.session(e.owner), nil)
	var got map[string]string
	e.must(json.Unmarshal(rec.Body.Bytes(), &got))
	if rec.Code != 200 || got["version"] != "v1.2.3" {
		t.Fatalf("version: %d %v", rec.Code, got)
	}
	if strings.Contains(e.call("GET", "/ui-api/config", "", nil).Body.String(), "v1.2.3") {
		t.Fatal("public config shows the version")
	}
}
