package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const testRedirect = "https://claude.example/api/mcp/auth_callback"

func (e *env) serve(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *env) sessionCookie(u *User) *http.Cookie {
	tok := randomToken(32)
	e.exec(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1,$2,$3)`, hashToken(tok), u.ID, time.Now().Add(time.Hour))
	return &http.Cookie{Name: sessionCookie, Value: tok}
}

func (e *env) register(body string) map[string]any {
	e.t.Helper()
	rec := e.serve(httptest.NewRequest("POST", "/oauth/register", strings.NewReader(body)))
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	return out
}

func pkcePair() (verifier, challenge string) {
	verifier = randomToken(40)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// authorize runs the consent page as u and returns the redirect to the client.
func (e *env) authorize(u *User, clientID, challenge string, extra url.Values, decision string) *url.URL {
	e.t.Helper()
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {testRedirect},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"xyz"}}
	for k, v := range extra {
		q[k] = v
	}
	sess := e.sessionCookie(u)
	req := httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil)
	req.AddCookie(sess)
	rec := e.serve(req)
	if rec.Code != 200 {
		e.t.Fatalf("consent page: %d %s", rec.Code, rec.Body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://claude.example") {
		e.t.Fatalf("csp %q", csp)
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if m == nil {
		e.t.Fatalf("no csrf field in %s", rec.Body)
	}
	form := url.Values{}
	for k, v := range q {
		form[k] = v
	}
	form.Set("csrf", m[1])
	form.Set("decision", decision)
	req = httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sess)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec = e.serve(req)
	if rec.Code != http.StatusFound {
		e.t.Fatalf("consent: %d %s", rec.Code, rec.Body)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	return loc
}

func (e *env) oauthTokenReq(form url.Values) (int, map[string]any) {
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := e.serve(req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e *env) bearer(method, path, tok, body string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	return e.serve(req).Code
}

func TestOAuthDiscovery(t *testing.T) {
	e := newEnv(t)
	rec := e.serve(httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	if want := `resource_metadata="http://faultline.test/.well-known/oauth-protected-resource/mcp"`; !strings.Contains(rec.Header().Get("WWW-Authenticate"), want) {
		t.Fatalf("WWW-Authenticate %q", rec.Header().Get("WWW-Authenticate"))
	}
	var prm map[string]any
	rec = e.serve(httptest.NewRequest("GET", protectedResourcePath, nil))
	json.Unmarshal(rec.Body.Bytes(), &prm)
	if prm["resource"] != "http://faultline.test/mcp" || prm["authorization_servers"].([]any)[0] != "http://faultline.test" {
		t.Fatalf("resource metadata %v", prm)
	}
	var asm map[string]any
	rec = e.serve(httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil))
	json.Unmarshal(rec.Body.Bytes(), &asm)
	if asm["token_endpoint"] != "http://faultline.test/oauth/token" || asm["registration_endpoint"] != "http://faultline.test/oauth/register" {
		t.Fatalf("server metadata %v", asm)
	}
	// Other well-known documents are a JSON 404, not the web app.
	rec = e.serve(httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	if rec.Code != 404 || !strings.Contains(rec.Header().Get("Content-Type"), "json") {
		t.Fatalf("openid-configuration: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestOAuthRegisterValidation(t *testing.T) {
	e := newEnv(t)
	for _, body := range []string{
		`{}`,
		`{"redirect_uris":["http://evil.example/cb"]}`,
		`{"redirect_uris":["https://x.example/cb#frag"]}`,
		`{"redirect_uris":["javascript:alert(1)"]}`,
		`{"redirect_uris":["https://x.example/cb"],"token_endpoint_auth_method":"private_key_jwt"}`,
		`{"redirect_uris":["https://x.example/cb"],"grant_types":["client_credentials"]}`,
	} {
		rec := e.serve(httptest.NewRequest("POST", "/oauth/register", strings.NewReader(body)))
		if rec.Code != 400 {
			t.Errorf("%s: status %d", body, rec.Code)
		}
	}
	c := e.register(`{"redirect_uris":["http://127.0.0.1:33418/callback"],"token_endpoint_auth_method":"none","client_name":"Local"}`)
	if c["client_secret"] != nil {
		t.Fatalf("public client got a secret: %v", c)
	}
	c = e.register(`{"redirect_uris":["https://x.example/cb"]}`)
	if c["client_secret"] == nil || c["token_endpoint_auth_method"] != "client_secret_basic" {
		t.Fatalf("default client: %v", c)
	}
}

func TestOAuthFlow(t *testing.T) {
	e := newEnv(t)
	client := e.register(`{"redirect_uris":["` + testRedirect + `"],"token_endpoint_auth_method":"none","client_name":"Claude",
		"grant_types":["authorization_code","refresh_token"]}`)
	id := client["client_id"].(string)
	verifier, challenge := pkcePair()

	// Without a session the browser goes to the login page and comes back.
	rec := e.serve(httptest.NewRequest("GET", "/oauth/authorize?client_id="+id+"&response_type=code&code_challenge="+challenge+"&code_challenge_method=S256", nil))
	if loc := rec.Header().Get("Location"); rec.Code != 302 || !strings.HasPrefix(loc, "/login?next=%2Foauth%2Fauthorize%3F") {
		t.Fatalf("no session: %d %q", rec.Code, loc)
	}
	// An API token cannot grant access.
	req := httptest.NewRequest("GET", "/oauth/authorize?client_id="+id+"&response_type=code&code_challenge="+challenge+"&code_challenge_method=S256", nil)
	e.exec(`INSERT INTO api_tokens (user_id, name, token_hash, token_prefix) VALUES ($1,'x',$2,'x')`, e.owner.ID, hashToken("flt_personal"))
	req.Header.Set("Authorization", "Bearer flt_personal")
	if rec := e.serve(req); rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Fatalf("token instead of session: %d", rec.Code)
	}

	loc := e.authorize(e.owner, id, challenge, nil, "allow")
	code := loc.Query().Get("code")
	if !strings.HasPrefix(loc.String(), testRedirect+"?") || code == "" || loc.Query().Get("state") != "xyz" || loc.Query().Get("iss") != "http://faultline.test" {
		t.Fatalf("redirect %s", loc)
	}

	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code}, "redirect_uri": {testRedirect}}
	// Wrong verifier: refused, and the code is spent.
	form.Set("code_verifier", strings.Repeat("a", 43))
	if st, out := e.oauthTokenReq(form); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", st, out)
	}
	form.Set("code_verifier", verifier)
	if st, _ := e.oauthTokenReq(form); st != 400 {
		t.Fatalf("spent code accepted: %d", st)
	}

	loc = e.authorize(e.owner, id, challenge, nil, "allow")
	form.Set("code", loc.Query().Get("code"))
	st, tok := e.oauthTokenReq(form)
	if st != 200 || tok["token_type"] != "Bearer" || tok["refresh_token"] == nil {
		t.Fatalf("token: %d %v", st, tok)
	}
	if st, _ := e.oauthTokenReq(form); st != 400 {
		t.Fatalf("code used twice: %d", st)
	}
	access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)

	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	if c := e.bearer("POST", "/mcp", access, ping); c != 200 {
		t.Fatalf("mcp with access token: %d", c)
	}
	// The access token is for /mcp only.
	if c := e.bearer("GET", "/api/0/organizations/", access, ""); c != 401 {
		t.Fatalf("api with oauth token: %d", c)
	}
	if c := e.bearer("GET", "/ui-api/me", access, ""); c != 401 {
		t.Fatalf("ui-api with oauth token: %d", c)
	}

	// Refresh rotates both tokens.
	st, tok2 := e.oauthTokenReq(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}})
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, tok2)
	}
	if c := e.bearer("POST", "/mcp", access, ping); c != 401 {
		t.Fatalf("old access token after refresh: %d", c)
	}
	if c := e.bearer("POST", "/mcp", tok2["access_token"].(string), ping); c != 200 {
		t.Fatalf("new access token: %d", c)
	}
	// Another client cannot use the refresh token.
	other := e.register(`{"redirect_uris":["` + testRedirect + `"],"token_endpoint_auth_method":"none"}`)
	if st, _ := e.oauthTokenReq(url.Values{"grant_type": {"refresh_token"}, "client_id": {other["client_id"].(string)}, "refresh_token": {tok2["refresh_token"].(string)}}); st != 400 {
		t.Fatalf("refresh by other client: %d", st)
	}

	// An expired access token is refused.
	e.exec(`UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE oauth_client_id=$1`, id)
	if c := e.bearer("POST", "/mcp", tok2["access_token"].(string), ping); c != 401 {
		t.Fatalf("expired access token: %d", c)
	}

	// Deleting the token under Settings → API tokens ends the grant.
	e.exec(`DELETE FROM api_tokens WHERE oauth_client_id=$1`, id)
	if st, _ := e.oauthTokenReq(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {tok2["refresh_token"].(string)}}); st != 400 {
		t.Fatalf("refresh after revocation: %d", st)
	}
}

func TestOAuthConsentAndClients(t *testing.T) {
	e := newEnv(t)
	client := e.register(`{"redirect_uris":["` + testRedirect + `"],"client_name":"Claude","grant_types":["authorization_code","refresh_token"]}`)
	id, secret := client["client_id"].(string), client["client_secret"].(string)
	verifier, challenge := pkcePair()

	loc := e.authorize(e.member, id, challenge, nil, "deny")
	if loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" {
		t.Fatalf("deny: %s", loc)
	}

	// Unknown redirect URI: error page, no redirect.
	sess := e.sessionCookie(e.member)
	req := httptest.NewRequest("GET", "/oauth/authorize?response_type=code&client_id="+id+"&redirect_uri="+url.QueryEscape("https://evil.example/cb")+
		"&code_challenge="+challenge+"&code_challenge_method=S256", nil)
	req.AddCookie(sess)
	if rec := e.serve(req); rec.Code != 400 || rec.Header().Get("Location") != "" {
		t.Fatalf("foreign redirect uri: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Invalid requests are shown on Faultline's error page, never redirected
	// (anyone can register a client: that would be an open redirect).
	for _, q := range []string{
		"response_type=code&client_id=" + id, // no PKCE
		"response_type=token&client_id=" + id + "&code_challenge=" + challenge + "&code_challenge_method=S256", // wrong type
		"response_type=code&client_id=" + id + "&code_challenge=" + challenge + "&code_challenge_method=S256&scope=admin",
	} {
		for _, withSession := range []bool{false, true} {
			req = httptest.NewRequest("GET", "/oauth/authorize?"+q, nil)
			if withSession {
				req.AddCookie(sess)
			}
			if rec := e.serve(req); rec.Code != 400 || rec.Header().Get("Location") != "" {
				t.Fatalf("%s (session %v): %d %q", q, withSession, rec.Code, rec.Header().Get("Location"))
			}
		}
	}
	// The consent token of another session does not work.
	other := httptest.NewRequest("GET", "/", nil)
	other.AddCookie(e.sessionCookie(e.member))
	foreign := consentToken(other, id)
	// Consent POST without the CSRF cookie is refused.
	for _, csrf := range []string{"guess", foreign} {
		form := url.Values{"response_type": {"code"}, "client_id": {id}, "redirect_uri": {testRedirect}, "code_challenge": {challenge},
			"code_challenge_method": {"S256"}, "csrf": {csrf}, "decision": {"allow"}}
		req = httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(sess)
		if rec := e.serve(req); rec.Code != 403 {
			t.Fatalf("consent with csrf %q: %d", csrf, rec.Code)
		}
	}

	// A read-only grant: write tools are hidden and refused.
	loc = e.authorize(e.member, id, challenge, url.Values{"scope": {"mcp:read"}}, "allow")
	tf := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier}}
	if st, _ := e.oauthTokenReq(tf); st != 401 {
		t.Fatalf("confidential client without secret: %d", st)
	}
	loc = e.authorize(e.member, id, challenge, url.Values{"scope": {"mcp:read"}}, "allow")
	tf.Set("code", loc.Query().Get("code"))
	req = httptest.NewRequest("POST", "/oauth/token", strings.NewReader(tf.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	rec := e.serve(req)
	var tok map[string]any
	json.Unmarshal(rec.Body.Bytes(), &tok)
	if rec.Code != 200 || tok["scope"] != "mcp:read" {
		t.Fatalf("token with basic auth: %d %v", rec.Code, tok)
	}
	var readOnly bool
	e.must(e.s.pool.QueryRow(t.Context(), `SELECT read_only FROM api_tokens WHERE token_hash=$1`, hashToken(tok["access_token"].(string))).Scan(&readOnly))
	if !readOnly {
		t.Fatal("mcp:read grant is not read-only")
	}

	// Revocation ends the grant.
	rv := url.Values{"token": {tok["refresh_token"].(string)}, "client_id": {id}, "client_secret": {secret}}
	req = httptest.NewRequest("POST", "/oauth/revoke", strings.NewReader(rv.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if rec := e.serve(req); rec.Code != 200 {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if c := e.bearer("POST", "/mcp", tok["access_token"].(string), `{"jsonrpc":"2.0","id":1,"method":"ping"}`); c != 401 {
		t.Fatalf("access token after revoke: %d", c)
	}

	// Cleanup removes unused registrations after a day.
	e.exec(`UPDATE oauth_clients SET created_at = now() - interval '2 days'`)
	e.exec(`UPDATE oauth_codes SET expires_at = now() - interval '1 second'`)
	e.s.oauthCleanup(t.Context())
	var n int
	e.must(e.s.pool.QueryRow(t.Context(), `SELECT count(*) FROM oauth_clients`).Scan(&n))
	if n != 0 {
		t.Fatalf("%d unused clients left", n)
	}
}

func TestOAuthRegistrationLimitPerIP(t *testing.T) {
	e := newEnv(t)
	body := `{"redirect_uris":["https://x.example/cb"],"token_endpoint_auth_method":"none"}`
	for i := 0; i < oauthMaxRegistrationsPerIPPerHour; i++ {
		e.register(body)
	}
	if rec := e.serve(httptest.NewRequest("POST", "/oauth/register", strings.NewReader(body))); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("registration over the limit: %d", rec.Code)
	}
	// Another address may still register.
	req := httptest.NewRequest("POST", "/oauth/register", strings.NewReader(body))
	req.RemoteAddr = "192.0.2.7:4242"
	if rec := e.serve(req); rec.Code != http.StatusCreated {
		t.Fatalf("other address: %d", rec.Code)
	}
}
