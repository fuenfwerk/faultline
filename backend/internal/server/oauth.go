package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// OAuth 2.1 authorization server for the MCP endpoint, as the MCP
// authorization spec describes it: clients find it through the protected
// resource metadata (RFC 9728) named in the 401 of /mcp, register themselves
// (RFC 7591), let the user sign in and agree in the browser (authorization
// code with PKCE) and get an access token plus a refresh token. Access tokens
// are rows in api_tokens bound to the client: they expire, are accepted on
// /mcp only and show up under the user's API tokens, where deleting one
// revokes the whole grant.

const (
	protectedResourcePath = "/.well-known/oauth-protected-resource/mcp"
	oauthCodeTTL          = 5 * time.Minute
	oauthAccessTTL        = time.Hour
	oauthRefreshTTL       = 30 * 24 * time.Hour
	oauthReuseGrace       = 30 * time.Second
	// oauthGrantTTL bounds a grant however often it is refreshed: after it
	// the user has to agree again.
	oauthGrantTTL = 90 * 24 * time.Hour
	// Registrations are open to anyone, so they are capped per hour and
	// unused ones are deleted after a day (see oauthCleanup).
	oauthMaxRegistrationsPerHour      = 500
	oauthMaxRegistrationsPerIPPerHour = 20
	oauthMaxRedirectURIs              = 5
	oauthMaxURILen                    = 512
)

func (s *Server) routesOAuth(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.oauthResourceMetadata)
	mux.HandleFunc("GET "+protectedResourcePath, s.oauthResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.oauthServerMetadata)
	// Anything else under /.well-known/ (e.g. openid-configuration) is not
	// there: a clear 404 instead of the HTML of the web app.
	mux.HandleFunc("/.well-known/", func(w http.ResponseWriter, r *http.Request) {
		oauthCORS(w)
		writeError(w, http.StatusNotFound, "not found")
	})
	mux.HandleFunc("POST /oauth/register", s.oauthRegister)
	mux.HandleFunc("GET /oauth/authorize", s.oauthAuthorize)
	mux.HandleFunc("POST /oauth/authorize", s.oauthAuthorize)
	mux.HandleFunc("POST /oauth/token", s.oauthToken)
	mux.HandleFunc("POST /oauth/revoke", s.oauthRevoke)
	// Browser based clients (e.g. the MCP Inspector) call these cross-origin.
	for _, p := range []string{"/oauth/register", "/oauth/token", "/oauth/revoke"} {
		mux.HandleFunc("OPTIONS "+p, func(w http.ResponseWriter, r *http.Request) {
			oauthCORS(w)
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
			w.Header().Set("Access-Control-Max-Age", "86400")
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// oauthCORS allows any origin: these endpoints use no cookies.
func oauthCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func (s *Server) mcpResource() string { return s.cfg.BaseURL + "/mcp" }

func (s *Server) oauthResourceMetadata(w http.ResponseWriter, r *http.Request) {
	oauthCORS(w)
	writeJSON(w, 200, map[string]any{
		"resource":                 s.mcpResource(),
		"resource_name":            "Faultline",
		"authorization_servers":    []string{s.cfg.BaseURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"mcp", "mcp:read"},
	})
}

func (s *Server) oauthServerMetadata(w http.ResponseWriter, r *http.Request) {
	oauthCORS(w)
	b := s.cfg.BaseURL
	writeJSON(w, 200, map[string]any{
		"issuer":                                         b,
		"authorization_endpoint":                         b + "/oauth/authorize",
		"token_endpoint":                                 b + "/oauth/token",
		"registration_endpoint":                          b + "/oauth/register",
		"revocation_endpoint":                            b + "/oauth/revoke",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_post", "client_secret_basic"},
		"revocation_endpoint_auth_methods_supported":     []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                               []string{"mcp", "mcp:read"},
		"authorization_response_iss_parameter_supported": true,
	})
}

// rateWindow counts events per key in a sliding window (in memory, per
// process).
type rateWindow struct {
	mu        sync.Mutex
	hits      map[string][]time.Time
	lastSweep time.Time
}

func (l *rateWindow) allow(key string, max int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-window)
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	if now.Sub(l.lastSweep) > time.Minute {
		l.lastSweep = now
		for k, ts := range l.hits {
			if !ts[len(ts)-1].After(cutoff) {
				delete(l.hits, k)
			}
		}
	}
	ts := l.hits[key]
	for len(ts) > 0 && !ts[0].After(cutoff) {
		ts = ts[1:]
	}
	if len(ts) >= max {
		l.hits[key] = ts
		return false
	}
	l.hits[key] = append(ts, now)
	return true
}

func oauthError(w http.ResponseWriter, code int, kind, desc string) {
	writeJSON(w, code, map[string]string{"error": kind, "error_description": desc})
}

// ---------- registration ----------

// loopbackRedirect reports whether u is an http redirect to the local
// machine (a native app listening on a port it picks at run time).
func loopbackRedirect(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// redirectURIAllowed matches a requested redirect URI against the registered
// ones exactly, except that the port of a loopback redirect may differ
// (RFC 8252 section 7.3: native apps get an ephemeral port from the OS).
func redirectURIAllowed(registered []string, raw string) bool {
	if slices.Contains(registered, raw) {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil || !loopbackRedirect(u) || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return false
	}
	for _, reg := range registered {
		ru, err := url.Parse(reg)
		if err == nil && loopbackRedirect(ru) && ru.Hostname() == u.Hostname() &&
			ru.EscapedPath() == u.EscapedPath() && ru.RawQuery == u.RawQuery {
			return true
		}
	}
	return false
}

// clientName cleans the self-chosen name shown on the consent page: no
// control or format characters (U+202E and friends reorder the text, so a
// name could pose as another one), at most 100 characters.
func clientName(raw string) string {
	name := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, raw))
	if hasControl(name) {
		name = ""
	}
	if utf8.RuneCountInString(name) > 100 {
		name = strings.TrimSpace(string([]rune(name)[:100]))
	}
	if name == "" {
		name = "MCP client"
	}
	return name
}

// validRedirectURI accepts https URLs and http on a loopback address (native
// apps, RFC 8252), without fragment or user info.
func validRedirectURI(raw string) bool {
	if raw == "" || len(raw) > oauthMaxURILen || hasControl(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || strings.Contains(raw, "#") || u.User != nil {
		return false
	}
	return u.Scheme == "https" || loopbackRedirect(u)
}

func (s *Server) oauthRegister(w http.ResponseWriter, r *http.Request) {
	oauthCORS(w)
	var in struct {
		RedirectURIs            []string `json:"redirect_uris"`
		ClientName              string   `json:"client_name"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
	}
	if err := readJSON(r, &in); err != nil {
		oauthError(w, 400, "invalid_client_metadata", "request body must be JSON client metadata")
		return
	}
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > oauthMaxRedirectURIs {
		oauthError(w, 400, "invalid_redirect_uri", "between 1 and 5 redirect_uris are required")
		return
	}
	for _, u := range in.RedirectURIs {
		if !validRedirectURI(u) {
			oauthError(w, 400, "invalid_redirect_uri", "redirect URIs must use https (or http on localhost) and have no fragment")
			return
		}
	}
	method := in.TokenEndpointAuthMethod
	if method == "" {
		method = "client_secret_basic" // RFC 7591 default
	}
	if method != "none" && method != "client_secret_post" && method != "client_secret_basic" {
		oauthError(w, 400, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}
	// RFC 7591: without grant_types a client uses authorization_code only
	// and gets no refresh token.
	if len(in.GrantTypes) == 0 {
		in.GrantTypes = []string{"authorization_code"}
	}
	for _, g := range in.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			oauthError(w, 400, "invalid_client_metadata", "unsupported grant type "+g)
			return
		}
	}
	slices.Sort(in.GrantTypes)
	in.GrantTypes = slices.Compact(in.GrantTypes)
	if !slices.Contains(in.GrantTypes, "authorization_code") {
		oauthError(w, 400, "invalid_client_metadata", "grant type authorization_code is required")
		return
	}
	if len(in.ResponseTypes) == 0 {
		in.ResponseTypes = []string{"code"}
	}
	if len(in.ResponseTypes) != 1 || in.ResponseTypes[0] != "code" {
		oauthError(w, 400, "invalid_client_metadata", "only response type code is supported")
		return
	}
	name := clientName(in.ClientName)

	if !s.oauthRegLimit.allow(s.clientIP(r), oauthMaxRegistrationsPerIPPerHour, time.Hour) {
		w.Header().Set("Retry-After", "3600")
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many client registrations from this address, try again later")
		return
	}
	ctx := r.Context()
	var recent int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM oauth_clients WHERE created_at > now() - interval '1 hour'`).Scan(&recent); err != nil {
		s.serverError(w, err)
		return
	}
	if recent >= oauthMaxRegistrationsPerHour {
		w.Header().Set("Retry-After", "600")
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many client registrations, try again later")
		return
	}
	id := "flc_" + randomHex(16)
	var secret string
	var secretHash []byte
	if method != "none" {
		secret = "fls_" + randomHex(32)
		secretHash = hashToken(secret)
	}
	var created time.Time
	if err := s.pool.QueryRow(ctx, `INSERT INTO oauth_clients (id, name, redirect_uris, secret_hash, grant_types) VALUES ($1,$2,$3,$4,$5) RETURNING created_at`,
		id, name, in.RedirectURIs, secretHash, in.GrantTypes).Scan(&created); err != nil {
		s.serverError(w, err)
		return
	}
	out := map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        created.Unix(),
		"client_name":                name,
		"redirect_uris":              in.RedirectURIs,
		"token_endpoint_auth_method": method,
		"grant_types":                in.GrantTypes,
		"response_types":             in.ResponseTypes,
	}
	if secret != "" {
		out["client_secret"] = secret
		out["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, out)
}

type oauthClient struct {
	ID           string
	Name         string
	RedirectURIs []string
	SecretHash   []byte
	GrantTypes   []string
}

func (c *oauthClient) refreshes() bool { return slices.Contains(c.GrantTypes, "refresh_token") }

func (s *Server) oauthClientByID(ctx context.Context, id string) (*oauthClient, error) {
	c := &oauthClient{}
	err := s.pool.QueryRow(ctx, `SELECT id, name, redirect_uris, secret_hash, grant_types FROM oauth_clients WHERE id=$1`, id).
		Scan(&c.ID, &c.Name, &c.RedirectURIs, &c.SecretHash, &c.GrantTypes)
	return c, err
}

// ---------- authorization ----------

type authzRequest struct {
	client        *oauthClient
	redirectURI   string
	state         string
	codeChallenge string
}

// authzParams returns the request parameters: the query of a GET, the form
// of the consent POST.
func authzParams(r *http.Request) url.Values {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
		r.ParseForm()
		return r.PostForm
	}
	return r.URL.Query()
}

func (s *Server) oauthAuthorize(w http.ResponseWriter, r *http.Request) {
	q := authzParams(r)
	ctx := r.Context()

	// Without a known client and one of its redirect URIs there is nowhere
	// safe to send an error, so it is shown here.
	client, err := s.oauthClientByID(ctx, q.Get("client_id"))
	if errors.Is(err, pgx.ErrNoRows) || q.Get("client_id") == "" {
		s.authzPage(w, http.StatusBadRequest, authzView{Error: "This application is not registered with Faultline. Connect it again from the application."})
		return
	} else if err != nil {
		slog.Error("oauth: cannot load client", "err", err)
		s.authzPage(w, http.StatusInternalServerError, authzView{Error: "Faultline could not process the request. Try again later."})
		return
	}
	ar := &authzRequest{client: client, redirectURI: q.Get("redirect_uri"), state: q.Get("state"), codeChallenge: q.Get("code_challenge")}
	if ar.redirectURI == "" && len(client.RedirectURIs) == 1 {
		ar.redirectURI = client.RedirectURIs[0]
	}
	if !redirectURIAllowed(client.RedirectURIs, ar.redirectURI) {
		s.authzPage(w, http.StatusBadRequest, authzView{Error: "The redirect address of this request does not belong to the application."})
		return
	}

	// Invalid requests are shown here, not sent to the redirect URI: anyone
	// can register a client, so redirecting before the user signed in and
	// decided would make Faultline an open redirector.
	var invalid string
	switch {
	case q.Get("response_type") != "code":
		invalid = "unsupported response_type (only code is supported)"
	case ar.codeChallenge == "" || q.Get("code_challenge_method") != "S256":
		invalid = "PKCE with code_challenge_method S256 is required"
	case q.Get("resource") != "" && strings.TrimRight(q.Get("resource"), "/") != s.mcpResource() && strings.TrimRight(q.Get("resource"), "/") != s.cfg.BaseURL:
		invalid = "unknown resource"
	case !validScope(q.Get("scope")):
		invalid = "unknown scope (use mcp or mcp:read)"
	}
	if invalid != "" {
		s.authzPage(w, http.StatusBadRequest, authzView{Error: "The application sent an invalid request: " + invalid + "."})
		return
	}

	// Only a browser session may grant access, not an API token.
	u := currentUser(r)
	if viaToken, _ := ctx.Value(viaTokenKey).(bool); u == nil || viaToken {
		if r.Method == http.MethodPost {
			s.authzPage(w, http.StatusUnauthorized, authzView{Error: "Your Faultline session has expired. Start the connection again from the application."})
			return
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}

	if r.Method == http.MethodGet {
		params := url.Values{}
		for _, k := range []string{"client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "response_type", "resource", "scope"} {
			if v := q.Get(k); v != "" {
				params.Set(k, v)
			}
		}
		target, _ := url.Parse(ar.redirectURI)
		s.authzPage(w, 200, authzView{
			Client: client.Name, Host: target.Host, Email: u.Email, CSRF: consentToken(r, client.ID), Params: params,
			ReadOnly: q.Get("scope") == "mcp:read", formAction: target.Scheme + "://" + target.Host,
		})
		return
	}

	if want := consentToken(r, client.ID); want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(q.Get("csrf"))) != 1 {
		s.authzPage(w, http.StatusForbidden, authzView{Error: "The confirmation could not be verified. Start the connection again from the application."})
		return
	}
	if q.Get("decision") != "allow" {
		s.authzRedirect(w, r, ar, url.Values{"error": {"access_denied"}})
		return
	}
	if u.ReadOnly {
		s.authzPage(w, http.StatusForbidden, authzView{Error: "Read-only sessions cannot grant access."})
		return
	}
	code := randomToken(32)
	if _, err := s.pool.Exec(ctx, `INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, read_only, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, hashToken(code), client.ID, u.ID, ar.redirectURI, ar.codeChallenge, q.Get("read_only") == "1" || q.Get("scope") == "mcp:read",
		time.Now().Add(oauthCodeTTL)); err != nil {
		slog.Error("oauth: cannot store code", "err", err)
		s.authzRedirect(w, r, ar, url.Values{"error": {"server_error"}})
		return
	}
	s.authzRedirect(w, r, ar, url.Values{"code": {code}})
}

// consentToken binds the consent form to the browser session and the client:
// an HMAC keyed with the session token, which other sites (or sibling
// subdomains that can set cookies) do not know.
func consentToken(r *http.Request, clientID string) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte(c.Value))
	m.Write([]byte("oauth-consent\x00" + clientID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func validScope(scope string) bool {
	for _, sc := range strings.Fields(scope) {
		if sc != "mcp" && sc != "mcp:read" {
			return false
		}
	}
	return true
}

// authzRedirect sends the result back to the client (with state and, per
// RFC 9207, the issuer).
func (s *Server) authzRedirect(w http.ResponseWriter, r *http.Request, ar *authzRequest, v url.Values) {
	u, _ := url.Parse(ar.redirectURI)
	q := u.Query()
	for k, vals := range v {
		q[k] = vals
	}
	if ar.state != "" {
		q.Set("state", ar.state)
	}
	q.Set("iss", s.cfg.BaseURL)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

type authzView struct {
	Error    string
	Client   string
	Host     string
	Email    string
	CSRF     string
	Params   url.Values
	ReadOnly bool
	Nonce    string

	formAction string // origin of the redirect URI, allowed by the CSP
}

var authzTemplate = template.Must(template.New("authz").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{{if .Error}}Connection failed{{else}}Connect {{.Client}}{{end}} · Faultline</title>
<style nonce="{{.Nonce}}">
:root { color-scheme: light dark; --bg: #f6f7f9; --card: #fff; --fg: #17191c; --muted: #5d6470; --line: #e2e5ea; --accent: #c2410c; --accent-fg: #fff; }
@media (prefers-color-scheme: dark) { :root { --bg: #111317; --card: #1a1d22; --fg: #e8eaed; --muted: #9aa1ab; --line: #2b3038; --accent: #f97316; --accent-fg: #111317; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--bg); color: var(--fg);
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { width: 100%; max-width: 420px; background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 28px; }
h1 { font-size: 19px; margin: 0 0 12px; }
p { margin: 0 0 12px; color: var(--muted); }
strong { color: var(--fg); font-weight: 600; }
label { display: flex; gap: 10px; align-items: flex-start; margin: 18px 0; color: var(--fg); }
label input { margin-top: 4px; }
label span { color: var(--muted); display: block; font-size: 13px; }
.actions { display: flex; gap: 10px; justify-content: flex-end; margin-top: 22px; }
button { font: inherit; padding: 8px 16px; border-radius: 6px; border: 1px solid var(--line); background: transparent; color: var(--fg); cursor: pointer; }
button.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-fg); font-weight: 600; }
</style>
</head>
<body>
<main>
{{if .Error}}
<h1>Connection failed</h1>
<p>{{.Error}}</p>
{{else}}
<h1>Connect {{.Client}} to Faultline?</h1>
<p><strong>{{.Client}}</strong> wants to use Faultline's MCP tools as <strong>{{.Email}}</strong>: search and read issues and vulnerabilities{{if not .ReadOnly}}, and comment on, assign and resolve them{{end}}, with your permissions.</p>
<p>After you allow it, Faultline sends you to <strong>{{.Host}}</strong>. Only continue if you started this connection there.</p>
<form method="post" action="/oauth/authorize">
{{range $k, $v := .Params}}{{range $v}}<input type="hidden" name="{{$k}}" value="{{.}}">{{end}}{{end}}
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label><input type="checkbox" name="read_only" value="1"{{if .ReadOnly}} checked disabled{{end}}><div>Read only<span>The application can look things up but not change anything.</span></div></label>
<div class="actions">
<button type="submit" name="decision" value="deny">Cancel</button>
<button type="submit" name="decision" value="allow" class="primary">Allow</button>
</div>
</form>
{{end}}
</main>
</body>
</html>
`))

func (s *Server) authzPage(w http.ResponseWriter, code int, v authzView) {
	v.Nonce = randomToken(16)
	formAction := "'self'"
	if v.formAction != "" {
		// Browsers apply form-action to the redirect after the POST too.
		formAction += " " + v.formAction
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+v.Nonce+"'; form-action "+formAction+"; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := authzTemplate.Execute(w, v); err != nil {
		slog.Error("oauth: render page", "err", err)
	}
}

// ---------- token endpoint ----------

// oauthClientAuth identifies the client of a token or revocation request.
// Clients registered with a secret must send it (Basic or in the form).
func (s *Server) oauthClientAuth(w http.ResponseWriter, r *http.Request) (*oauthClient, bool) {
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if bu, bp, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(bu)
		secret, _ = url.QueryUnescape(bp)
	}
	c, err := s.oauthClientByID(r.Context(), id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		s.serverError(w, err)
		return nil, false
	}
	if err != nil || id == "" || (c.SecretHash != nil && subtle.ConstantTimeCompare(hashToken(secret), c.SecretHash) != 1) {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "unknown client or wrong client secret")
		return nil, false
	}
	return c, true
}

func pkceOK(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	oauthCORS(w)
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request", "send the parameters form encoded")
		return
	}
	client, ok := s.oauthClientAuth(w, r)
	if !ok {
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.oauthCodeGrant(w, r, client)
	case "refresh_token":
		s.oauthRefreshGrant(w, r, client)
	default:
		oauthError(w, 400, "unsupported_grant_type", "use authorization_code or refresh_token")
	}
}

func (s *Server) oauthCodeGrant(w http.ResponseWriter, r *http.Request, client *oauthClient) {
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	// Deleting the code makes it single-use, also for concurrent requests.
	var clientID, redirectURI, challenge string
	var userID int64
	var readOnly bool
	err = tx.QueryRow(ctx, `DELETE FROM oauth_codes c USING users u
		WHERE c.code_hash=$1 AND c.expires_at > now() AND u.id = c.user_id AND u.is_active
		RETURNING c.client_id, c.user_id, c.redirect_uri, c.code_challenge, c.read_only`, hashToken(r.PostForm.Get("code"))).
		Scan(&clientID, &userID, &redirectURI, &challenge, &readOnly)
	if errors.Is(err, pgx.ErrNoRows) {
		oauthError(w, 400, "invalid_grant", "the authorization code is invalid, expired or used")
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	if clientID != client.ID {
		tx.Commit(ctx) // the code is spent anyway
		oauthError(w, 400, "invalid_grant", "the authorization code belongs to another client")
		return
	}
	if ru := r.PostForm.Get("redirect_uri"); ru != "" && ru != redirectURI {
		tx.Commit(ctx)
		oauthError(w, 400, "invalid_grant", "redirect_uri does not match the authorization request")
		return
	}
	if !pkceOK(r.PostForm.Get("code_verifier"), challenge) {
		tx.Commit(ctx)
		oauthError(w, 400, "invalid_grant", "code_verifier does not match the code challenge")
		return
	}
	access, refresh := "flt_"+randomHex(32), ""
	var tokenID int64
	if err := tx.QueryRow(ctx, `INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, read_only, expires_at, oauth_client_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, userID, client.Name+" (MCP)", hashToken(access), access[:12], readOnly,
		time.Now().Add(oauthAccessTTL), client.ID).Scan(&tokenID); err != nil {
		s.serverError(w, err)
		return
	}
	// Without a refresh token the grant ends with the access token.
	if client.refreshes() {
		refresh = "flr_" + randomHex(32)
		if _, err := tx.Exec(ctx, `INSERT INTO oauth_refresh_tokens (token_hash, api_token_id, expires_at) VALUES ($1,$2,$3)`,
			hashToken(refresh), tokenID, time.Now().Add(oauthRefreshTTL)); err != nil {
			s.serverError(w, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		s.serverError(w, err)
		return
	}
	writeTokenResponse(w, access, refresh, readOnly)
}

// oauthRefreshGrant rotates both tokens of a grant: the old refresh token
// and access token stop working. The grant ends oauthGrantTTL after the
// user agreed. A refresh token that was already rotated away is presented
// again only if it was copied (or the client lost the response): the grant
// is deleted, so whoever holds the current one is signed out too (OAuth 2.1
// section 4.3.1). Within oauthReuseGrace of the rotation the old token is
// only refused: clients sometimes refresh twice at once.
func (s *Server) oauthRefreshGrant(w http.ResponseWriter, r *http.Request, client *oauthClient) {
	ctx := r.Context()
	if !client.refreshes() {
		oauthError(w, 400, "unauthorized_client", "the client did not register the refresh_token grant type")
		return
	}
	presented := hashToken(r.PostForm.Get("refresh_token"))
	access, refresh := "flt_"+randomHex(32), "flr_"+randomHex(32)
	var readOnly bool
	err := s.pool.QueryRow(ctx, `WITH rt AS (
			UPDATE oauth_refresh_tokens rt SET previous_hash=rt.token_hash, rotated_at=now(), token_hash=$2,
				expires_at=LEAST($3, rt.grant_created_at + make_interval(secs => $8))
			FROM api_tokens t JOIN users u ON u.id = t.user_id
			WHERE rt.token_hash=$1 AND rt.expires_at > now() AND rt.grant_created_at > now() - make_interval(secs => $8)
			  AND t.id = rt.api_token_id AND t.oauth_client_id=$4 AND u.is_active
			RETURNING rt.api_token_id)
		UPDATE api_tokens t SET token_hash=$5, token_prefix=$6, expires_at=$7 FROM rt WHERE t.id = rt.api_token_id
		RETURNING t.read_only`,
		presented, hashToken(refresh), time.Now().Add(oauthRefreshTTL), client.ID,
		hashToken(access), access[:12], time.Now().Add(oauthAccessTTL), oauthGrantTTL.Seconds()).Scan(&readOnly)
	if errors.Is(err, pgx.ErrNoRows) {
		tag, err := s.pool.Exec(ctx, `DELETE FROM api_tokens t USING oauth_refresh_tokens rt
			WHERE rt.previous_hash=$1 AND t.id = rt.api_token_id AND t.oauth_client_id=$2
			  AND rt.rotated_at < now() - make_interval(secs => $3)`, presented, client.ID, oauthReuseGrace.Seconds())
		if err != nil {
			s.serverError(w, err)
			return
		}
		if tag.RowsAffected() > 0 {
			slog.Warn("oauth: refresh token reused, grant revoked", "client", client.ID)
		}
		oauthError(w, 400, "invalid_grant", "the refresh token is invalid, expired or revoked")
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	writeTokenResponse(w, access, refresh, readOnly)
}

func writeTokenResponse(w http.ResponseWriter, access, refresh string, readOnly bool) {
	scope := "mcp"
	if readOnly {
		scope = "mcp:read"
	}
	w.Header().Set("Pragma", "no-cache")
	out := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(oauthAccessTTL.Seconds()),
		"scope":        scope,
	}
	if refresh != "" {
		out["refresh_token"] = refresh
	}
	writeJSON(w, 200, out)
}

// oauthRevoke ends the grant behind an access or refresh token (RFC 7009).
func (s *Server) oauthRevoke(w http.ResponseWriter, r *http.Request) {
	oauthCORS(w)
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request", "send the parameters form encoded")
		return
	}
	client, ok := s.oauthClientAuth(w, r)
	if !ok {
		return
	}
	h := hashToken(r.PostForm.Get("token"))
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM api_tokens WHERE oauth_client_id=$2
		AND (token_hash=$1 OR id = (SELECT api_token_id FROM oauth_refresh_tokens WHERE token_hash=$1))`, h, client.ID); err != nil {
		s.serverError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// oauthCleanup deletes expired codes, grants whose refresh token expired and
// registrations that were never used.
func (s *Server) oauthCleanup(ctx context.Context) {
	for _, q := range []string{
		`DELETE FROM oauth_codes WHERE expires_at < now()`,
		`DELETE FROM api_tokens t WHERE t.oauth_client_id IS NOT NULL AND t.expires_at < now()
			AND NOT EXISTS (SELECT 1 FROM oauth_refresh_tokens r WHERE r.api_token_id = t.id AND r.expires_at > now())`,
		`DELETE FROM oauth_clients c WHERE c.created_at < now() - interval '1 day'
			AND NOT EXISTS (SELECT 1 FROM api_tokens t WHERE t.oauth_client_id = c.id)
			AND NOT EXISTS (SELECT 1 FROM oauth_codes o WHERE o.client_id = c.id)`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil && ctx.Err() == nil {
			slog.Error("oauth cleanup failed", "err", err)
		}
	}
}
