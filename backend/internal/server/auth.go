package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

const sessionCookie = "faultline_session"

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("faultline-dummy-password"), 12)

type User struct {
	ID          int64      `json:"id"`
	Email       string     `json:"email"`
	Name        string     `json:"name"`
	IsAdmin     bool       `json:"isAdmin"`
	IsActive    bool       `json:"isActive"`
	HasPassword bool       `json:"hasPassword"`
	SSO         bool       `json:"sso"`
	Theme       string     `json:"theme"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastLoginAt *time.Time `json:"lastLoginAt"`
	ReadOnly    bool       `json:"-"` // authenticated with a read-only API token
}

// extraRow scans additional trailing columns after the ones scanUser reads.
type extraRow struct {
	pgx.Row
	extra []any
}

func (r extraRow) Scan(dest ...any) error { return r.Row.Scan(append(dest, r.extra...)...) }

const userColumns = `id, email, name, is_admin, is_active, password_hash IS NOT NULL, oidc_subject IS NOT NULL, theme, created_at, last_login_at`

func scanUser(row pgx.Row) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.IsAdmin, &u.IsActive, &u.HasPassword, &u.SSO, &u.Theme, &u.CreatedAt, &u.LastLoginAt)
	return u, err
}

type ctxKey int

const (
	userKey ctxKey = iota
	viaTokenKey
)

func currentUser(r *http.Request) *User {
	u, _ := r.Context().Value(userKey).(*User)
	return u
}

func randomToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

// withUser resolves the session cookie or an API bearer token.
func (s *Server) withUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ingest endpoints authenticate via DSN, skip the lookup.
		if strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/api/0/") {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		if u, viaToken := s.resolveUser(r); u != nil {
			ctx = context.WithValue(ctx, userKey, u)
			if viaToken {
				ctx = context.WithValue(ctx, viaTokenKey, true)
			}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// resolveUser returns the active user behind the request's API token or
// session cookie, or nil.
func (s *Server) resolveUser(r *http.Request) (*User, bool) {
	ctx := r.Context()
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		var readOnly bool
		// OAuth access tokens expire and are meant for the MCP endpoint only.
		u, err := scanUser(extraRow{s.pool.QueryRow(ctx, `UPDATE api_tokens t SET last_used_at = now() FROM users u
			WHERE t.token_hash = $1 AND u.id = t.user_id AND u.is_active
			  AND (t.expires_at IS NULL OR t.expires_at > now()) AND (t.oauth_client_id IS NULL OR $2)
			RETURNING u.id, u.email, u.name, u.is_admin, u.is_active, u.password_hash IS NOT NULL, u.oidc_subject IS NOT NULL, u.theme, u.created_at, u.last_login_at, t.read_only`,
			hashToken(tok), r.URL.Path == "/mcp"), []any{&readOnly}})
		if err == nil {
			u.ReadOnly = readOnly
			return u, true
		}
	} else if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		u, err := scanUser(s.pool.QueryRow(ctx, `SELECT u.id, u.email, u.name, u.is_admin, u.is_active, u.password_hash IS NOT NULL, u.oidc_subject IS NOT NULL, u.theme, u.created_at, u.last_login_at
			FROM sessions s JOIN users u ON u.id = s.user_id
			WHERE s.token_hash = $1 AND s.expires_at > now() AND u.is_active`, hashToken(c.Value)))
		if err == nil {
			return u, false
		}
	}
	return nil, false
}

// requireUser protects UI endpoints. State changing requests must carry the
// X-Faultline-CSRF header, which cross-site forms cannot set without CORS.
func (s *Server) requireUser(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r) == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if !csrfOK(r) {
			writeError(w, http.StatusForbidden, "missing csrf header")
			return
		}
		if currentUser(r).ReadOnly && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			writeError(w, http.StatusForbidden, "this API token is read-only")
			return
		}
		h(w, r)
	}
}

// requireCSRF applies the CSRF check of requireUser to routes that work
// without a session (login, setup, ...).
func requireCSRF(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfOK(r) {
			writeError(w, http.StatusForbidden, "missing csrf header")
			return
		}
		h(w, r)
	}
}

// requireSession is requireUser for account changes that must not be made
// with an API token (minting tokens, setting a password, administering
// users): otherwise a leaked script token would turn into a lasting login
// that revoking the token does not end.
func (s *Server) requireSession(h http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if viaToken, _ := r.Context().Value(viaTokenKey).(bool); viaToken {
			writeError(w, http.StatusForbidden, "this action requires signing in to the web interface, API tokens cannot do it")
			return
		}
		h(w, r)
	})
}

func (s *Server) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if !currentUser(r).IsAdmin {
			writeError(w, http.StatusForbidden, "admin permission required")
			return
		}
		h(w, r)
	})
}

func csrfOK(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if v, _ := r.Context().Value(viaTokenKey).(bool); v {
		return true
	}
	return r.Header.Get("X-Faultline-CSRF") != ""
}

func (s *Server) createSession(ctx context.Context, w http.ResponseWriter, userID int64) error {
	tok := randomToken(32)
	exp := time.Now().Add(s.cfg.SessionTTL)
	if _, err := s.pool.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1,$2,$3)`, hashToken(tok), userID, exp); err != nil {
		return err
	}
	s.pool.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id=$1`, userID)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", Expires: exp,
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func hashPassword(pw string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(h), err
}

func validPassword(pw string) error {
	if len(pw) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(pw) > 72 {
		return errors.New("password must be at most 72 bytes")
	}
	return nil
}

// ---------- login rate limiting ----------

// clientIP returns the address of the client. With FAULTLINE_TRUST_PROXY it
// takes the rightmost X-Forwarded-For entry, i.e. the one appended by our own
// reverse proxy: entries further left come from the client and can be forged
// to dodge rate limits. X-Real-IP is used if the proxy only sets that.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// loginLimiter counts failed logins per client IP and per account within a
// sliding window. The account limit caps distributed guessing of one password.
type loginLimiter struct {
	mu        sync.Mutex
	failures  map[string][]time.Time
	lastSweep time.Time
}

const (
	loginWindow     = 5 * time.Minute
	loginMaxPerIP   = 10
	loginMaxPerUser = 20
)

func newLoginLimiter() *loginLimiter { return &loginLimiter{failures: map[string][]time.Time{}} }

func loginKeys(ip, email string) (ipKey, userKey string) {
	return "ip:" + ip, "user:" + strings.ToLower(strings.TrimSpace(email))
}

func (l *loginLimiter) recent(k string, cutoff time.Time) int {
	n := 0
	for _, t := range l.failures[k] {
		if t.After(cutoff) {
			n++
		}
	}
	return n
}

func (l *loginLimiter) blocked(ip, email string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-loginWindow)
	ipKey, userKey := loginKeys(ip, email)
	return l.recent(ipKey, cutoff) >= loginMaxPerIP || l.recent(userKey, cutoff) >= loginMaxPerUser
}

func (l *loginLimiter) fail(ip, email string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-loginWindow)
	// Drop expired entries now and then so the map stays bounded.
	if now.Sub(l.lastSweep) > time.Minute {
		l.lastSweep = now
		for k, ts := range l.failures {
			if !ts[len(ts)-1].After(cutoff) {
				delete(l.failures, k)
			}
		}
	}
	ipKey, userKey := loginKeys(ip, email)
	for _, k := range []string{ipKey, userKey} {
		ts := l.failures[k]
		for len(ts) > 0 && !ts[0].After(cutoff) {
			ts = ts[1:]
		}
		l.failures[k] = append(ts, now)
	}
}

// ---------- handlers ----------

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	var users int
	needsSetup := false
	if s.cfg.LocalLogin {
		if err := s.pool.QueryRow(r.Context(), `SELECT count(*) FROM users`).Scan(&users); err != nil {
			slog.Error("config: cannot count users", "err", err)
		} else if users == 0 {
			// Normally created on startup; this covers a failed check there and
			// an instance whose last user was deleted.
			s.ensureSetupToken()
			needsSetup = true
		}
	}
	writeJSON(w, 200, map[string]any{
		"localLogin": s.cfg.LocalLogin,
		"oidc":       s.cfg.OIDCEnabled(),
		"oidcName":   s.cfg.OIDC.Name,
		"smtp":       s.mailer != nil,
		"baseUrl":    s.cfg.BaseURL,
		"needsSetup": needsSetup,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.LocalLogin {
		writeError(w, http.StatusForbidden, "local login is disabled")
		return
	}
	var in struct{ Email, Password string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	ip := s.clientIP(r)
	if s.limiter.blocked(ip, in.Email) {
		writeError(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return
	}
	var id int64
	var hash *string
	var active bool
	err := s.pool.QueryRow(r.Context(), `SELECT id, password_hash, is_active FROM users WHERE lower(email)=lower($1)`,
		strings.TrimSpace(in.Email)).Scan(&id, &hash, &active)
	if err != nil || hash == nil {
		// Burn the same time as a real check to avoid user enumeration via timing.
		bcrypt.CompareHashAndPassword(dummyHash, []byte(in.Password))
	}
	if err != nil || hash == nil || !active || bcrypt.CompareHashAndPassword([]byte(*hash), []byte(in.Password)) != nil {
		s.limiter.fail(ip, in.Email)
		writeError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	if err := s.createSession(r.Context(), w, id); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.pool.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, hashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// PrepareSetup creates a one-time setup token while no user exists and logs
// the setup link. Without it, whoever reaches a fresh instance first (e.g. a
// server with the port open to the internet) could claim the admin account.
// If the users cannot be counted here, or the last user is deleted later,
// handleConfig creates the token once the setup page is opened.
func (s *Server) PrepareSetup(ctx context.Context) {
	if !s.cfg.LocalLogin {
		return
	}
	var users int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&users); err != nil {
		slog.Error("setup: cannot count users, the setup link is logged when the setup page is opened", "err", err)
		return
	}
	if users == 0 {
		s.ensureSetupToken()
	}
}

// ensureSetupToken creates and logs the setup token unless there is one.
func (s *Server) ensureSetupToken() {
	s.setupMu.Lock()
	if s.setupToken != "" {
		s.setupMu.Unlock()
		return
	}
	tok := randomToken(24)
	s.setupToken = tok
	s.setupMu.Unlock()
	slog.Warn("no user exists yet: open the setup link to create the admin account "+
		"(or set FAULTLINE_ADMIN_EMAIL / FAULTLINE_ADMIN_PASSWORD)", "url", s.cfg.BaseURL+"/setup?token="+tok)
}

// maxNameLen limits user and organization names given at setup.
const maxNameLen = 200

// validEmail accepts a bare address like "jane@example.com" (no display name,
// at most 254 characters, the limit for SMTP paths).
func validEmail(email string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && a.Address == email && len(email) <= 254
}

// hasControl reports control characters such as NUL (which PostgreSQL rejects
// in text) or line breaks.
func hasControl(v string) bool {
	return strings.ContainsFunc(v, unicode.IsControl)
}

// setupLockID serializes the first-admin insert across all Faultline
// processes sharing the database (pg_advisory_xact_lock).
const setupLockID int64 = 0x46_4c_53_45_54_55_50 // "FLSETUP"

// claimSetupToken checks the setup token and reserves it for this request, so
// that concurrent requests with the same token cannot each create an admin.
// busy reports that another request holds it. The caller must call
// finishSetup.
func (s *Server) claimSetupToken(tok string) (ok, busy bool) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.setupToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.setupToken)) != 1 {
		return false, false
	}
	if s.setupBusy {
		return false, true
	}
	s.setupBusy = true
	return true, false
}

// finishSetup releases the token claimed by claimSetupToken. It is used up
// once a user exists; otherwise (e.g. a database error) it stays valid.
func (s *Server) finishSetup(usedUp bool) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	s.setupBusy = false
	if usedUp {
		s.setupToken = ""
	}
}

// handleSetup creates the very first admin account (only when no user exists
// and with the setup token from the log).
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.LocalLogin {
		writeError(w, http.StatusForbidden, "local login is disabled")
		return
	}
	var in struct{ Email, Name, Password, OrgName, Token string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var users int
	if err := s.pool.QueryRow(r.Context(), `SELECT count(*) FROM users`).Scan(&users); err != nil {
		s.serverError(w, err)
		return
	}
	if users > 0 {
		writeError(w, http.StatusConflict, "setup already completed")
		return
	}
	in.Email, in.Name, in.OrgName = strings.TrimSpace(in.Email), strings.TrimSpace(in.Name), strings.TrimSpace(in.OrgName)
	if hasControl(in.Email) || hasControl(in.Name) || hasControl(in.OrgName) {
		writeError(w, http.StatusBadRequest, "email, name and organization must not contain control characters")
		return
	}
	if !validEmail(in.Email) {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}
	if utf8.RuneCountInString(in.Name) > maxNameLen || utf8.RuneCountInString(in.OrgName) > maxNameLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("name and organization may have at most %d characters", maxNameLen))
		return
	}
	if err := validPassword(in.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ok, busy := s.claimSetupToken(strings.TrimSpace(in.Token))
	if busy {
		writeError(w, http.StatusConflict, "setup already in progress")
		return
	}
	if !ok {
		writeError(w, http.StatusForbidden, "invalid setup token: use the setup link from the Faultline log")
		return
	}
	usedUp := false
	defer func() { s.finishSetup(usedUp) }()

	hash, err := hashPassword(in.Password)
	if err != nil {
		s.serverError(w, err)
		return
	}
	id, err := s.insertFirstAdmin(r.Context(), in.Email, in.Name, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		usedUp = true
		writeError(w, http.StatusConflict, "setup already completed")
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	usedUp = true
	// Name the initial organization and make the first user its owner.
	if name := in.OrgName; name != "" {
		if slug := slugify(name); slug != "" {
			if _, err := s.pool.Exec(r.Context(), `UPDATE organizations SET name=$1, slug=$2 WHERE id=(SELECT min(id) FROM organizations)`, name, slug); err != nil {
				// The admin exists already; the organization can be renamed later.
				slog.Error("setup: cannot rename the initial organization", "err", err)
			}
		}
	}
	s.onboardUser(r.Context(), id, "owner")
	if err := s.createSession(r.Context(), w, id); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// insertFirstAdmin creates the admin unless a user exists. The advisory lock
// makes the NOT EXISTS check reliable for concurrent transactions, also from
// other processes; pgx.ErrNoRows means a user exists already.
func (s *Server) insertFirstAdmin(ctx context.Context, email, name, hash string) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, setupLockID); err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO users (email, name, password_hash, is_admin)
		SELECT $1, $2, $3, true WHERE NOT EXISTS (SELECT 1 FROM users) RETURNING id`,
		email, name, hash).Scan(&id); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, currentUser(r))
}

func (s *Server) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  *string
		Theme *string
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if in.Name != nil {
		*in.Name = strings.TrimSpace(*in.Name)
	}
	if in.Theme != nil && *in.Theme != "system" && *in.Theme != "light" && *in.Theme != "dark" {
		writeError(w, http.StatusBadRequest, "theme must be system, light or dark")
		return
	}
	u, err := scanUser(s.pool.QueryRow(r.Context(), `UPDATE users SET name=COALESCE($2,name), theme=COALESCE($3,theme) WHERE id=$1 RETURNING `+userColumns,
		currentUser(r).ID, in.Name, in.Theme))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, u)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var in struct{ Current, New string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := validPassword(in.New); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u := currentUser(r)
	var hash *string
	if err := s.pool.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, u.ID).Scan(&hash); err != nil {
		s.serverError(w, err)
		return
	}
	if hash != nil && bcrypt.CompareHashAndPassword([]byte(*hash), []byte(in.Current)) != nil {
		writeError(w, http.StatusBadRequest, "current password is wrong")
		return
	}
	nh, err := hashPassword(in.New)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if _, err := s.pool.Exec(r.Context(), `UPDATE users SET password_hash=$2 WHERE id=$1`, u.ID, nh); err != nil {
		s.serverError(w, err)
		return
	}
	// Sign out everywhere else; the session making the change stays valid.
	var current []byte
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		current = hashToken(c.Value)
	}
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1 AND ($2::bytea IS NULL OR token_hash <> $2)`, u.ID, current); err != nil {
		s.serverError(w, err)
		return
	}
	// OAuth grants were given in a browser session and belong to the old
	// sign-in, so they end too. Personal API tokens were created on purpose
	// for scripts and stay; they are listed under API tokens.
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM api_tokens WHERE user_id=$1 AND oauth_client_id IS NOT NULL`, u.ID); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// Bootstrap creates the admin from FAULTLINE_ADMIN_EMAIL / FAULTLINE_ADMIN_PASSWORD if missing.
func (s *Server) Bootstrap(ctx context.Context) error {
	if s.cfg.AdminEmail == "" || s.cfg.AdminPassword == "" {
		return nil
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE lower(email)=lower($1))`, s.cfg.AdminEmail).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	hash, err := hashPassword(s.cfg.AdminPassword)
	if err != nil {
		return err
	}
	var id int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO users (email, name, password_hash, is_admin) VALUES ($1, 'Admin', $2, true) RETURNING id`,
		s.cfg.AdminEmail, hash).Scan(&id); err != nil {
		return err
	}
	s.onboardUser(ctx, id, "owner")
	slog.Info("created bootstrap admin user", "email", s.cfg.AdminEmail)
	return nil
}
