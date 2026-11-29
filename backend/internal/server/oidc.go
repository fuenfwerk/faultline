package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"faultline/internal/config"
)

const oidcStateCookie = "faultline_oidc"

type oidcClient struct {
	cfg config.OIDC

	mu       sync.Mutex
	provider *oidc.Provider
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// init lazily discovers the provider, so Faultline starts even if the IdP is down.
func (c *oidcClient) init(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil {
		return nil
	}
	p, err := oidc.NewProvider(ctx, c.cfg.Issuer)
	if err != nil {
		return err
	}
	c.provider = p
	c.oauth = &oauth2.Config{
		ClientID:     c.cfg.ClientID,
		ClientSecret: c.cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  c.cfg.RedirectURL,
		Scopes:       c.cfg.Scopes,
	}
	c.verifier = p.Verifier(&oidc.Config{ClientID: c.cfg.ClientID})
	return nil
}

type oidcState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"r"`
}

func loginError(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(msg), http.StatusFound)
}

// safeNext only allows local paths. Browsers drop tabs/newlines and treat a
// backslash like "/", so "/\t/evil.example" would otherwise become "//evil.example".
func safeNext(next string) string {
	if strings.ContainsFunc(next, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' }) {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		loginError(w, r, "SSO is not configured")
		return
	}
	if err := s.oidc.init(r.Context()); err != nil {
		slog.Error("oidc discovery failed", "err", err)
		loginError(w, r, "SSO provider unavailable")
		return
	}
	st := oidcState{State: randomToken(24), Nonce: randomToken(24), Verifier: oauth2.GenerateVerifier(), Next: safeNext(r.URL.Query().Get("next"))}
	raw, _ := json.Marshal(st)
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: base64.RawURLEncoding.EncodeToString(raw), Path: "/auth/oidc/",
		MaxAge: 600, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, s.oidc.oauth.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		loginError(w, r, "SSO is not configured")
		return
	}
	ctx := r.Context()
	if err := s.oidc.init(ctx); err != nil {
		loginError(w, r, "SSO provider unavailable")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		loginError(w, r, "SSO error: "+e)
		return
	}
	c, err := r.Cookie(oidcStateCookie)
	if err != nil {
		loginError(w, r, "SSO session expired, please try again")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: "", Path: "/auth/oidc/", MaxAge: -1})
	var st oidcState
	raw, _ := base64.RawURLEncoding.DecodeString(c.Value)
	if json.Unmarshal(raw, &st) != nil || st.State == "" || st.State != r.URL.Query().Get("state") {
		loginError(w, r, "invalid SSO state")
		return
	}
	tok, err := s.oidc.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		slog.Error("oidc code exchange failed", "err", err)
		loginError(w, r, "SSO login failed")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := s.oidc.verifier.Verify(ctx, rawID)
	if err != nil {
		slog.Error("oidc id token invalid", "err", err)
		loginError(w, r, "SSO login failed")
		return
	}
	if idt.Nonce != st.Nonce {
		// Nonces are single-use, so logging a prefix is enough to tell a
		// missing nonce from one that belongs to another login attempt.
		slog.Error("oidc nonce mismatch", "expected", noncePrefix(st.Nonce), "got", noncePrefix(idt.Nonce), "got_len", len(idt.Nonce))
		loginError(w, r, "SSO login failed")
		return
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		loginError(w, r, "SSO login failed")
		return
	}
	// Merge userinfo claims (some IdPs keep email/groups out of the id token).
	if ui, err := s.oidc.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
		extra := map[string]any{}
		if ui.Claims(&extra) == nil {
			for k, v := range extra {
				if _, ok := claims[k]; !ok {
					claims[k] = v
				}
			}
		}
	}

	userID, err := s.oidcUser(ctx, idt.Issuer, idt.Subject, claims)
	if err != nil {
		slog.Warn("oidc login rejected", "sub", idt.Subject, "err", err)
		loginError(w, r, err.Error())
		return
	}
	if err := s.createSession(ctx, w, userID); err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, st.Next, http.StatusFound)
}

func claimString(claims map[string]any, k string) string {
	v, _ := claims[k].(string)
	return v
}

func claimGroups(claims map[string]any, k string) []string {
	var out []string
	switch v := claims[k].(type) {
	case []any:
		for _, g := range v {
			if s, ok := g.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

var errNoAccount = errors.New("no Faultline account exists for this user")

func (s *Server) oidcUser(ctx context.Context, issuer, subject string, claims map[string]any) (int64, error) {
	cfg := s.cfg.OIDC
	groups := claimGroups(claims, cfg.GroupsClaim)
	if cfg.AllowedGroup != "" && !contains(groups, cfg.AllowedGroup) {
		return 0, errors.New("you are not allowed to access Faultline")
	}
	email := strings.TrimSpace(claimString(claims, "email"))
	verified, _ := claims["email_verified"].(bool)
	name := claimString(claims, "name")
	if name == "" {
		name = claimString(claims, "preferred_username")
	}
	var adminUpdate *bool
	if cfg.AdminGroup != "" {
		a := contains(groups, cfg.AdminGroup)
		adminUpdate = &a
	}

	var id int64
	var active bool
	err := s.pool.QueryRow(ctx, `SELECT id, is_active FROM users WHERE oidc_issuer=$1 AND oidc_subject=$2`, issuer, subject).Scan(&id, &active)
	if errors.Is(err, pgx.ErrNoRows) && email != "" && cfg.LinkByEmail && verified {
		// Admins and accounts with a password are never linked automatically:
		// an IdP asserting the email must not be enough to take them over.
		var linkable bool
		err = s.pool.QueryRow(ctx, `SELECT id, is_active, NOT is_admin AND password_hash IS NULL FROM users
			WHERE lower(email)=lower($1) AND oidc_subject IS NULL`, email).Scan(&id, &active, &linkable)
		if err == nil && !linkable {
			return 0, errors.New("an account with this email already exists and cannot be linked to SSO automatically; sign in with your password")
		}
		if err == nil {
			err = s.pool.QueryRow(ctx, `UPDATE users SET oidc_issuer=$1, oidc_subject=$2
				WHERE id=$3 AND oidc_subject IS NULL AND NOT is_admin AND password_hash IS NULL RETURNING id`, issuer, subject, id).Scan(&id)
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		if !cfg.AutoCreate {
			return 0, errNoAccount
		}
		// Only verified addresses are stored, otherwise anyone could claim a
		// colleague's email before they sign up.
		if email != "" && !verified {
			return 0, errors.New("your SSO provider has not verified your email address; ask an admin to create your account")
		}
		if email == "" {
			email = fmt.Sprintf("%s@oidc.invalid", subject)
		}
		isAdmin := adminUpdate != nil && *adminUpdate
		err = s.pool.QueryRow(ctx, `INSERT INTO users (email, name, oidc_issuer, oidc_subject, is_admin) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
			email, name, issuer, subject, isAdmin).Scan(&id)
		if err != nil {
			if strings.Contains(err.Error(), "users_email_idx") {
				return 0, errors.New("a user with this email already exists; ask an admin to link the account")
			}
			return 0, err
		}
		if len(cfg.GroupMapping) == 0 {
			s.onboardUser(ctx, id, "member")
		}
		s.applyGroupMapping(ctx, id, groups)
		return id, nil
	}
	if err != nil {
		return 0, err
	}
	if !active {
		return 0, errors.New("your account is disabled")
	}
	if adminUpdate != nil {
		s.pool.Exec(ctx, `UPDATE users SET is_admin=$2 WHERE id=$1`, id, *adminUpdate)
	}
	if name != "" {
		s.pool.Exec(ctx, `UPDATE users SET name=$2 WHERE id=$1 AND name=''`, id, name)
	}
	s.applyGroupMapping(ctx, id, groups)
	return id, nil
}

// applyGroupMapping grants org memberships/teams according to
// FAULTLINE_OIDC_GROUP_MAPPING. It only adds or upgrades, never removes.
func (s *Server) applyGroupMapping(ctx context.Context, userID int64, groups []string) {
	for _, m := range s.cfg.OIDC.GroupMapping {
		if !contains(groups, m.Group) {
			continue
		}
		var orgID int64
		if err := s.pool.QueryRow(ctx, `SELECT id FROM organizations WHERE slug=$1`, m.Org).Scan(&orgID); err != nil {
			slog.Warn("oidc group mapping: unknown organization", "org", m.Org)
			continue
		}
		var teamIDs []int64
		for _, slug := range m.Teams {
			var tid int64
			if s.pool.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND slug=$2`, orgID, slug).Scan(&tid) == nil {
				teamIDs = append(teamIDs, tid)
			}
		}
		role := m.Role
		if !validRole(role) {
			role = "member"
		}
		if err := s.addMember(ctx, orgID, userID, role, teamIDs); err != nil {
			slog.Error("oidc group mapping failed", "err", err)
		}
	}
}

func noncePrefix(n string) string {
	if len(n) > 6 {
		return n[:6] + "…"
	}
	return n
}
