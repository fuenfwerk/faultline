// Package config loads Faultline's configuration from environment variables.
package config

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type OIDC struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Name         string
	Scopes       []string
	AutoCreate   bool
	LinkByEmail  bool
	GroupsClaim  string
	AdminGroup   string
	AllowedGroup string
	GroupMapping []GroupMapping
}

// GroupMapping maps an IdP group to an organization role and teams.
// Syntax: "group=org[:role][/team1,team2]" separated by ";", e.g.
// "devs=acme:member/backend,frontend;ops=acme:admin".
type GroupMapping struct {
	Group string
	Org   string
	Role  string
	Teams []string
}

func parseGroupMapping(v string) []GroupMapping {
	var out []GroupMapping
	for _, entry := range strings.Split(v, ";") {
		group, target, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok || group == "" || target == "" {
			continue
		}
		m := GroupMapping{Group: strings.TrimSpace(group), Role: "member"}
		target, teams, _ := strings.Cut(target, "/")
		org, role, hasRole := strings.Cut(target, ":")
		m.Org = strings.TrimSpace(org)
		if hasRole && role != "" {
			m.Role = strings.TrimSpace(role)
		}
		for _, t := range strings.Split(teams, ",") {
			if t = strings.TrimSpace(t); t != "" {
				m.Teams = append(m.Teams, t)
			}
		}
		out = append(out, m)
	}
	return out
}

type SMTP struct {
	Host     string
	Port     int
	User     string
	Password string
	From     string
	TLS      string // starttls (default) | tls
}

// Vuln configures the vulnerability feeds.
type Vuln struct {
	Sync      bool          // download OSV, NVD, EPSS and KEV
	Interval  time.Duration // between syncs
	NVDAPIKey string        // optional, raises the NVD rate limit
	OSVURL    string        // OSV bucket or a mirror of it
	// PassiveDays: packages reported in the "modules" of events count as
	// installed for this many days after they were last seen (passive SBOM);
	// 0 disables collecting them.
	PassiveDays int
}

type Config struct {
	Listen        string
	Version       string // set by main from the build, not from the environment
	BaseURL       string
	DatabaseURL   string
	StaticDir     string
	DefaultOrg    string
	AdminEmail    string
	AdminPassword string
	RetentionDays int
	MaxBodyBytes  int64
	Workers       int
	QueueSize     int // queued ingest items before ingest answers 429
	Ingest        Ingest
	SessionTTL    time.Duration
	// SearchTimeout caps an issue search (count and page together).
	SearchTimeout time.Duration
	// SearchConcurrency limits concurrent issue searches on events in this
	// process (0: half the pool, at least 2).
	SearchConcurrency int
	LocalLogin        bool
	TrustProxy        bool
	CookieSecure      bool
	DemoData          bool
	// AlertAllowPrivate lets alert webhooks reach loopback/private addresses.
	AlertAllowPrivate bool
	Vuln              Vuln
	// DigestHour is the local hour after which e-mail summaries are sent.
	DigestHour int
	OIDC       OIDC
	SMTP       SMTP
}

func Load() (*Config, error) {
	c := &Config{
		Listen:        env("FAULTLINE_LISTEN", ":8000"),
		BaseURL:       strings.TrimRight(env("FAULTLINE_BASE_URL", "http://localhost:8000"), "/"),
		DatabaseURL:   env("FAULTLINE_DATABASE_URL", "postgres://faultline:faultline@db:5432/faultline?sslmode=disable"),
		StaticDir:     env("FAULTLINE_STATIC_DIR", "/app/web"),
		DefaultOrg:    env("FAULTLINE_DEFAULT_ORG", ""),
		AdminEmail:    env("FAULTLINE_ADMIN_EMAIL", ""),
		AdminPassword: env("FAULTLINE_ADMIN_PASSWORD", ""),
		RetentionDays: envInt("FAULTLINE_RETENTION_DAYS", 90),
		MaxBodyBytes:  int64(envInt("FAULTLINE_MAX_BODY_MB", 50)) << 20,
		Workers:       envInt("FAULTLINE_WORKERS", 4),
		QueueSize:     envInt("FAULTLINE_QUEUE_SIZE", 100000),
		Ingest: Ingest{
			SpoolDir:      env("FAULTLINE_SPOOL_DIR", filepath.Join(os.TempDir(), "faultline-spool")),
			SpoolMaxBytes: int64(envInt("FAULTLINE_SPOOL_MAX_MB", 4096)) << 20,
			MaxEnvelope:   int64(envInt("FAULTLINE_MAX_ENVELOPE_MB", 200)) << 20,
			MaxEvent:      int64(envInt("FAULTLINE_MAX_EVENT_KB", 1024)) << 10,
			MaxAttachment: int64(envInt("FAULTLINE_MAX_ATTACHMENT_MB", 100)) << 20,
			Memory:        int64(envInt("FAULTLINE_INGEST_MEMORY_MB", 64)) << 20,
			Concurrency:   envInt("FAULTLINE_INGEST_CONCURRENCY", 128),
			ProjectQueue:  int64(envInt("FAULTLINE_QUEUE_PROJECT_SIZE", 0)),
			PerIP:         envInt("FAULTLINE_INGEST_CONCURRENCY_PER_IP", 0),
		},
		SessionTTL:        time.Duration(envInt("FAULTLINE_SESSION_HOURS", 24*14)) * time.Hour,
		SearchTimeout:     time.Duration(envInt("FAULTLINE_SEARCH_TIMEOUT_SECONDS", 10)) * time.Second,
		SearchConcurrency: envInt("FAULTLINE_SEARCH_CONCURRENCY", 0),
		LocalLogin:        envBool("FAULTLINE_LOCAL_LOGIN", true),
		TrustProxy:        envBool("FAULTLINE_TRUST_PROXY", false),
		DemoData:          envBool("FAULTLINE_DEMO_DATA", false),

		AlertAllowPrivate: envBool("FAULTLINE_ALERT_ALLOW_PRIVATE", false),
		DigestHour:        envInt("FAULTLINE_DIGEST_HOUR", 7),
		Vuln: Vuln{
			Sync:        envBool("FAULTLINE_VULN_SYNC", true),
			Interval:    time.Duration(envInt("FAULTLINE_VULN_SYNC_HOURS", 6)) * time.Hour,
			NVDAPIKey:   env("FAULTLINE_NVD_API_KEY", ""),
			OSVURL:      env("FAULTLINE_OSV_URL", ""),
			PassiveDays: envInt("FAULTLINE_PASSIVE_SBOM_DAYS", 14),
		},
		OIDC: OIDC{
			Issuer:       env("FAULTLINE_OIDC_ISSUER", ""),
			ClientID:     env("FAULTLINE_OIDC_CLIENT_ID", ""),
			ClientSecret: env("FAULTLINE_OIDC_CLIENT_SECRET", ""),
			Name:         env("FAULTLINE_OIDC_NAME", "SSO"),
			Scopes:       strings.Fields(env("FAULTLINE_OIDC_SCOPES", "openid profile email")),
			AutoCreate:   envBool("FAULTLINE_OIDC_AUTO_CREATE", false),
			LinkByEmail:  envBool("FAULTLINE_OIDC_LINK_BY_EMAIL", false),
			GroupsClaim:  env("FAULTLINE_OIDC_GROUPS_CLAIM", "groups"),
			AdminGroup:   env("FAULTLINE_OIDC_ADMIN_GROUP", ""),
			AllowedGroup: env("FAULTLINE_OIDC_ALLOWED_GROUP", ""),
			GroupMapping: parseGroupMapping(env("FAULTLINE_OIDC_GROUP_MAPPING", "")),
		},
		SMTP: SMTP{
			Host:     env("FAULTLINE_SMTP_HOST", ""),
			Port:     envInt("FAULTLINE_SMTP_PORT", 587),
			User:     env("FAULTLINE_SMTP_USER", ""),
			Password: env("FAULTLINE_SMTP_PASSWORD", ""),
			From:     env("FAULTLINE_SMTP_FROM", "Faultline <faultline@localhost>"),
			TLS:      env("FAULTLINE_SMTP_TLS", "starttls"),
		},
	}
	c.OIDC.RedirectURL = env("FAULTLINE_OIDC_REDIRECT_URL", c.BaseURL+"/auth/oidc/callback")
	c.CookieSecure = strings.HasPrefix(c.BaseURL, "https://")
	if c.OIDC.Issuer != "" && c.OIDC.ClientID == "" {
		return nil, errors.New("FAULTLINE_OIDC_CLIENT_ID is required when FAULTLINE_OIDC_ISSUER is set")
	}
	if !c.LocalLogin && !c.OIDCEnabled() {
		return nil, errors.New("local login is disabled but OIDC is not configured")
	}
	if c.Workers < 1 {
		c.Workers = 1
	}
	if c.DigestHour < 0 || c.DigestHour > 23 {
		c.DigestHour = 7
	}
	if c.Vuln.PassiveDays < 0 {
		c.Vuln.PassiveDays = 0
	}
	if c.Vuln.Interval < time.Hour {
		c.Vuln.Interval = time.Hour
	}
	return c, nil
}

// Ingest configures the durable ingest queue and the size limits of
// incoming envelopes (see ingest.Limits).
type Ingest struct {
	SpoolDir      string // attachments waiting to be stored
	SpoolMaxBytes int64
	MaxEnvelope   int64 // decompressed request body
	MaxEvent      int64 // event, transaction, span, feedback
	MaxAttachment int64
	Memory        int64 // buffered payloads of all ingest requests together
	Concurrency   int   // ingest requests read at once
	PerIP         int   // of them per client address (0: a quarter)
	ProjectQueue  int64 // queued items per project (0: half of QueueSize)
}

func (c *Config) OIDCEnabled() bool { return c.OIDC.Issuer != "" }

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if n, err := strconv.Atoi(env(key, "")); err == nil {
		return n
	}
	return def
}

func envBool(key string, def bool) bool {
	if b, err := strconv.ParseBool(env(key, "")); err == nil {
		return b
	}
	return def
}
