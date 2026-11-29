// Package server contains the HTTP layer: web UI API, Sentry compatible API and auth.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"faultline/internal/config"
	"faultline/internal/ingest"
	"faultline/internal/sourcemap"
	"faultline/internal/vulndb"
)

type Server struct {
	cfg     *config.Config
	pool    *pgxpool.Pool
	ingest  *ingest.Handler
	oidc    *oidcClient
	limiter *loginLimiter
	mailer  *mailer
	alerts  *alertEngine
	live    *liveHub

	alertClient *http.Client

	sourcemaps *sourcemap.Service
	vulns      *vulndb.Service

	// setupToken protects the first-admin setup (see PrepareSetup).
	setupMu    sync.Mutex
	setupToken string
	setupBusy  bool // a setup request holds the token (see claimSetupToken)

	// searchSlots and userSearches limit concurrent expensive issue
	// searches (see queryIssues).
	searchSlots  chan struct{}
	userSearches searchLimiter
	searchWait   time.Duration

	// oauthRegLimit limits OAuth client registrations per address.
	oauthRegLimit rateWindow
}

func New(cfg *config.Config, pool *pgxpool.Pool, ih *ingest.Handler) *Server {
	s := &Server{cfg: cfg, pool: pool, ingest: ih, limiter: newLoginLimiter(), mailer: newMailer(cfg.SMTP), alerts: newAlertEngine(), live: newLiveHub(),
		alertClient: newAlertClient(cfg.AlertAllowPrivate), searchSlots: make(chan struct{}, searchConcurrency(cfg, pool))}
	if cfg.OIDCEnabled() {
		s.oidc = &oidcClient{cfg: cfg.OIDC}
	}
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Sentry ingest API (SDK drop-in).
	mux.HandleFunc("POST /api/{project_id}/envelope/", s.ingest.Envelope)
	mux.HandleFunc("POST /api/{project_id}/store/", s.ingest.Store)
	mux.HandleFunc("OPTIONS /api/{project_id}/envelope/", s.ingest.Options)
	mux.HandleFunc("OPTIONS /api/{project_id}/store/", s.ingest.Options)

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.pool.Ping(r.Context()); err != nil {
			http.Error(w, "db unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})

	// Browser based auth flows.
	mux.HandleFunc("GET /auth/oidc/login", s.oidcLogin)
	mux.HandleFunc("GET /auth/oidc/callback", s.oidcCallback)

	s.routesUI(mux)
	s.routesSentryAPI(mux)
	s.routesSourcemaps(mux)
	s.routesMCP(mux)
	s.routesOAuth(mux)
	s.routesSecurity(mux)
	s.routesSBOMAPI(mux)
	s.routesDigest(mux)

	mux.Handle("/", s.spa())
	return s.recoverer(s.logger(s.withUser(mux)))
}

// ---------- middleware ----------

type statusWriter struct {
	http.ResponseWriter
	status int
	// ctx is the context of the request, done when the client went away
	// (see serverError).
	ctx context.Context
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach Flush (needed for live streams).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) logger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200, ctx: r.Context()}
		next.ServeHTTP(sw, r)
		if strings.HasPrefix(r.URL.Path, "/assets/") || r.URL.Path == "/healthz" {
			return
		}
		slog.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.status, "dur", time.Since(start).Round(time.Microsecond))
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				slog.Error("panic", "err", v, "stack", string(debug.Stack()))
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"detail": msg})
}

func (s *Server) serverError(w http.ResponseWriter, err error) {
	var se searchError
	if errors.As(err, &se) {
		writeError(w, http.StatusBadRequest, se.Error())
		return
	}
	if errors.Is(err, errSearchTimeout) || errors.Is(err, errSearchBusy) {
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if errors.Is(err, context.Canceled) || clientGone(w, err) {
		// The client closed the request: nothing to report, nobody to answer
		// (499 like nginx, for the access log).
		w.WriteHeader(499)
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	slog.Error("request failed", "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

// clientGone reports whether err comes from a request whose client went
// away: with db.CancelOnContext a statement cancelled that way fails with
// query_canceled (57014) instead of a context error.
func clientGone(w http.ResponseWriter, err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		return false
	}
	for {
		if sw, ok := w.(*statusWriter); ok {
			return sw.ctx != nil && sw.ctx.Err() != nil
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}

func pathInt(r *http.Request, name string) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return n, err == nil
}

func queryInt(r *http.Request, name string, def, min, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

// ---------- SPA ----------

func (s *Server) spa() http.Handler {
	fs := http.FileServer(http.Dir(s.cfg.StaticDir))
	index := filepath.Join(s.cfg.StaticDir, "index.html")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w.Header())
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ui-api/") {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		clean := filepath.Clean("/" + r.URL.Path)
		if clean != "/" {
			if st, err := os.Stat(filepath.Join(s.cfg.StaticDir, clean)); err == nil && !st.IsDir() {
				if strings.HasPrefix(clean, "/assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fs.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, index)
	})
}

// spaCSP fits the Vite build: own scripts, styles and fonts only, no inline
// scripts. React sets style properties via the CSSOM, which style-src allows.
const spaCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

func setSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", spaCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
}

// RunRetention periodically deletes old data.
func (s *Server) RunRetention(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		ingest.Cleanup(ctx, s.pool, s.cfg.RetentionDays)
		s.oauthCleanup(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
