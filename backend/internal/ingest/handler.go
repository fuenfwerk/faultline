package ingest

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Handler implements the Sentry ingest endpoints:
//
//	POST /api/{project_id}/envelope/
//	POST /api/{project_id}/store/
type Handler struct {
	pool       *pgxpool.Pool
	sink       Sink
	limits     Limits
	budget     *budget
	limiter    *limiter
	preAuth    *limiter // requests whose key is only in the envelope header
	trustProxy bool

	mu        sync.Mutex
	keys      map[string]keyEntry  // known keys
	unknown   map[string]time.Time // keys not in the database, until when
	lastSweep time.Time
}

type keyEntry struct {
	projectID int64
	active    bool
	found     bool
	expires   time.Time
}

func NewHandler(pool *pgxpool.Pool, sink Sink, limits Limits, trustProxy bool) *Handler {
	l := limits.withDefaults()
	return &Handler{pool: pool, sink: sink, limits: l, budget: newBudget(l.Memory), limiter: newLimiter(l.Concurrency, l.ConcurrencyPerIP, l.ConcurrencyPerProject),
		preAuth:    newLimiter(max(2, l.Concurrency/8), max(1, l.Concurrency/32), 0),
		trustProxy: trustProxy, keys: map[string]keyEntry{}, unknown: map[string]time.Time{}}
}

// Key cache sizes. Unknown keys get a cache of their own: random keys
// sent by anyone must neither cost a query each time nor push the known
// keys out (which would make every client's next request query again).
const (
	maxCachedKeys  = 10000
	maxUnknownKeys = 4096
	keyCacheTTL    = time.Minute
)

// InvalidateKeys clears the DSN key cache (call after keys change). The
// unknown keys go too: a key that was just created must work at once.
func (h *Handler) InvalidateKeys() {
	h.mu.Lock()
	h.keys = map[string]keyEntry{}
	h.unknown = map[string]time.Time{}
	h.mu.Unlock()
}

func (h *Handler) lookupKey(ctx context.Context, key string) (keyEntry, error) {
	now := time.Now()
	h.mu.Lock()
	e, ok := h.keys[key]
	until, isUnknown := h.unknown[key]
	h.mu.Unlock()
	if ok && now.Before(e.expires) {
		return e, nil
	}
	if isUnknown && now.Before(until) {
		return keyEntry{expires: until}, nil
	}
	e = keyEntry{expires: now.Add(keyCacheTTL)}
	err := h.pool.QueryRow(ctx, `SELECT project_id, is_active FROM project_keys WHERE public_key=$1`, key).Scan(&e.projectID, &e.active)
	switch {
	case err == nil:
		e.found = true
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return e, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepKeys(now)
	if e.found {
		delete(h.unknown, key)
		if len(h.keys) >= maxCachedKeys {
			evictOne(h.keys)
		}
		h.keys[key] = e
	} else {
		delete(h.keys, key)
		if len(h.unknown) >= maxUnknownKeys {
			evictOne(h.unknown)
		}
		h.unknown[key] = e.expires
	}
	return e, nil
}

// sweepKeys drops expired entries, at most once per second: a flood of
// new keys must not turn every lookup into a scan of the whole cache.
func (h *Handler) sweepKeys(now time.Time) {
	if now.Sub(h.lastSweep) < time.Second || len(h.keys)+len(h.unknown) < maxUnknownKeys {
		return
	}
	h.lastSweep = now
	for k, e := range h.keys {
		if !now.Before(e.expires) {
			delete(h.keys, k)
		}
	}
	for k, until := range h.unknown {
		if !now.Before(until) {
			delete(h.unknown, k)
		}
	}
}

// evictOne removes an arbitrary entry (map order is random) to make room
// for a new one, instead of clearing the whole cache.
func evictOne[V any](m map[string]V) {
	for k := range m {
		delete(m, k)
		return
	}
}

func ParseSentryAuth(v string) map[string]string {
	v = strings.TrimSpace(v)
	if len(v) >= 7 && strings.EqualFold(v[:7], "sentry ") {
		v = v[7:]
	}
	out := map[string]string{}
	for _, part := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(val), `"`)
		}
	}
	return out
}

func requestKey(r *http.Request) string {
	if v := r.Header.Get("X-Sentry-Auth"); v != "" {
		if k := ParseSentryAuth(v)["sentry_key"]; k != "" {
			return k
		}
	}
	if v := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(v), "sentry ") {
		if k := ParseSentryAuth(v)["sentry_key"]; k != "" {
			return k
		}
	}
	return r.URL.Query().Get("sentry_key")
}

// clientIP returns the address of the client. With trustProxy it takes the
// rightmost X-Forwarded-For entry, the one appended by our own reverse proxy:
// entries further left come from the client and can be forged to dodge
// limits (same as server.clientIP). X-Real-IP is used if the proxy only
// sets that.
func (h *Handler) clientIP(r *http.Request) string {
	if h.trustProxy {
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

// limitKey groups client addresses for the per-client limits: IPv6 by
// /64, since one client usually has a whole /64.
func limitKey(ip string) string {
	addr := net.ParseIP(ip)
	if addr == nil || addr.To4() != nil {
		return ip
	}
	return addr.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func setCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "x-sentry-auth, x-requested-with, origin, accept, content-type, content-encoding, authentication, authorization, sentry-trace, baggage")
	w.Header().Set("Access-Control-Expose-Headers", "x-sentry-error, x-sentry-rate-limits, retry-after")
	w.Header().Set("Access-Control-Max-Age", "3600")
	w.Header().Add("Vary", "Origin")
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Sentry-Error", msg)
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"detail": msg})
}

func (h *Handler) Options(w http.ResponseWriter, r *http.Request) {
	setCORS(w, r)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request, key string) (int64, bool) {
	pid, err := strconv.ParseInt(r.PathValue("project_id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid project id")
		return 0, false
	}
	if key == "" {
		writeErr(w, http.StatusUnauthorized, "missing authorization information")
		return 0, false
	}
	e, err := h.lookupKey(r.Context(), key)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return 0, false
	}
	if !e.found || e.projectID != pid {
		writeErr(w, http.StatusUnauthorized, "invalid api key")
		return 0, false
	}
	if !e.active {
		writeErr(w, http.StatusForbidden, "project key is disabled")
		return 0, false
	}
	return pid, true
}

// Sink receives accepted items; *Queue is the production implementation.
type Sink interface {
	// Full reports whether items more queue rows of a project would exceed
	// the limits; SpoolFull whether extra spool bytes would.
	Full(project int64, items int) bool
	SpoolFull(project, extra int64) bool
	Push(ctx context.Context, items []QueuedItem) error
	SpoolFile(project int64) (SpoolWriter, error)
}

// SpoolWriter receives one attachment.
type SpoolWriter interface {
	io.Writer
	Name() string
	Finish() error // flush to disk
	Discard()      // remove, the item is not queued
}

var (
	errTooLarge = errors.New("payload too large")
	errBusy     = errors.New("server busy")
	// errStorage: the server could not write what it accepted (spool
	// directory: disk full, I/O error); details are logged, not sent.
	errStorage = errors.New("could not store the envelope, try again later")
)

func bodyErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errTooLarge):
		counters.tooLarge.Add(1)
		writeErr(w, http.StatusRequestEntityTooLarge, "payload too large")
	case errors.Is(err, errQueueFull):
		queueFull(w, err.Error())
	case errors.Is(err, errBusy):
		tooBusy(w, err.Error())
	case errors.Is(err, errStorage):
		counters.busy.Add(1)
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusServiceUnavailable, errStorage.Error())
	case errors.Is(err, os.ErrDeadlineExceeded):
		writeErr(w, http.StatusRequestTimeout, "request body too slow")
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}

// tooBusy answers 429 for a transient shortage (request slots, memory
// budget). Sentry SDKs (sentry-javascript core/utils/ratelimit.ts,
// sentry-python transport.py) drop instead of retrying and then pause all
// categories: for X-Sentry-Rate-Limits if present, else for Retry-After,
// else 60 s. A short Retry-After keeps the pause short.
func tooBusy(w http.ResponseWriter, msg string) {
	counters.busy.Add(1)
	w.Header().Set("Retry-After", "2")
	writeErr(w, http.StatusTooManyRequests, msg)
}

// queueFull answers 429 when the queue or spool is full, which lasts
// until the workers caught up: SDKs pause for a minute.
func queueFull(w http.ResponseWriter, msg string) {
	counters.busy.Add(1)
	w.Header().Set("Retry-After", "60")
	w.Header().Set("X-Sentry-Rate-Limits", "60::organization")
	writeErr(w, http.StatusTooManyRequests, msg)
}

func isBrotli(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "br")
}

// Envelope accepts an envelope. Nothing is charged to the memory budget or
// the request slots before the request is authenticated: with the key only
// in the envelope header's DSN, the request holds one of the few
// unauthenticated slots (preAuth) while that header is read (at most
// maxEnvelopeHeader, within headerGrace). Brotli, whose decoder needs up to
// 16 MiB, requires the key in X-Sentry-Auth or the query string.
func (h *Handler) Envelope(w http.ResponseWriter, r *http.Request) {
	setCORS(w, r)
	ip := h.clientIP(r)
	client := limitKey(ip)
	deadline := withBodyDeadline(w, r)
	var (
		pid     int64
		br      *bufio.Reader
		decoder int64
		hdr     *envelopeHeader
		err     error
	)
	if key := requestKey(r); key != "" {
		var ok bool
		if pid, ok = h.authorize(w, r, key); !ok {
			return
		}
	} else {
		if !h.preAuth.acquire(client, 0) {
			tooBusy(w, "too many unauthenticated requests")
			return
		}
		pre := true
		defer func() {
			if pre {
				h.preAuth.release(client, 0)
			}
		}()
		if isBrotli(r) {
			writeErr(w, http.StatusUnsupportedMediaType, "brotli needs the key in X-Sentry-Auth or sentry_key")
			return
		}
		var rd io.Reader
		if rd, decoder, err = bodyReader(r, h.limits.Envelope); err != nil {
			bodyErr(w, err)
			return
		}
		br = bufio.NewReaderSize(rd, 64<<10)
		if hdr, err = readEnvelopeHeader(br); err != nil {
			bodyErr(w, err)
			return
		}
		key := ""
		if dsn, err := url.Parse(rawString(hdr.DSN)); err == nil && dsn.User != nil {
			key = dsn.User.Username()
		}
		var ok bool
		if pid, ok = h.authorize(w, r, key); !ok {
			return
		}
		h.preAuth.release(client, 0)
		pre = false
	}
	if !h.limiter.acquire(client, pid) {
		tooBusy(w, "too many concurrent requests")
		return
	}
	defer h.limiter.release(client, pid)
	in := &envelopeIntake{h: h, client: client, pid: pid}
	queued := false
	defer func() { in.close(queued) }()
	if br == nil {
		var rd io.Reader
		if rd, decoder, err = bodyReader(r, h.limits.Envelope); err != nil {
			bodyErr(w, err)
			return
		}
		br = bufio.NewReaderSize(rd, 64<<10)
	}
	if err := in.reserve(decoder); err != nil {
		bodyErr(w, err)
		return
	}
	if hdr == nil {
		if hdr, err = readEnvelopeHeader(br); err != nil {
			bodyErr(w, err)
			return
		}
	}
	deadline.started()
	if h.sink.Full(pid, 1) {
		queueFull(w, "ingest queue is full")
		return
	}
	eventID := NormalizeEventID(rawString(hdr.EventID))
	if err := in.readItems(br, pid, eventID, ip, time.Now().UTC()); err != nil {
		bodyErr(w, err)
		return
	}
	if err := h.sink.Push(r.Context(), in.items); err != nil {
		if errors.Is(err, errQueueFull) {
			queueFull(w, "ingest queue is full")
			return
		}
		slog.Error("ingest: queueing failed", "project", pid, "err", err)
		writeErr(w, http.StatusServiceUnavailable, "could not store the envelope, try again later")
		return
	}
	queued = true
	w.Header().Set("Content-Type", "application/json")
	if eventID != "" {
		json.NewEncoder(w).Encode(map[string]string{"id": eventID})
	} else {
		w.Write([]byte("{}\n"))
	}
}

func (h *Handler) Store(w http.ResponseWriter, r *http.Request) {
	setCORS(w, r)
	ip := h.clientIP(r)
	client := limitKey(ip)
	deadline := withBodyDeadline(w, r)
	key := requestKey(r)
	pid, ok := h.authorize(w, r, key)
	if !ok {
		return
	}
	if !h.limiter.acquire(client, pid) {
		tooBusy(w, "too many concurrent requests")
		return
	}
	defer h.limiter.release(client, pid)
	deadline.started()
	if h.sink.Full(pid, 1) {
		queueFull(w, "ingest queue is full")
		return
	}
	// Legacy SDKs send base64(zlib(json)), which is up to 4/3 of the JSON.
	// Every buffer is charged before it is allocated: the body, its base64
	// decoding, the inflated JSON and the copy that adds an event_id. The
	// event is validated, not decoded (see checkJSON).
	var charged int64
	take := func(n int64) error {
		if !h.budget.take(n, client, pid) {
			return errBusy
		}
		charged += n
		return nil
	}
	defer func() { h.budget.give(charged, client, pid) }()
	limit := h.limits.Event*4/3 + 4
	rd, decoder, err := bodyReader(r, limit)
	if err == nil && h.budget.neverFits(decoder) {
		err = errTooLarge
	}
	if err == nil {
		err = take(decoder)
	}
	if err != nil {
		bodyErr(w, err)
		return
	}
	body, err := readAllCharged(rd, limit, take)
	if err != nil {
		bodyErr(w, err)
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] != '{' {
		n := base64.StdEncoding.DecodedLen(len(body))
		if err := take(int64(n)); err != nil {
			bodyErr(w, err)
			return
		}
		dec := make([]byte, n)
		if n, err := base64.StdEncoding.Decode(dec, body); err == nil {
			if zr, err := zlib.NewReader(bytes.NewReader(dec[:n])); err == nil {
				out, err := readAllCharged(&capReader{r: zr, n: h.limits.Event}, h.limits.Event, take)
				if err != nil {
					bodyErr(w, err)
					return
				}
				body = out
			}
		}
	}
	if int64(len(body)) > h.limits.Event {
		bodyErr(w, errTooLarge)
		return
	}
	cost, err := checkJSON(body)
	if err != nil {
		bodyErr(w, err)
		return
	}
	// Raw fields: a huge value in event_id is copied, not decoded.
	var head struct {
		EventID json.RawMessage `json:"event_id"`
		Type    json.RawMessage `json:"type"`
	}
	json.Unmarshal(body, &head)
	id := NormalizeEventID(rawString(head.EventID))
	if id == "" {
		if err := take(int64(len(body)) + 64); err != nil {
			bodyErr(w, err)
			return
		}
		id = newEventID()
		body = withEventID(body, id)
	}
	kind := "event"
	if rawString(head.Type) == "transaction" {
		kind = "transaction"
	}
	err = h.sink.Push(r.Context(), []QueuedItem{{Kind: kind, ProjectID: pid, EventID: id, Payload: body, Size: int64(len(body)),
		Cost: cost, ClientIP: ip, Received: time.Now().UTC()}})
	if err != nil {
		if errors.Is(err, errQueueFull) {
			queueFull(w, "ingest queue is full")
			return
		}
		slog.Error("ingest: queueing failed", "project", pid, "err", err)
		writeErr(w, http.StatusServiceUnavailable, "could not store the event, try again later")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}
