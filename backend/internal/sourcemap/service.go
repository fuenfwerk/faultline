package sourcemap

import (
	"archive/zip"
	"bytes"
	"container/list"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxArtifactSize   = 100 << 20 // per file inside a bundle
	maxBundleFiles    = 10000     // files per bundle
	maxBundleExpand   = 4         // decompressed bundle total, as a multiple of the zip size
	minBundleUnpacked = 16 << 20  // ... but at least this much, for small, well compressed bundles
	mapCacheSize      = 64        // parsed source maps kept in memory
	resolveTTL        = time.Minute
)

// mapCacheBytes bounds the approximate memory of the cached maps (var for tests).
var mapCacheBytes = 256 << 20

// Service stores artifacts and symbolicates events.
type Service struct {
	pool *pgxpool.Pool

	mu       sync.Mutex
	maps     map[string]*list.Element // LRU of parsed maps
	lru      *list.List
	lruBytes int                   // approximate size of the maps in lru
	resolved map[string]resolution // (frame location) -> map cache key
	orgs     map[int64]int64       // project -> org
	inflight map[string]*loadCall  // maps being loaded, by cache key
}

type lruEntry struct {
	key  string
	m    *Map  // nil for a cached failure
	err  error // why the map is unusable
	size int
}

type resolution struct {
	key     string // "" = nothing found
	ref     string // human readable hint (map url / debug id)
	expires time.Time
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, maps: map[string]*list.Element{}, lru: list.New(), resolved: map[string]resolution{}, orgs: map[int64]int64{},
		inflight: map[string]*loadCall{}}
}

// ---------- storing ----------

type manifestFile struct {
	URL     string            `json:"url"`
	Type    string            `json:"type"`
	Headers map[string]string `json:"headers"`
}

type manifest struct {
	Files   map[string]manifestFile `json:"files"`
	DebugID string                  `json:"debug_id"`
	Release string                  `json:"release"`
	Dist    string                  `json:"dist"`
}

var (
	debugIDCommentRe = regexp.MustCompile(`//# debugId=([0-9a-fA-F-]{32,36})`)
	sourceMapURLRe   = regexp.MustCompile(`//[#@] sourceMappingURL=(\S+)`)
)

// NormalizeDebugID returns a lowercase dashed UUID (or "" if invalid).
func NormalizeDebugID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	h := strings.ReplaceAll(s, "-", "")
	if len(h) < 32 {
		return ""
	}
	h = h[:32]
	for _, c := range h {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return ""
		}
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func lowerHeaders(h map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[strings.ToLower(k)] = v
	}
	return out
}

// InferType guesses the artifact type from the file name.
func InferType(name string) string {
	switch {
	case strings.HasSuffix(name, ".map"):
		return "source_map"
	case strings.HasSuffix(name, ".js"), strings.HasSuffix(name, ".mjs"), strings.HasSuffix(name, ".cjs"):
		return "minified_source"
	}
	return "source"
}

// sniffDebugID extracts a debug id from headers or the file content.
func sniffDebugID(typ string, headers map[string]string, data []byte) string {
	if id := NormalizeDebugID(headers["debug-id"]); id != "" {
		return id
	}
	switch typ {
	case "source_map":
		var m struct {
			DebugID  string `json:"debug_id"`
			DebugID2 string `json:"debugId"`
		}
		if json.Unmarshal(data, &m) == nil {
			if id := NormalizeDebugID(m.DebugID + m.DebugID2); id != "" {
				return id
			}
		}
	case "minified_source":
		tail := data
		if len(tail) > 4096 {
			tail = tail[len(tail)-4096:]
		}
		if mm := debugIDCommentRe.FindSubmatch(tail); mm != nil {
			return NormalizeDebugID(string(mm[1]))
		}
	}
	return ""
}

// InvalidBundleError is a problem with an uploaded bundle itself. Its text is
// meant for the uploader, unlike database errors, which are only logged.
type InvalidBundleError struct{ err error }

func (e *InvalidBundleError) Error() string { return e.err.Error() }
func (e *InvalidBundleError) Unwrap() error { return e.err }

func invalidBundle(err error) error { return &InvalidBundleError{err} }

// StoreBundle stores an artifact bundle (zip with manifest.json) as uploaded
// by sentry-cli. kind is "bundle" or "release_files" (legacy release bundle).
func (s *Service) StoreBundle(ctx context.Context, orgID int64, checksum string, projectIDs []int64, release, dist, kind string, data []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return invalidBundle(fmt.Errorf("invalid bundle: %w", err))
	}
	// Bound what a (possibly hostile) zip may decompress to, per file and in total.
	budget := max(int64(len(data))*maxBundleExpand, minBundleUnpacked)
	read := func(name string) ([]byte, error) {
		f, err := zr.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		limit := min(int64(maxArtifactSize), budget)
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err == nil && int64(len(b)) > limit {
			if limit < maxArtifactSize {
				err = errors.New("bundle exceeds the maximum decompressed size")
			} else {
				err = fmt.Errorf("%s exceeds the maximum artifact size", name)
			}
		}
		budget -= int64(len(b))
		return b, err
	}
	raw, err := read("manifest.json")
	if err != nil {
		return invalidBundle(fmt.Errorf("bundle has no manifest.json: %w", err))
	}
	var man manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return invalidBundle(fmt.Errorf("invalid manifest.json: %w", err))
	}
	if release == "" {
		release = man.Release
	}
	if dist == "" {
		dist = man.Dist
	}
	if len(man.Files) > maxBundleFiles {
		return invalidBundle(fmt.Errorf("bundle has more than %d files", maxBundleFiles))
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var bundleID int64
	err = tx.QueryRow(ctx, `INSERT INTO artifact_bundles (org_id, checksum, bundle_id, release, dist, kind) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (org_id, checksum) DO NOTHING RETURNING id`, orgID, checksum, NormalizeDebugID(man.DebugID), release, dist, kind).Scan(&bundleID)
	existing := errors.Is(err, pgx.ErrNoRows)
	if existing {
		err = tx.QueryRow(ctx, `SELECT id FROM artifact_bundles WHERE org_id=$1 AND checksum=$2`, orgID, checksum).Scan(&bundleID)
	}
	if err != nil {
		return err
	}
	// An existing org-wide bundle (no project links) already applies to every
	// project; linking it to some would hide it from all others.
	orgWide := false
	if existing {
		if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM artifact_bundle_projects WHERE bundle_id=$1)`, bundleID).Scan(&orgWide); err != nil {
			return err
		}
	}
	for _, pid := range projectIDs {
		if orgWide {
			break
		}
		if _, err := tx.Exec(ctx, `INSERT INTO artifact_bundle_projects (bundle_id, project_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, bundleID, pid); err != nil {
			return err
		}
	}
	if !existing {
		for name, mf := range man.Files {
			content, err := read(name)
			if err != nil {
				return invalidBundle(err)
			}
			headers := lowerHeaders(mf.Headers)
			typ := mf.Type
			if typ == "" {
				typ = InferType(mf.URL)
			}
			hb, _ := json.Marshal(headers)
			if _, err := tx.Exec(ctx, `INSERT INTO artifact_files (bundle_id, url, type, debug_id, headers, size, sha1, data) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
				bundleID, mf.URL, typ, sniffDebugID(typ, headers, content), hb, len(content), SHA1(content), content); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.Invalidate()
	slog.Info("stored artifact bundle", "org", orgID, "files", len(man.Files), "release", release, "debug_id", man.DebugID)
	return nil
}

// StoreReleaseFile stores a single legacy release file (projectID 0 = org wide).
func (s *Service) StoreReleaseFile(ctx context.Context, orgID, projectID int64, release, dist, name string, headers map[string]string, data []byte) (int64, error) {
	checksum := fmt.Sprintf("release-files:%d:%s:%s", projectID, release, dist)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var bundleID int64
	if err := tx.QueryRow(ctx, `INSERT INTO artifact_bundles (org_id, checksum, release, dist, kind) VALUES ($1,$2,$3,$4,'release_files')
		ON CONFLICT (org_id, checksum) DO UPDATE SET release=EXCLUDED.release RETURNING id`, orgID, checksum, release, dist).Scan(&bundleID); err != nil {
		return 0, err
	}
	if projectID > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO artifact_bundle_projects (bundle_id, project_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, bundleID, projectID); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM artifact_files WHERE bundle_id=$1 AND url=$2`, bundleID, name); err != nil {
		return 0, err
	}
	headers = lowerHeaders(headers)
	typ := InferType(name)
	hb, _ := json.Marshal(headers)
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO artifact_files (bundle_id, url, type, debug_id, headers, size, sha1, data) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		bundleID, name, typ, sniffDebugID(typ, headers, data), hb, len(data), SHA1(data), data).Scan(&id); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	s.Invalidate()
	return id, nil
}

// SHA1 returns the hex sha1 checksum used by the chunk upload protocol.
func SHA1(b []byte) string {
	h := sha1.Sum(b)
	return hex.EncodeToString(h[:])
}

// Invalidate drops cached lookups (parsed maps stay valid, they are keyed by file id).
func (s *Service) Invalidate() {
	s.mu.Lock()
	s.resolved = map[string]resolution{}
	s.mu.Unlock()
}

// Cleanup removes orphaned upload chunks (never assembled).
func (s *Service) Cleanup(ctx context.Context) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM upload_chunks WHERE created_at < now() - interval '1 day'`); err != nil {
		slog.Error("chunk cleanup failed", "err", err)
	}
}

// RunCleanup periodically calls Cleanup until ctx is done.
func (s *Service) RunCleanup(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		s.Cleanup(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---------- lookup ----------

// bundle visibility: org-wide bundles (no project rows) or linked to the project.
const projectCond = `(NOT EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id)
	OR EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id AND bp.project_id = $3))`

func (s *Service) orgOf(ctx context.Context, projectID int64) (int64, error) {
	s.mu.Lock()
	id, ok := s.orgs[projectID]
	s.mu.Unlock()
	if ok {
		return id, nil
	}
	if err := s.pool.QueryRow(ctx, `SELECT org_id FROM projects WHERE id=$1`, projectID).Scan(&id); err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.orgs[projectID] = id
	s.mu.Unlock()
	return id, nil
}

// urlCandidates returns the artifact names a frame location may be stored
// under: the exact URL plus "~/path" forms (as sentry-cli --url-prefix "~/").
func urlCandidates(loc string) []string {
	out := []string{loc}
	p := loc
	if u, err := url.Parse(loc); err == nil && u.Scheme != "" {
		p = u.Path
		if u.Host == "" && u.Opaque != "" {
			p = u.Opaque
		}
		if u.RawQuery != "" {
			out = append(out, "~"+ensureSlash(p)+"?"+u.RawQuery)
		}
	}
	p = ensureSlash(p)
	// "~/a/b/c.js", "~/b/c.js", "~/c.js"
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i := range segs {
		out = append(out, "~/"+strings.Join(segs[i:], "/"))
	}
	if strings.HasPrefix(loc, "/") {
		out = append(out, "file://"+loc)
	}
	return out
}

func ensureSlash(p string) string {
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

// resolveRelative resolves a sourceMappingURL relative to the artifact URL.
func resolveRelative(base, ref string) string {
	if strings.Contains(ref, "://") || strings.HasPrefix(ref, "~/") || strings.HasPrefix(ref, "/") {
		return ref
	}
	dir := base
	if i := strings.LastIndex(base, "/"); i >= 0 {
		dir = base[:i+1]
	}
	joined := dir + ref
	// Clean ./ and ../ while preserving the scheme or ~ prefix.
	prefix := ""
	rest := joined
	if i := strings.Index(joined, "://"); i >= 0 {
		if j := strings.Index(joined[i+3:], "/"); j >= 0 {
			prefix, rest = joined[:i+3+j], joined[i+3+j:]
		}
	} else if strings.HasPrefix(joined, "~/") {
		prefix, rest = "~", joined[1:]
	}
	return prefix + path.Clean(rest)
}

// errMapUnusable marks a cached failure: the map could not be parsed, was
// too large to keep or no longer exists. Such results are cached like parsed
// maps, so a broken map of up to maxArtifactSize is not loaded and parsed
// again for every frame that refers to it.
var errMapUnusable = errors.New("source map unusable")

// negativeEntrySize is what a cached failure counts against mapCacheBytes.
const negativeEntrySize = 256

// loadCall is an in-flight load of one map; concurrent frames referring to
// the same map wait for it instead of parsing the map again.
type loadCall struct {
	done chan struct{}
	m    *Map
	err  error
}

func (s *Service) loadMap(ctx context.Context, key string, load func() ([]byte, error)) (*Map, error) {
	s.mu.Lock()
	if el, ok := s.maps[key]; ok {
		s.lru.MoveToFront(el)
		e := el.Value.(*lruEntry)
		s.mu.Unlock()
		return e.m, e.err
	}
	if c, ok := s.inflight[key]; ok {
		s.mu.Unlock()
		select {
		case <-c.done:
			return c.m, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &loadCall{done: make(chan struct{})}
	s.inflight[key] = c
	s.mu.Unlock()

	m, cache, err := s.parseMap(ctx, load)
	if err != nil && cache {
		slog.Warn("source map unusable, caching the failure", "key", key, "err", err)
	}
	size := negativeEntrySize
	if err == nil {
		size = m.approxSize()
		if size > mapCacheBytes {
			// Too large to keep: remember that instead of parsing it again.
			slog.Warn("source map too large to cache, ignoring it", "key", key, "approx_bytes", size)
			m, err, size = nil, fmt.Errorf("%w: too large", errMapUnusable), negativeEntrySize
		}
	}
	c.m, c.err = m, err
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inflight, key)
	close(c.done)
	if !cache {
		return m, err
	}
	s.maps[key] = s.lru.PushFront(&lruEntry{key: key, m: m, err: err, size: size})
	s.lruBytes += size
	for s.lru.Len() > mapCacheSize || s.lruBytes > mapCacheBytes {
		old := s.lru.Back()
		e := old.Value.(*lruEntry)
		s.lru.Remove(old)
		delete(s.maps, e.key)
		s.lruBytes -= e.size
	}
	return m, err
}

// parseMap loads and parses a map. cache is false for transient failures
// (database or context errors), which must not stick.
func (s *Service) parseMap(ctx context.Context, load func() ([]byte, error)) (m *Map, cache bool, err error) {
	// A panic must not leave the in-flight entry behind: waiters would hang.
	defer func() {
		if r := recover(); r != nil {
			m, cache, err = nil, true, fmt.Errorf("%w: parser panic: %v", errMapUnusable, r)
		}
	}()
	data, err := load()
	if err != nil {
		if ctx.Err() == nil && (errors.Is(err, pgx.ErrNoRows) || errors.Is(err, errMapUnusable)) {
			return nil, true, err
		}
		return nil, false, err
	}
	m, err = Parse(data)
	if err != nil {
		return nil, true, fmt.Errorf("%w: %w", errMapUnusable, err)
	}
	return m, true, nil
}

// approxSize estimates the memory held by a parsed map (lazily split source
// content not included).
func (m *Map) approxSize() int {
	n := 0
	for _, src := range m.Sources {
		n += len(src) + 16
	}
	for _, c := range m.SourcesContent {
		n += 8
		if c != nil {
			n += len(*c) + 16
		}
	}
	for _, name := range m.Names {
		n += len(name) + 16
	}
	for _, l := range m.lines {
		n += 24 + cap(l)*20 // slice header + 5×int32 per segment
	}
	return n
}

func (s *Service) fileLoader(ctx context.Context, id int64) func() ([]byte, error) {
	return func() ([]byte, error) {
		var data []byte
		err := s.pool.QueryRow(ctx, `SELECT data FROM artifact_files WHERE id=$1`, id).Scan(&data)
		return data, err
	}
}

// resolve finds the source map for a frame location, by debug id first and
// then by release/dist and URL.
func (s *Service) resolve(ctx context.Context, orgID, projectID int64, release, dist, loc, debugID string) (*Map, string) {
	ck := fmt.Sprintf("%d|%d|%s|%s|%s|%s", orgID, projectID, release, dist, loc, debugID)
	s.mu.Lock()
	res, ok := s.resolved[ck]
	s.mu.Unlock()
	if !ok || time.Now().After(res.expires) {
		res = s.lookup(ctx, orgID, projectID, release, dist, loc, debugID)
		res.expires = time.Now().Add(resolveTTL)
		s.mu.Lock()
		if len(s.resolved) > 10000 {
			s.resolved = map[string]resolution{}
		}
		s.resolved[ck] = res
		s.mu.Unlock()
	}
	if res.key == "" {
		return nil, ""
	}
	var load func() ([]byte, error)
	var id int64
	if _, err := fmt.Sscanf(res.key, "f:%d", &id); err == nil {
		load = s.fileLoader(ctx, id)
	} else if _, err := fmt.Sscanf(res.key, "inline:%d", &id); err == nil {
		load = func() ([]byte, error) {
			var tail []byte
			if err := s.pool.QueryRow(ctx, `SELECT data FROM artifact_files WHERE id=$1`, id).Scan(&tail); err != nil {
				return nil, err
			}
			return inlineMap(tail)
		}
	} else {
		return nil, ""
	}
	m, err := s.loadMap(ctx, res.key, load)
	if err != nil {
		// Cached failures were logged when they happened.
		if !errors.Is(err, errMapUnusable) && !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("loading source map failed", "ref", res.ref, "err", err)
		}
		return nil, ""
	}
	return m, res.ref
}

func inlineMap(src []byte) ([]byte, error) {
	mm := sourceMapURLRe.FindAllSubmatch(src, -1)
	if len(mm) == 0 {
		return nil, fmt.Errorf("%w: no sourceMappingURL", errMapUnusable)
	}
	ref := string(mm[len(mm)-1][1])
	i := strings.Index(ref, ";base64,")
	if !strings.HasPrefix(ref, "data:") || i < 0 {
		return nil, fmt.Errorf("%w: not an inline source map", errMapUnusable)
	}
	b, err := base64.StdEncoding.DecodeString(ref[i+len(";base64,"):])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMapUnusable, err)
	}
	return b, nil
}

func (s *Service) lookup(ctx context.Context, orgID, projectID int64, release, dist, loc, debugID string) resolution {
	var id int64
	if debugID != "" {
		err := s.pool.QueryRow(ctx, `SELECT f.id FROM artifact_files f JOIN artifact_bundles b ON b.id = f.bundle_id
			WHERE b.org_id=$1 AND f.debug_id=$2 AND f.type='source_map' AND `+projectCond+` ORDER BY f.id DESC LIMIT 1`,
			orgID, debugID, projectID).Scan(&id)
		if err == nil {
			return resolution{key: fmt.Sprintf("f:%d", id), ref: "debug-id " + debugID}
		}
	}
	if release == "" {
		return resolution{}
	}
	cands := urlCandidates(loc)
	// The minified file tells us where its map is (header, comment or debug id).
	var fileURL, fileType, fileDebugID string
	var bundleID int64
	var headers map[string]string
	var tail []byte
	err := s.pool.QueryRow(ctx, `SELECT f.id, f.bundle_id, f.url, f.type, f.debug_id, f.headers,
			substring(f.data from greatest(length(f.data) - 4096, 1))
		FROM artifact_files f JOIN artifact_bundles b ON b.id = f.bundle_id
		WHERE b.org_id=$1 AND b.release=$2 AND b.dist=$4 AND f.url = ANY($5) AND `+projectCond+`
		ORDER BY array_position($5, f.url), f.id DESC LIMIT 1`,
		orgID, release, projectID, dist, cands).Scan(&id, &bundleID, &fileURL, &fileType, &fileDebugID, &headers, &tail)
	if err != nil {
		// No minified file uploaded; maybe just the map next to it.
		mapCands := make([]string, len(cands))
		for i, c := range cands {
			mapCands[i] = c + ".map"
		}
		return s.lookupMapByURL(ctx, orgID, projectID, release, dist, 0, mapCands)
	}
	if fileType == "source_map" {
		return resolution{key: fmt.Sprintf("f:%d", id), ref: fileURL}
	}
	if fileDebugID != "" {
		if r := s.lookup(ctx, orgID, projectID, "", "", "", fileDebugID); r.key != "" {
			return r
		}
	}
	ref := headers["sourcemap"]
	if ref == "" {
		ref = headers["x-sourcemap"]
	}
	if ref == "" {
		if mm := sourceMapURLRe.FindAllSubmatch(tail, -1); len(mm) > 0 {
			ref = string(mm[len(mm)-1][1])
		}
	}
	if strings.HasPrefix(ref, "data:") {
		return resolution{key: fmt.Sprintf("inline:%d", id), ref: fileURL + " (inline)"}
	}
	if ref == "" {
		ref = path.Base(fileURL) + ".map"
	}
	mapURL := resolveRelative(fileURL, ref)
	return s.lookupMapByURL(ctx, orgID, projectID, release, dist, bundleID, append([]string{mapURL}, urlCandidates(mapURL)...))
}

func (s *Service) lookupMapByURL(ctx context.Context, orgID, projectID int64, release, dist string, preferBundle int64, cands []string) resolution {
	var id int64
	var u string
	err := s.pool.QueryRow(ctx, `SELECT f.id, f.url FROM artifact_files f JOIN artifact_bundles b ON b.id = f.bundle_id
		WHERE b.org_id=$1 AND b.release=$2 AND b.dist=$4 AND f.url = ANY($5) AND f.type <> 'minified_source' AND `+projectCond+`
		ORDER BY (f.bundle_id = $6) DESC, array_position($5, f.url), f.id DESC LIMIT 1`,
		orgID, release, projectID, dist, cands, preferBundle).Scan(&id, &u)
	if err != nil {
		return resolution{}
	}
	return resolution{key: fmt.Sprintf("f:%d", id), ref: u}
}
