package ingest

import (
	"context"
	"hash/maphash"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Passive SBOM: Sentry SDKs report the installed packages of the application
// in the event's "modules" map (name -> version). The ModuleTracker collects
// them in memory and writes them to event_modules in the background, so
// storing events costs only a hash and a map lookup per event: an
// application sends the same set with every event, and an unchanged set is
// written at most once per moduleRewrite. vulndb turns event_modules into a
// per-project SBOM (source "events").

// ModuleEcosystem maps an event platform to the OSV ecosystem of the
// packages its SDK reports in "modules", or "" when they cannot be matched
// reliably. .NET SDKs report assembly versions, which differ from NuGet
// package versions, and native/mobile SDKs report no packages, so they are
// left out.
func ModuleEcosystem(platform string) string {
	switch strings.ToLower(platform) {
	case "python":
		return "PyPI"
	case "node", "javascript":
		return "npm"
	case "ruby":
		return "RubyGems"
	case "php":
		return "Packagist"
	case "java":
		return "Maven"
	case "go":
		return "Go"
	case "elixir":
		return "Hex"
	case "rust":
		return "crates.io"
	case "dart":
		return "Pub"
	}
	return ""
}

// ModuleVersion returns the version to record for a reported module, or ""
// when it is not a concrete version (ranges from package.json, "(devel)",
// "dev-main", paths, git URLs).
func ModuleVersion(ecosystem, v string) string {
	v = strings.TrimSpace(v)
	if ecosystem == "Packagist" && len(v) > 1 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:] // Composer's pretty versions; advisories use plain ones
	}
	if v == "" || len(v) > maxModuleVersion {
		return ""
	}
	start := v
	if start[0] == 'v' || start[0] == 'V' {
		start = start[1:]
	}
	if start == "" || start[0] < '0' || start[0] > '9' {
		return ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == '+' || c == '_') {
			return ""
		}
	}
	return v
}

func validModuleName(n string) bool {
	if n == "" || len(n) > maxModuleName {
		return false
	}
	for i := 0; i < len(n); i++ {
		if n[i] <= ' ' || n[i] == 0x7f {
			return false
		}
	}
	return true
}

const (
	maxModuleName    = 214 // npm's limit; longer names are no packages
	maxModuleVersion = 100
	maxModulesPerSet = 5000 // larger maps are cut (sorted by name)
	maxPendingSets   = 10000
	moduleRewrite    = time.Hour
	moduleFlushEvery = 30 * time.Second
)

type moduleSetKey struct {
	project int64
	eco     string
	hash    uint64
}

type moduleSet struct {
	mods        [][2]string // name, version
	release     string
	first, last time.Time
}

// ModuleTracker aggregates module sets of stored events; see the package
// comment above. Writes are best effort: sets still in memory at a crash are
// reported again by later events.
type ModuleTracker struct {
	pool *pgxpool.Pool
	seed maphash.Seed

	mu      sync.Mutex
	pending map[moduleSetKey]*moduleSet
	written map[moduleSetKey]time.Time // last successful write of a set
	now     func() time.Time           // tests

	dropped atomic.Int64
}

func NewModuleTracker(pool *pgxpool.Pool) *ModuleTracker {
	return &ModuleTracker{pool: pool, seed: maphash.MakeSeed(), pending: map[moduleSetKey]*moduleSet{},
		written: map[moduleSetKey]time.Time{}, now: time.Now}
}

// Observe records the "modules" of a stored event. It does not touch the
// database.
func (t *ModuleTracker) Observe(projectID int64, platform, release string, ts time.Time, modules any) {
	m, ok := modules.(map[string]any)
	if !ok || len(m) == 0 {
		return
	}
	eco := ModuleEcosystem(platform)
	if eco == "" {
		return
	}
	// Order independent fingerprint of the set: the sum of the pairs' hashes.
	var h maphash.Hash
	h.SetSeed(t.seed)
	var sum uint64
	for k, v := range m {
		s, _ := v.(string)
		h.Reset()
		h.WriteString(k)
		h.WriteByte(0)
		h.WriteString(s)
		sum += h.Sum64()
	}
	key := moduleSetKey{projectID, eco, sum}
	now := t.now()
	if ts.IsZero() || ts.After(now) {
		ts = now
	}

	t.mu.Lock()
	if p := t.pending[key]; p != nil {
		p.touch(release, ts)
		t.mu.Unlock()
		return
	}
	if w, ok := t.written[key]; ok && now.Sub(w) < moduleRewrite {
		t.mu.Unlock()
		return
	}
	full := len(t.pending) >= maxPendingSets
	t.mu.Unlock()
	if full {
		t.dropped.Add(1)
		return
	}

	mods := make([][2]string, 0, len(m))
	for k, v := range m {
		s, _ := v.(string)
		if ver := ModuleVersion(eco, s); ver != "" && validModuleName(k) {
			mods = append(mods, [2]string{k, ver})
		}
	}
	if len(mods) > maxModulesPerSet {
		sort.Slice(mods, func(i, j int) bool { return mods[i][0] < mods[j][0] })
		mods = mods[:maxModulesPerSet]
	}
	set := &moduleSet{mods: mods, release: release, first: ts, last: ts}
	t.mu.Lock()
	if p := t.pending[key]; p != nil {
		p.touch(release, ts) // another worker was faster
	} else {
		t.pending[key] = set
	}
	t.mu.Unlock()
}

func (s *moduleSet) touch(release string, ts time.Time) {
	if ts.Before(s.first) {
		s.first = ts
	}
	if !ts.Before(s.last) {
		s.last = ts
		if release != "" {
			s.release = release
		}
	}
}

// Run flushes every moduleFlushEvery until ctx ends, then once more.
func (t *ModuleTracker) Run(ctx context.Context) {
	tick := time.NewTicker(moduleFlushEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := t.Flush(fctx); err != nil {
				slog.Warn("event modules: final flush failed", "err", err)
			}
			cancel()
			return
		case <-tick.C:
			if err := t.Flush(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("event modules: flush failed", "err", err)
			}
		}
	}
}

type moduleRow struct {
	release     string
	first, last time.Time
}

type moduleRowKey struct {
	project            int64
	eco, name, version string
}

// Flush writes the pending sets to event_modules. Failed sets are dropped;
// later events report them again.
func (t *ModuleTracker) Flush(ctx context.Context) error {
	t.mu.Lock()
	sets := t.pending
	t.pending = map[moduleSetKey]*moduleSet{}
	now := t.now()
	for k, w := range t.written {
		if now.Sub(w) >= moduleRewrite {
			delete(t.written, k)
		}
	}
	t.mu.Unlock()
	if n := t.dropped.Swap(0); n > 0 {
		slog.Warn("event modules: too many distinct module sets, some were skipped", "skipped", n)
	}
	if len(sets) == 0 {
		return nil
	}
	// One row per package version: an upsert may not touch a row twice.
	rows := map[moduleRowKey]*moduleRow{}
	for k, s := range sets {
		for _, m := range s.mods {
			rk := moduleRowKey{k.project, k.eco, m[0], m[1]}
			r := rows[rk]
			if r == nil {
				rows[rk] = &moduleRow{s.release, s.first, s.last}
				continue
			}
			r.first = minTime(r.first, s.first)
			if s.last.After(r.last) {
				r.last = s.last
				if s.release != "" {
					r.release = s.release
				}
			}
		}
	}
	keys := make([]moduleRowKey, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	// Sorted, so concurrent writers lock rows in the same order.
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.project != b.project {
			return a.project < b.project
		}
		if a.eco != b.eco {
			return a.eco < b.eco
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.version < b.version
	})
	stored := map[int64]bool{}
	for len(keys) > 0 {
		n := min(len(keys), 5000)
		if err := t.write(ctx, keys[:n], rows, stored); err != nil {
			return err
		}
		keys = keys[n:]
	}
	// Sets of projects without the passive SBOM were not stored; they are
	// not marked written, so switching it on takes effect with the next flush.
	t.mu.Lock()
	for k := range sets {
		if stored[k.project] {
			t.written[k] = now
		}
	}
	t.mu.Unlock()
	return nil
}

func (t *ModuleTracker) write(ctx context.Context, keys []moduleRowKey, rows map[moduleRowKey]*moduleRow, stored map[int64]bool) error {
	n := len(keys)
	projects, ecos, names, versions, releases := make([]int64, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	firsts, lasts := make([]time.Time, n), make([]time.Time, n)
	for i, k := range keys {
		r := rows[k]
		projects[i], ecos[i], names[i], versions[i] = k.project, k.eco, k.name, k.version
		releases[i], firsts[i], lasts[i] = truncate(r.release, 200), r.first, r.last
	}
	// The join skips projects deleted meanwhile and those without the passive
	// SBOM (an opt-in project setting).
	q, err := t.pool.Query(ctx, `WITH ins AS (INSERT INTO event_modules (project_id, ecosystem, name, version, release, first_seen, last_seen)
		SELECT t.* FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::timestamptz[])
			AS t(p, e, n, v, r, f, l) JOIN projects ON projects.id = t.p AND projects.passive_sbom
		ORDER BY 1, 2, 3, 4
		ON CONFLICT (project_id, ecosystem, name, version) DO UPDATE SET
			first_seen = LEAST(event_modules.first_seen, EXCLUDED.first_seen),
			last_seen = GREATEST(event_modules.last_seen, EXCLUDED.last_seen),
			release = CASE WHEN EXCLUDED.last_seen >= event_modules.last_seen AND EXCLUDED.release <> ''
				THEN EXCLUDED.release ELSE event_modules.release END
		RETURNING project_id)
		SELECT DISTINCT project_id FROM ins`,
		projects, ecos, names, versions, releases, firsts, lasts)
	if err != nil {
		return err
	}
	defer q.Close()
	for q.Next() {
		var id int64
		if err := q.Scan(&id); err != nil {
			return err
		}
		stored[id] = true
	}
	return q.Err()
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
