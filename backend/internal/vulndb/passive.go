package vulndb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/vuln"
)

// Passive SBOM: one SBOM per project (source "events", version
// PassiveVersion) built from event_modules, the packages Sentry SDKs report
// in the "modules" of events (collected by ingest.ModuleTracker).
//
// Which versions count as installed:
//   - seen within Window (default 14 days); older rows are deleted;
//   - of several versions of one package, a version is dropped once another
//     version was seen more than Supersede (24 h) after it: the application
//     was upgraded (or rolled back). Versions seen side by side, e.g. by two
//     services in one project, stay until one of them goes quiet.
//
// The derived SBOM is an ordinary row in sboms, so matching, findings,
// re-analysis after feed updates, statistics and alerts work as for uploads.
// It is the latest version only while the project has no uploaded one and
// never replaces an upload (see store and DeleteSBOM).

// PassiveVersion is the version name of the SBOM derived from events.
const PassiveVersion = "events"

type PassiveOptions struct {
	Window    time.Duration // how long a version counts as installed after it was last seen
	Supersede time.Duration // a newer-seen version of the same package replaces it after this
	Interval  time.Duration // between rebuilds
}

func DefaultPassiveOptions() PassiveOptions {
	return PassiveOptions{Window: 14 * 24 * time.Hour, Supersede: 24 * time.Hour, Interval: 5 * time.Minute}
}

// PassiveModule is a package version collected from events.
type PassiveModule struct {
	Ecosystem, Name, Version, Release string
	LastSeen                          time.Time
}

// SelectInstalled applies the supersede rule: per package (by OSV package
// key) it keeps the versions seen within supersede of the most recently seen
// one. The result is sorted by ecosystem, name and version.
func SelectInstalled(mods []PassiveModule, supersede time.Duration) []PassiveModule {
	newest := map[[2]string]time.Time{}
	key := func(m PassiveModule) [2]string { return [2]string{m.Ecosystem, vuln.PackageKey(m.Ecosystem, m.Name)} }
	for _, m := range mods {
		if k := key(m); m.LastSeen.After(newest[k]) {
			newest[k] = m.LastSeen
		}
	}
	out := []PassiveModule{}
	for _, m := range mods {
		if newest[key(m)].Sub(m.LastSeen) <= supersede {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return out
}

var purlTypes = map[string]string{
	"PyPI": "pypi", "npm": "npm", "RubyGems": "gem", "Packagist": "composer", "Maven": "maven", "Go": "golang",
	"Hex": "hex", "crates.io": "cargo", "Pub": "pub",
}

// ModulePURL builds the package URL of a module, or "" for ecosystems
// without one.
func ModulePURL(eco, name, version string) string {
	typ, ok := purlTypes[eco]
	if !ok {
		return ""
	}
	var path string
	switch eco {
	case "PyPI":
		// The purl spec normalizes PyPI names like PEP 503.
		path = url.PathEscape(vuln.PackageKey(eco, name))
	case "Maven":
		g, a, ok := strings.Cut(name, ":")
		if !ok {
			return ""
		}
		path = url.PathEscape(g) + "/" + url.PathEscape(a)
	default:
		segs := strings.Split(name, "/")
		for i, s := range segs {
			segs[i] = url.PathEscape(s)
		}
		path = strings.Join(segs, "/")
	}
	return "pkg:" + typ + "/" + path + "@" + url.PathEscape(version)
}

// PassiveDocument renders the modules as a CycloneDX 1.6 document (stored as
// the SBOM's raw document, so it can be downloaded like an upload) and
// returns it with its content digest. The digest covers the package set
// only, so the SBOM is rebuilt when versions change, not on every event.
func PassiveDocument(subject string, mods []PassiveModule, now time.Time) (raw []byte, digest string) {
	type prop struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type comp struct {
		Type       string `json:"type"`
		BOMRef     string `json:"bom-ref"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		PURL       string `json:"purl,omitempty"`
		Properties []prop `json:"properties,omitempty"`
	}
	h := sha256.New()
	comps := make([]comp, 0, len(mods))
	seen := map[string]bool{}
	for _, m := range mods {
		p := ModulePURL(m.Ecosystem, m.Name, m.Version)
		ref := p
		if ref == "" {
			ref = m.Ecosystem + ":" + m.Name + "@" + m.Version
		}
		if seen[ref] {
			continue // e.g. "Django" and "django" from different SDK versions
		}
		seen[ref] = true
		h.Write([]byte(m.Ecosystem + "\x00" + m.Name + "\x00" + m.Version + "\n"))
		c := comp{Type: "library", BOMRef: ref, Name: m.Name, Version: m.Version, PURL: p}
		if m.Release != "" {
			c.Properties = []prop{{"faultline:release", m.Release}}
		}
		comps = append(comps, c)
	}
	doc := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{
			"timestamp": now.UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "Faultline"}}},
			"component": map[string]string{"type": "application", "bom-ref": "subject", "name": subject},
			"properties": []prop{{"faultline:source", "events"},
				{"faultline:note", "Derived from the modules reported in error events; not a complete inventory."}},
		},
		"components": comps,
	}
	raw, _ = json.Marshal(doc)
	return raw, hex.EncodeToString(h.Sum(nil))
}

// RunPassive rebuilds the passive SBOMs every opts.Interval until ctx ends.
func (s *Service) RunPassive(ctx context.Context, opts PassiveOptions) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := s.RebuildPassive(ctx, opts); err != nil && ctx.Err() == nil {
			slog.Warn("passive SBOM rebuild failed", "err", err)
		}
		timer.Reset(opts.Interval)
	}
}

// RebuildPassive ages out old event modules and rebuilds the passive SBOM of
// every project that has modules or a passive SBOM.
func (s *Service) RebuildPassive(ctx context.Context, opts PassiveOptions) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM event_modules WHERE last_seen < $1`, time.Now().Add(-opts.Window)); err != nil {
		return err
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT project_id FROM event_modules
		UNION SELECT project_id FROM sboms WHERE source = 'events' ORDER BY 1`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := s.RebuildPassiveProject(ctx, id, opts); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Warn("passive SBOM rebuild failed", "project", id, "err", err)
		}
	}
	return nil
}

// DisablePassive removes the passive SBOM and the collected modules of a
// project (when the project setting is switched off).
func (s *Service) DisablePassive(ctx context.Context, projectID int64) error {
	var sbomID int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM sboms WHERE project_id=$1 AND source='events'`, projectID).Scan(&sbomID)
	if err == nil {
		// Also deletes event_modules and hands "latest" to an upload, if any.
		if err := s.DeleteSBOM(ctx, projectID, sbomID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM event_modules WHERE project_id=$1`, projectID)
	return err
}

// RebuildPassiveProject brings the passive SBOM of a project up to date. It
// reports whether the SBOM changed (and was analyzed again).
func (s *Service) RebuildPassiveProject(ctx context.Context, projectID int64, opts PassiveOptions) (bool, error) {
	var enabled bool
	if err := s.pool.QueryRow(ctx, `SELECT passive_sbom FROM projects WHERE id=$1`, projectID).Scan(&enabled); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if !enabled {
		var had bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sboms WHERE project_id=$1 AND source='events')`, projectID).Scan(&had); err != nil {
			return false, err
		}
		return had, s.DisablePassive(ctx, projectID)
	}
	rows, err := s.pool.Query(ctx, `SELECT ecosystem, name, version, release, last_seen FROM event_modules
		WHERE project_id = $1 AND last_seen >= $2`, projectID, time.Now().Add(-opts.Window))
	if err != nil {
		return false, err
	}
	var mods []PassiveModule
	for rows.Next() {
		var m PassiveModule
		if err := rows.Scan(&m.Ecosystem, &m.Name, &m.Version, &m.Release, &m.LastSeen); err != nil {
			rows.Close()
			return false, err
		}
		mods = append(mods, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	mods = SelectInstalled(mods, opts.Supersede)

	var sbomID int64
	var oldDigest, slug string
	err = s.pool.QueryRow(ctx, `SELECT p.slug, COALESCE(s.id, 0), COALESCE(s.digest, '') FROM projects p
		LEFT JOIN sboms s ON s.project_id = p.id AND s.source = 'events' WHERE p.id = $1`, projectID).Scan(&slug, &sbomID, &oldDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil // project deleted
	}
	if err != nil {
		return false, err
	}
	if len(mods) == 0 {
		if sbomID == 0 {
			return false, nil
		}
		// Everything aged out: no package is known to be installed anymore.
		if err := s.DeleteSBOM(ctx, projectID, sbomID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		return true, nil
	}
	raw, digest := PassiveDocument(slug, mods, time.Now())
	if sbomID != 0 && digest == oldDigest {
		return false, nil
	}
	doc, err := vuln.ParseSBOM(raw)
	if err != nil {
		return false, err
	}
	id, err := s.store(ctx, storeArgs{projectID: projectID, version: PassiveVersion, source: SourceEvents, digest: digest,
		replace: true, doc: doc, raw: raw})
	if errors.Is(err, ErrVersionExists) {
		slog.Warn("passive SBOM skipped: an uploaded SBOM uses the version name", "project", projectID, "version", PassiveVersion)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := s.Analyze(ctx, id); err != nil {
		return false, err
	}
	if missing, err := s.MissingEcosystems(ctx, id); err == nil && len(missing) > 0 {
		s.Trigger() // download the advisories, then the SBOM is analyzed again
	}
	return true, nil
}
