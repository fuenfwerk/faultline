// Package vulndb stores SBOMs, matches their components against the
// mirrored advisory databases and keeps the feeds (OSV, NVD, EPSS, CISA KEV)
// up to date.
package vulndb

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"faultline/internal/vuln"
)

type Options struct {
	OSVURL    string // base of the OSV GCS bucket
	NVDURL    string
	NVDAPIKey string
	EPSSURL   string
	KEVURL    string
	Interval  time.Duration
	// Offline disables all downloads (air-gapped installations, tests).
	Offline bool
}

func DefaultOptions() Options {
	return Options{
		OSVURL:   "https://osv-vulnerabilities.storage.googleapis.com",
		NVDURL:   "https://services.nvd.nist.gov/rest/json/cves/2.0",
		EPSSURL:  "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
		KEVURL:   "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		Interval: 6 * time.Hour,
	}
}

// Event kinds reported to the Hook.
const (
	EventNew      = "new"      // vulnerability appeared in the latest SBOM
	EventReopened = "reopened" // came back after it was fixed
	EventKEV      = "kev"      // an open vulnerability is now known to be exploited
)

type Event struct {
	Kind          string
	ProjectID     int64
	ProjectVulnID int64
}

// Hook receives security events (alerts, live updates).
type Hook interface {
	OnSecurityEvents(ctx context.Context, events []Event)
}

type Service struct {
	pool *pgxpool.Pool
	opts Options
	http *http.Client
	Hook Hook

	wake    chan struct{}
	syncMu  sync.Mutex
	syncing atomic.Bool
}

func New(pool *pgxpool.Pool, opts Options) *Service {
	return &Service{pool: pool, opts: opts, http: &http.Client{Timeout: 10 * time.Minute}, wake: make(chan struct{}, 1)}
}

// Suppressed analysis states do not count as open vulnerabilities.
var Suppressed = []string{"not_affected", "false_positive"}

const suppressedSQL = `('not_affected', 'false_positive')`

// ---------- storing SBOMs ----------

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// ensurePackages returns the ids of the given (ecosystem, name) pairs,
// creating missing ones.
func ensurePackages(ctx context.Context, tx pgx.Tx, keys [][2]string) (map[[2]string]int64, error) {
	ids := map[[2]string]int64{}
	if len(keys) == 0 {
		return ids, nil
	}
	ecos, names := make([]string, len(keys)), make([]string, len(keys))
	for i, k := range keys {
		ecos[i], names[i] = k[0], k[1]
	}
	if _, err := tx.Exec(ctx, `INSERT INTO packages (ecosystem, name) SELECT DISTINCT * FROM unnest($1::text[], $2::text[])
		ORDER BY 1, 2 ON CONFLICT DO NOTHING`, ecos, names); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT p.id, p.ecosystem, p.name FROM packages p
		JOIN unnest($1::text[], $2::text[]) AS k(e, n) ON p.ecosystem = k.e AND p.name = k.n`, ecos, names)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var k [2]string
		if err := rows.Scan(&id, &k[0], &k[1]); err != nil {
			return nil, err
		}
		ids[k] = id
	}
	return ids, rows.Err()
}

// ErrVersionExists is returned by Store when the version exists and may not
// be replaced.
var ErrVersionExists = errors.New("SBOM version already exists")

// Store saves an SBOM as the given version of a project. An earlier upload of
// that version is replaced only with replace, else Store fails with
// ErrVersionExists. With latest (or when the project has no latest uploaded
// version yet) it becomes the version dashboards and alerts use; an SBOM
// derived from events never keeps an upload from becoming the latest. Call
// Analyze afterwards.
func (s *Service) Store(ctx context.Context, projectID int64, version string, latest, replace bool, doc *vuln.SBOM, raw []byte, userID int64) (int64, error) {
	return s.store(ctx, storeArgs{projectID: projectID, version: version, source: SourceUpload, latest: latest, replace: replace,
		doc: doc, raw: raw, userID: userID})
}

// SBOM sources (sboms.source).
const (
	SourceUpload = "upload" // uploaded by a user or CI
	SourceEvents = "events" // derived from the modules of events (passive SBOM)
)

type storeArgs struct {
	projectID       int64
	version, source string
	digest          string
	latest, replace bool
	doc             *vuln.SBOM
	raw             []byte
	userID          int64
}

func (s *Service) store(ctx context.Context, a storeArgs) (int64, error) {
	projectID, version, latest, doc := a.projectID, a.version, a.latest, a.doc
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7314, $1::int)`, projectID); err != nil {
		return 0, err
	}
	// Checked under the project lock, so two uploads of a new version cannot
	// both pass as new. A version of the other source is never replaced.
	var existing string
	err = tx.QueryRow(ctx, `SELECT source FROM sboms WHERE project_id=$1 AND version=$2`, projectID, version).Scan(&existing)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, err
	}
	if existing != "" && (existing != a.source || !a.replace) {
		return 0, ErrVersionExists
	}
	switch {
	case a.source == SourceEvents:
		// Latest only while no upload is: uploads always take precedence.
		var hasUpload bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sboms WHERE project_id=$1 AND is_latest AND source=$2)`,
			projectID, SourceUpload).Scan(&hasUpload); err != nil {
			return 0, err
		}
		latest = !hasUpload
	case !latest:
		// A derived SBOM does not count as a latest version here.
		var hasLatest bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sboms WHERE project_id=$1 AND is_latest AND version <> $2 AND source=$3)`,
			projectID, version, SourceUpload).Scan(&hasLatest); err != nil {
			return 0, err
		}
		latest = !hasLatest
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO sboms (project_id, version, format, tool, subject, has_graph, component_count, raw, uploaded_by, source, digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, 0), $10, $11)
		ON CONFLICT (project_id, version) DO UPDATE SET format = EXCLUDED.format, tool = EXCLUDED.tool, subject = EXCLUDED.subject,
			has_graph = EXCLUDED.has_graph, component_count = EXCLUDED.component_count, raw = EXCLUDED.raw,
			uploaded_by = EXCLUDED.uploaded_by, uploaded_at = now(), analyzed_at = NULL, digest = EXCLUDED.digest
		RETURNING id`,
		projectID, version, doc.Format, doc.Tool, doc.Subject, doc.HasGraph, len(doc.Components), gz(a.raw), a.userID,
		a.source, a.digest).Scan(&id)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sbom_components WHERE sbom_id=$1`, id); err != nil {
		return 0, err
	}
	if latest {
		if _, err := tx.Exec(ctx, `UPDATE sboms SET is_latest = false WHERE project_id=$1 AND id <> $2 AND is_latest`, projectID, id); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, `UPDATE sboms SET is_latest = true WHERE id=$1`, id); err != nil {
			return 0, err
		}
	}

	var keys [][2]string
	for _, c := range doc.Components {
		if c.Ecosystem != "" {
			keys = append(keys, [2]string{c.Ecosystem, c.Package})
		}
	}
	pkgIDs, err := ensurePackages(ctx, tx, keys)
	if err != nil {
		return 0, err
	}
	// Ids are allocated up front so dependency edges can reference them.
	rows, err := tx.Query(ctx, `SELECT nextval('sbom_components_id_seq') FROM generate_series(1, $1)`, len(doc.Components))
	if err != nil {
		return 0, err
	}
	compIDs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, err
	}
	data := make([][]any, len(doc.Components))
	for i, c := range doc.Components {
		var pkg *int64
		if c.Ecosystem != "" {
			p := pkgIDs[[2]string{c.Ecosystem, c.Package}]
			pkg = &p
		}
		children := make([]int64, len(c.Children))
		for j, ch := range c.Children {
			children[j] = compIDs[ch]
		}
		data[i] = []any{compIDs[i], id, pkg, c.Type, c.Group, c.Name, c.Version, c.PURL, c.Licenses, c.Direct, children}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"sbom_components"},
		[]string{"id", "sbom_id", "package_id", "type", "grp", "name", "version", "purl", "licenses", "direct", "children"},
		pgx.CopyFromRows(data)); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

// MissingEcosystems lists the OSV ecosystems of an SBOM whose advisories
// have not been downloaded yet.
func (s *Service) MissingEcosystems(ctx context.Context, sbomID int64) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT split_part(p.ecosystem, ':', 1) AS eco FROM sbom_components c
		JOIN packages p ON p.id = c.package_id WHERE c.sbom_id = $1
		AND NOT EXISTS (SELECT 1 FROM vuln_sources s WHERE s.name = 'osv:' || split_part(p.ecosystem, ':', 1) AND s.cursor IS NOT NULL)
		ORDER BY eco`, sbomID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ---------- analysis ----------

type AnalyzeResult struct {
	Findings int     // component/vulnerability pairs
	Vulns    int     // distinct project vulnerabilities
	New      []int64 // project vulns that (re)appeared in the latest SBOM
}

type affectedRow struct {
	advisory, vulnID string
	ap               vuln.AffectedPackage
}

type finding struct {
	advisories []string
	fixed      string
}

// matchVersion adapts component versions to the advisory format.
func matchVersion(eco, pkg, version string) string {
	if eco == "Go" && pkg == "stdlib" {
		return strings.TrimPrefix(version, "go")
	}
	return version
}

// Analyze matches the components of an SBOM against the advisories and
// updates findings, the lifecycle of project vulnerabilities (for the
// latest SBOM) and the project's metrics.
func (s *Service) Analyze(ctx context.Context, sbomID int64) (*AnalyzeResult, error) {
	var projectID int64
	if err := s.pool.QueryRow(ctx, `SELECT project_id FROM sboms WHERE id=$1`, sbomID).Scan(&projectID); err != nil {
		return nil, err
	}
	type comp struct {
		id, pkg            int64
		eco, name, version string
	}
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.package_id, p.ecosystem, p.name, c.version
		FROM sbom_components c JOIN packages p ON p.id = c.package_id WHERE c.sbom_id = $1`, sbomID)
	if err != nil {
		return nil, err
	}
	var comps []comp
	pkgSet := map[int64]bool{}
	for rows.Next() {
		var c comp
		if err := rows.Scan(&c.id, &c.pkg, &c.eco, &c.name, &c.version); err != nil {
			rows.Close()
			return nil, err
		}
		comps = append(comps, c)
		pkgSet[c.pkg] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	pkgList := make([]int64, 0, len(pkgSet))
	for p := range pkgSet {
		pkgList = append(pkgList, p)
	}

	byPkg := map[int64][]affectedRow{}
	rows, err = s.pool.Query(ctx, `SELECT f.package_id, p.ecosystem, f.ranges, f.versions, a.id, a.vuln_id
		FROM vuln_affected f JOIN vuln_advisories a ON a.id = f.advisory_id JOIN packages p ON p.id = f.package_id
		WHERE f.package_id = ANY($1) AND a.withdrawn IS NULL`, pkgList)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var pkg int64
		var r affectedRow
		var ranges []byte
		if err := rows.Scan(&pkg, &r.ap.Ecosystem, &ranges, &r.ap.Versions, &r.advisory, &r.vulnID); err != nil {
			rows.Close()
			return nil, err
		}
		json.Unmarshal(ranges, &r.ap.Ranges)
		byPkg[pkg] = append(byPkg[pkg], r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// component -> vuln id -> finding
	found := map[int64]map[string]*finding{}
	type pv struct {
		pkg  int64
		vuln string
	}
	pvSet := map[pv]bool{}
	compPkg := map[int64]int64{}
	vulnSet := map[string]bool{}
	for _, c := range comps {
		compPkg[c.id] = c.pkg
		version := matchVersion(baseEco(c.eco), c.name, c.version)
		for _, r := range byPkg[c.pkg] {
			m := r.ap.Check(version)
			if !m.Affected {
				continue
			}
			if found[c.id] == nil {
				found[c.id] = map[string]*finding{}
			}
			f := found[c.id][r.vulnID]
			if f == nil {
				f = &finding{}
				found[c.id][r.vulnID] = f
			}
			f.advisories = append(f.advisories, r.advisory)
			if len(m.Fixed) > 0 && (f.fixed == "" || vuln.Compare(c.eco, m.Fixed[0], f.fixed) < 0) {
				f.fixed = m.Fixed[0]
			}
			pvSet[pv{c.pkg, r.vulnID}] = true
			vulnSet[r.vulnID] = true
		}
	}
	vulnIDs := make([]string, 0, len(vulnSet))
	for v := range vulnSet {
		vulnIDs = append(vulnIDs, v)
	}
	slices.Sort(vulnIDs)
	if _, err := s.pool.Exec(ctx, `INSERT INTO vulnerabilities (id) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING`, vulnIDs); err != nil {
		return nil, err
	}
	if _, err := s.RefreshVulnerabilities(ctx, vulnIDs); err != nil {
		return nil, err
	}

	res := &AnalyzeResult{}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7314, $1::int)`, projectID); err != nil {
		return nil, err
	}
	// is_latest is read under the project lock: read earlier, a concurrent
	// upload or SetLatest could make a stale SBOM drive the lifecycle.
	var latest bool
	if err := tx.QueryRow(ctx, `SELECT is_latest FROM sboms WHERE id=$1`, sbomID).Scan(&latest); err != nil {
		return nil, err // also when the SBOM was deleted meanwhile
	}
	pvPkgs, pvVulns := []int64{}, []string{}
	for k := range pvSet {
		pvPkgs = append(pvPkgs, k.pkg)
		pvVulns = append(pvVulns, k.vuln)
	}
	pvIDs := map[pv]int64{}
	rows, err = tx.Query(ctx, `INSERT INTO project_vulns (project_id, package_id, vuln_id)
		SELECT $1, p, v FROM unnest($2::bigint[], $3::text[]) AS t(p, v) ORDER BY p, v
		ON CONFLICT (project_id, package_id, vuln_id) DO UPDATE SET updated_at = project_vulns.updated_at
		RETURNING id, package_id, vuln_id`, projectID, pvPkgs, pvVulns)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var k pv
		if err := rows.Scan(&id, &k.pkg, &k.vuln); err != nil {
			rows.Close()
			return nil, err
		}
		pvIDs[k] = id
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sbom_findings WHERE sbom_id=$1`, sbomID); err != nil {
		return nil, err
	}
	var data [][]any
	for compID, vs := range found {
		for vulnID, f := range vs {
			slices.Sort(f.advisories)
			data = append(data, []any{sbomID, compID, pvIDs[pv{compPkg[compID], vulnID}], slices.Compact(f.advisories), f.fixed})
		}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"sbom_findings"},
		[]string{"sbom_id", "component_id", "project_vuln_id", "advisories", "fixed_in"}, pgx.CopyFromRows(data)); err != nil {
		return nil, err
	}
	res.Findings, res.Vulns = len(data), len(pvIDs)

	if latest {
		ids := make([]int64, 0, len(pvIDs))
		for _, id := range pvIDs {
			ids = append(ids, id)
		}
		if res.New, err = s.updateLifecycle(ctx, tx, projectID, ids); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE sboms SET analyzed_at = now() WHERE id=$1`, sbomID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	if latest {
		if err := s.UpdateMetrics(ctx, projectID); err != nil {
			slog.Warn("updating vulnerability metrics failed", "project", projectID, "err", err)
		}
		s.emit(ctx, projectID, res.New, nil)
	}
	return res, nil
}

func baseEco(eco string) string {
	b, _, _ := strings.Cut(eco, ":")
	return b
}

// updateLifecycle marks the given project vulns as present in the latest
// SBOM and all others of the project as fixed. It returns the ones that
// (re)appeared.
func (s *Service) updateLifecycle(ctx context.Context, tx pgx.Tx, projectID int64, present []int64) ([]int64, error) {
	if present == nil {
		present = []int64{} // nil is sent as NULL, and NOT (id = ANY(NULL)) matches nothing
	}
	rows, err := tx.Query(ctx, `WITH cur AS (
			SELECT id, first_seen IS NULL AS fresh FROM project_vulns WHERE id = ANY($1) AND NOT active FOR UPDATE)
		UPDATE project_vulns p SET active = true, first_seen = now(), fixed_at = NULL, updated_at = now()
		FROM cur WHERE p.id = cur.id RETURNING p.id, cur.fresh`, present)
	if err != nil {
		return nil, err
	}
	var appeared []int64
	var actIDs []int64
	var actTypes []string
	for rows.Next() {
		var id int64
		var fresh bool
		if err := rows.Scan(&id, &fresh); err != nil {
			rows.Close()
			return nil, err
		}
		appeared = append(appeared, id)
		actIDs = append(actIDs, id)
		if fresh {
			actTypes = append(actTypes, "detected")
		} else {
			actTypes = append(actTypes, "reopened")
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `UPDATE project_vulns SET active = false, fixed_at = now(), updated_at = now()
		WHERE project_id = $1 AND active AND NOT (id = ANY($2)) RETURNING id`, projectID, present)
	if err != nil {
		return nil, err
	}
	fixed, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, err
	}
	for _, id := range fixed {
		actIDs = append(actIDs, id)
		actTypes = append(actTypes, "fixed")
	}
	if len(actIDs) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO project_vuln_activity (project_vuln_id, type)
			SELECT * FROM unnest($1::bigint[], $2::text[])`, actIDs, actTypes); err != nil {
			return nil, err
		}
	}
	slices.Sort(appeared)
	return appeared, nil
}

// emit reports appeared / newly exploited vulnerabilities to the hook.
func (s *Service) emit(ctx context.Context, projectID int64, appeared []int64, kev []Event) {
	if s.Hook == nil {
		return
	}
	var events []Event
	if len(appeared) > 0 {
		var reopened map[int64]bool
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT project_vuln_id FROM project_vuln_activity
			WHERE project_vuln_id = ANY($1) AND type = 'fixed'`, appeared)
		if err == nil {
			ids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
			reopened = map[int64]bool{}
			for _, id := range ids {
				reopened[id] = true
			}
		}
		for _, id := range appeared {
			kind := EventNew
			if reopened[id] {
				kind = EventReopened
			}
			events = append(events, Event{Kind: kind, ProjectID: projectID, ProjectVulnID: id})
		}
	}
	events = append(events, kev...)
	if len(events) > 0 {
		s.Hook.OnSecurityEvents(ctx, events)
	}
}

// ---------- versions ----------

// SetLatest makes a version the latest one and re-evaluates the lifecycle.
func (s *Service) SetLatest(ctx context.Context, projectID, sbomID int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockProject(ctx, tx, projectID); err != nil {
		return err
	}
	if err := setLatest(ctx, tx, projectID, sbomID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_, err = s.Analyze(ctx, sbomID)
	return err
}

// lockProject serializes changes to a project's SBOM versions and lifecycle
// for the rest of the transaction.
func lockProject(ctx context.Context, tx pgx.Tx, projectID int64) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7314, $1::int)`, projectID)
	return err
}

func setLatest(ctx context.Context, tx pgx.Tx, projectID, sbomID int64) error {
	if _, err := tx.Exec(ctx, `UPDATE sboms SET is_latest = false WHERE project_id=$1 AND is_latest AND id <> $2`, projectID, sbomID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE sboms SET is_latest = true WHERE id=$1 AND project_id=$2`, sbomID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// DeleteSBOM removes a version. When it was the latest, the most recently
// uploaded remaining version takes over (the SBOM derived from events only
// when no upload is left). Deleting the derived SBOM also forgets the
// collected event modules. All of it happens under the project
// lock, so a concurrent upload or SetLatest cannot interleave.
func (s *Service) DeleteSBOM(ctx context.Context, projectID, sbomID int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockProject(ctx, tx, projectID); err != nil {
		return err
	}
	var wasLatest bool
	var source string
	if err := tx.QueryRow(ctx, `DELETE FROM sboms WHERE id=$1 AND project_id=$2 RETURNING is_latest, source`, sbomID, projectID).Scan(&wasLatest, &source); err != nil {
		return err
	}
	if source == SourceEvents {
		// Starts over: rebuilt from the modules of new events only.
		if _, err := tx.Exec(ctx, `DELETE FROM event_modules WHERE project_id=$1`, projectID); err != nil {
			return err
		}
	}
	if !wasLatest {
		return tx.Commit(ctx)
	}
	// Uploads take precedence over the SBOM derived from events, which is
	// rebuilt (and so "uploaded") all the time.
	var next int64
	err = tx.QueryRow(ctx, `SELECT id FROM sboms WHERE project_id=$1 ORDER BY source = 'upload' DESC, uploaded_at DESC LIMIT 1`, projectID).Scan(&next)
	if errors.Is(err, pgx.ErrNoRows) {
		// Nothing left: no vulnerability is present anymore.
		if _, err := s.updateLifecycle(ctx, tx, projectID, nil); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_metrics WHERE project_id=$1 AND day = current_date`, projectID); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if err != nil {
		return err
	}
	if err := setLatest(ctx, tx, projectID, next); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	// Analyze takes the lock again; a version made latest meanwhile wins, and
	// Analyze then only refreshes the findings of next.
	_, err = s.Analyze(ctx, next)
	return err
}

// ---------- vulnerability data ----------

type advisoryInfo struct {
	id, vulnID, summary, details, vector string
	aliases                              []string
	severity                             int
	score                                *float64
	published                            *time.Time
	malicious                            bool
}

type vulnRow struct {
	ID         string     `json:"id"`
	CVE        *string    `json:"cve"`
	Aliases    []string   `json:"aliases"`
	Summary    string     `json:"summary"`
	Severity   int        `json:"severity"`
	CVSSScore  *float64   `json:"cvss_score"`
	CVSSVector string     `json:"cvss_vector"`
	EPSS       *float64   `json:"epss"`
	EPSSPct    *float64   `json:"epss_pct"`
	KEV        bool       `json:"kev"`
	Malicious  bool       `json:"malicious"`
	Published  *time.Time `json:"published"`
}

// advisoryPriority prefers curated sources for summaries.
func advisoryPriority(id string) int {
	switch {
	case strings.HasPrefix(id, "GHSA-"):
		return 0
	case strings.HasPrefix(id, "CVE-"), strings.HasPrefix(id, "DEBIAN-"):
		return 2
	}
	return 1
}

func firstLine(s string, n int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimLeft(s, "#* ")
	if len(s) > n {
		cut := n
		for cut > 0 && (s[cut]&0xC0) == 0x80 {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// RefreshVulnerabilities recomputes the merged data of the given
// vulnerabilities from advisories, NVD, EPSS and KEV. It returns the ids
// that became known exploited.
func (s *Service) RefreshVulnerabilities(ctx context.Context, ids []string) ([]string, error) {
	var newlyKEV []string
	for len(ids) > 0 {
		n := min(len(ids), 1000)
		chunk := ids[:n]
		ids = ids[n:]
		k, err := s.refreshChunk(ctx, chunk)
		if err != nil {
			return nil, err
		}
		newlyKEV = append(newlyKEV, k...)
	}
	return newlyKEV, nil
}

func (s *Service) refreshChunk(ctx context.Context, ids []string) ([]string, error) {
	advs := map[string][]advisoryInfo{}
	rows, err := s.pool.Query(ctx, `SELECT id, vuln_id, aliases, summary, details, severity, cvss_score, cvss_vector, published, malicious
		FROM vuln_advisories WHERE vuln_id = ANY($1) AND withdrawn IS NULL`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a advisoryInfo
		var score *float32
		if err := rows.Scan(&a.id, &a.vulnID, &a.aliases, &a.summary, &a.details, &a.severity, &score, &a.vector, &a.published, &a.malicious); err != nil {
			rows.Close()
			return nil, err
		}
		if score != nil {
			f := round1(float64(*score))
			a.score = &f
		}
		advs[a.vulnID] = append(advs[a.vulnID], a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]vulnRow, 0, len(ids))
	cves := []string{}
	for _, id := range ids {
		v := vulnRow{ID: id, Aliases: []string{}}
		list := advs[id]
		slices.SortFunc(list, func(a, b advisoryInfo) int {
			if d := advisoryPriority(a.id) - advisoryPriority(b.id); d != 0 {
				return d
			}
			return strings.Compare(a.id, b.id)
		})
		aliasSet := map[string]bool{id: true}
		cveSet := map[string]bool{}
		if strings.HasPrefix(id, "CVE-") {
			cveSet[id] = true
		}
		for _, a := range list {
			for _, al := range append([]string{a.id}, a.aliases...) {
				if !aliasSet[al] {
					aliasSet[al] = true
					v.Aliases = append(v.Aliases, al)
				}
				if strings.HasPrefix(al, "CVE-") {
					cveSet[al] = true
				}
			}
			if v.Summary == "" {
				v.Summary = a.summary
			}
			if a.score != nil && (v.CVSSScore == nil || *a.score > *v.CVSSScore) {
				v.CVSSScore, v.CVSSVector = a.score, a.vector
			}
			if v.CVSSVector == "" {
				v.CVSSVector = a.vector
			}
			v.Severity = max(v.Severity, a.severity)
			v.Malicious = v.Malicious || a.malicious
			if a.published != nil && (v.Published == nil || a.published.Before(*v.Published)) {
				v.Published = a.published
			}
		}
		if v.CVSSScore != nil {
			v.Severity = vuln.SeverityRank(vuln.SeverityFromScore(*v.CVSSScore))
		}
		if v.Summary == "" {
			for _, a := range list {
				if a.details != "" {
					v.Summary = firstLine(a.details, 200)
					break
				}
			}
		}
		if len(cveSet) == 1 {
			for c := range cveSet {
				v.CVE = &c
				cves = append(cves, c)
			}
		}
		out = append(out, v)
	}

	type nvdInfo struct {
		description, vector string
		severity            int
		score               *float64
		published           *time.Time
	}
	nvd := map[string]nvdInfo{}
	rows, err = s.pool.Query(ctx, `SELECT id, description, severity, cvss_score, cvss_vector, published FROM vuln_cves WHERE id = ANY($1) AND found`, cves)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var n nvdInfo
		var score *float32
		if err := rows.Scan(&id, &n.description, &n.severity, &score, &n.vector, &n.published); err != nil {
			rows.Close()
			return nil, err
		}
		if score != nil {
			f := round1(float64(*score))
			n.score = &f
		}
		nvd[id] = n
	}
	rows.Close()
	epss := map[string][2]float64{}
	rows, err = s.pool.Query(ctx, `SELECT cve, score, percentile FROM vuln_epss WHERE cve = ANY($1)`, cves)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var sc, pct float32
		if err := rows.Scan(&id, &sc, &pct); err != nil {
			rows.Close()
			return nil, err
		}
		epss[id] = [2]float64{float64(sc), float64(pct)}
	}
	rows.Close()
	rows, err = s.pool.Query(ctx, `SELECT cve FROM vuln_kev WHERE cve = ANY($1)`, cves)
	if err != nil {
		return nil, err
	}
	kevList, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	kev := map[string]bool{}
	for _, c := range kevList {
		kev[c] = true
	}

	for i := range out {
		v := &out[i]
		if v.CVE == nil {
			continue
		}
		c := *v.CVE
		if n, ok := nvd[c]; ok {
			if v.CVSSScore == nil && n.score != nil {
				v.CVSSScore, v.CVSSVector, v.Severity = n.score, n.vector, n.severity
			}
			if v.Severity == 0 {
				v.Severity = n.severity
			}
			if v.Summary == "" {
				v.Summary = firstLine(n.description, 200)
			}
			if v.Published == nil {
				v.Published = n.published
			}
		}
		if e, ok := epss[c]; ok {
			v.EPSS, v.EPSSPct = &e[0], &e[1]
		}
		v.KEV = kev[c]
	}
	for i := range out {
		if out[i].Malicious {
			out[i].Severity = 4
		}
	}

	payload, _ := json.Marshal(out)
	rows, err = s.pool.Query(ctx, `WITH t AS (SELECT * FROM jsonb_to_recordset($1::jsonb) AS t(id text, cve text, aliases text[], summary text,
			severity smallint, cvss_score real, cvss_vector text, epss real, epss_pct real, kev bool, malicious bool, published timestamptz)),
		old AS (SELECT v.id, v.kev FROM vulnerabilities v JOIN t ON t.id = v.id)
		UPDATE vulnerabilities v SET cve = t.cve, aliases = t.aliases, summary = t.summary, severity = t.severity,
			cvss_score = t.cvss_score, cvss_vector = t.cvss_vector, epss = t.epss, epss_pct = t.epss_pct, kev = t.kev,
			malicious = t.malicious, published = t.published, updated_at = now()
		FROM t, old WHERE v.id = t.id AND old.id = t.id
		RETURNING v.id, t.kev AND NOT old.kev`, payload)
	if err != nil {
		return nil, err
	}
	var newlyKEV []string
	for rows.Next() {
		var id string
		var became bool
		if err := rows.Scan(&id, &became); err != nil {
			rows.Close()
			return nil, err
		}
		if became {
			newlyKEV = append(newlyKEV, id)
		}
	}
	rows.Close()
	return newlyKEV, rows.Err()
}

func round1(f float64) float64 {
	return float64(int(f*10+0.5)) / 10
}

// RefreshAll recomputes every vulnerability that occurs in a project and
// the metrics of all projects. Newly exploited open vulnerabilities are
// reported to the hook.
func (s *Service) RefreshAll(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT vuln_id FROM project_vulns ORDER BY 1`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	newlyKEV, err := s.RefreshVulnerabilities(ctx, ids)
	if err != nil {
		return err
	}
	if len(newlyKEV) > 0 && s.Hook != nil {
		rows, err := s.pool.Query(ctx, `SELECT project_id, id FROM project_vulns WHERE vuln_id = ANY($1) AND active
			AND state NOT IN `+suppressedSQL+` ORDER BY project_id, id`, newlyKEV)
		if err == nil {
			var events []Event
			for rows.Next() {
				var e Event
				if rows.Scan(&e.ProjectID, &e.ProjectVulnID) == nil {
					e.Kind = EventKEV
					events = append(events, e)
				}
			}
			rows.Close()
			if len(events) > 0 {
				s.Hook.OnSecurityEvents(ctx, events)
			}
		}
	}
	return s.SnapshotMetrics(ctx)
}

// ---------- metrics ----------

// LoadPolicy returns the license policy of an organization.
func (s *Service) LoadPolicy(ctx context.Context, orgID int64) (vuln.LicensePolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT rule, action FROM license_policies WHERE org_id=$1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	p := vuln.LicensePolicy{}
	for rows.Next() {
		var rule, action string
		if err := rows.Scan(&rule, &action); err != nil {
			return nil, err
		}
		p[rule] = action
	}
	return p, rows.Err()
}

// LicenseCounts evaluates the components of an SBOM against a policy.
func (s *Service) LicenseCounts(ctx context.Context, sbomID int64, p vuln.LicensePolicy) (deny, warn int, err error) {
	rows, err := s.pool.Query(ctx, `SELECT licenses, count(*) FROM sbom_components WHERE sbom_id=$1 GROUP BY licenses`, sbomID)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var expr string
		var n int
		if err := rows.Scan(&expr, &n); err != nil {
			return 0, 0, err
		}
		switch a, _ := p.Evaluate(expr); a {
		case vuln.ActionDeny:
			deny += n
		case vuln.ActionWarn:
			warn += n
		}
	}
	return deny, warn, rows.Err()
}

// RiskScore weights open vulnerabilities like Dependency-Track's inherited
// risk score, so numbers stay comparable.
func RiskScore(critical, high, medium, low, unknown int) int {
	return 10*critical + 5*high + 3*medium + low + 5*unknown
}

// UpdateMetrics writes today's snapshot of a project.
func (s *Service) UpdateMetrics(ctx context.Context, projectID int64) error {
	var sbomID, orgID int64
	var components int
	err := s.pool.QueryRow(ctx, `SELECT s.id, s.component_count, p.org_id FROM sboms s JOIN projects p ON p.id = s.project_id
		WHERE s.project_id=$1 AND s.is_latest`, projectID).Scan(&sbomID, &components, &orgID)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	var c [5]int
	var suppressed, kev, vulnerable int
	err = s.pool.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE NOT supp AND v.severity = 4), count(*) FILTER (WHERE NOT supp AND v.severity = 3),
			count(*) FILTER (WHERE NOT supp AND v.severity = 2), count(*) FILTER (WHERE NOT supp AND v.severity = 1),
			count(*) FILTER (WHERE NOT supp AND v.severity = 0), count(*) FILTER (WHERE supp),
			count(*) FILTER (WHERE NOT supp AND v.kev)
		FROM (SELECT pv.*, pv.state IN `+suppressedSQL+` AS supp FROM project_vulns pv WHERE pv.project_id=$1 AND pv.active) pv
		JOIN vulnerabilities v ON v.id = pv.vuln_id`, projectID).Scan(&c[4], &c[3], &c[2], &c[1], &c[0], &suppressed, &kev)
	if err != nil {
		return err
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(DISTINCT f.component_id) FROM sbom_findings f
		JOIN project_vulns pv ON pv.id = f.project_vuln_id WHERE f.sbom_id=$1 AND pv.state NOT IN `+suppressedSQL, sbomID).Scan(&vulnerable); err != nil {
		return err
	}
	policy, err := s.LoadPolicy(ctx, orgID)
	if err != nil {
		return err
	}
	deny, warn, err := s.LicenseCounts(ctx, sbomID, policy)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO vuln_metrics (project_id, day, critical, high, medium, low, unknown, suppressed, kev,
			risk_score, components, vulnerable, license_deny, license_warn)
		VALUES ($1, current_date, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (project_id, day) DO UPDATE SET critical = EXCLUDED.critical, high = EXCLUDED.high, medium = EXCLUDED.medium,
			low = EXCLUDED.low, unknown = EXCLUDED.unknown, suppressed = EXCLUDED.suppressed, kev = EXCLUDED.kev,
			risk_score = EXCLUDED.risk_score, components = EXCLUDED.components, vulnerable = EXCLUDED.vulnerable,
			license_deny = EXCLUDED.license_deny, license_warn = EXCLUDED.license_warn`,
		projectID, c[4], c[3], c[2], c[1], c[0], suppressed, kev, RiskScore(c[4], c[3], c[2], c[1], c[0]), components, vulnerable, deny, warn)
	return err
}

// SnapshotMetrics updates today's metrics of all projects with an SBOM.
func (s *Service) SnapshotMetrics(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `SELECT project_id FROM sboms WHERE is_latest ORDER BY project_id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.UpdateMetrics(ctx, id); err != nil {
			return fmt.Errorf("metrics of project %d: %w", id, err)
		}
	}
	return nil
}

// UpdateOrgMetrics refreshes all projects of an organization (after a
// license policy change).
func (s *Service) UpdateOrgMetrics(ctx context.Context, orgID int64) error {
	rows, err := s.pool.Query(ctx, `SELECT s.project_id FROM sboms s JOIN projects p ON p.id = s.project_id WHERE p.org_id=$1 AND s.is_latest`, orgID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.UpdateMetrics(ctx, id); err != nil {
			return err
		}
	}
	return nil
}
