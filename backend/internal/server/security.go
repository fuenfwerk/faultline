package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/vuln"
	"faultline/internal/vulndb"
)

// SetVulnDB wires the SBOM / vulnerability service.
func (s *Server) SetVulnDB(v *vulndb.Service) { s.vulns = v }

func (s *Server) routesSecurity(mux *http.ServeMux) {
	member := func(h http.HandlerFunc) http.HandlerFunc { return s.inOrg("member", h) }
	admin := func(h http.HandlerFunc) http.HandlerFunc { return s.inOrg("admin", h) }

	mux.HandleFunc("GET /ui-api/orgs/{org}/security/overview", member(s.uiSecurityOverview))
	mux.HandleFunc("GET /ui-api/orgs/{org}/security/projects", member(s.uiSecurityProjects))
	mux.HandleFunc("GET /ui-api/orgs/{org}/security/vulns", member(s.uiVulns))
	mux.HandleFunc("GET /ui-api/orgs/{org}/security/vulns/{id}", member(s.uiVuln))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/security/vulns/{id}", member(s.uiAnalyzeVuln))
	mux.HandleFunc("POST /ui-api/orgs/{org}/security/vulns/{id}/comments", member(s.uiVulnComment))
	mux.HandleFunc("GET /ui-api/orgs/{org}/security/components", member(s.uiComponents))
	mux.HandleFunc("GET /ui-api/orgs/{org}/security/licenses", member(s.uiLicenses))
	mux.HandleFunc("GET /ui-api/orgs/{org}/security/policy", member(s.uiLicensePolicy))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/security/policy", admin(s.uiSetLicensePolicy))
	mux.HandleFunc("GET /ui-api/orgs/{org}/security/sources", member(s.uiVulnSources))
	mux.HandleFunc("POST /ui-api/orgs/{org}/security/sources/sync", admin(s.uiVulnSync))

	mux.HandleFunc("GET /ui-api/orgs/{org}/projects/{slug}/sboms", member(s.uiSBOMs))
	mux.HandleFunc("POST /ui-api/orgs/{org}/projects/{slug}/sboms", member(s.uiUploadSBOM))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/projects/{slug}/sboms/{id}/latest", admin(s.uiSetLatestSBOM))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/projects/{slug}/sboms/{id}", admin(s.uiDeleteSBOM))
	mux.HandleFunc("GET /ui-api/orgs/{org}/projects/{slug}/sboms/{id}/download", member(s.uiDownloadSBOM))
	mux.HandleFunc("GET /ui-api/orgs/{org}/projects/{slug}/vex", member(s.uiVEX))
}

// Analysis vocabulary (CycloneDX VEX).
var (
	vulnStates     = []string{"new", "in_triage", "exploitable", "not_affected", "false_positive"}
	justifications = []string{"", "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
		"requires_environment", "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control"}
	responses = []string{"", "can_not_fix", "will_not_fix", "update", "rollback", "workaround_available"}
)

const suppressedStates = `('not_affected', 'false_positive')`

// prioritySQL ranks what to fix first: 3 act now (known exploited or
// malicious), 2 likely exploited soon, 1 high/critical, 0 the rest.
const prioritySQL = `(CASE WHEN v.kev OR v.malicious THEN 3
	WHEN v.epss >= 0.1 OR (v.severity = 4 AND v.epss >= 0.01) THEN 2
	WHEN v.severity >= 3 THEN 1 ELSE 0 END)`

var severityByName = map[string]int{"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// ---------- list ----------

type VulnComponent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	FixedIn string `json:"fixedIn"`
	Direct  bool   `json:"direct"`
}

type VulnItem struct {
	ID            int64           `json:"id"`
	VulnID        string          `json:"vulnId"`
	Aliases       []string        `json:"aliases"`
	Summary       string          `json:"summary"`
	Severity      string          `json:"severity"`
	CVSSScore     *float64        `json:"cvssScore"`
	EPSS          *float64        `json:"epss"`
	EPSSPct       *float64        `json:"epssPercentile"`
	KEV           bool            `json:"kev"`
	Malicious     bool            `json:"malicious"`
	Priority      int             `json:"priority"`
	State         string          `json:"state"`
	Justification string          `json:"justification"`
	Response      string          `json:"response"`
	Details       string          `json:"details"`
	Active        bool            `json:"active"`
	FirstSeen     *time.Time      `json:"firstSeen"`
	FixedAt       *time.Time      `json:"fixedAt"`
	ProjectID     int64           `json:"projectId"`
	ProjectSlug   string          `json:"projectSlug"`
	ProjectName   string          `json:"projectName"`
	Ecosystem     string          `json:"ecosystem"`
	Package       string          `json:"package"`
	Components    []VulnComponent `json:"components"`
}

const vulnItemColumns = `pv.id, v.id, v.aliases, v.summary, v.severity, v.cvss_score, v.epss, v.epss_pct, v.kev, v.malicious, ` + prioritySQL + `,
	pv.state, pv.justification, pv.response, pv.details, pv.active, pv.first_seen, pv.fixed_at, p.id, p.slug, p.name, pk.ecosystem, pk.name,
	COALESCE((SELECT json_agg(json_build_object('name', c.name, 'version', c.version, 'purl', c.purl, 'fixedIn', f.fixed_in, 'direct', c.direct)
		ORDER BY c.version) FROM sbom_findings f JOIN sbom_components c ON c.id = f.component_id
		WHERE f.project_vuln_id = pv.id AND f.sbom_id = (SELECT COALESCE(
			(SELECT s.id FROM sboms s JOIN sbom_findings f2 ON f2.sbom_id = s.id WHERE s.project_id = pv.project_id AND s.is_latest AND f2.project_vuln_id = pv.id LIMIT 1),
			(SELECT f3.sbom_id FROM sbom_findings f3 JOIN sboms s3 ON s3.id = f3.sbom_id WHERE f3.project_vuln_id = pv.id ORDER BY s3.uploaded_at DESC LIMIT 1)))), '[]')`

const vulnItemFrom = ` FROM project_vulns pv JOIN vulnerabilities v ON v.id = pv.vuln_id
	JOIN projects p ON p.id = pv.project_id JOIN packages pk ON pk.id = pv.package_id`

func scanVulnItem(row pgx.Row) (*VulnItem, error) {
	it := &VulnItem{}
	var sev int
	var score, epss, pct *float32
	var comps []byte
	err := row.Scan(&it.ID, &it.VulnID, &it.Aliases, &it.Summary, &sev, &score, &epss, &pct, &it.KEV, &it.Malicious, &it.Priority,
		&it.State, &it.Justification, &it.Response, &it.Details, &it.Active, &it.FirstSeen, &it.FixedAt,
		&it.ProjectID, &it.ProjectSlug, &it.ProjectName, &it.Ecosystem, &it.Package, &comps)
	if err != nil {
		return nil, err
	}
	it.Severity = vuln.SeverityName(sev)
	it.CVSSScore, it.EPSS, it.EPSSPct = f64(score), f64(epss), f64(pct)
	json.Unmarshal(comps, &it.Components)
	if it.Components == nil {
		it.Components = []VulnComponent{}
	}
	if it.Aliases == nil {
		it.Aliases = []string{}
	}
	return it, nil
}

func f64(p *float32) *float64 {
	if p == nil {
		return nil
	}
	v := float64(int64(float64(*p)*10000+0.5)) / 10000
	return &v
}

type vulnFilter struct {
	ProjectIDs []int64
	Status     string // open (default) | suppressed | fixed | all
	Severity   string // minimum
	State      string
	KEV        bool
	Query      string
	Sort       string // priority (default) | severity | epss | newest | package
	Limit      int
	Offset     int
}

func (s *Server) queryVulns(ctx context.Context, f vulnFilter) ([]*VulnItem, int, error) {
	where := []string{"pv.project_id = ANY($1)"}
	args := []any{f.ProjectIDs}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	switch f.Status {
	case "suppressed":
		where = append(where, "pv.active AND pv.state IN "+suppressedStates)
	case "fixed":
		where = append(where, "NOT pv.active")
	case "all":
	default:
		where = append(where, "pv.active AND pv.state NOT IN "+suppressedStates)
	}
	if rank, ok := severityByName[f.Severity]; ok && rank > 0 {
		where = append(where, "v.severity >= "+arg(rank))
	}
	if slices.Contains(vulnStates, f.State) {
		where = append(where, "pv.state = "+arg(f.State))
	}
	if f.KEV {
		where = append(where, "(v.kev OR v.malicious)")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		p := arg("%" + strings.ToLower(q) + "%")
		where = append(where, fmt.Sprintf(`(lower(v.id) LIKE %[1]s OR lower(v.summary) LIKE %[1]s OR lower(pk.name) LIKE %[1]s
			OR EXISTS (SELECT 1 FROM unnest(v.aliases) a WHERE lower(a) LIKE %[1]s))`, p))
	}
	order := prioritySQL + " DESC, v.severity DESC, v.epss DESC NULLS LAST, v.cvss_score DESC NULLS LAST, pv.id DESC"
	switch f.Sort {
	case "severity":
		order = "v.severity DESC, v.cvss_score DESC NULLS LAST, pv.id DESC"
	case "epss":
		order = "v.epss DESC NULLS LAST, v.severity DESC, pv.id DESC"
	case "newest":
		order = "COALESCE(pv.first_seen, pv.created_at) DESC, pv.id DESC"
	case "package":
		order = "pk.name, v.severity DESC, pv.id DESC"
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+vulnItemFrom+` WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	rows, err := s.pool.Query(ctx, `SELECT `+vulnItemColumns+vulnItemFrom+` WHERE `+w+` ORDER BY `+order+
		fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, max(f.Offset, 0)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*VulnItem{}
	for rows.Next() {
		it, err := scanVulnItem(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

func (s *Server) uiVulns(w http.ResponseWriter, r *http.Request) {
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	q := r.URL.Query()
	items, total, err := s.queryVulns(r.Context(), vulnFilter{
		ProjectIDs: pids, Status: q.Get("status"), Severity: q.Get("severity"), State: q.Get("state"), KEV: q.Get("kev") == "1",
		Query: q.Get("query"), Sort: q.Get("sort"), Limit: queryInt(r, "limit", 50, 1, 500), Offset: queryInt(r, "offset", 0, 0, 1<<30),
	})
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"vulns": items, "total": total})
}

// ---------- detail ----------

// projectVulnForUser loads a project vulnerability of the org from the
// context after checking project access.
func (s *Server) projectVulnForUser(ctx context.Context, u *User, o *Org, id int64) (*VulnItem, error) {
	it, err := scanVulnItem(s.pool.QueryRow(ctx, `SELECT `+vulnItemColumns+vulnItemFrom+` WHERE pv.id = $1 AND p.org_id = $2`, id, o.ID))
	if err != nil {
		return nil, err
	}
	if _, err := s.projectAccess(ctx, u, it.ProjectID); err != nil {
		return nil, pgx.ErrNoRows
	}
	return it, nil
}

type advisoryView struct {
	ID         string              `json:"id"`
	Source     string              `json:"source"`
	Summary    string              `json:"summary"`
	Details    string              `json:"details"`
	Severity   string              `json:"severity"`
	CVSSScore  *float64            `json:"cvssScore"`
	CVSSVector string              `json:"cvssVector"`
	CWEs       []string            `json:"cwes"`
	References []vuln.OSVReference `json:"references"`
	Published  *time.Time          `json:"published"`
	Modified   time.Time           `json:"modified"`
}

type findingView struct {
	SBOMID    int64      `json:"sbomId"`
	Version   string     `json:"version"`
	Latest    bool       `json:"latest"`
	Source    string     `json:"source"` // upload | events
	Name      string     `json:"name"`
	Package   string     `json:"package"`
	PURL      string     `json:"purl"`
	Installed string     `json:"installed"`
	FixedIn   string     `json:"fixedIn"`
	Direct    bool       `json:"direct"`
	Paths     [][]string `json:"paths"`
	Fix       string     `json:"fix"`
}

type activityView struct {
	ID        int64           `json:"id"`
	Type      string          `json:"type"`
	Data      json.RawMessage `json:"data"`
	User      *UserRef        `json:"user"`
	CreatedAt time.Time       `json:"createdAt"`
}

func (s *Server) vulnDetail(ctx context.Context, u *User, o *Org, it *VulnItem) (map[string]any, error) {
	advisories := []advisoryView{}
	rows, err := s.pool.Query(ctx, `SELECT id, source, summary, details, severity, cvss_score, cvss_vector, cwes, refs, published, modified
		FROM vuln_advisories WHERE vuln_id = $1 AND withdrawn IS NULL ORDER BY id`, it.VulnID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a advisoryView
		var sev int
		var score *float32
		var refs []byte
		if err := rows.Scan(&a.ID, &a.Source, &a.Summary, &a.Details, &sev, &score, &a.CVSSVector, &a.CWEs, &refs, &a.Published, &a.Modified); err != nil {
			rows.Close()
			return nil, err
		}
		a.Severity, a.CVSSScore = vuln.SeverityName(sev), f64(score)
		json.Unmarshal(refs, &a.References)
		advisories = append(advisories, a)
	}
	rows.Close()

	var cve *string
	var vector string
	s.pool.QueryRow(ctx, `SELECT cve, cvss_vector FROM vulnerabilities WHERE id=$1`, it.VulnID).Scan(&cve, &vector)
	var nvd, kev map[string]any
	if cve != nil {
		var desc, nvdVector string
		var nvdScore *float32
		var cwes []string
		var published *time.Time
		if s.pool.QueryRow(ctx, `SELECT description, cvss_score, cvss_vector, cwes, published FROM vuln_cves WHERE id=$1 AND found`, *cve).
			Scan(&desc, &nvdScore, &nvdVector, &cwes, &published) == nil {
			nvd = map[string]any{"id": *cve, "description": desc, "cvssScore": f64(nvdScore), "cvssVector": nvdVector, "cwes": cwes,
				"published": published, "url": "https://nvd.nist.gov/vuln/detail/" + *cve}
		}
		var name, action string
		var added, due *time.Time
		var ransomware bool
		if s.pool.QueryRow(ctx, `SELECT name, date_added, due_date, ransomware, action FROM vuln_kev WHERE cve=$1`, *cve).
			Scan(&name, &added, &due, &ransomware, &action) == nil {
			kev = map[string]any{"name": name, "dateAdded": added, "dueDate": due, "ransomware": ransomware, "action": action}
		}
	}

	// Occurrences in all versions of the project.
	findings := []findingView{}
	rows, err = s.pool.Query(ctx, `SELECT s.id, s.version, s.is_latest, s.source, c.id, c.name, c.purl, c.version, f.fixed_in, c.direct
		FROM sbom_findings f JOIN sboms s ON s.id = f.sbom_id JOIN sbom_components c ON c.id = f.component_id
		WHERE f.project_vuln_id = $1 ORDER BY s.is_latest DESC, s.uploaded_at DESC, c.version`, it.ID)
	if err != nil {
		return nil, err
	}
	type compRef struct{ sbom, comp int64 }
	var refs []compRef
	for rows.Next() {
		var f findingView
		var compID int64
		if err := rows.Scan(&f.SBOMID, &f.Version, &f.Latest, &f.Source, &compID, &f.Name, &f.PURL, &f.Installed, &f.FixedIn, &f.Direct); err != nil {
			rows.Close()
			return nil, err
		}
		f.Package = it.Package
		f.Paths = [][]string{}
		f.Fix = fixHint(it.Ecosystem, it.Package, f.FixedIn, f.Direct)
		findings = append(findings, f)
		refs = append(refs, compRef{f.SBOMID, compID})
	}
	rows.Close()
	for i, ref := range refs {
		if findings[i].Latest {
			paths, err := s.dependencyPaths(ctx, ref.sbom, ref.comp, 3)
			if err != nil {
				return nil, err
			}
			findings[i].Paths = paths
		}
	}

	// The same vulnerability in other projects the user can see.
	pids, err := s.visibleProjectIDs(ctx, u, o)
	if err != nil {
		return nil, err
	}
	others, _, err := s.queryVulns(ctx, vulnFilter{ProjectIDs: pids, Status: "all", Query: it.VulnID, Limit: 100})
	if err != nil {
		return nil, err
	}
	related := []map[string]any{}
	for _, ov := range others {
		if ov.ID != it.ID && ov.VulnID == it.VulnID {
			related = append(related, map[string]any{"id": ov.ID, "projectSlug": ov.ProjectSlug, "projectName": ov.ProjectName,
				"package": ov.Package, "state": ov.State, "active": ov.Active})
		}
	}

	activity, err := s.vulnActivity(ctx, it.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"vuln": it, "cvssVector": vector, "cve": cve, "advisories": advisories, "nvd": nvd, "kev": kev,
		"findings": findings, "related": related, "activity": activity,
	}, nil
}

func (s *Server) vulnActivity(ctx context.Context, id int64) ([]activityView, error) {
	rows, err := s.pool.Query(ctx, `SELECT a.id, a.type, a.data, a.created_at, u.id, u.name, u.email
		FROM project_vuln_activity a LEFT JOIN users u ON u.id = a.user_id WHERE a.project_vuln_id = $1 ORDER BY a.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []activityView{}
	for rows.Next() {
		var a activityView
		var uid *int64
		var name, email *string
		if err := rows.Scan(&a.ID, &a.Type, &a.Data, &a.CreatedAt, &uid, &name, &email); err != nil {
			return nil, err
		}
		if uid != nil {
			a.User = &UserRef{ID: *uid, Name: *name, Email: *email}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Server) uiVuln(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	it, err := s.projectVulnForUser(r.Context(), currentUser(r), ctxOrg(r), id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	d, err := s.vulnDetail(r.Context(), currentUser(r), ctxOrg(r), it)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, d)
}

// dependencyPaths returns up to n shortest paths from a direct dependency
// down to the component (names with versions), using the SBOM's graph.
func (s *Server) dependencyPaths(ctx context.Context, sbomID, compID int64, n int) ([][]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, version, direct, children FROM sbom_components WHERE sbom_id=$1`, sbomID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type node struct {
		label  string
		direct bool
	}
	nodes := map[int64]node{}
	parents := map[int64][]int64{}
	for rows.Next() {
		var id int64
		var name, version string
		var direct bool
		var children []int64
		if err := rows.Scan(&id, &name, &version, &direct, &children); err != nil {
			return nil, err
		}
		label := name
		if version != "" {
			label += "@" + version
		}
		nodes[id] = node{label, direct}
		for _, c := range children {
			parents[c] = append(parents[c], id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Breadth-first search upwards; paths are reversed at the end.
	type path []int64
	queue := []path{{compID}}
	seen := map[int64]bool{compID: true}
	var out [][]string
	for len(queue) > 0 && len(out) < n {
		p := queue[0]
		queue = queue[1:]
		last := p[len(p)-1]
		if nodes[last].direct || len(parents[last]) == 0 {
			if len(p) > 1 || nodes[last].direct {
				labels := make([]string, len(p))
				for i, id := range p {
					labels[len(p)-1-i] = nodes[id].label
				}
				out = append(out, labels)
			}
			continue
		}
		if len(p) > 12 {
			continue
		}
		for _, par := range parents[last] {
			if !seen[par] {
				seen[par] = true
				queue = append(queue, append(slices.Clone(p), par))
			}
		}
	}
	if out == nil {
		out = [][]string{}
	}
	return out, nil
}

// fixHint suggests the command that upgrades a package in its ecosystem.
func fixHint(ecosystem, pkg, fixedIn string, direct bool) string {
	if fixedIn == "" {
		return ""
	}
	eco, _, _ := strings.Cut(ecosystem, ":")
	switch eco {
	case "npm":
		if direct {
			return fmt.Sprintf("npm install %s@%s", pkg, fixedIn)
		}
		return fmt.Sprintf(`npm update %s  # or pin it: "overrides": {"%s": "%s"} in package.json`, pkg, pkg, fixedIn)
	case "Packagist":
		if direct {
			return fmt.Sprintf("composer require %s:^%s", pkg, strings.TrimPrefix(fixedIn, "v"))
		}
		return fmt.Sprintf("composer update %s --with-dependencies", pkg)
	case "Go":
		if pkg == "stdlib" {
			return "upgrade the Go toolchain to " + fixedIn + " and rebuild"
		}
		v := fixedIn
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		return fmt.Sprintf("go get %s@%s && go mod tidy", pkg, v)
	case "PyPI":
		return fmt.Sprintf(`pip install "%s>=%s"  # and update requirements / lock file`, pkg, fixedIn)
	case "Maven":
		return fmt.Sprintf("set %s to %s (dependencyManagement for transitive dependencies)", pkg, fixedIn)
	case "NuGet":
		return fmt.Sprintf("dotnet add package %s --version %s", pkg, fixedIn)
	case "RubyGems":
		return fmt.Sprintf("bundle update %s  # needs >= %s", pkg, fixedIn)
	case "crates.io":
		return fmt.Sprintf("cargo update -p %s --precise %s", pkg, fixedIn)
	case "Debian", "Ubuntu":
		return fmt.Sprintf("apt-get install --only-upgrade %s  # or rebuild on a newer base image (fixed in %s)", pkg, fixedIn)
	case "Alpine":
		return fmt.Sprintf("apk upgrade %s  # or rebuild on a newer base image (fixed in %s)", pkg, fixedIn)
	case "GitHub Actions":
		return fmt.Sprintf("uses: %s@%s", pkg, fixedIn)
	}
	return "upgrade " + pkg + " to " + fixedIn
}

// ---------- analysis ----------

type analysisInput struct {
	State         *string `json:"state"`
	Justification *string `json:"justification"`
	Response      *string `json:"response"`
	Details       *string `json:"details"`
	Comment       string  `json:"comment"`
}

// analysisError is invalid input to applyAnalysis; other errors (database)
// are not shown to the client.
type analysisError string

func (e analysisError) Error() string { return string(e) }

// writeAnalysisError answers an applyAnalysis error.
func (s *Server) writeAnalysisError(w http.ResponseWriter, err error) {
	if ae := analysisError(""); errors.As(err, &ae) {
		writeError(w, http.StatusBadRequest, ae.Error())
		return
	}
	s.serverError(w, err)
}

// applyAnalysis updates the triage of a project vulnerability and records it.
func (s *Server) applyAnalysis(ctx context.Context, u *User, it *VulnItem, in analysisInput) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// The current analysis is read again under a row lock: partial updates
	// keep the other fields, and with it.* read before the transaction a
	// concurrent update would be overwritten and missing from the history.
	cur := *it
	if err := tx.QueryRow(ctx, `SELECT state, justification, response, details FROM project_vulns WHERE id=$1 FOR UPDATE`, it.ID).
		Scan(&cur.State, &cur.Justification, &cur.Response, &cur.Details); err != nil {
		return err
	}
	it = &cur
	state, just, resp, details := it.State, it.Justification, it.Response, it.Details
	if in.State != nil {
		state = *in.State
	}
	if in.Justification != nil {
		just = *in.Justification
	}
	if in.Response != nil {
		resp = *in.Response
	}
	if in.Details != nil {
		details = strings.TrimSpace(*in.Details)
	}
	switch {
	case !slices.Contains(vulnStates, state):
		return analysisError("state must be one of " + strings.Join(vulnStates, ", "))
	case !slices.Contains(justifications, just):
		return analysisError("unknown justification")
	case !slices.Contains(responses, resp):
		return analysisError("unknown response")
	case len(details) > 10000 || len(in.Comment) > 10000:
		return analysisError("text too long")
	}
	if state != "not_affected" {
		just = "" // a justification explains "not affected" only
	}
	changes := map[string]any{}
	if state != it.State {
		changes["state"] = [2]string{it.State, state}
	}
	if just != it.Justification {
		changes["justification"] = [2]string{it.Justification, just}
	}
	if resp != it.Response {
		changes["response"] = [2]string{it.Response, resp}
	}
	if details != it.Details {
		changes["details"] = details
	}
	if len(changes) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE project_vulns SET state=$2, justification=$3, response=$4, details=$5, updated_at=now() WHERE id=$1`,
			it.ID, state, just, resp, details); err != nil {
			return err
		}
		data, _ := json.Marshal(changes)
		if _, err := tx.Exec(ctx, `INSERT INTO project_vuln_activity (project_vuln_id, user_id, type, data) VALUES ($1, $2, 'analysis', $3)`,
			it.ID, u.ID, data); err != nil {
			return err
		}
	}
	if c := strings.TrimSpace(in.Comment); c != "" {
		data, _ := json.Marshal(map[string]string{"text": c})
		if _, err := tx.Exec(ctx, `INSERT INTO project_vuln_activity (project_vuln_id, user_id, type, data) VALUES ($1, $2, 'comment', $3)`,
			it.ID, u.ID, data); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if _, ok := changes["state"]; ok && s.vulns != nil {
		return s.vulns.UpdateMetrics(ctx, it.ProjectID)
	}
	return nil
}

func (s *Server) uiAnalyzeVuln(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	it, err := s.projectVulnForUser(r.Context(), currentUser(r), ctxOrg(r), id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in analysisInput
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.applyAnalysis(r.Context(), currentUser(r), it, in); err != nil {
		s.writeAnalysisError(w, err)
		return
	}
	s.uiVuln(w, r)
}

func (s *Server) uiVulnComment(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	it, err := s.projectVulnForUser(r.Context(), currentUser(r), ctxOrg(r), id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in struct{ Text string }
	if err := readJSON(r, &in); err != nil || strings.TrimSpace(in.Text) == "" {
		writeError(w, http.StatusBadRequest, "text is required")
		return
	}
	if err := s.applyAnalysis(r.Context(), currentUser(r), it, analysisInput{Comment: in.Text}); err != nil {
		s.writeAnalysisError(w, err)
		return
	}
	act, err := s.vulnActivity(r.Context(), it.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 201, act)
}

// ---------- overview ----------

type metricRow struct {
	Day         string `json:"day"`
	Critical    int    `json:"critical"`
	High        int    `json:"high"`
	Medium      int    `json:"medium"`
	Low         int    `json:"low"`
	Unknown     int    `json:"unknown"`
	Suppressed  int    `json:"suppressed"`
	KEV         int    `json:"kev"`
	RiskScore   int    `json:"riskScore"`
	Components  int    `json:"components"`
	Vulnerable  int    `json:"vulnerable"`
	LicenseDeny int    `json:"licenseDeny"`
	LicenseWarn int    `json:"licenseWarn"`
}

func (m *metricRow) add(o metricRow) {
	m.Critical += o.Critical
	m.High += o.High
	m.Medium += o.Medium
	m.Low += o.Low
	m.Unknown += o.Unknown
	m.Suppressed += o.Suppressed
	m.KEV += o.KEV
	m.RiskScore += o.RiskScore
	m.Components += o.Components
	m.Vulnerable += o.Vulnerable
	m.LicenseDeny += o.LicenseDeny
	m.LicenseWarn += o.LicenseWarn
}

const trendDays = 90

// projectSecurity is the SBOM state of a project for the project list: the
// latest SBOM and its open vulnerabilities (latest metrics snapshot).
type projectSecurity struct {
	ID   int64        `json:"id"`
	SBOM *sbomSummary `json:"sbom"` // nil without an SBOM
}

type sbomSummary struct {
	Version    string    `json:"version"`
	Source     string    `json:"source"`
	UploadedAt time.Time `json:"uploadedAt"`
	Components int       `json:"components"`
	Critical   int       `json:"critical"`
	High       int       `json:"high"`
	Medium     int       `json:"medium"`
	Low        int       `json:"low"`
	Unknown    int       `json:"unknown"`
	KEV        int       `json:"kev"`
}

// uiSecurityProjects answers the project list's SBOM column with one query,
// unlike the overview (trends, top vulnerabilities).
func (s *Server) uiSecurityProjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(ctx, `SELECT p.id, s.version, s.source, s.uploaded_at,
			COALESCE(m.components, (SELECT count(*) FROM sbom_components c WHERE c.sbom_id = s.id)::int),
			COALESCE(m.critical, 0), COALESCE(m.high, 0), COALESCE(m.medium, 0), COALESCE(m.low, 0), COALESCE(m.unknown, 0), COALESCE(m.kev, 0)
		FROM unnest($1::bigint[]) AS p(id)
		JOIN sboms s ON s.project_id = p.id AND s.is_latest
		LEFT JOIN LATERAL (SELECT * FROM vuln_metrics v WHERE v.project_id = p.id ORDER BY v.day DESC LIMIT 1) m ON true`, pids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	bySBOM := map[int64]projectSecurity{}
	for rows.Next() {
		b := &sbomSummary{}
		ps := projectSecurity{SBOM: b}
		if err := rows.Scan(&ps.ID, &b.Version, &b.Source, &b.UploadedAt, &b.Components, &b.Critical, &b.High, &b.Medium, &b.Low, &b.Unknown, &b.KEV); err != nil {
			s.serverError(w, err)
			return
		}
		bySBOM[ps.ID] = ps
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]projectSecurity, 0, len(pids))
	for _, id := range pids {
		if ps, ok := bySBOM[id]; ok {
			out = append(out, ps)
		} else {
			out = append(out, projectSecurity{ID: id})
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) uiSecurityOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	// Per project daily metrics; days without a snapshot carry the last one forward.
	rows, err := s.pool.Query(ctx, `SELECT project_id, day, critical, high, medium, low, unknown, suppressed, kev, risk_score,
			components, vulnerable, license_deny, license_warn
		FROM vuln_metrics WHERE project_id = ANY($1) AND day > current_date - $2::int ORDER BY project_id, day`, pids, trendDays)
	if err != nil {
		s.serverError(w, err)
		return
	}
	perProject := map[int64]map[string]metricRow{}
	for rows.Next() {
		var pid int64
		var day time.Time
		var m metricRow
		if err := rows.Scan(&pid, &day, &m.Critical, &m.High, &m.Medium, &m.Low, &m.Unknown, &m.Suppressed, &m.KEV, &m.RiskScore,
			&m.Components, &m.Vulnerable, &m.LicenseDeny, &m.LicenseWarn); err != nil {
			rows.Close()
			s.serverError(w, err)
			return
		}
		m.Day = day.Format("2006-01-02")
		if perProject[pid] == nil {
			perProject[pid] = map[string]metricRow{}
		}
		perProject[pid][m.Day] = m
	}
	rows.Close()
	today := time.Now().UTC().Truncate(24 * time.Hour)
	trend := make([]metricRow, trendDays)
	for i := range trend {
		trend[i].Day = today.AddDate(0, 0, i-trendDays+1).Format("2006-01-02")
	}
	for _, days := range perProject {
		var last *metricRow
		for i := range trend {
			if m, ok := days[trend[i].Day]; ok {
				last = &m
			}
			if last != nil {
				trend[i].add(*last)
			}
		}
	}

	type projectStat struct {
		ID         int64      `json:"id"`
		Slug       string     `json:"slug"`
		Name       string     `json:"name"`
		Version    *string    `json:"version"`
		Source     *string    `json:"source"`
		UploadedAt *time.Time `json:"uploadedAt"`
		metricRow
		Series []int `json:"series"` // risk score, last 30 days
	}
	projects := []projectStat{}
	ps, err := s.projectsByIDs(ctx, pids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	for _, p := range ps {
		st := projectStat{ID: p.ID, Slug: p.Slug, Name: p.Name, Series: make([]int, 30)}
		s.pool.QueryRow(ctx, `SELECT version, source, uploaded_at FROM sboms WHERE project_id=$1 AND is_latest`, p.ID).Scan(&st.Version, &st.Source, &st.UploadedAt)
		var last *metricRow
		for i := range trend {
			if m, ok := perProject[p.ID][trend[i].Day]; ok {
				last = &m
			}
			if last != nil && i >= trendDays-30 {
				st.Series[i-(trendDays-30)] = last.RiskScore
			}
		}
		if last != nil && st.Version != nil {
			st.metricRow = *last
		}
		projects = append(projects, st)
	}
	sort.SliceStable(projects, func(i, j int) bool {
		if (projects[i].Version == nil) != (projects[j].Version == nil) {
			return projects[i].Version != nil
		}
		return projects[i].RiskScore > projects[j].RiskScore
	})

	top, _, err := s.queryVulns(ctx, vulnFilter{ProjectIDs: pids, Limit: 8})
	if err != nil {
		s.serverError(w, err)
		return
	}

	var mttrHours *float64
	var fixed30, new30 int
	if err := s.pool.QueryRow(ctx, `SELECT avg(extract(epoch FROM fixed_at - first_seen) / 3600)
			FILTER (WHERE fixed_at > now() - interval '90 days' AND NOT active),
			count(*) FILTER (WHERE fixed_at > now() - interval '30 days' AND NOT active),
			count(*) FILTER (WHERE first_seen > now() - interval '30 days')
		FROM project_vulns WHERE project_id = ANY($1) AND first_seen IS NOT NULL`, pids).Scan(&mttrHours, &fixed30, &new30); err != nil {
		s.serverError(w, err)
		return
	}

	ecosystems := []map[string]any{}
	rows, err = s.pool.Query(ctx, `SELECT COALESCE(split_part(pk.ecosystem, ':', 1), 'other'), count(*)
		FROM sbom_components c JOIN sboms s ON s.id = c.sbom_id AND s.is_latest LEFT JOIN packages pk ON pk.id = c.package_id
		WHERE s.project_id = ANY($1) GROUP BY 1 ORDER BY 2 DESC`, pids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	for rows.Next() {
		var eco string
		var n int
		if rows.Scan(&eco, &n) == nil {
			ecosystems = append(ecosystems, map[string]any{"ecosystem": eco, "components": n})
		}
	}
	rows.Close()

	current := metricRow{}
	if len(trend) > 0 {
		current = trend[len(trend)-1]
	}
	sources, err := s.vulnSourcesStatus(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	covered := 0
	for _, p := range projects {
		if p.Version != nil {
			covered++
		}
	}
	writeJSON(w, 200, map[string]any{
		"current": current, "trend": trend, "projects": projects, "top": top,
		"mttrHours": mttrHours, "fixed30d": fixed30, "new30d": new30,
		"ecosystems": ecosystems, "sources": sources, "coverage": map[string]int{"withSbom": covered, "total": len(projects)},
	})
}

// ---------- components & licenses ----------

func (s *Server) uiComponents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	policy, err := s.vulns.LoadPolicy(ctx, ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	q := r.URL.Query()
	where := []string{"s.project_id = ANY($1)"}
	args := []any{pids}
	if v := q.Get("version"); v != "" && q.Get("project") != "" {
		args = append(args, v)
		where = append(where, fmt.Sprintf("s.version = $%d", len(args)))
	} else {
		where = append(where, "s.is_latest")
	}
	if term := strings.TrimSpace(q.Get("query")); term != "" {
		args = append(args, "%"+strings.ToLower(term)+"%")
		where = append(where, fmt.Sprintf("(lower(c.name) LIKE $%[1]d OR lower(c.purl) LIKE $%[1]d OR lower(c.licenses) LIKE $%[1]d)", len(args)))
	}
	if q.Get("vulnerable") == "1" {
		where = append(where, "EXISTS (SELECT 1 FROM sbom_findings f JOIN project_vulns pv ON pv.id = f.project_vuln_id WHERE f.component_id = c.id AND pv.state NOT IN "+suppressedStates+")")
	}
	if q.Get("direct") == "1" {
		where = append(where, "c.direct")
	}
	const from = ` FROM sbom_components c JOIN sboms s ON s.id = c.sbom_id JOIN projects p ON p.id = s.project_id
		LEFT JOIN packages pk ON pk.id = c.package_id WHERE `
	// The license filter depends on the license expression only and is
	// evaluated in Go, so it runs over the distinct expressions first and
	// becomes a SQL condition. Totals and pages are then counted in SQL after
	// every filter (a LIMIT before filtering gave wrong totals and pages).
	if licFilter := q.Get("license"); licFilter != "" {
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT c.licenses`+from+strings.Join(where, " AND "), args...)
		if err != nil {
			s.serverError(w, err)
			return
		}
		exprs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			s.serverError(w, err)
			return
		}
		match := []string{}
		for _, l := range exprs {
			var ok bool
			switch licFilter {
			case "violations":
				action, _ := policy.Evaluate(l)
				ok = action != vuln.ActionAllow
			case "unknown":
				ok = l == ""
			default:
				ok = slices.Contains(vuln.ParseLicenseExpr(l).Licenses(), licFilter)
			}
			if ok {
				match = append(match, l)
			}
		}
		args = append(args, match)
		where = append(where, fmt.Sprintf("c.licenses = ANY($%d)", len(args)))
	}
	offset, limit := queryInt(r, "offset", 0, 0, 1<<30), queryInt(r, "limit", 100, 1, 1000)
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.type, c.grp, c.name, c.version, c.purl, c.licenses, c.direct, pk.ecosystem,
			p.slug, p.name, s.version, s.source,
			(SELECT count(*) FROM sbom_findings f JOIN project_vulns pv ON pv.id = f.project_vuln_id
				WHERE f.component_id = c.id AND pv.state NOT IN `+suppressedStates+`),
			(SELECT max(v.severity) FROM sbom_findings f JOIN project_vulns pv ON pv.id = f.project_vuln_id JOIN vulnerabilities v ON v.id = pv.vuln_id
				WHERE f.component_id = c.id AND pv.state NOT IN `+suppressedStates+`),
			count(*) OVER ()`+from+strings.Join(where, " AND ")+
		fmt.Sprintf(` ORDER BY 14 DESC, 15 DESC NULLS LAST, c.name, c.version, c.id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	type comp struct {
		ID          int64    `json:"id"`
		Type        string   `json:"type"`
		Group       string   `json:"group"`
		Name        string   `json:"name"`
		Version     string   `json:"version"`
		PURL        string   `json:"purl"`
		Licenses    string   `json:"licenses"`
		License     string   `json:"licenseAction"`
		Offending   []string `json:"licenseOffending"`
		Direct      bool     `json:"direct"`
		Ecosystem   *string  `json:"ecosystem"`
		ProjectSlug string   `json:"projectSlug"`
		ProjectName string   `json:"projectName"`
		SBOMVersion string   `json:"sbomVersion"`
		Source      string   `json:"source"` // upload | events
		Vulns       int      `json:"vulns"`
		MaxSeverity *string  `json:"maxSeverity"`
	}
	out := []comp{}
	total := 0
	for rows.Next() {
		var c comp
		var sev *int
		if err := rows.Scan(&c.ID, &c.Type, &c.Group, &c.Name, &c.Version, &c.PURL, &c.Licenses, &c.Direct, &c.Ecosystem,
			&c.ProjectSlug, &c.ProjectName, &c.SBOMVersion, &c.Source, &c.Vulns, &sev, &total); err != nil {
			s.serverError(w, err)
			return
		}
		if sev != nil {
			name := vuln.SeverityName(*sev)
			c.MaxSeverity = &name
		}
		c.License, c.Offending = policy.Evaluate(c.Licenses)
		if c.Offending == nil {
			c.Offending = []string{}
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, err)
		return
	}
	if len(out) == 0 && offset > 0 {
		// Past the last page the window count is not available.
		if err := s.pool.QueryRow(ctx, `SELECT count(*)`+from+strings.Join(where, " AND "), args[:len(args)-2]...).Scan(&total); err != nil {
			s.serverError(w, err)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"components": out, "total": total})
}

func (s *Server) uiLicenses(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	policy, err := s.vulns.LoadPolicy(ctx, ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(ctx, `SELECT c.licenses, p.slug, count(*) FROM sbom_components c JOIN sboms s ON s.id = c.sbom_id AND s.is_latest
		JOIN projects p ON p.id = s.project_id WHERE s.project_id = ANY($1) GROUP BY 1, 2`, pids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	type lic struct {
		vuln.LicenseInfo
		Action     string   `json:"action"`
		Components int      `json:"components"`
		Projects   []string `json:"projects"`
	}
	byID := map[string]*lic{}
	categories := map[string]int{}
	violations := map[string]int{}
	for rows.Next() {
		var expr, project string
		var n int
		if err := rows.Scan(&expr, &project, &n); err != nil {
			s.serverError(w, err)
			return
		}
		action, _ := policy.Evaluate(expr)
		violations[action] += n
		ids := vuln.ParseLicenseExpr(expr).Licenses()
		if len(ids) == 0 {
			ids = []string{""}
		}
		for _, id := range ids {
			l := byID[id]
			if l == nil {
				if id == "" {
					l = &lic{LicenseInfo: vuln.LicenseInfo{ID: "", Name: "No license information", Category: vuln.CatUnknown}}
					l.Action, _ = policy.Evaluate("")
				} else {
					l = &lic{LicenseInfo: vuln.LookupLicense(id)}
					l.Action, _ = policy.Evaluate(id)
				}
				l.Projects = []string{}
				byID[id] = l
			}
			l.Components += n
			if !slices.Contains(l.Projects, project) {
				l.Projects = append(l.Projects, project)
			}
		}
		cat := vuln.CatUnknown
		if len(ids) > 0 && ids[0] != "" {
			cat = vuln.LookupLicense(ids[0]).Category
		}
		categories[cat] += n
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]*lic, 0, len(byID))
	for _, l := range byID {
		slices.Sort(l.Projects)
		out = append(out, l)
	}
	actionRank := map[string]int{vuln.ActionDeny: 0, vuln.ActionWarn: 1, vuln.ActionAllow: 2}
	sort.Slice(out, func(i, j int) bool {
		if actionRank[out[i].Action] != actionRank[out[j].Action] {
			return actionRank[out[i].Action] < actionRank[out[j].Action]
		}
		if out[i].Components != out[j].Components {
			return out[i].Components > out[j].Components
		}
		return out[i].ID < out[j].ID
	})
	writeJSON(w, 200, map[string]any{"licenses": out, "categories": categories, "actions": violations})
}

func (s *Server) uiLicensePolicy(w http.ResponseWriter, r *http.Request) {
	policy, err := s.vulns.LoadPolicy(r.Context(), ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	type rule struct {
		Rule   string `json:"rule"`
		Action string `json:"action"`
	}
	rules := []rule{}
	for k, a := range policy {
		rules = append(rules, rule{k, a})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Rule < rules[j].Rule })
	recommended := []rule{}
	for k, a := range vuln.RecommendedPolicy() {
		recommended = append(recommended, rule{k, a})
	}
	sort.Slice(recommended, func(i, j int) bool { return recommended[i].Rule < recommended[j].Rule })
	writeJSON(w, 200, map[string]any{"rules": rules, "categories": vuln.LicenseCategories, "recommended": recommended})
}

func (s *Server) uiSetLicensePolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Rules []struct{ Rule, Action string }
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx := r.Context()
	orgID := ctxOrg(r).ID
	var rules, actions []string
	seen := map[string]bool{}
	for _, ru := range in.Rules {
		ru.Rule = strings.TrimSpace(ru.Rule)
		switch {
		case ru.Action != vuln.ActionAllow && ru.Action != vuln.ActionWarn && ru.Action != vuln.ActionDeny:
			writeError(w, http.StatusBadRequest, "action must be allow, warn or deny")
			return
		case ru.Rule == "unknown":
		case strings.HasPrefix(ru.Rule, "category:"):
			if !slices.ContainsFunc(vuln.LicenseCategories, func(c struct{ ID, Label, Description string }) bool {
				return "category:"+c.ID == ru.Rule
			}) {
				writeError(w, http.StatusBadRequest, "unknown category "+ru.Rule)
				return
			}
		default:
			id := vuln.NormalizeLicense(ru.Rule)
			if id == "" {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown license %q", ru.Rule))
				return
			}
			ru.Rule = id
		}
		if !seen[ru.Rule] {
			seen[ru.Rule] = true
			rules, actions = append(rules, ru.Rule), append(actions, ru.Action)
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM license_policies WHERE org_id=$1`, orgID); err != nil {
		s.serverError(w, err)
		return
	}
	if _, err := tx.Exec(ctx, `INSERT INTO license_policies (org_id, rule, action) SELECT $1, * FROM unnest($2::text[], $3::text[])`,
		orgID, rules, actions); err != nil {
		s.serverError(w, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.serverError(w, err)
		return
	}
	if err := s.vulns.UpdateOrgMetrics(ctx, orgID); err != nil {
		s.serverError(w, err)
		return
	}
	s.uiLicensePolicy(w, r)
}

// ---------- feeds ----------

func (s *Server) vulnSourcesStatus(ctx context.Context) (map[string]any, error) {
	src, err := s.vulns.Sources(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"feeds": src, "syncing": s.vulns.Syncing(), "nvdApiKey": s.vulns.NVDKey(), "offline": s.vulns.Offline()}, nil
}

func (s *Server) uiVulnSources(w http.ResponseWriter, r *http.Request) {
	st, err := s.vulnSourcesStatus(r.Context())
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) uiVulnSync(w http.ResponseWriter, r *http.Request) {
	s.vulns.Trigger()
	w.WriteHeader(http.StatusAccepted)
}

// ---------- SBOM versions ----------

type SBOMVersion struct {
	ID         int64      `json:"id"`
	Version    string     `json:"version"`
	Latest     bool       `json:"latest"`
	Source     string     `json:"source"` // upload | events (derived from the modules of events)
	Format     string     `json:"format"`
	Tool       string     `json:"tool"`
	Subject    string     `json:"subject"`
	Components int        `json:"components"`
	Covered    int        `json:"covered"`
	Findings   int        `json:"findings"`
	Critical   int        `json:"critical"`
	High       int        `json:"high"`
	Medium     int        `json:"medium"`
	Low        int        `json:"low"`
	Unknown    int        `json:"unknown"`
	UploadedBy *string    `json:"uploadedBy"`
	UploadedAt time.Time  `json:"uploadedAt"`
	AnalyzedAt *time.Time `json:"analyzedAt"`
}

const sbomVersionSelect = `SELECT s.id, s.version, s.is_latest, s.source, s.format, s.tool, s.subject, s.component_count,
	(SELECT count(*) FROM sbom_components c WHERE c.sbom_id = s.id AND c.package_id IS NOT NULL),
	(SELECT count(DISTINCT pv.id) FROM sbom_findings f JOIN project_vulns pv ON pv.id = f.project_vuln_id WHERE f.sbom_id = s.id AND pv.state NOT IN ` + suppressedStates + `),
	COALESCE(sev.c, 0), COALESCE(sev.h, 0), COALESCE(sev.m, 0), COALESCE(sev.l, 0), COALESCE(sev.u, 0),
	COALESCE(NULLIF(u.name, ''), u.email), s.uploaded_at, s.analyzed_at
	FROM sboms s LEFT JOIN users u ON u.id = s.uploaded_by
	LEFT JOIN LATERAL (SELECT count(*) FILTER (WHERE v.severity = 4) c, count(*) FILTER (WHERE v.severity = 3) h,
		count(*) FILTER (WHERE v.severity = 2) m, count(*) FILTER (WHERE v.severity = 1) l, count(*) FILTER (WHERE v.severity = 0) u
		FROM (SELECT DISTINCT pv.vuln_id FROM sbom_findings f JOIN project_vulns pv ON pv.id = f.project_vuln_id
			WHERE f.sbom_id = s.id AND pv.state NOT IN ` + suppressedStates + `) x JOIN vulnerabilities v ON v.id = x.vuln_id) sev ON true`

func scanSBOMVersion(row pgx.Row) (*SBOMVersion, error) {
	v := &SBOMVersion{}
	err := row.Scan(&v.ID, &v.Version, &v.Latest, &v.Source, &v.Format, &v.Tool, &v.Subject, &v.Components, &v.Covered, &v.Findings,
		&v.Critical, &v.High, &v.Medium, &v.Low, &v.Unknown, &v.UploadedBy, &v.UploadedAt, &v.AnalyzedAt)
	return v, err
}

func (s *Server) sbomVersions(ctx context.Context, projectID int64) ([]*SBOMVersion, error) {
	rows, err := s.pool.Query(ctx, sbomVersionSelect+` WHERE s.project_id = $1 ORDER BY s.is_latest DESC, s.uploaded_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SBOMVersion{}
	for rows.Next() {
		v, err := scanSBOMVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Server) uiSBOMs(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	versions, err := s.sbomVersions(r.Context(), p.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, versions)
}

func (s *Server) uiUploadSBOM(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.handleSBOMUpload(w, r, p)
}

func (s *Server) sbomOfProject(r *http.Request) (*Project, int64, error) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		return nil, 0, err
	}
	id, _ := pathInt(r, "id")
	var ok bool
	if err := s.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM sboms WHERE id=$1 AND project_id=$2)`, id, p.ID).Scan(&ok); err != nil {
		return nil, 0, err
	}
	if !ok {
		return nil, 0, pgx.ErrNoRows
	}
	return p, id, nil
}

func (s *Server) uiSetLatestSBOM(w http.ResponseWriter, r *http.Request) {
	p, id, err := s.sbomOfProject(r)
	if err == nil {
		err = s.vulns.SetLatest(r.Context(), p.ID, id)
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.uiSBOMs(w, r)
}

func (s *Server) uiDeleteSBOM(w http.ResponseWriter, r *http.Request) {
	p, id, err := s.sbomOfProject(r)
	if err == nil {
		err = s.vulns.DeleteSBOM(r.Context(), p.ID, id)
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) uiDownloadSBOM(w http.ResponseWriter, r *http.Request) {
	p, id, err := s.sbomOfProject(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var raw []byte
	var version, format string
	if err := s.pool.QueryRow(r.Context(), `SELECT raw, version, format FROM sboms WHERE id=$1`, id).Scan(&raw, &version, &format); err != nil {
		s.serverError(w, err)
		return
	}
	ext := "json"
	if len(raw) > 0 && strings.HasPrefix(format, "CycloneDX") && sniffXML(raw) {
		ext = "xml"
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.sbom.%s.gz"`, safeFilename(p.Slug), safeFilename(version), ext))
	w.Write(raw)
}

func safeFilename(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, s)
}
