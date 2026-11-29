package vulndb

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"faultline/internal/testutil"
	"faultline/internal/vuln"
)

// feeds is a fake OSV bucket plus NVD, EPSS and KEV endpoints.
type feeds struct {
	mu       sync.Mutex
	records  map[string]string // npm OSV records by id
	modified []string          // modified_id.csv lines, newest first
	kev      []string
	nvdHits  int
}

func (f *feeds) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/osv/npm/all.zip":
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for id, rec := range f.records {
			fw, _ := zw.Create(id + ".json")
			fw.Write([]byte(rec))
		}
		zw.Close()
		w.Write(buf.Bytes())
	case r.URL.Path == "/osv/npm/modified_id.csv":
		fmt.Fprint(w, strings.Join(f.modified, "\n"))
	case strings.HasPrefix(r.URL.Path, "/osv/npm/"):
		rec, ok := f.records[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/osv/npm/"), ".json")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, rec)
	case r.URL.Path == "/epss":
		zw := gzip.NewWriter(w)
		fmt.Fprint(zw, "#model_version:v2025.03.14,score_date:2026-10-28T00:00:00Z\ncve,epss,percentile\nCVE-2020-28500,0.42,0.97\nCVE-1999-0001,0.01,0.1\n")
		zw.Close()
	case r.URL.Path == "/kev":
		var items []string
		for _, c := range f.kev {
			items = append(items, fmt.Sprintf(`{"cveID":%q,"vulnerabilityName":"x","dateAdded":"2026-01-02","dueDate":"2026-01-23","knownRansomwareCampaignUse":"Known"}`, c))
		}
		fmt.Fprintf(w, `{"dateReleased":"2026-10-28T00:00:00Z","vulnerabilities":[%s]}`, strings.Join(items, ","))
	case r.URL.Path == "/nvd":
		f.nvdHits++
		if r.URL.Query().Get("cveId") != "CVE-2021-23337" {
			fmt.Fprint(w, `{"vulnerabilities":[]}`)
			return
		}
		fmt.Fprint(w, `{"vulnerabilities":[{"cve":{"id":"CVE-2021-23337","published":"2021-02-15T13:15:12.560",
			"descriptions":[{"lang":"en","value":"Command injection via template."}],
			"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.2,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}}]},
			"weaknesses":[{"description":[{"value":"CWE-94"}]}]}}]}`)
	default:
		http.NotFound(w, r)
	}
}

const lodashReDoS = `{"id":"GHSA-29mw-wpgm-hmr9","modified":"2024-01-01T00:00:00Z","published":"2021-02-15T00:00:00Z","aliases":["CVE-2020-28500"],
	"summary":"ReDoS in lodash","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
	"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`

// Same flaw from another database: must count once.
const lodashDup = `{"id":"OSV-LODASH-1","modified":"2024-01-01T00:00:00Z","aliases":["CVE-2020-28500"],
	"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.17.21"}]}]}]}`

// No CVSS: severity comes from NVD.
const lodashInjection = `{"id":"GHSA-35jh-r3h4-6jhm","modified":"2024-01-01T00:00:00Z","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash",
	"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`

const malicious = `{"id":"MAL-2024-1","modified":"2024-01-01T00:00:00Z","summary":"Malicious code in evil-pkg (npm)",
	"affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) OnSecurityEvents(_ context.Context, ev []Event) {
	r.mu.Lock()
	r.events = append(r.events, ev...)
	r.mu.Unlock()
}

func (r *recorder) take() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := r.events
	r.events = nil
	return ev
}

type testEnv struct {
	t       *testing.T
	pool    *pgxpool.Pool
	svc     *Service
	feeds   *feeds
	hook    *recorder
	org     int64
	project int64
}

func newTestEnv(t *testing.T) *testEnv {
	pool := testutil.DB(t)
	f := &feeds{records: map[string]string{
		"GHSA-29mw-wpgm-hmr9": lodashReDoS, "OSV-LODASH-1": lodashDup, "GHSA-35jh-r3h4-6jhm": lodashInjection, "MAL-2024-1": malicious,
	}, kev: []string{"CVE-1999-0001"}}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	e := &testEnv{t: t, pool: pool, feeds: f, hook: &recorder{}}
	e.svc = New(pool, Options{OSVURL: srv.URL + "/osv", NVDURL: srv.URL + "/nvd", EPSSURL: srv.URL + "/epss", KEVURL: srv.URL + "/kev"})
	e.svc.Hook = e.hook
	ctx := context.Background()
	e.must(pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ('acme', 'Acme') RETURNING id`).Scan(&e.org))
	e.must(pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'shop', 'Shop') RETURNING id`, e.org).Scan(&e.project))
	return e
}

func (e *testEnv) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func sbomDoc(lodash string, extra ...string) []byte {
	comps := []string{
		fmt.Sprintf(`{"bom-ref":"lodash","name":"lodash","version":%q,"purl":"pkg:npm/lodash@%s","licenses":[{"license":{"id":"MIT"}}]}`, lodash, lodash),
		`{"bom-ref":"gpl","name":"readline","version":"1.0.0","purl":"pkg:npm/readline@1.0.0","licenses":[{"license":{"id":"GPL-3.0-only"}}]}`,
		`{"bom-ref":"rpm","name":"openssl","version":"3.0.7","purl":"pkg:rpm/redhat/openssl@3.0.7"}`,
	}
	comps = append(comps, extra...)
	return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"app","name":"shop"}},
		"components":[` + strings.Join(comps, ",") + `],"dependencies":[{"ref":"app","dependsOn":["lodash"]}]}`)
}

// upload stores and analyzes an SBOM like the API does.
func (e *testEnv) upload(version string, latest bool, doc []byte) (int64, *AnalyzeResult) {
	e.t.Helper()
	ctx := context.Background()
	s, err := vuln.ParseSBOM(doc)
	e.must(err)
	id, err := e.svc.Store(ctx, e.project, version, latest, true, s, doc, 0)
	e.must(err)
	res, err := e.svc.Analyze(ctx, id)
	e.must(err)
	return id, res
}

type pvState struct {
	vuln   string
	active bool
	fixed  bool
}

func (e *testEnv) projectVulns() []pvState {
	e.t.Helper()
	rows, err := e.pool.Query(context.Background(), `SELECT vuln_id, active, fixed_at IS NOT NULL FROM project_vulns WHERE project_id=$1 ORDER BY vuln_id`, e.project)
	e.must(err)
	defer rows.Close()
	var out []pvState
	for rows.Next() {
		var s pvState
		e.must(rows.Scan(&s.vuln, &s.active, &s.fixed))
		out = append(out, s)
	}
	return out
}

func kinds(ev []Event) []string {
	var out []string
	for _, e := range ev {
		out = append(out, e.Kind)
	}
	slices.Sort(out)
	return out
}

func TestSyncAndAnalyze(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	// Before the first sync nothing is known about npm.
	id, res := e.upload("1.0", false, sbomDoc("4.17.20"))
	if res.Findings != 0 {
		t.Fatalf("findings before sync: %+v", res)
	}
	missing, err := e.svc.MissingEcosystems(ctx, id)
	e.must(err)
	if !slices.Equal(missing, []string{"npm"}) {
		t.Fatalf("missing ecosystems %v", missing)
	}

	e.must(e.svc.SyncAll(ctx))
	if got := e.projectVulns(); len(got) != 2 || got[0].vuln != "CVE-2020-28500" || got[1].vuln != "CVE-2021-23337" || !got[0].active {
		t.Fatalf("after sync: %+v", got)
	}
	if got := kinds(e.hook.take()); !slices.Equal(got, []string{"new", "new"}) {
		t.Fatalf("events %v", got)
	}

	// Duplicate advisories of one CVE form one finding listing both.
	var advisories []string
	var fixed string
	e.must(e.pool.QueryRow(ctx, `SELECT f.advisories, f.fixed_in FROM sbom_findings f JOIN project_vulns pv ON pv.id = f.project_vuln_id
		WHERE pv.vuln_id = 'CVE-2020-28500'`).Scan(&advisories, &fixed))
	if !slices.Equal(advisories, []string{"GHSA-29mw-wpgm-hmr9", "OSV-LODASH-1"}) || fixed != "4.17.21" {
		t.Fatalf("finding %v %q", advisories, fixed)
	}

	// Merged vulnerability data: OSV CVSS, EPSS; NVD for the one without CVSS.
	var sev int
	var score, epss *float32
	var summary string
	e.must(e.pool.QueryRow(ctx, `SELECT severity, cvss_score, epss, summary FROM vulnerabilities WHERE id='CVE-2020-28500'`).Scan(&sev, &score, &epss, &summary))
	if sev != 2 || score == nil || *score != 5.3 || epss == nil || *epss < 0.41 || summary != "ReDoS in lodash" {
		t.Fatalf("CVE-2020-28500: %d %v %v %q", sev, score, epss, summary)
	}
	e.must(e.pool.QueryRow(ctx, `SELECT severity, cvss_score FROM vulnerabilities WHERE id='CVE-2021-23337'`).Scan(&sev, &score))
	if sev != 3 || score == nil || *score != 7.2 {
		t.Fatalf("CVE-2021-23337 from NVD: %d %v", sev, score)
	}

	// Metrics and license policy.
	e.must(e.svc.UpdateMetrics(ctx, e.project))
	var high, medium, risk, deny, warn, components int
	e.must(e.pool.QueryRow(ctx, `SELECT high, medium, risk_score, license_deny, license_warn, components FROM vuln_metrics WHERE project_id=$1`, e.project).
		Scan(&high, &medium, &risk, &deny, &warn, &components))
	if high != 1 || medium != 1 || risk != 8 || deny != 0 || components != 3 {
		t.Fatalf("metrics high=%d medium=%d risk=%d deny=%d components=%d", high, medium, risk, deny, components)
	}
	e.must(execErr(e.pool.Exec(ctx, `INSERT INTO license_policies (org_id, rule, action) VALUES ($1, 'category:copyleft', 'deny'), ($1, 'unknown', 'warn')`, e.org)))
	e.must(e.svc.UpdateOrgMetrics(ctx, e.org))
	e.must(e.pool.QueryRow(ctx, `SELECT license_deny, license_warn FROM vuln_metrics WHERE project_id=$1`, e.project).Scan(&deny, &warn))
	if deny != 1 || warn != 1 {
		t.Fatalf("license deny=%d warn=%d", deny, warn)
	}

	// Upgrading lodash fixes both; the analysis survives on the rows.
	e.must(execErr(e.pool.Exec(ctx, `UPDATE project_vulns SET state='not_affected', justification='code_not_reachable' WHERE vuln_id='CVE-2021-23337'`)))
	_, res = e.upload("1.1", true, sbomDoc("4.17.21"))
	if res.Findings != 0 {
		t.Fatalf("findings after upgrade: %+v", res)
	}
	for _, pv := range e.projectVulns() {
		if pv.active || !pv.fixed {
			t.Fatalf("not fixed: %+v", pv)
		}
	}
	// The old version keeps its findings for browsing.
	var oldFindings int
	e.must(e.pool.QueryRow(ctx, `SELECT count(*) FROM sbom_findings WHERE sbom_id=$1`, id).Scan(&oldFindings))
	if oldFindings != 2 {
		t.Fatalf("findings of old version: %d", oldFindings)
	}

	// Downgrade again: reopened, analysis kept.
	e.hook.take()
	e.upload("1.2", true, sbomDoc("4.17.20"))
	if got := kinds(e.hook.take()); !slices.Equal(got, []string{"reopened", "reopened"}) {
		t.Fatalf("events %v", got)
	}
	var state string
	e.must(e.pool.QueryRow(ctx, `SELECT state FROM project_vulns WHERE vuln_id='CVE-2021-23337'`).Scan(&state))
	if state != "not_affected" {
		t.Fatalf("analysis lost: %s", state)
	}
	var acts []string
	rows, _ := e.pool.Query(ctx, `SELECT a.type FROM project_vuln_activity a JOIN project_vulns pv ON pv.id = a.project_vuln_id
		WHERE pv.vuln_id='CVE-2020-28500' ORDER BY a.id`)
	for rows.Next() {
		var s string
		rows.Scan(&s)
		acts = append(acts, s)
	}
	if !slices.Equal(acts, []string{"detected", "fixed", "reopened"}) {
		t.Fatalf("activity %v", acts)
	}

	// Incremental sync: a new malicious package advisory hits a new component.
	e.upload("1.2", true, sbomDoc("4.17.20", `{"name":"evil-pkg","version":"1.0.0","purl":"pkg:npm/evil-pkg@1.0.0"}`))
	e.hook.take()
	if e.projectVulns()[2].vuln != "MAL-2024-1" {
		t.Fatalf("malicious package not found: %+v", e.projectVulns())
	}
	e.feeds.mu.Lock()
	e.feeds.records["GHSA-new"] = `{"id":"GHSA-new","modified":"2025-06-01T00:00:00Z","aliases":["CVE-1999-0001"],"summary":"Old flaw",
		"affected":[{"package":{"ecosystem":"npm","name":"readline"},"versions":["1.0.0"]}]}`
	e.feeds.modified = []string{"2025-06-01T00:00:00Z,GHSA-new", "2024-01-01T00:00:00Z,GHSA-29mw-wpgm-hmr9"}
	e.feeds.mu.Unlock()
	e.must(e.svc.SyncOSV(ctx, "npm"))
	ev := e.hook.take()
	if len(ev) != 1 || ev[0].Kind != "new" {
		t.Fatalf("incremental events %+v", ev)
	}
	var kev bool
	e.must(e.pool.QueryRow(ctx, `SELECT kev FROM vulnerabilities WHERE id='CVE-1999-0001'`).Scan(&kev))
	if !kev {
		t.Fatal("KEV flag missing")
	}

	// Newly exploited: KEV adds CVE-2020-28500.
	e.feeds.mu.Lock()
	e.feeds.kev = append(e.feeds.kev, "CVE-2020-28500")
	e.feeds.mu.Unlock()
	e.must(e.svc.SyncKEV(ctx))
	e.must(e.svc.RefreshAll(ctx))
	ev = e.hook.take()
	if len(ev) != 1 || ev[0].Kind != EventKEV {
		t.Fatalf("kev events %+v", ev)
	}

	// Removing the advisory from the feed removes the finding on the next full sync.
	e.feeds.mu.Lock()
	delete(e.feeds.records, "MAL-2024-1")
	e.feeds.mu.Unlock()
	e.must(execErr(e.pool.Exec(ctx, `UPDATE vuln_sources SET cursor = NULL WHERE name='osv:npm'`)))
	e.must(e.svc.SyncOSV(ctx, "npm"))
	for _, pv := range e.projectVulns() {
		if pv.vuln == "MAL-2024-1" && pv.active {
			t.Fatal("withdrawn advisory still active")
		}
	}

	// Deleting the latest version falls back to the newest remaining one.
	var latestID int64
	e.must(e.pool.QueryRow(ctx, `SELECT id FROM sboms WHERE project_id=$1 AND is_latest`, e.project).Scan(&latestID))
	e.must(e.svc.DeleteSBOM(ctx, e.project, latestID))
	var newLatest string
	e.must(e.pool.QueryRow(ctx, `SELECT version FROM sboms WHERE project_id=$1 AND is_latest`, e.project).Scan(&newLatest))
	if newLatest != "1.1" {
		t.Fatalf("latest after delete: %s", newLatest)
	}
	if e.feeds.nvdHits == 0 {
		t.Fatal("NVD never queried")
	}
}

func execErr(_ any, err error) error { return err }
