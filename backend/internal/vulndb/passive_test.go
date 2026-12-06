package vulndb

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"faultline/internal/vuln"
)

func TestModulePURL(t *testing.T) {
	cases := []struct{ eco, name, version, want string }{
		{"PyPI", "Flask_SQLAlchemy", "3.1.1", "pkg:pypi/flask-sqlalchemy@3.1.1"},
		{"npm", "@sentry/node", "8.0.0", "pkg:npm/@sentry/node@8.0.0"},
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{"Maven", "no-group", "1.0", ""},
		{"Packagist", "symfony/http-kernel", "5.4.0", "pkg:composer/symfony/http-kernel@5.4.0"},
		{"Go", "golang.org/x/net", "v0.17.0", "pkg:golang/golang.org/x/net@v0.17.0"},
		{"RubyGems", "rails", "7.0.0", "pkg:gem/rails@7.0.0"},
	}
	for _, c := range cases {
		got := ModulePURL(c.eco, c.name, c.version)
		if got != c.want {
			t.Errorf("ModulePURL(%s, %s) = %q, want %q", c.eco, c.name, got, c.want)
			continue
		}
		if got == "" {
			continue
		}
		// Round trip: the purl maps back to the ecosystem uploads use.
		p, _ := vuln.ParsePURL(got)
		eco, pkg, _, ok := p.Ecosystem()
		if !ok || eco != c.eco || pkg != vuln.PackageKey(c.eco, c.name) {
			t.Errorf("%s maps to %s %s", got, eco, pkg)
		}
	}
}

func TestSelectInstalled(t *testing.T) {
	now := time.Now()
	h := func(n int) time.Time { return now.Add(-time.Duration(n) * time.Hour) }
	got := SelectInstalled([]PassiveModule{
		{Ecosystem: "PyPI", Name: "requests", Version: "2.31.0", LastSeen: h(30)}, // upgraded a day ago
		{Ecosystem: "PyPI", Name: "requests", Version: "2.32.0", LastSeen: h(1)},
		{Ecosystem: "PyPI", Name: "Django", Version: "4.2.0", LastSeen: h(5)}, // two services side by side
		{Ecosystem: "PyPI", Name: "django", Version: "5.0.0", LastSeen: h(2)},
		{Ecosystem: "npm", Name: "requests", Version: "1.0.0", LastSeen: h(100)}, // other ecosystem
	}, 24*time.Hour)
	var names []string
	for _, m := range got {
		names = append(names, m.Ecosystem+"/"+m.Name+"@"+m.Version)
	}
	want := []string{"PyPI/Django@4.2.0", "PyPI/django@5.0.0", "PyPI/requests@2.32.0", "npm/requests@1.0.0"}
	if !slices.Equal(names, want) {
		t.Fatalf("installed %v, want %v", names, want)
	}
}

func (e *testEnv) addModule(name, version string, lastSeen time.Time) {
	e.t.Helper()
	e.must(execErr(e.pool.Exec(context.Background(), `INSERT INTO event_modules (project_id, ecosystem, name, version, release, first_seen, last_seen)
		VALUES ($1, 'npm', $2, $3, 'shop@1', $4, $4)`, e.project, name, version, lastSeen)))
}

type sbomRow struct {
	version, source string
	latest          bool
}

func (e *testEnv) sboms() []sbomRow {
	e.t.Helper()
	rows, err := e.pool.Query(context.Background(), `SELECT version, source, is_latest FROM sboms WHERE project_id=$1 ORDER BY version`, e.project)
	e.must(err)
	defer rows.Close()
	var out []sbomRow
	for rows.Next() {
		var r sbomRow
		e.must(rows.Scan(&r.version, &r.source, &r.latest))
		out = append(out, r)
	}
	return out
}

func (e *testEnv) activeVulns() []string {
	var out []string
	for _, v := range e.projectVulns() {
		if v.active {
			out = append(out, v.vuln)
		}
	}
	return out
}

func TestPassiveSBOM(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	opts := DefaultPassiveOptions()
	now := time.Now()
	e.must(execErr(e.pool.Exec(ctx, `UPDATE projects SET passive_sbom = true WHERE id=$1`, e.project)))

	e.addModule("lodash", "4.17.20", now.Add(-time.Hour))
	e.addModule("lodash", "4.17.15", now.Add(-72*time.Hour)) // replaced by 4.17.20
	e.addModule("@scope/util", "1.0.0", now.Add(-2*time.Hour))
	e.addModule("express", "4.0.0", now.Add(-20*24*time.Hour)) // aged out
	e.must(e.svc.RebuildPassive(ctx, opts))

	if got := e.sboms(); !slices.Equal(got, []sbomRow{{PassiveVersion, SourceEvents, true}}) {
		t.Fatalf("sboms %+v", got)
	}
	var format, tool string
	var count int
	var raw []byte
	e.must(e.pool.QueryRow(ctx, `SELECT format, tool, component_count, raw FROM sboms WHERE project_id=$1`, e.project).Scan(&format, &tool, &count, &raw))
	if format != "CycloneDX 1.6" || tool != "Faultline" || count != 2 || len(raw) == 0 {
		t.Fatalf("passive sbom: %q %q %d %d bytes", format, tool, count, len(raw))
	}
	var purls []string
	rows, err := e.pool.Query(ctx, `SELECT c.purl FROM sbom_components c JOIN sboms s ON s.id = c.sbom_id WHERE s.project_id=$1 ORDER BY 1`, e.project)
	e.must(err)
	for rows.Next() {
		var p string
		e.must(rows.Scan(&p))
		purls = append(purls, p)
	}
	rows.Close()
	if !slices.Equal(purls, []string{"pkg:npm/@scope/util@1.0.0", "pkg:npm/lodash@4.17.20"}) {
		t.Fatalf("components %v", purls)
	}
	var left int
	e.must(e.pool.QueryRow(ctx, `SELECT count(*) FROM event_modules WHERE name='express'`).Scan(&left))
	if left != 0 {
		t.Fatal("aged-out module kept")
	}

	// The feed sync downloads npm because the passive SBOM uses it, and the
	// findings drive the lifecycle and alerts like an upload.
	e.must(e.svc.SyncAll(ctx))
	if got := e.activeVulns(); !slices.Equal(got, []string{"CVE-2020-28500", "CVE-2021-23337"}) {
		t.Fatalf("active after sync: %v", got)
	}
	if got := kinds(e.hook.take()); !slices.Equal(got, []string{"new", "new"}) {
		t.Fatalf("events %v", got)
	}

	// Unchanged package set: not rebuilt.
	changed, err := e.svc.RebuildPassiveProject(ctx, e.project, opts)
	e.must(err)
	if changed {
		t.Fatal("unchanged passive SBOM rebuilt")
	}

	// An upload becomes the latest version even with latest=false: the
	// derived SBOM never stands in the way of uploads.
	e.upload("1.0", false, sbomDoc("4.17.21"))
	if got := e.sboms(); !slices.Equal(got, []sbomRow{{"1.0", SourceUpload, true}, {PassiveVersion, SourceEvents, false}}) {
		t.Fatalf("after upload %+v", got)
	}
	if got := e.activeVulns(); len(got) != 0 {
		t.Fatalf("active after upload: %v", got)
	}
	e.hook.take()

	// A changed passive SBOM is analyzed again but does not take over.
	e.addModule("evil-pkg", "1.0.0", now)
	changed, err = e.svc.RebuildPassiveProject(ctx, e.project, opts)
	e.must(err)
	if !changed {
		t.Fatal("changed passive SBOM not rebuilt")
	}
	if got := e.sboms(); !slices.Equal(got, []sbomRow{{"1.0", SourceUpload, true}, {PassiveVersion, SourceEvents, false}}) {
		t.Fatalf("after passive rebuild %+v", got)
	}
	if got := e.activeVulns(); len(got) != 0 {
		t.Fatalf("passive findings became active next to an upload: %v", got)
	}
	if ev := e.hook.take(); len(ev) != 0 {
		t.Fatalf("alerts from a non-latest passive SBOM: %v", ev)
	}
	var findings int
	e.must(e.pool.QueryRow(ctx, `SELECT count(*) FROM sbom_findings f JOIN sboms s ON s.id = f.sbom_id WHERE s.source='events'`).Scan(&findings))
	if findings != 3 {
		t.Fatalf("passive findings: %d", findings)
	}

	// The version name is reserved; an upload cannot replace the derived SBOM.
	doc, _ := vuln.ParseSBOM(sbomDoc("4.17.21"))
	if _, err := e.svc.Store(ctx, e.project, PassiveVersion, true, true, doc, sbomDoc("4.17.21"), 0); !errors.Is(err, ErrVersionExists) {
		t.Fatalf("upload over the passive SBOM: %v", err)
	}

	// Without uploads the passive SBOM takes over again.
	var uploadID int64
	e.must(e.pool.QueryRow(ctx, `SELECT id FROM sboms WHERE project_id=$1 AND source='upload'`, e.project).Scan(&uploadID))
	e.must(e.svc.DeleteSBOM(ctx, e.project, uploadID))
	if got := e.sboms(); !slices.Equal(got, []sbomRow{{PassiveVersion, SourceEvents, true}}) {
		t.Fatalf("after deleting the upload %+v", got)
	}
	if got := e.activeVulns(); !slices.Equal(got, []string{"CVE-2020-28500", "CVE-2021-23337", "MAL-2024-1"}) {
		t.Fatalf("active with passive latest: %v", got)
	}

	// Deleting the passive SBOM forgets the collected modules.
	var passiveID int64
	e.must(e.pool.QueryRow(ctx, `SELECT id FROM sboms WHERE project_id=$1`, e.project).Scan(&passiveID))
	e.must(e.svc.DeleteSBOM(ctx, e.project, passiveID))
	e.must(e.svc.RebuildPassive(ctx, opts))
	if got := e.sboms(); len(got) != 0 {
		t.Fatalf("passive SBOM rebuilt after delete: %+v", got)
	}
	if got := e.activeVulns(); len(got) != 0 {
		t.Fatalf("active after delete: %v", got)
	}

	// Modules that all age out remove the passive SBOM.
	e.addModule("lodash", "4.17.20", now)
	e.must(e.svc.RebuildPassive(ctx, opts))
	e.must(execErr(e.pool.Exec(ctx, `UPDATE event_modules SET last_seen = now() - interval '30 days'`)))
	e.must(e.svc.RebuildPassive(ctx, opts))
	if got := e.sboms(); len(got) != 0 {
		t.Fatalf("aged-out passive SBOM kept: %+v", got)
	}

	// Switched off in the project: the next rebuild removes SBOM and modules.
	e.addModule("lodash", "4.17.20", now)
	e.must(e.svc.RebuildPassive(ctx, opts))
	if got := e.sboms(); len(got) != 1 {
		t.Fatalf("passive SBOM not rebuilt: %+v", got)
	}
	e.must(execErr(e.pool.Exec(ctx, `UPDATE projects SET passive_sbom = false WHERE id=$1`, e.project)))
	e.must(e.svc.RebuildPassive(ctx, opts))
	var mods int
	e.must(e.pool.QueryRow(ctx, `SELECT count(*) FROM event_modules`).Scan(&mods))
	if got := e.sboms(); len(got) != 0 || mods != 0 {
		t.Fatalf("disabled project keeps %+v and %d modules", got, mods)
	}
}
