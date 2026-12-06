package server

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"faultline/internal/ingest"
	"faultline/internal/vulndb"
)

// Events with "modules" give a project vulnerability findings without an
// uploaded SBOM; the UI marks them as coming from events, and an upload
// takes over.
func TestPassiveSBOMFromEvents(t *testing.T) {
	e := newEnv(t)
	e.seedAdvisories()
	ctx := context.Background()
	tracker := ingest.NewModuleTracker(e.s.pool)
	e.proc.Modules = tracker
	ev := `{"event_id":"0123456789abcdef0123456789abcdef","platform":"node","release":"web@3",
		"modules":{"lodash":"4.17.20","minimist":"1.2.6","express":"^4.0.0"},
		"exception":{"values":[{"type":"TypeError","value":"x is undefined"}]}}`
	owner := e.session(e.owner)
	// Opt-in per project; members may not change it.
	setPassive := func(session string, on bool) int {
		return e.call("PUT", "/ui-api/orgs/acme/projects/web", session, map[string]any{"name": "Web", "slug": "web", "platform": "node", "passiveSbom": on}).Code
	}
	if code := setPassive(e.session(e.member), true); code != 403 && code != 404 {
		t.Fatalf("member enabled the passive SBOM: %d", code)
	}
	if code := setPassive(owner, true); code != 200 {
		t.Fatalf("enable: %d", code)
	}
	e.must(e.proc.Process(ctx, ingest.Job{Kind: "event", ProjectID: e.project, EventID: "0123456789abcdef0123456789abcdef",
		Payload: []byte(ev), Received: time.Now()}))
	e.must(tracker.Flush(ctx))
	e.must(e.s.vulns.RebuildPassive(ctx, vulndb.DefaultPassiveOptions()))

	versions := decode[[]SBOMVersion](t, e.call("GET", "/ui-api/orgs/acme/projects/web/sboms", owner, nil))
	if len(versions) != 1 || versions[0].Source != "events" || versions[0].Version != vulndb.PassiveVersion || !versions[0].Latest ||
		versions[0].Components != 2 || versions[0].Findings != 1 {
		t.Fatalf("versions %+v", versions)
	}
	comps := decode[struct {
		Components []struct{ Name, Version, Source string }
	}](t, e.call("GET", "/ui-api/orgs/acme/security/components", owner, nil))
	if len(comps.Components) != 2 || comps.Components[0].Name != "lodash" || comps.Components[0].Source != "events" {
		t.Fatalf("components %+v", comps.Components)
	}
	list := decode[struct {
		Vulns []VulnItem
		Total int
	}](t, e.call("GET", "/ui-api/orgs/acme/security/vulns", owner, nil))
	if list.Total != 1 || list.Vulns[0].VulnID != "CVE-2020-28500" {
		t.Fatalf("vulns %+v", list)
	}
	detail := decode[struct{ Findings []findingView }](t, e.call("GET", fmt.Sprintf("/ui-api/orgs/acme/security/vulns/%d", list.Vulns[0].ID), owner, nil))
	if len(detail.Findings) != 1 || detail.Findings[0].Source != "events" || detail.Findings[0].FixedIn != "4.17.21" {
		t.Fatalf("findings %+v", detail.Findings)
	}
	overview := decode[struct {
		Projects []struct{ Version, Source *string }
	}](t, e.call("GET", "/ui-api/orgs/acme/security/overview", owner, nil))
	if len(overview.Projects) != 1 || overview.Projects[0].Source == nil || *overview.Projects[0].Source != "events" {
		t.Fatalf("overview %+v", overview.Projects)
	}
	summary := decode[[]projectSecurity](t, e.call("GET", "/ui-api/orgs/acme/security/projects", owner, nil))
	if len(summary) != 1 || summary[0].ID != e.project || summary[0].SBOM == nil || summary[0].SBOM.Source != "events" ||
		summary[0].SBOM.Components != 2 || summary[0].SBOM.Critical+summary[0].SBOM.High+summary[0].SBOM.Medium+summary[0].SBOM.Low+summary[0].SBOM.Unknown != 1 {
		t.Fatalf("project summary %+v", summary)
	}

	// The passive version name is reserved for uploads.
	tok := e.token(e.owner, false)
	if rec := e.upload(tok, "/api/0/projects/acme/web/sbom/?version=events", []byte(bom("4.17.21", "1.2.6"))); rec.Code != http.StatusBadRequest {
		t.Fatalf("upload as events: %d %s", rec.Code, rec.Body)
	}
	// An upload with latest=false still replaces the derived SBOM as latest.
	if rec := e.upload(tok, "/api/0/projects/acme/web/sbom/?version=1.0&latest=false", []byte(bom("4.17.21", "1.2.6"))); rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	versions = decode[[]SBOMVersion](t, e.call("GET", "/ui-api/orgs/acme/projects/web/sboms", owner, nil))
	if len(versions) != 2 || versions[0].Version != "1.0" || !versions[0].Latest || versions[0].Source != "upload" || versions[1].Latest {
		t.Fatalf("versions after upload %+v", versions)
	}
	if got := decode[struct{ Total int }](t, e.call("GET", "/ui-api/orgs/acme/security/vulns", owner, nil)); got.Total != 0 {
		t.Fatalf("open vulns after upload: %d", got.Total)
	}

	// Switching it off removes the derived SBOM at once; the upload stays.
	if code := setPassive(owner, false); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	versions = decode[[]SBOMVersion](t, e.call("GET", "/ui-api/orgs/acme/projects/web/sboms", owner, nil))
	if len(versions) != 1 || versions[0].Source != "upload" || !versions[0].Latest {
		t.Fatalf("versions after disabling %+v", versions)
	}
	if n := secCount(e, `SELECT count(*) FROM event_modules`); n != 0 {
		t.Fatalf("%d modules kept", n)
	}
}
