package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// multipartSBOM builds a multipart upload from (field, value) pairs.
func multipartSBOM(fields ...string) ([]byte, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "bom" {
			w, _ := mw.CreateFormFile("bom", "bom.json")
			w.Write([]byte(fields[i+1]))
			continue
		}
		mw.WriteField(fields[i], fields[i+1])
	}
	mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

func TestSBOMMultipartLimits(t *testing.T) {
	e := newEnv(t)
	e.seedAdvisories()
	e.s.cfg.MaxBodyBytes = 1 << 20
	tok := e.token(e.owner, false)
	path := "/api/0/projects/acme/web/sbom/"
	doc := bom("4.17.20", "1.2.5")

	for _, c := range []struct {
		name   string
		fields []string
		code   int
	}{
		{"known fields", []string{"version", "1.0", "latest", "true", "bom", doc}, http.StatusCreated},
		{"unknown field", []string{"version", "1.1", "padding", strings.Repeat("x", 1000), "bom", doc}, http.StatusBadRequest},
		{"long field", []string{"version", strings.Repeat("1", 2000), "bom", doc}, http.StatusBadRequest},
		{"repeated field", []string{"version", "1.2", "version", "1.3", "bom", doc}, http.StatusBadRequest},
		{"two documents", []string{"version", "1.4", "bom", doc, "bom", doc}, http.StatusBadRequest},
		// Larger than the limit plus framing allowance: cut off while reading.
		{"oversized request", []string{"version", "1.5", "bom", doc + strings.Repeat(" ", 3<<20)}, http.StatusRequestEntityTooLarge},
	} {
		body, ct := multipartSBOM(c.fields...)
		if rec := e.upload(tok, path, body, "Content-Type", ct); rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
}

// Members may add SBOM versions but not replace existing ones: an empty
// re-upload would mark every vulnerability of the project fixed.
func TestSBOMReplaceRequiresAdmin(t *testing.T) {
	e := newEnv(t)
	e.seedAdvisories()
	ctx := context.Background()
	var team int64
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'web', 'Web') RETURNING id`, e.org.ID).Scan(&team))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, team, e.member.ID)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, team)
	owner, member := e.token(e.owner, false), e.token(e.member, false)
	empty := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`
	active := func() int {
		var n int
		e.must(e.s.pool.QueryRow(ctx, `SELECT count(*) FROM project_vulns WHERE project_id=$1 AND active`, e.project).Scan(&n))
		return n
	}

	if rec := e.upload(member, "/api/0/projects/acme/web/sbom/?version=1.0", []byte(bom("4.17.20", "1.2.5"))); rec.Code != http.StatusCreated {
		t.Fatalf("member new version: %d %s", rec.Code, rec.Body)
	}
	if n := active(); n != 2 {
		t.Fatalf("%d active vulnerabilities", n)
	}
	rec := e.upload(member, "/api/0/projects/acme/web/sbom/?version=1.0", []byte(empty))
	if rec.Code != http.StatusConflict {
		t.Fatalf("member replacing a version: %d %s", rec.Code, rec.Body)
	}
	if n := active(); n != 2 {
		t.Fatalf("member replace changed the lifecycle: %d active", n)
	}
	// UI upload follows the same rule.
	body, ct := multipartSBOM("version", "1.0", "bom", empty)
	req := httptest.NewRequest("POST", "/ui-api/orgs/acme/projects/web/sboms", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Faultline-CSRF", "1")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.session(e.member)})
	rec = httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("member replacing via UI: %d %s", rec.Code, rec.Body)
	}
	if rec := e.upload(member, "/api/0/projects/acme/web/sbom/?version=1.1", []byte(bom("4.17.21", "1.2.5"))); rec.Code != http.StatusCreated {
		t.Fatalf("member second version: %d %s", rec.Code, rec.Body)
	}
	if rec := e.upload(owner, "/api/0/projects/acme/web/sbom/?version=1.1", []byte(empty)); rec.Code != http.StatusCreated {
		t.Fatalf("owner replacing a version: %d %s", rec.Code, rec.Body)
	}
	if n := active(); n != 0 {
		t.Fatalf("after owner replace %d active", n)
	}
	var versions int
	e.must(e.s.pool.QueryRow(ctx, `SELECT count(*) FROM sboms WHERE project_id=$1`, e.project).Scan(&versions))
	if versions != 2 {
		t.Fatalf("%d versions", versions)
	}
}

// Totals and pages of the component list count after the license filter.
func TestComponentsLicenseFilterPaging(t *testing.T) {
	e := newEnv(t)
	e.seedAdvisories()
	tok := e.token(e.owner, false)
	if rec := e.upload(tok, "/api/0/projects/acme/web/sbom/?version=1.0", []byte(bom("4.17.20", "1.2.5"))); rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	owner := e.session(e.owner)
	type page struct {
		Components []struct{ Name string }
		Total      int
	}
	got := decode[page](t, e.call("GET", "/ui-api/orgs/acme/security/components?license=MIT&limit=1", owner, nil))
	if got.Total != 2 || len(got.Components) != 1 {
		t.Fatalf("MIT page 1: %+v", got)
	}
	got = decode[page](t, e.call("GET", "/ui-api/orgs/acme/security/components?license=MIT&limit=1&offset=1", owner, nil))
	if got.Total != 2 || len(got.Components) != 1 {
		t.Fatalf("MIT page 2: %+v", got)
	}
	got = decode[page](t, e.call("GET", "/ui-api/orgs/acme/security/components?license=MIT&limit=1&offset=5", owner, nil))
	if got.Total != 2 || len(got.Components) != 0 {
		t.Fatalf("MIT past the end: %+v", got)
	}
	got = decode[page](t, e.call("GET", "/ui-api/orgs/acme/security/components?license=AGPL-3.0-only", owner, nil))
	if got.Total != 1 || len(got.Components) != 1 || got.Components[0].Name != "minimist" {
		t.Fatalf("AGPL: %+v", got)
	}
	got = decode[page](t, e.call("GET", "/ui-api/orgs/acme/security/components?limit=2", owner, nil))
	if got.Total != 3 || len(got.Components) != 2 {
		t.Fatalf("unfiltered: %+v", got)
	}
}
