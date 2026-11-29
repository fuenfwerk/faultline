package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"faultline/internal/sourcemap"
)

type assembleResult struct {
	State         string   `json:"state"`
	MissingChunks []string `json:"missingChunks"`
	Detail        *string  `json:"detail"`
}

// Knowing the checksum of a stored bundle must not link it to the caller's
// projects unless the caller can see every project it already belongs to.
func TestAssembleExistingBundleRequiresAccess(t *testing.T) {
	e := newUploadEnv(t)
	ctx := context.Background()
	// A second project the member can see, to test legitimate re-linking.
	var shop int64
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'shop', 'Shop') RETURNING id`, e.org.ID).Scan(&shop))
	e.exec(`INSERT INTO project_teams (project_id, team_id) SELECT $1, team_id FROM project_teams WHERE project_id=$2`, shop, e.project)
	e.exec(`INSERT INTO releases (project_id, version) VALUES ($1, '1.0'), ($2, '1.0')`, e.project, e.api)

	path := "/api/0/organizations/acme/artifactbundle/assemble/"
	assemble := func(u *User, path string, in map[string]any) assembleResult {
		t.Helper()
		rec := e.callJSON(u, "POST", path, in)
		if rec.Code != http.StatusOK {
			t.Fatalf("assemble %v: status %d %s", in, rec.Code, rec.Body)
		}
		var res assembleResult
		e.must(json.Unmarshal(rec.Body.Bytes(), &res))
		return res
	}

	// The reviewed exploit: a legacy release file's pseudo checksum.
	if _, err := e.s.sourcemaps.StoreReleaseFile(ctx, e.org.ID, e.api, "1.0", "", "~/app.js.map", nil, []byte(`{"version":3}`)); err != nil {
		t.Fatal(err)
	}
	legacy := fmt.Sprintf("release-files:%d:1.0:", e.api)
	rec := e.callJSON(e.member, "POST", path, map[string]any{"checksum": legacy, "chunks": []string{}, "projects": []string{"web"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("pseudo checksum: status %d %s", rec.Code, rec.Body)
	}
	if got := e.bundleProjects(legacy); !slices.Equal(got, []int64{e.api}) {
		t.Fatalf("legacy bundle linked to %v", got)
	}

	// A real bundle of "api": the member only knows its checksum.
	apiBundle := testBundle(t, "api.js")
	sum := sourcemap.SHA1(apiBundle)
	e.must(e.s.sourcemaps.StoreBundle(ctx, e.org.ID, sum, []int64{e.api}, "1.0", "", "bundle", apiBundle))
	for _, p := range []string{path, "/api/0/organizations/acme/releases/1.0/assemble/"} {
		in := map[string]any{"checksum": sum, "chunks": []string{sum}, "projects": []string{"web"}}
		if res := assemble(e.member, p, in); res.State != "not_found" || !slices.Equal(res.MissingChunks, []string{sum}) {
			t.Errorf("%s: member linking a foreign bundle: %+v", p, res)
		}
		// Without chunks the empty content does not match the checksum.
		in["chunks"] = []string{}
		if res := assemble(e.member, p, in); res.State == "ok" {
			t.Errorf("%s: member linking a foreign bundle without chunks: %+v", p, res)
		}
	}
	if got := e.bundleProjects(sum); !slices.Equal(got, []int64{e.api}) {
		t.Fatalf("api bundle linked to %v", got)
	}
	// Uploading the actual content is a real upload and links it.
	if rec := e.uploadChunks(e.member, apiBundle); rec.Code != http.StatusOK {
		t.Fatalf("chunk upload: %d %s", rec.Code, rec.Body)
	}
	if res := assemble(e.member, path, map[string]any{"checksum": sum, "chunks": []string{sum}, "projects": []string{"web"}}); res.State != "ok" {
		t.Fatalf("member uploading the content: %+v", res)
	}
	if got := e.bundleProjects(sum); !slices.Equal(got, []int64{e.project, e.api}) {
		t.Fatalf("after real upload linked to %v", got)
	}

	// A bundle of projects the member can see is linked by checksum alone.
	webBundle := testBundle(t, "web.js")
	webSum := sourcemap.SHA1(webBundle)
	e.must(e.s.sourcemaps.StoreBundle(ctx, e.org.ID, webSum, []int64{e.project}, "1.0", "", "bundle", webBundle))
	if res := assemble(e.member, path, map[string]any{"checksum": strings.ToUpper(webSum), "chunks": []string{webSum}, "projects": []string{"shop"}}); res.State != "ok" {
		t.Fatalf("member linking a visible bundle: %+v", res)
	}
	if got := e.bundleProjects(webSum); !slices.Equal(got, []int64{e.project, shop}) {
		t.Fatalf("web bundle linked to %v", got)
	}

	// Org-wide bundles: only admins skip the upload, and they stay org-wide.
	orgBundle := testBundle(t, "org.js")
	orgSum := sourcemap.SHA1(orgBundle)
	e.must(e.s.sourcemaps.StoreBundle(ctx, e.org.ID, orgSum, nil, "1.0", "", "bundle", orgBundle))
	if res := assemble(e.member, path, map[string]any{"checksum": orgSum, "chunks": []string{orgSum}, "projects": []string{"web"}}); res.State != "not_found" {
		t.Errorf("member linking an org-wide bundle: %+v", res)
	}
	if res := assemble(e.owner, path, map[string]any{"checksum": orgSum, "chunks": []string{orgSum}, "projects": []string{"web"}}); res.State != "ok" {
		t.Errorf("owner re-assembling an org-wide bundle: %+v", res)
	}
	if got := e.bundleProjects(orgSum); len(got) != 0 {
		t.Errorf("org-wide bundle narrowed to %v", got)
	}
}

func TestAssembleValidatesChecksums(t *testing.T) {
	e := newUploadEnv(t)
	sum := strings.Repeat("a", 40)
	for _, c := range []struct {
		name string
		in   map[string]any
	}{
		{"short checksum", map[string]any{"checksum": "abc", "chunks": []string{}, "projects": []string{"web"}}},
		{"non-hex checksum", map[string]any{"checksum": strings.Repeat("z", 40), "chunks": []string{}, "projects": []string{"web"}}},
		{"bad chunk", map[string]any{"checksum": sum, "chunks": []string{"x"}, "projects": []string{"web"}}},
		{"duplicate chunk", map[string]any{"checksum": sum, "chunks": []string{sum, strings.ToUpper(sum)}, "projects": []string{"web"}}},
	} {
		if rec := e.callJSON(e.member, "POST", "/api/0/organizations/acme/artifactbundle/assemble/", c.in); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d %s", c.name, rec.Code, rec.Body)
		}
	}
}

// Problems with the bundle are reported; database errors are not.
func TestAssembleErrorDetail(t *testing.T) {
	e := newUploadEnv(t)
	junk := []byte("not a zip file")
	sum := sourcemap.SHA1(junk)
	if rec := e.uploadChunks(e.member, junk); rec.Code != http.StatusOK {
		t.Fatalf("chunk upload: %d", rec.Code)
	}
	rec := e.callJSON(e.member, "POST", "/api/0/organizations/acme/artifactbundle/assemble/",
		map[string]any{"checksum": sum, "chunks": []string{sum}, "projects": []string{"web"}})
	var res assembleResult
	e.must(json.Unmarshal(rec.Body.Bytes(), &res))
	if res.State != "error" || res.Detail == nil || !strings.Contains(*res.Detail, "invalid bundle") {
		t.Fatalf("invalid bundle: %s", rec.Body)
	}
}

func TestDeleteSourcemapBundleUI(t *testing.T) {
	e := newUploadEnv(t)
	ctx := context.Background()
	b := testBundle(t, "a.js")
	sum := sourcemap.SHA1(b)
	e.must(e.s.sourcemaps.StoreBundle(ctx, e.org.ID, sum, []int64{e.project, e.api}, "1.0", "", "bundle", b))
	var id int64
	e.must(e.s.pool.QueryRow(ctx, `SELECT id FROM artifact_bundles WHERE checksum=$1`, sum).Scan(&id))
	owner := e.session(e.owner)
	if rec := e.env.call("DELETE", fmt.Sprintf("/ui-api/orgs/acme/projects/web/sourcemaps/%d", id), owner, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete from web: %d %s", rec.Code, rec.Body)
	}
	if got := e.bundleProjects(sum); !slices.Equal(got, []int64{e.api}) {
		t.Fatalf("after delete from web linked to %v", got)
	}
	if rec := e.env.call("DELETE", fmt.Sprintf("/ui-api/orgs/acme/projects/api/sourcemaps/%d", id), owner, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete from api: %d %s", rec.Code, rec.Body)
	}
	var n int
	e.must(e.s.pool.QueryRow(ctx, `SELECT count(*) FROM artifact_bundles WHERE id=$1`, id).Scan(&n))
	if n != 0 {
		t.Fatal("unused bundle not deleted")
	}
	if rec := e.env.call("DELETE", fmt.Sprintf("/ui-api/orgs/acme/projects/api/sourcemaps/%d", id), owner, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing bundle: %d", rec.Code)
	}
}
