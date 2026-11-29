package server

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"faultline/internal/sourcemap"
)

// uploadEnv extends newEnv with sourcemaps, a second project "api" the member
// can't see, and a team giving the member access to "web".
type uploadEnv struct {
	*env
	api int64
}

func newUploadEnv(t *testing.T) *uploadEnv {
	e := &uploadEnv{env: newEnv(t)}
	ctx := context.Background()
	e.s.SetSourcemaps(sourcemap.NewService(e.s.pool))
	var team int64
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'api', 'API') RETURNING id`, e.org.ID).Scan(&e.api))
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'web', 'Web') RETURNING id`, e.org.ID).Scan(&team))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, team, e.member.ID)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, team)
	return e
}

// call sends an API request as u (authenticated with an API token).
func (e *uploadEnv) call(u *User, method, path, contentType string, body io.Reader) *httptest.ResponseRecorder {
	e.t.Helper()
	tok := "flt_upload_" + strings.ReplaceAll(u.Email, "@", "_")
	e.exec(`INSERT INTO api_tokens (user_id, name, token_hash, token_prefix) VALUES ($1, 'test', $2, 'flt_uplo')
		ON CONFLICT DO NOTHING`, u.ID, hashToken(tok))
	req := httptest.NewRequest(method, path, body)
	req.Header.Set("Authorization", "Bearer "+tok)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *uploadEnv) callJSON(u *User, method, path string, in any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(in)
	return e.call(u, method, path, "application/json", bytes.NewReader(b))
}

// uploadChunks posts the given chunks (gzip compressed) in one request.
func (e *uploadEnv) uploadChunks(u *User, chunks ...[]byte) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, c := range chunks {
		w, _ := mw.CreateFormFile("file_gzip", sourcemap.SHA1(c))
		zw := gzip.NewWriter(w)
		zw.Write(c)
		zw.Close()
	}
	mw.Close()
	return e.call(u, "POST", "/api/0/organizations/acme/chunk-upload/", mw.FormDataContentType(), &buf)
}

func testBundle(t *testing.T, name string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create(name)
	w.Write([]byte("x()"))
	w, _ = zw.Create("manifest.json")
	w.Write([]byte(`{"files":{"` + name + `":{"url":"~/` + name + `","type":"minified_source"}}}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (e *uploadEnv) bundleProjects(checksum string) []int64 {
	e.t.Helper()
	rows, err := e.s.pool.Query(context.Background(), `SELECT bp.project_id FROM artifact_bundle_projects bp
		JOIN artifact_bundles b ON b.id = bp.bundle_id WHERE b.checksum=$1 ORDER BY 1`, checksum)
	e.must(err)
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		e.must(rows.Scan(&id))
		out = append(out, id)
	}
	return out
}

func TestChunkUploadEnforcesChunksPerRequest(t *testing.T) {
	e := newUploadEnv(t)
	var chunks [][]byte
	for i := 0; i <= chunksPerRequest; i++ {
		chunks = append(chunks, []byte{byte(i)})
	}
	if rec := e.uploadChunks(e.member, chunks...); rec.Code != http.StatusBadRequest {
		t.Fatalf("%d chunks: status %d", len(chunks), rec.Code)
	}
	if rec := e.uploadChunks(e.member, chunks[:chunksPerRequest]...); rec.Code != http.StatusOK {
		t.Fatalf("%d chunks: status %d %s", chunksPerRequest, rec.Code, rec.Body)
	}
}

func TestReleasesFilteredByProjectAccess(t *testing.T) {
	e := newUploadEnv(t)
	e.exec(`INSERT INTO releases (project_id, version) VALUES ($1, '1.0'), ($2, '2.0'), ($1, '3.0'), ($2, '3.0')`, e.project, e.api)

	versions := func(u *User) []string {
		rec := e.call(u, "GET", "/api/0/organizations/acme/releases/", "", nil)
		var out []struct {
			Version  string `json:"version"`
			Projects []struct {
				Slug string `json:"slug"`
			} `json:"projects"`
		}
		json.Unmarshal(rec.Body.Bytes(), &out)
		var vs []string
		for _, r := range out {
			slugs := []string{}
			for _, p := range r.Projects {
				slugs = append(slugs, p.Slug)
			}
			vs = append(vs, r.Version+":"+strings.Join(slugs, ","))
		}
		sort.Strings(vs)
		return vs
	}
	if got := strings.Join(versions(e.member), " "); got != "1.0:web 3.0:web" {
		t.Errorf("member sees releases %q", got)
	}
	if got := strings.Join(versions(e.owner), " "); got != "1.0:web 2.0:api 3.0:api,web" {
		t.Errorf("owner sees releases %q", got)
	}
	if rec := e.call(e.member, "GET", "/api/0/organizations/acme/releases/2.0/", "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("member GET foreign release: status %d", rec.Code)
	}

	// Updates only touch the member's projects.
	if rec := e.callJSON(e.member, "PUT", "/api/0/organizations/acme/releases/2.0/", map[string]string{"ref": "evil"}); rec.Code != http.StatusNotFound {
		t.Errorf("member PUT foreign release: status %d", rec.Code)
	}
	if rec := e.callJSON(e.member, "PUT", "/api/0/organizations/acme/releases/3.0/", map[string]string{"ref": "abc"}); rec.Code != http.StatusOK {
		t.Errorf("member PUT shared release: status %d", rec.Code)
	}
	var changed []string
	rows, _ := e.s.pool.Query(context.Background(), `SELECT version || '@' || project_id FROM releases WHERE ref IS NOT NULL ORDER BY 1`)
	for rows.Next() {
		var s string
		rows.Scan(&s)
		changed = append(changed, s)
	}
	rows.Close()
	if want := "3.0@" + itoa(e.project); strings.Join(changed, " ") != want {
		t.Errorf("updated releases %v, want %s", changed, want)
	}
}

func TestReleaseFilesOrgRouteFiltered(t *testing.T) {
	e := newUploadEnv(t)
	ctx := context.Background()
	for _, f := range []struct {
		project int64
		name    string
	}{{e.project, "~/web.js"}, {e.api, "~/api.js"}, {0, "~/org.js"}} {
		_, err := e.s.sourcemaps.StoreReleaseFile(ctx, e.org.ID, f.project, "1.0", "", f.name, nil, []byte("x"))
		e.must(err)
	}
	names := func(u *User) string {
		rec := e.call(u, "GET", "/api/0/organizations/acme/releases/1.0/files/", "", nil)
		var out []struct {
			Name string `json:"name"`
		}
		json.Unmarshal(rec.Body.Bytes(), &out)
		var ns []string
		for _, f := range out {
			ns = append(ns, f.Name)
		}
		return strings.Join(ns, " ")
	}
	if got := names(e.member); got != "~/org.js ~/web.js" {
		t.Errorf("member sees files %q", got)
	}
	if got := names(e.owner); got != "~/api.js ~/org.js ~/web.js" {
		t.Errorf("owner sees files %q", got)
	}
}

func TestSourcemapUploadsRestrictedToVisibleProjects(t *testing.T) {
	e := newUploadEnv(t)
	e.exec(`INSERT INTO releases (project_id, version) VALUES ($2, '2.0'), ($1, '3.0'), ($2, '3.0')`, e.project, e.api)

	// Legacy release bundle: only linked to the release's visible projects.
	bundle := testBundle(t, "app.js")
	sum := sourcemap.SHA1(bundle)
	assemble := map[string]any{"checksum": sum, "chunks": []string{sum}}
	if rec := e.callJSON(e.member, "POST", "/api/0/organizations/acme/releases/2.0/assemble/", assemble); rec.Code != http.StatusForbidden {
		t.Errorf("member assembling for a foreign release: status %d", rec.Code)
	}
	if rec := e.uploadChunks(e.member, bundle); rec.Code != http.StatusOK {
		t.Fatalf("chunk upload: status %d %s", rec.Code, rec.Body)
	}
	rec := e.callJSON(e.member, "POST", "/api/0/organizations/acme/releases/3.0/assemble/", assemble)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("member assembling shared release: status %d %s", rec.Code, rec.Body)
	}
	if got := e.bundleProjects(sum); len(got) != 1 || got[0] != e.project {
		t.Errorf("bundle linked to projects %v, want [%d]", got, e.project)
	}

	// Artifact bundles: org-wide (no projects) only for admins.
	bundle2 := testBundle(t, "other.js")
	sum2 := sourcemap.SHA1(bundle2)
	path := "/api/0/organizations/acme/artifactbundle/assemble/"
	if rec := e.callJSON(e.member, "POST", path, map[string]any{"checksum": sum2, "chunks": []string{sum2}}); rec.Code != http.StatusForbidden {
		t.Errorf("member org-wide bundle: status %d", rec.Code)
	}
	if rec := e.callJSON(e.member, "POST", path, map[string]any{"checksum": sum2, "chunks": []string{sum2}, "projects": []string{"api"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("member bundle for foreign project: status %d", rec.Code)
	}
	if rec := e.callJSON(e.owner, "POST", path, map[string]any{"checksum": sum2, "chunks": []string{sum2}}); rec.Code != http.StatusOK {
		t.Errorf("owner org-wide bundle: status %d %s", rec.Code, rec.Body)
	}
	// Re-assembling an existing org-wide bundle for one project must not
	// narrow it to that project.
	if rec := e.uploadChunks(e.owner, bundle2); rec.Code != http.StatusOK {
		t.Fatalf("chunk upload: status %d %s", rec.Code, rec.Body)
	}
	if rec := e.callJSON(e.owner, "POST", path, map[string]any{"checksum": sum2, "chunks": []string{sum2}}); !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("owner org-wide bundle: status %d %s", rec.Code, rec.Body)
	}
	if rec := e.callJSON(e.member, "POST", path, map[string]any{"checksum": sum2, "chunks": []string{sum2}, "projects": []string{"web"}}); rec.Code != http.StatusOK {
		t.Errorf("member re-assembling for own project: status %d %s", rec.Code, rec.Body)
	}
	if got := e.bundleProjects(sum2); len(got) != 0 {
		t.Errorf("org-wide bundle narrowed to projects %v", got)
	}

	// Legacy release files on the org route are org-wide.
	upload := func(u *User, path string) int {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		w, _ := mw.CreateFormFile("file", "x.js")
		w.Write([]byte("x()"))
		mw.WriteField("name", "~/x.js")
		mw.Close()
		return e.call(u, "POST", path, mw.FormDataContentType(), &buf).Code
	}
	if code := upload(e.member, "/api/0/organizations/acme/releases/3.0/files/"); code != http.StatusForbidden {
		t.Errorf("member org-wide release file: status %d", code)
	}
	if code := upload(e.member, "/api/0/projects/acme/web/releases/3.0/files/"); code != http.StatusCreated {
		t.Errorf("member project release file: status %d", code)
	}
	if code := upload(e.owner, "/api/0/organizations/acme/releases/3.0/files/"); code != http.StatusCreated {
		t.Errorf("owner org-wide release file: status %d", code)
	}
}
