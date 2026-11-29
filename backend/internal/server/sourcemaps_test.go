package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"faultline/internal/sourcemap"
)

func TestDeleteReleaseFileChecksProject(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	svc := sourcemap.NewService(e.s.pool)
	e.s.SetSourcemaps(svc)

	// The member gets access to "web" only, not to "api".
	var api, team int64
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'api', 'API') RETURNING id`, e.org.ID).Scan(&api))
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'web', 'Web') RETURNING id`, e.org.ID).Scan(&team))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, team, e.member.ID)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, team)

	store := func(project int64, name string) string {
		id, err := svc.StoreReleaseFile(ctx, e.org.ID, project, "1.0", "", name, nil, []byte("x"))
		e.must(err)
		return itoa(id)
	}
	webFile, apiFile, orgFile := store(e.project, "~/web.js"), store(api, "~/api.js"), store(0, "~/org.js")

	del := func(u *User, path string) int {
		tok := "flt_test_" + strings.ReplaceAll(u.Email, "@", "_")
		e.exec(`INSERT INTO api_tokens (user_id, name, token_hash, token_prefix) VALUES ($1, 'test', $2, 'flt_test')
			ON CONFLICT DO NOTHING`, u.ID, hashToken(tok))
		req := httptest.NewRequest("DELETE", path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		e.s.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	projRoute := func(proj, file string) string {
		return "/api/0/projects/acme/" + proj + "/releases/1.0/files/" + file + "/"
	}
	orgRoute := func(file string) string { return "/api/0/organizations/acme/releases/1.0/files/" + file + "/" }

	for _, path := range []string{
		projRoute("web", apiFile), // file of another project via an accessible project
		projRoute("api", apiFile),
		orgRoute(apiFile),
		orgRoute(orgFile), // org-wide bundle needs an admin
		projRoute("web", orgFile),
	} {
		if code := del(e.member, path); code != http.StatusNotFound {
			t.Errorf("member DELETE %s: status %d", path, code)
		}
	}
	var n int
	e.must(e.s.pool.QueryRow(ctx, `SELECT count(*) FROM artifact_files`).Scan(&n))
	if n != 3 {
		t.Fatalf("%d files left after denied deletes", n)
	}

	if code := del(e.member, projRoute("web", webFile)); code != http.StatusNoContent {
		t.Errorf("member deleting own project file: status %d", code)
	}
	if code := del(e.owner, orgRoute(apiFile)); code != http.StatusNoContent {
		t.Errorf("owner deleting via org route: status %d", code)
	}
	if code := del(e.owner, projRoute("web", orgFile)); code != http.StatusNoContent {
		t.Errorf("owner deleting org-wide file: status %d", code)
	}
	e.must(e.s.pool.QueryRow(ctx, `SELECT count(*) FROM artifact_files`).Scan(&n))
	if n != 0 {
		t.Fatalf("%d files left", n)
	}
}
