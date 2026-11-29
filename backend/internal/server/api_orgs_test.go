package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"faultline/internal/ingest"
)

// orgsEnv extends env with one user per role and a team "core" that gives
// "member" access to project web; "noaccess" is env.member.
type orgsEnv struct {
	*env
	users map[string]*User
	sess  map[string]string
	core  int64
}

func newOrgsEnv(t *testing.T) *orgsEnv {
	t.Helper()
	e := &orgsEnv{env: newEnv(t), users: map[string]*User{}, sess: map[string]string{}}
	e.s.ingest = ingest.NewHandler(e.s.pool, newTestQueue(t, e.s.pool), ingest.Limits{}, false)
	// Without SMTP the invite response carries the link the tests accept.
	e.s.mailer = nil
	e.users["owner"] = e.owner
	e.users["noaccess"] = e.member
	e.users["manager"] = e.user("manager@example.com", "Mia Manager", "manager")
	e.users["admin"] = e.user("admin@example.com", "Adam Admin", "admin")
	e.users["member"] = e.user("dev@example.com", "Dana Dev", "member")
	e.users["outsider"] = &User{Email: "outsider@example.com", Name: "Otto Outsider", IsActive: true}
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO users (email, name) VALUES ('outsider@example.com', 'Otto Outsider') RETURNING id`).Scan(&e.users["outsider"].ID))
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'core', 'Core') RETURNING id`, e.org.ID).Scan(&e.core))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, e.core, e.users["member"].ID)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, e.core)
	for role, u := range e.users {
		e.sess[role] = e.session(u)
	}
	return e
}

func (e *orgsEnv) superuser() string {
	e.t.Helper()
	u := &User{Email: "root@example.com", Name: "Root", IsActive: true, IsAdmin: true}
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO users (email, name, is_admin) VALUES ('root@example.com', 'Root', true) RETURNING id`).Scan(&u.ID))
	e.users["root"] = u
	e.sess["root"] = e.session(u)
	return e.sess["root"]
}

// as calls the API as the user with the given role key ("" is anonymous).
func (e *orgsEnv) as(role, method, path string, body any, header ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.call(method, path, e.sess[role], body, header...)
}

func (e *orgsEnv) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	e.must(e.s.pool.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

func (e *orgsEnv) role(u *User) string {
	e.t.Helper()
	var r string
	if err := e.s.pool.QueryRow(context.Background(), `SELECT role FROM org_members WHERE org_id=$1 AND user_id=$2`, e.org.ID, u.ID).Scan(&r); err != nil {
		return ""
	}
	return r
}

func (e *orgsEnv) inTeam(team int64, u *User) bool {
	return e.count(`SELECT count(*) FROM team_members WHERE team_id=$1 AND user_id=$2`, team, u.ID) == 1
}

func (e *orgsEnv) otherOrg(slug string) (orgID, projectID int64) {
	e.t.Helper()
	ctx := context.Background()
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ($1, $1) RETURNING id`, slug).Scan(&orgID))
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'web', 'Web') RETURNING id`, orgID).Scan(&projectID))
	return
}

func (e *orgsEnv) store(projectID int64, key string) int {
	e.t.Helper()
	return e.call("POST", "/api/"+itoa(projectID)+"/store/", "", map[string]any{"message": "hello"},
		"X-Sentry-Auth", "Sentry sentry_version=7, sentry_key="+key).Code
}

func orgsWant(t *testing.T, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("want %d, got %d: %s", code, rec.Code, rec.Body)
	}
}

type orgsCase struct {
	role string
	code int
}

// checkRoles asserts the status for each role; the request must not change state on denial.
func (e *orgsEnv) checkRoles(t *testing.T, method, path string, body any, cases ...orgsCase) {
	t.Helper()
	for _, c := range cases {
		if rec := e.as(c.role, method, path, body); rec.Code != c.code {
			t.Errorf("%s %s as %q: want %d, got %d: %s", method, path, c.role, c.code, rec.Code, rec.Body)
		}
	}
}

func TestOrgsListAndGet(t *testing.T) {
	e := newOrgsEnv(t)
	e.otherOrg("globex")

	orgsWant(t, e.as("", "GET", "/ui-api/orgs", nil), http.StatusUnauthorized)

	orgs := decode[[]Org](t, e.as("noaccess", "GET", "/ui-api/orgs", nil))
	if len(orgs) != 1 || orgs[0].Slug != "acme" || orgs[0].Role != "member" {
		t.Fatalf("member orgs: %+v", orgs)
	}
	if orgs := decode[[]Org](t, e.as("outsider", "GET", "/ui-api/orgs", nil)); len(orgs) != 0 {
		t.Fatalf("outsider orgs: %+v", orgs)
	}
	e.superuser()
	orgs = decode[[]Org](t, e.as("root", "GET", "/ui-api/orgs", nil))
	total := e.count(`SELECT count(*) FROM organizations`)
	if len(orgs) != total || total < 2 || !slices.ContainsFunc(orgs, func(o Org) bool { return o.Slug == "globex" }) ||
		slices.ContainsFunc(orgs, func(o Org) bool { return o.Role != "owner" }) {
		t.Fatalf("superuser orgs: %+v", orgs)
	}

	rec := e.as("manager", "GET", "/ui-api/orgs/acme", nil)
	orgsWant(t, rec, 200)
	if o := decode[Org](t, rec); o.ID != e.org.ID || o.Name != "Acme" || o.Role != "manager" {
		t.Fatalf("org: %+v", o)
	}
	e.checkRoles(t, "GET", "/ui-api/orgs/acme", nil, orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"noaccess", 200})
	e.checkRoles(t, "GET", "/ui-api/orgs/globex", nil, orgsCase{"owner", 404}, orgsCase{"root", 200})
	e.checkRoles(t, "GET", "/ui-api/orgs/nope", nil, orgsCase{"root", 404})
}

func TestOrgsCreate(t *testing.T) {
	e := newOrgsEnv(t)
	root := e.superuser()
	body := map[string]any{"name": "Globex Corp"}
	before := e.count(`SELECT count(*) FROM organizations`)
	e.checkRoles(t, "POST", "/ui-api/orgs", body, orgsCase{"", 401}, orgsCase{"owner", 403}, orgsCase{"member", 403})
	if n := e.count(`SELECT count(*) FROM organizations`); n != before {
		t.Fatalf("denied create changed orgs: %d", n)
	}

	for _, bad := range []any{map[string]any{"name": "  "}, map[string]any{"name": "!!!"}, "not an object"} {
		orgsWant(t, e.call("POST", "/ui-api/orgs", root, bad), 400)
	}

	rec := e.call("POST", "/ui-api/orgs", root, body)
	orgsWant(t, rec, 201)
	o := decode[Org](t, rec)
	if o.Slug != "globex-corp" || o.Name != "Globex Corp" || o.Role != "owner" || !o.OpenMembership {
		t.Fatalf("created org: %+v", o)
	}
	var role string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT role FROM org_members WHERE org_id=$1 AND user_id=$2`, o.ID, e.users["root"].ID).Scan(&role))
	if role != "owner" {
		t.Fatalf("creator role %q", role)
	}
	if n := e.count(`SELECT count(*) FROM teams t JOIN team_members tm ON tm.team_id=t.id WHERE t.org_id=$1 AND t.slug='default' AND tm.user_id=$2`, o.ID, e.users["root"].ID); n != 1 {
		t.Fatalf("default team membership: %d", n)
	}

	rec = e.call("POST", "/ui-api/orgs", root, map[string]any{"name": "Other", "slug": "Globex Corp"})
	orgsWant(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("duplicate slug: %s", rec.Body)
	}
}

func TestOrgsUpdate(t *testing.T) {
	e := newOrgsEnv(t)
	e.otherOrg("globex")
	upd := map[string]any{"name": "Acme Inc", "slug": "Acme Co!", "openMembership": false}
	e.checkRoles(t, "PUT", "/ui-api/orgs/acme", upd,
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"member", 403}, orgsCase{"admin", 403}, orgsCase{"manager", 403})

	orgsWant(t, e.as("owner", "PUT", "/ui-api/orgs/acme", "garbage"), 400)
	rec := e.as("owner", "PUT", "/ui-api/orgs/acme", map[string]any{"slug": "globex"})
	orgsWant(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "slug already in use") {
		t.Fatalf("slug conflict: %s", rec.Body)
	}

	rec = e.as("owner", "PUT", "/ui-api/orgs/acme", upd)
	orgsWant(t, rec, 200)
	if o := decode[Org](t, rec); o.Slug != "acme-co" || o.Name != "Acme Inc" || o.OpenMembership {
		t.Fatalf("updated org: %+v", o)
	}
	orgsWant(t, e.as("owner", "GET", "/ui-api/orgs/acme", nil), 404)

	// Empty name and an unusable slug keep the current values.
	rec = e.as("owner", "PUT", "/ui-api/orgs/acme-co", map[string]any{"name": "", "slug": "!!!"})
	orgsWant(t, rec, 200)
	var slug, name string
	var open bool
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT slug, name, open_membership FROM organizations WHERE id=$1`, e.org.ID).Scan(&slug, &name, &open))
	if slug != "acme-co" || name != "Acme Inc" || open {
		t.Fatalf("db: %q %q %v", slug, name, open)
	}
}

func TestOrgsDelete(t *testing.T) {
	e := newOrgsEnv(t)
	key, err := e.s.createKey(context.Background(), e.project, "")
	e.must(err)
	if c := e.store(e.project, key.Public); c != 200 {
		t.Fatalf("store before delete: %d", c)
	}
	e.checkRoles(t, "DELETE", "/ui-api/orgs/acme", nil,
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"member", 403}, orgsCase{"admin", 403}, orgsCase{"manager", 403})
	if n := e.count(`SELECT count(*) FROM organizations WHERE id=$1`, e.org.ID); n != 1 {
		t.Fatal("denied delete removed the org")
	}

	orgsWant(t, e.as("owner", "DELETE", "/ui-api/orgs/acme", nil), 204)
	if n := e.count(`SELECT count(*) FROM organizations WHERE id=$1`, e.org.ID); n != 0 {
		t.Fatal("org still exists")
	}
	if n := e.count(`SELECT count(*) FROM projects WHERE id=$1`, e.project); n != 0 {
		t.Fatal("project still exists")
	}
	if c := e.store(e.project, key.Public); c != 401 {
		t.Fatalf("store after org delete: %d", c)
	}
	orgsWant(t, e.as("owner", "GET", "/ui-api/orgs/acme", nil), 404)
}

func orgsProjectSlugs(ps []Project) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.Slug)
	}
	return out
}

func TestOrgsProjectsListAndGet(t *testing.T) {
	e := newOrgsEnv(t)
	e.exec(`INSERT INTO projects (org_id, slug, name) VALUES ($1, 'api', 'API')`, e.org.ID)
	e.otherOrg("globex")

	orgsWant(t, e.as("", "GET", "/ui-api/orgs/acme/projects", nil), 401)
	for role, want := range map[string][]string{
		"owner": {"api", "web"}, "manager": {"api", "web"}, "admin": {"api", "web"},
		"member": {"web"}, "noaccess": {},
	} {
		rec := e.as(role, "GET", "/ui-api/orgs/acme/projects", nil)
		orgsWant(t, rec, 200)
		if got := orgsProjectSlugs(decode[[]Project](t, rec)); !slices.Equal(got, want) {
			t.Errorf("%s sees %v, want %v", role, got, want)
		}
	}

	rec := e.as("member", "GET", "/ui-api/orgs/acme/projects/web", nil)
	orgsWant(t, rec, 200)
	if p := decode[Project](t, rec); p.ID != e.project || len(p.Teams) != 1 || p.Teams[0].Slug != "core" {
		t.Fatalf("project: %+v", p)
	}
	e.checkRoles(t, "GET", "/ui-api/orgs/acme/projects/api", nil, orgsCase{"member", 404}, orgsCase{"admin", 200})
	e.checkRoles(t, "GET", "/ui-api/orgs/acme/projects/web", nil, orgsCase{"", 401}, orgsCase{"noaccess", 404}, orgsCase{"outsider", 404})
	e.checkRoles(t, "GET", "/ui-api/orgs/acme/projects/missing", nil, orgsCase{"owner", 404})
	e.checkRoles(t, "GET", "/ui-api/orgs/globex/projects/web", nil, orgsCase{"owner", 404})
}

func TestOrgsProjectCreate(t *testing.T) {
	e := newOrgsEnv(t)
	_, foreignProject := e.otherOrg("globex")
	var foreignTeam int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) SELECT org_id, 'x', 'X' FROM projects WHERE id=$1 RETURNING id`, foreignProject).Scan(&foreignTeam))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, e.core, e.users["admin"].ID)

	body := map[string]any{"name": "Mobile App", "platform": "android"}
	e.checkRoles(t, "POST", "/ui-api/orgs/acme/projects", body, orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"member", 403})
	for _, bad := range []any{map[string]any{"name": " "}, map[string]any{"name": "X", "slug": "!!"}, "x"} {
		orgsWant(t, e.as("admin", "POST", "/ui-api/orgs/acme/projects", bad), 400)
	}
	if n := e.count(`SELECT count(*) FROM projects WHERE org_id=$1`, e.org.ID); n != 1 {
		t.Fatalf("projects after rejected creates: %d", n)
	}

	rec := e.as("admin", "POST", "/ui-api/orgs/acme/projects", body)
	orgsWant(t, rec, 201)
	p := decode[Project](t, rec)
	if p.Slug != "mobile-app" || p.Platform != "android" || p.OrgID != e.org.ID {
		t.Fatalf("project: %+v", p)
	}
	if len(p.Teams) != 1 || p.Teams[0].ID != e.core {
		t.Fatalf("project should default to the creator's teams: %+v", p.Teams)
	}
	if n := e.count(`SELECT count(*) FROM project_keys WHERE project_id=$1 AND is_active`, p.ID); n != 1 {
		t.Fatalf("default key: %d", n)
	}
	orgsWant(t, e.as("member", "GET", "/ui-api/orgs/acme/projects/mobile-app", nil), 200)

	rec = e.as("owner", "POST", "/ui-api/orgs/acme/projects", map[string]any{"name": "Mobile", "slug": "Mobile App"})
	orgsWant(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("duplicate: %s", rec.Body)
	}

	rec = e.as("owner", "POST", "/ui-api/orgs/acme/projects", map[string]any{"name": "Backend", "teamIds": []int64{foreignTeam}})
	orgsWant(t, rec, 201)
	if p := decode[Project](t, rec); len(p.Teams) != 0 {
		t.Fatalf("foreign team linked: %+v", p.Teams)
	}
}

func TestOrgsProjectUpdate(t *testing.T) {
	e := newOrgsEnv(t)
	e.exec(`INSERT INTO projects (org_id, slug, name) VALUES ($1, 'api', 'API')`, e.org.ID)
	upd := map[string]any{"name": "Website", "slug": "Site", "platform": "javascript"}
	e.checkRoles(t, "PUT", "/ui-api/orgs/acme/projects/web", upd,
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"noaccess", 403}, orgsCase{"member", 403})
	e.checkRoles(t, "PUT", "/ui-api/orgs/acme/projects/missing", upd, orgsCase{"admin", 404})

	orgsWant(t, e.as("admin", "PUT", "/ui-api/orgs/acme/projects/web", "x"), 400)
	rec := e.as("admin", "PUT", "/ui-api/orgs/acme/projects/web", map[string]any{"slug": "api"})
	orgsWant(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "slug already in use") {
		t.Fatalf("slug conflict: %s", rec.Body)
	}

	rec = e.as("admin", "PUT", "/ui-api/orgs/acme/projects/web", upd)
	orgsWant(t, rec, 200)
	if p := decode[Project](t, rec); p.Slug != "site" || p.Name != "Website" || p.Platform != "javascript" {
		t.Fatalf("updated: %+v", p)
	}
	var slug, name string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT slug, name FROM projects WHERE id=$1`, e.project).Scan(&slug, &name))
	if slug != "site" || name != "Website" {
		t.Fatalf("db: %q %q", slug, name)
	}

	rec = e.as("admin", "PUT", "/ui-api/orgs/acme/projects/site", map[string]any{"name": " ", "slug": "", "platform": "javascript"})
	orgsWant(t, rec, 200)
	if p := decode[Project](t, rec); p.Slug != "site" || p.Name != "Website" {
		t.Fatalf("blank fields should keep values: %+v", p)
	}
}

func TestOrgsProjectTeams(t *testing.T) {
	e := newOrgsEnv(t)
	_, foreignProject := e.otherOrg("globex")
	var ops, foreignTeam int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'ops', 'Ops') RETURNING id`, e.org.ID).Scan(&ops))
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) SELECT org_id, 'x', 'X' FROM projects WHERE id=$1 RETURNING id`, foreignProject).Scan(&foreignTeam))

	body := map[string]any{"teamIds": []int64{ops, foreignTeam}}
	e.checkRoles(t, "PUT", "/ui-api/orgs/acme/projects/web/teams", body,
		orgsCase{"", 401}, orgsCase{"noaccess", 403}, orgsCase{"member", 403})
	e.checkRoles(t, "PUT", "/ui-api/orgs/acme/projects/missing/teams", body, orgsCase{"admin", 404})
	orgsWant(t, e.as("admin", "PUT", "/ui-api/orgs/acme/projects/web/teams", "x"), 400)
	if n := e.count(`SELECT count(*) FROM project_teams WHERE project_id=$1 AND team_id=$2`, e.project, e.core); n != 1 {
		t.Fatal("rejected requests changed the project teams")
	}

	rec := e.as("admin", "PUT", "/ui-api/orgs/acme/projects/web/teams", body)
	orgsWant(t, rec, 200)
	if p := decode[Project](t, rec); len(p.Teams) != 1 || p.Teams[0].ID != ops {
		t.Fatalf("teams: %+v", p.Teams)
	}
	if n := e.count(`SELECT count(*) FROM project_teams WHERE project_id=$1`, e.project); n != 1 {
		t.Fatalf("project_teams rows: %d", n)
	}
	orgsWant(t, e.as("member", "GET", "/ui-api/orgs/acme/projects/web", nil), 404)

	orgsWant(t, e.as("admin", "PUT", "/ui-api/orgs/acme/projects/web/teams", map[string]any{"teamIds": []int64{}}), 200)
	if n := e.count(`SELECT count(*) FROM project_teams WHERE project_id=$1`, e.project); n != 0 {
		t.Fatalf("teams not cleared: %d", n)
	}
}

func TestOrgsProjectDelete(t *testing.T) {
	e := newOrgsEnv(t)
	key, err := e.s.createKey(context.Background(), e.project, "")
	e.must(err)
	e.send(ev{})
	e.checkRoles(t, "DELETE", "/ui-api/orgs/acme/projects/web", nil,
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"noaccess", 403}, orgsCase{"member", 403})
	e.checkRoles(t, "DELETE", "/ui-api/orgs/acme/projects/missing", nil, orgsCase{"admin", 404})
	if c := e.store(e.project, key.Public); c != 200 {
		t.Fatalf("store before delete: %d", c)
	}

	orgsWant(t, e.as("admin", "DELETE", "/ui-api/orgs/acme/projects/web", nil), 204)
	for _, table := range []string{"projects WHERE id=$1", "issues WHERE project_id=$1", "project_keys WHERE project_id=$1"} {
		if n := e.count(`SELECT count(*) FROM `+table, e.project); n != 0 {
			t.Errorf("%s: %d rows left", table, n)
		}
	}
	orgsWant(t, e.as("admin", "GET", "/ui-api/orgs/acme/projects/web", nil), 404)
	if c := e.store(e.project, key.Public); c != 401 {
		t.Fatalf("store after delete: %d", c)
	}
}

func orgsFindTeam(ts []Team, slug string) *Team {
	for i := range ts {
		if ts[i].Slug == slug {
			return &ts[i]
		}
	}
	return nil
}

func TestOrgsTeams(t *testing.T) {
	e := newOrgsEnv(t)
	orgsWant(t, e.as("", "GET", "/ui-api/orgs/acme/teams", nil), 401)
	orgsWant(t, e.as("outsider", "GET", "/ui-api/orgs/acme/teams", nil), 404)
	for role, isMember := range map[string]bool{"member": true, "noaccess": false} {
		rec := e.as(role, "GET", "/ui-api/orgs/acme/teams", nil)
		orgsWant(t, rec, 200)
		ts := decode[[]Team](t, rec)
		core := orgsFindTeam(ts, "core")
		projects := []string{"web"}
		if !isMember {
			projects = []string{}
		}
		if len(ts) != 1 || core == nil || core.MemberCount != 1 || core.IsMember != isMember || !slices.Equal(core.ProjectSlugs, projects) {
			t.Errorf("%s: teams %+v", role, ts)
		}
	}

	body := map[string]any{"name": "Platform Team"}
	e.checkRoles(t, "POST", "/ui-api/orgs/acme/teams", body, orgsCase{"", 401}, orgsCase{"member", 403})
	for _, bad := range []any{map[string]any{"name": ""}, map[string]any{"name": "%%%"}, "x"} {
		orgsWant(t, e.as("admin", "POST", "/ui-api/orgs/acme/teams", bad), 400)
	}
	rec := e.as("admin", "POST", "/ui-api/orgs/acme/teams", body)
	orgsWant(t, rec, 201)
	tm := decode[Team](t, rec)
	if tm.Slug != "platform-team" || tm.Name != "Platform Team" || !tm.IsMember || tm.MemberCount != 1 {
		t.Fatalf("team: %+v", tm)
	}
	if !e.inTeam(tm.ID, e.users["admin"]) {
		t.Fatal("creator did not join the team")
	}
	rec = e.as("admin", "POST", "/ui-api/orgs/acme/teams", map[string]any{"name": "Core"})
	orgsWant(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("duplicate: %s", rec.Body)
	}

	body = map[string]any{"name": "Core Devs", "slug": "Core Devs"}
	e.checkRoles(t, "PUT", "/ui-api/orgs/acme/teams/core", body, orgsCase{"", 401}, orgsCase{"member", 403})
	e.checkRoles(t, "PUT", "/ui-api/orgs/acme/teams/missing", body, orgsCase{"admin", 404})
	orgsWant(t, e.as("admin", "PUT", "/ui-api/orgs/acme/teams/core", "x"), 400)
	orgsWant(t, e.as("admin", "PUT", "/ui-api/orgs/acme/teams/core", map[string]any{"slug": "platform-team"}), 400)
	orgsWant(t, e.as("admin", "PUT", "/ui-api/orgs/acme/teams/core", body), 200)
	var slug, name string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT slug, name FROM teams WHERE id=$1`, e.core).Scan(&slug, &name))
	if slug != "core-devs" || name != "Core Devs" {
		t.Fatalf("db: %q %q", slug, name)
	}
	orgsWant(t, e.as("admin", "PUT", "/ui-api/orgs/acme/teams/core-devs", map[string]any{"name": "", "slug": ""}), 200)
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT slug, name FROM teams WHERE id=$1`, e.core).Scan(&slug, &name))
	if slug != "core-devs" || name != "Core Devs" {
		t.Fatalf("blank update changed the team: %q %q", slug, name)
	}

	e.checkRoles(t, "DELETE", "/ui-api/orgs/acme/teams/core-devs", nil, orgsCase{"", 401}, orgsCase{"member", 403})
	e.checkRoles(t, "DELETE", "/ui-api/orgs/acme/teams/missing", nil, orgsCase{"admin", 404})
	orgsWant(t, e.as("member", "GET", "/ui-api/orgs/acme/projects/web", nil), 200)
	orgsWant(t, e.as("admin", "DELETE", "/ui-api/orgs/acme/teams/core-devs", nil), 204)
	if n := e.count(`SELECT count(*) FROM teams WHERE id=$1`, e.core) + e.count(`SELECT count(*) FROM project_teams WHERE team_id=$1`, e.core); n != 0 {
		t.Fatal("team or its project links still exist")
	}
	orgsWant(t, e.as("member", "GET", "/ui-api/orgs/acme/projects/web", nil), 404)
}

func TestOrgsTeamMembers(t *testing.T) {
	e := newOrgsEnv(t)
	noaccess, member, outsider := e.users["noaccess"], e.users["member"], e.users["outsider"]
	path := func(u *User) string { return "/ui-api/orgs/acme/teams/core/members/" + itoa(u.ID) }

	orgsWant(t, e.as("", "POST", path(noaccess), nil), 401)
	orgsWant(t, e.as("noaccess", "POST", "/ui-api/orgs/acme/teams/missing/members/"+itoa(noaccess.ID), nil), 404)

	// Open membership: members may join themselves, but not add others.
	orgsWant(t, e.as("member", "POST", path(noaccess), nil), 403)
	if e.inTeam(e.core, noaccess) {
		t.Fatal("member added somebody else")
	}
	orgsWant(t, e.as("noaccess", "POST", path(noaccess), nil), 200)
	if !e.inTeam(e.core, noaccess) {
		t.Fatal("self join not stored")
	}
	orgsWant(t, e.as("noaccess", "GET", "/ui-api/orgs/acme/projects/web", nil), 200)

	orgsWant(t, e.as("noaccess", "DELETE", path(member), nil), 403)
	orgsWant(t, e.as("noaccess", "DELETE", path(noaccess), nil), 200)
	if e.inTeam(e.core, noaccess) {
		t.Fatal("self leave not stored")
	}

	e.exec(`UPDATE organizations SET open_membership=false WHERE id=$1`, e.org.ID)
	orgsWant(t, e.as("noaccess", "POST", path(noaccess), nil), 403)
	if e.inTeam(e.core, noaccess) {
		t.Fatal("joined a closed team")
	}
	orgsWant(t, e.as("member", "DELETE", path(member), nil), 200)
	if e.inTeam(e.core, member) {
		t.Fatal("leaving must work with closed membership")
	}

	orgsWant(t, e.as("admin", "POST", path(noaccess), nil), 200)
	if !e.inTeam(e.core, noaccess) {
		t.Fatal("admin add not stored")
	}
	rec := e.as("admin", "POST", path(outsider), nil)
	orgsWant(t, rec, 400)
	if e.inTeam(e.core, outsider) || !strings.Contains(rec.Body.String(), "not a member") {
		t.Fatalf("outsider added: %s", rec.Body)
	}
	orgsWant(t, e.as("admin", "DELETE", path(noaccess), nil), 200)
	if e.inTeam(e.core, noaccess) {
		t.Fatal("admin remove not stored")
	}
}

func TestOrgsMembersList(t *testing.T) {
	e := newOrgsEnv(t)
	orgsWant(t, e.as("", "GET", "/ui-api/orgs/acme/members", nil), 401)
	orgsWant(t, e.as("outsider", "GET", "/ui-api/orgs/acme/members", nil), 404)
	rec := e.as("noaccess", "GET", "/ui-api/orgs/acme/members", nil)
	orgsWant(t, rec, 200)
	ms := decode[[]Member](t, rec)
	got := map[string]Member{}
	for _, m := range ms {
		got[m.Email] = m
	}
	if len(ms) != 5 || got["owner@example.com"].Role != "owner" || got["manager@example.com"].Role != "manager" ||
		!slices.Equal(got["dev@example.com"].Teams, []string{"core"}) || len(got["member@example.com"].Teams) != 0 {
		t.Fatalf("members: %+v", ms)
	}
	if _, ok := got["outsider@example.com"]; ok {
		t.Fatal("outsider listed")
	}
}

func TestOrgsMemberUpdate(t *testing.T) {
	e := newOrgsEnv(t)
	path := func(role string) string { return "/ui-api/orgs/acme/members/" + itoa(e.users[role].ID) }

	e.checkRoles(t, "PUT", path("noaccess"), map[string]any{"role": "admin"},
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"member", 403}, orgsCase{"admin", 403})
	if r := e.role(e.users["noaccess"]); r != "member" {
		t.Fatalf("denied update changed role to %q", r)
	}
	orgsWant(t, e.as("manager", "PUT", path("noaccess"), "x"), 400)
	orgsWant(t, e.as("manager", "PUT", path("noaccess"), map[string]any{"role": "god"}), 400)
	orgsWant(t, e.as("manager", "PUT", path("outsider"), map[string]any{"role": "admin"}), 404)
	if n := e.count(`SELECT count(*) FROM org_members WHERE user_id=$1`, e.users["outsider"].ID); n != 0 {
		t.Fatal("outsider became a member")
	}

	orgsWant(t, e.as("manager", "PUT", path("noaccess"), map[string]any{"role": "admin", "teams": []string{"core", "nope"}}), 200)
	if r := e.role(e.users["noaccess"]); r != "admin" || !e.inTeam(e.core, e.users["noaccess"]) {
		t.Fatalf("role %q, in core %v", r, e.inTeam(e.core, e.users["noaccess"]))
	}
	orgsWant(t, e.as("manager", "PUT", path("noaccess"), map[string]any{"teams": []string{}}), 200)
	if e.role(e.users["noaccess"]) != "admin" || e.inTeam(e.core, e.users["noaccess"]) {
		t.Fatal("teams update should only clear teams")
	}

	// Owner roles are reserved to owners, and the last owner stays.
	orgsWant(t, e.as("manager", "PUT", path("admin"), map[string]any{"role": "owner"}), 403)
	orgsWant(t, e.as("manager", "PUT", path("owner"), map[string]any{"role": "member"}), 403)
	rec := e.as("owner", "PUT", path("owner"), map[string]any{"role": "manager"})
	orgsWant(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "at least one owner") || e.role(e.owner) != "owner" {
		t.Fatalf("last owner demoted: %s", rec.Body)
	}
	orgsWant(t, e.as("owner", "PUT", path("manager"), map[string]any{"role": "owner"}), 200)
	if e.role(e.users["manager"]) != "owner" {
		t.Fatal("promotion not stored")
	}
	orgsWant(t, e.as("owner", "PUT", path("owner"), map[string]any{"role": "admin"}), 200)
	if e.role(e.owner) != "admin" {
		t.Fatal("demotion not stored")
	}
	orgsWant(t, e.as("owner", "PUT", path("admin"), map[string]any{"role": "member"}), 403)
}

func TestOrgsMemberRemove(t *testing.T) {
	e := newOrgsEnv(t)
	path := func(role string) string { return "/ui-api/orgs/acme/members/" + itoa(e.users[role].ID) }
	gone := func(role string) bool {
		return e.role(e.users[role]) == "" && e.count(`SELECT count(*) FROM team_members WHERE user_id=$1`, e.users[role].ID) == 0
	}

	e.checkRoles(t, "DELETE", path("noaccess"), nil,
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"member", 403}, orgsCase{"admin", 403})
	if gone("noaccess") {
		t.Fatal("denied remove deleted the member")
	}
	orgsWant(t, e.as("manager", "DELETE", path("owner"), nil), 403)
	orgsWant(t, e.as("manager", "DELETE", path("outsider"), nil), 404)
	rec := e.as("owner", "DELETE", path("owner"), nil)
	orgsWant(t, rec, 400)
	if gone("owner") || !strings.Contains(rec.Body.String(), "at least one owner") {
		t.Fatalf("last owner removed: %s", rec.Body)
	}

	orgsWant(t, e.as("member", "DELETE", path("member"), nil), 204)
	if !gone("member") {
		t.Fatal("self removal not stored")
	}
	orgsWant(t, e.as("member", "GET", "/ui-api/orgs/acme", nil), 404)

	orgsWant(t, e.as("manager", "DELETE", path("admin"), nil), 204)
	if !gone("admin") {
		t.Fatal("manager removal not stored")
	}

	e.exec(`UPDATE org_members SET role='owner' WHERE user_id=$1`, e.users["manager"].ID)
	orgsWant(t, e.as("owner", "DELETE", path("owner"), nil), 204)
	if !gone("owner") || e.role(e.users["manager"]) != "owner" {
		t.Fatal("owner could not leave while another owner remains")
	}
}

// createInvite creates an invite as manager and returns it with its token.
func (e *orgsEnv) createInvite(email, role string, teams ...string) (Invite, string) {
	e.t.Helper()
	rec := e.as("manager", "POST", "/ui-api/orgs/acme/invites", map[string]any{"email": email, "role": role, "teams": teams})
	orgsWant(e.t, rec, 201)
	iv := decode[struct{ Invite Invite }](e.t, rec).Invite
	_, tok, ok := strings.Cut(iv.Link, "/invite/")
	if !ok || tok == "" {
		e.t.Fatalf("invite link %q", iv.Link)
	}
	return iv, tok
}

func TestOrgsInvitesListAndDelete(t *testing.T) {
	e := newOrgsEnv(t)
	iv, _ := e.createInvite("new@example.com", "admin", "core")

	e.checkRoles(t, "GET", "/ui-api/orgs/acme/invites", nil,
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"member", 403}, orgsCase{"admin", 403})
	rec := e.as("manager", "GET", "/ui-api/orgs/acme/invites", nil)
	orgsWant(t, rec, 200)
	list := decode[[]Invite](t, rec)
	if len(list) != 1 || list[0].ID != iv.ID || list[0].Email != "new@example.com" || list[0].Role != "admin" ||
		!slices.Equal(list[0].Teams, []string{"core"}) || list[0].Link != "" {
		t.Fatalf("invites: %+v", list)
	}

	otherOrg, _ := e.otherOrg("globex")
	var foreign int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO invites (org_id, email, role, team_ids, token_hash, expires_at)
		VALUES ($1, 'x@example.com', 'member', '{}', 'h', now() + interval '1 day') RETURNING id`, otherOrg).Scan(&foreign))

	e.checkRoles(t, "DELETE", "/ui-api/orgs/acme/invites/"+itoa(iv.ID), nil,
		orgsCase{"", 401}, orgsCase{"member", 403}, orgsCase{"admin", 403})
	if n := e.count(`SELECT count(*) FROM invites WHERE id=$1`, iv.ID); n != 1 {
		t.Fatal("denied delete removed the invite")
	}
	orgsWant(t, e.as("manager", "DELETE", "/ui-api/orgs/acme/invites/"+itoa(foreign), nil), 204)
	if n := e.count(`SELECT count(*) FROM invites WHERE id=$1`, foreign); n != 1 {
		t.Fatal("deleted an invite of another org")
	}
	orgsWant(t, e.as("manager", "DELETE", "/ui-api/orgs/acme/invites/"+itoa(iv.ID), nil), 204)
	if n := e.count(`SELECT count(*) FROM invites WHERE id=$1`, iv.ID); n != 0 {
		t.Fatal("invite not deleted")
	}
}

func TestOrgsInviteInfo(t *testing.T) {
	e := newOrgsEnv(t)
	_, tok := e.createInvite("New@Example.com", "admin")
	rec := e.as("", "GET", "/ui-api/invites/"+tok, nil)
	orgsWant(t, rec, 200)
	info := decode[map[string]any](t, rec)
	if info["org"] != "Acme" || info["orgSlug"] != "acme" || info["email"] != "New@Example.com" || info["role"] != "admin" || info["userExists"] != false {
		t.Fatalf("info: %v", info)
	}
	_, tok2 := e.createInvite("outsider@example.com", "member")
	if info := decode[map[string]any](t, e.as("", "GET", "/ui-api/invites/"+tok2, nil)); info["userExists"] != true {
		t.Fatalf("existing user: %v", info)
	}

	orgsWant(t, e.as("", "GET", "/ui-api/invites/bogus", nil), 404)
	e.exec(`UPDATE invites SET expires_at = now() - interval '1 minute'`)
	orgsWant(t, e.as("", "GET", "/ui-api/invites/"+tok, nil), 404)
}

func TestOrgsInviteAccept(t *testing.T) {
	e := newOrgsEnv(t)
	iv, tok := e.createInvite("outsider@example.com", "admin", "core")
	accept := "/ui-api/invites/" + tok + "/accept"

	orgsWant(t, e.as("", "POST", accept, nil), 401)
	orgsWant(t, e.as("outsider", "POST", "/ui-api/invites/bogus/accept", nil), 404)
	if e.role(e.users["outsider"]) != "" {
		t.Fatal("joined without a valid invite")
	}

	rec := e.as("outsider", "POST", accept, nil)
	orgsWant(t, rec, 200)
	if res := decode[map[string]string](t, rec); res["org"] != "acme" {
		t.Fatalf("accept: %v", res)
	}
	if e.role(e.users["outsider"]) != "admin" || !e.inTeam(e.core, e.users["outsider"]) {
		t.Fatal("membership from invite not stored")
	}
	if n := e.count(`SELECT count(*) FROM invites WHERE id=$1`, iv.ID); n != 0 {
		t.Fatal("invite not consumed")
	}
	orgsWant(t, e.as("outsider", "POST", accept, nil), 404)

	// An invite never downgrades an existing membership.
	_, tok = e.createInvite("owner@example.com", "member")
	orgsWant(t, e.as("owner", "POST", "/ui-api/invites/"+tok+"/accept", nil), 200)
	if e.role(e.owner) != "owner" {
		t.Fatalf("owner downgraded to %q", e.role(e.owner))
	}

	_, tok = e.createInvite("late@example.com", "member")
	e.exec(`UPDATE invites SET expires_at = now() - interval '1 minute'`)
	orgsWant(t, e.as("noaccess", "POST", "/ui-api/invites/"+tok+"/accept", nil), 404)
}

func TestOrgsInviteRegister(t *testing.T) {
	e := newOrgsEnv(t)
	iv, tok := e.createInvite("new@example.com", "admin", "core")
	register := "/ui-api/invites/" + tok + "/register"
	body := map[string]any{"name": " Nina New ", "password": "correct horse"}

	orgsWant(t, e.as("", "POST", register, body), 403)
	e.s.cfg.LocalLogin = true
	e.s.cfg.SessionTTL = time.Hour

	orgsWant(t, e.as("", "POST", "/ui-api/invites/bogus/register", body), 404)
	orgsWant(t, e.as("", "POST", register, "x"), 400)
	orgsWant(t, e.as("", "POST", register, map[string]any{"name": "Nina", "password": "short"}), 400)
	orgsWant(t, e.as("", "POST", register, map[string]any{"name": "Nina", "password": strings.Repeat("x", 73)}), 400)
	if n := e.count(`SELECT count(*) FROM users WHERE email='new@example.com'`); n != 0 {
		t.Fatal("user created by a rejected request")
	}

	rec := e.as("", "POST", register, body)
	orgsWant(t, rec, 200)
	if res := decode[map[string]string](t, rec); res["org"] != "acme" {
		t.Fatalf("register: %v", res)
	}
	var cookie string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	u := &User{}
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT id, name FROM users WHERE email='new@example.com'`).Scan(&u.ID, &u.Name))
	if u.Name != "Nina New" || e.role(u) != "admin" || !e.inTeam(e.core, u) {
		t.Fatalf("user %+v role %q", u, e.role(u))
	}
	if n := e.count(`SELECT count(*) FROM invites WHERE id=$1`, iv.ID); n != 0 {
		t.Fatal("invite not consumed")
	}
	if o := decode[Org](t, e.call("GET", "/ui-api/orgs/acme", cookie, nil)); o.Role != "admin" {
		t.Fatalf("session org: %+v", o)
	}
	orgsWant(t, e.as("", "POST", register, body), 404)

	_, tok = e.createInvite("outsider@example.com", "member")
	rec = e.as("", "POST", "/ui-api/invites/"+tok+"/register", body)
	orgsWant(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "already exists") || e.role(e.users["outsider"]) != "" {
		t.Fatalf("existing account: %s", rec.Body)
	}
}

func TestOrgsKeys(t *testing.T) {
	e := newOrgsEnv(t)
	keys := "/ui-api/orgs/acme/projects/web/keys"

	e.checkRoles(t, "POST", keys, map[string]any{"label": "CI"},
		orgsCase{"", 401}, orgsCase{"outsider", 404}, orgsCase{"noaccess", 403}, orgsCase{"member", 403})
	e.checkRoles(t, "POST", "/ui-api/orgs/acme/projects/missing/keys", nil, orgsCase{"admin", 404})
	if n := e.count(`SELECT count(*) FROM project_keys`); n != 0 {
		t.Fatalf("denied requests created %d keys", n)
	}

	rec := e.as("admin", "POST", keys, map[string]any{"label": " CI "})
	orgsWant(t, rec, 201)
	k := decode[ProjectKey](t, rec)
	if k.Label != "CI" || !k.IsActive || len(k.Public) != 32 || !strings.Contains(k.DSN, k.Public) || k.ProjectID != e.project {
		t.Fatalf("key: %+v", k)
	}
	rec = e.as("admin", "POST", keys, nil)
	orgsWant(t, rec, 201)
	if k2 := decode[ProjectKey](t, rec); k2.Label != "Default" {
		t.Fatalf("default label: %+v", k2)
	}

	e.checkRoles(t, "GET", keys, nil, orgsCase{"", 401}, orgsCase{"noaccess", 404}, orgsCase{"outsider", 404})
	rec = e.as("member", "GET", keys, nil)
	orgsWant(t, rec, 200)
	if list := decode[[]ProjectKey](t, rec); len(list) != 2 {
		t.Fatalf("keys: %+v", list)
	}

	if c := e.store(e.project, k.Public); c != 200 {
		t.Fatalf("store with active key: %d", c)
	}

	key := keys + "/" + itoa(k.ID)
	e.checkRoles(t, "PUT", key, map[string]any{"isActive": false},
		orgsCase{"", 401}, orgsCase{"noaccess", 403}, orgsCase{"member", 403})
	orgsWant(t, e.as("admin", "PUT", key, "x"), 400)
	if c := e.store(e.project, k.Public); c != 200 {
		t.Fatalf("store after denied updates: %d", c)
	}

	orgsWant(t, e.as("admin", "PUT", key, map[string]any{"isActive": false}), 200)
	var label string
	var active bool
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT label, is_active FROM project_keys WHERE id=$1`, k.ID).Scan(&label, &active))
	if label != "CI" || active {
		t.Fatalf("db: %q %v", label, active)
	}
	if c := e.store(e.project, k.Public); c != 403 {
		t.Fatalf("store with disabled key: %d", c)
	}

	orgsWant(t, e.as("admin", "PUT", key, map[string]any{"isActive": true, "label": "Build"}), 200)
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT label, is_active FROM project_keys WHERE id=$1`, k.ID).Scan(&label, &active))
	if label != "Build" || !active {
		t.Fatalf("db: %q %v", label, active)
	}
	if c := e.store(e.project, k.Public); c != 200 {
		t.Fatalf("store with re-enabled key: %d", c)
	}

	// A key id of another project cannot be changed through this project.
	var apiID int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'api', 'API') RETURNING id`, e.org.ID).Scan(&apiID))
	apiKey, err := e.s.createKey(context.Background(), apiID, "")
	e.must(err)
	e.as("admin", "PUT", keys+"/"+itoa(apiKey.ID), map[string]any{"isActive": false})
	e.as("admin", "DELETE", keys+"/"+itoa(apiKey.ID), nil)
	if n := e.count(`SELECT count(*) FROM project_keys WHERE id=$1 AND is_active`, apiKey.ID); n != 1 {
		t.Fatal("key of another project was changed")
	}
	if c := e.store(e.project, apiKey.Public); c != 401 {
		t.Fatalf("key used for the wrong project: %d", c)
	}

	e.checkRoles(t, "DELETE", key, nil, orgsCase{"", 401}, orgsCase{"noaccess", 403}, orgsCase{"member", 403})
	if n := e.count(`SELECT count(*) FROM project_keys WHERE id=$1`, k.ID); n != 1 {
		t.Fatal("denied delete removed the key")
	}
	orgsWant(t, e.as("admin", "DELETE", key, nil), 204)
	if n := e.count(`SELECT count(*) FROM project_keys WHERE id=$1`, k.ID); n != 0 {
		t.Fatal("key not deleted")
	}
	if c := e.store(e.project, k.Public); c != 401 {
		t.Fatalf("store with deleted key: %d", c)
	}
}
