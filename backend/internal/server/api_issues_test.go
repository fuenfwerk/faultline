package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"faultline/internal/ingest"
)

// apiIssuesEnv adds a second project "api", a member "dev" whose team only
// has access to "web", and sessions for everybody.
type apiIssuesEnv struct {
	*env
	dev      *User
	team     int64
	api      int64
	sOwner   string
	sDev     string
	sNobody  string // e.member: in the org, but no project access
	jobCount int
}

func newAPIIssuesEnv(t *testing.T) *apiIssuesEnv {
	e := &apiIssuesEnv{env: newEnv(t)}
	e.dev = e.user("dev@example.com", "Dana Dev", "member")
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'webteam', 'Web team') RETURNING id`, e.org.ID).Scan(&e.team))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, e.team, e.dev.ID)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, e.team)
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'api', 'API') RETURNING id`, e.org.ID).Scan(&e.api))
	e.sOwner, e.sDev, e.sNobody = e.session(e.owner), e.session(e.dev), e.session(e.member)
	return e
}

// expect sends a request and fails unless it answers with code.
func (e *apiIssuesEnv) expect(code int, method, path, sess string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.call(method, path, sess, body)
	if rec.Code != code {
		e.t.Fatalf("%s %s: %d %s, want %d", method, path, rec.Code, rec.Body, code)
	}
	return rec
}

// process stores an arbitrary ingest item synchronously.
func (e *apiIssuesEnv) process(kind string, project int64, payload map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(payload)
	e.must(e.proc.Process(context.Background(), ingest.Job{Kind: kind, ProjectID: project, Payload: b, Received: time.Now()}))
}

func (e *apiIssuesEnv) eventID() string {
	e.jobCount++
	return fmt.Sprintf("%016x%016x", time.Now().UnixNano(), e.jobCount)
}

func (e *apiIssuesEnv) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	e.must(e.s.pool.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

// eventIDs returns the event ids of an issue, oldest first.
func (e *apiIssuesEnv) eventIDs(issueID int64) []string {
	e.t.Helper()
	rows, err := e.s.pool.Query(context.Background(), `SELECT replace(event_id::text,'-','') FROM events WHERE issue_id=$1 ORDER BY timestamp, id`, issueID)
	e.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		e.must(rows.Scan(&s))
		out = append(out, s)
	}
	return out
}

// otherOrg creates a second organization with its own owner session.
func (e *apiIssuesEnv) otherOrg() (orgID int64, sess string) {
	e.t.Helper()
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO organizations (slug, name) VALUES ('other', 'Other') RETURNING id`).Scan(&orgID))
	var uid int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO users (email, name) VALUES ('boss@other.example', 'Other Boss') RETURNING id`).Scan(&uid))
	e.exec(`INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'owner')`, orgID, uid)
	return orgID, e.session(&User{ID: uid})
}

type apiIssueList struct {
	Issues []struct {
		Issue
		Series []int64 `json:"series"`
	}
	Total int64
}

func shortIDs(l apiIssueList) []string {
	out := []string{}
	for _, is := range l.Issues {
		out = append(out, is.ShortID)
	}
	return out
}

func TestIssueListAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a", user: "u1", environment: "production"})
	e.send(ev{fingerprint: "a", user: "u2", environment: "production"})
	e.send(ev{fingerprint: "a", user: "u3", environment: "production"})
	b, _ := e.send(ev{fingerprint: "b", environment: "staging", tags: map[string]string{"browser": "Firefox"}})
	c, _ := e.send(ev{fingerprint: "c", level: "warning", project: e.api})
	e.send(ev{fingerprint: "c", level: "warning", project: e.api})
	e.exec(`UPDATE issues SET first_seen = now() - interval '3 days', last_seen = now() - interval '1 hour' WHERE id=$1`, a)
	e.exec(`UPDATE issues SET first_seen = now() - interval '1 day', last_seen = now() - interval '10 minutes' WHERE id=$1`, b)
	e.exec(`UPDATE issues SET first_seen = now() - interval '25 days', last_seen = now() - interval '20 days' WHERE id=$1`, c)
	e.update([]int64{b}, issueUpdate{Status: "resolved"})

	list := func(sess, query string) apiIssueList {
		return decode[apiIssueList](t, e.expect(200, "GET", "/ui-api/orgs/acme/issues?"+query, sess, nil))
	}
	cases := []struct {
		query string
		want  []string
		total int64
	}{
		{"", []string{"WEB-2", "WEB-1", "API-1"}, 3},
		{"sort=last_seen", []string{"WEB-2", "WEB-1", "API-1"}, 3},
		{"sort=first_seen", []string{"WEB-2", "WEB-1", "API-1"}, 3},
		{"sort=new", []string{"WEB-2", "WEB-1", "API-1"}, 3},
		{"sort=freq", []string{"WEB-1", "API-1", "WEB-2"}, 3},
		{"sort=users", []string{"WEB-1", "API-1", "WEB-2"}, 3},
		{"status=resolved", []string{"WEB-2"}, 1},
		{"status=unresolved", []string{"WEB-1", "API-1"}, 2},
		{"status=all", []string{"WEB-2", "WEB-1", "API-1"}, 3},
		{"project=api", []string{"API-1"}, 1},
		{"project=nope", []string{}, 0},
		{"environment=staging", []string{"WEB-2"}, 1},
		{"environment=staging&environment=production", []string{"WEB-2", "WEB-1"}, 2},
		{"period=7d", []string{"WEB-2", "WEB-1"}, 2},
		{"period=30d", []string{"WEB-2", "WEB-1", "API-1"}, 3},
		{"query=is:unresolved+level:warning", []string{"API-1"}, 1},
		{"query=!is:resolved", []string{"WEB-1", "API-1"}, 2},
		{"query=browser:Firefox", []string{"WEB-2"}, 1},
		{"query=browser:fire*", []string{"WEB-2"}, 1},
		{"query=!has:browser", []string{"WEB-1", "API-1"}, 2},
		{"query=WEB-1", []string{"WEB-1"}, 1},
		{"query=user:u2", []string{"WEB-1"}, 1},
		{"query=times_seen:>1", []string{"WEB-1", "API-1"}, 2},
		{"query=firstseen:-2d", []string{"WEB-2"}, 1},
		{"query=project:api", []string{"API-1"}, 1},
		{"query=env:production", []string{"WEB-1"}, 1},
		{"query=%22boom+c%22", []string{"API-1"}, 1},
		{"limit=1&offset=1", []string{"WEB-1"}, 3},
		{"limit=1&offset=5", []string{}, 3},
	}
	for _, c := range cases {
		got := list(e.sOwner, c.query)
		if !slices.Equal(shortIDs(got), c.want) || got.Total != c.total {
			t.Errorf("%q: got %v (total %d), want %v (total %d)", c.query, shortIDs(got), got.Total, c.want, c.total)
		}
	}
	if got := list(e.sOwner, "query=WEB-1"); len(got.Issues) != 1 || len(got.Issues[0].Series) != 24 || got.Issues[0].Count != 3 || got.Issues[0].UserCount != 3 {
		t.Fatalf("issue row: %+v", got.Issues)
	}

	for _, q := range []string{"is:bogus", "lastseen:yesterday", "times_seen:many", "browser:"} {
		rec := e.call("GET", "/ui-api/orgs/acme/issues?query="+q, e.sOwner, nil)
		if rec.Code != 400 || decode[map[string]string](t, rec)["detail"] == "" {
			t.Errorf("query %q: %d %s, want 400 with detail", q, rec.Code, rec.Body)
		}
	}

	// The team member sees the web project only, whatever the filter says.
	if got := list(e.sDev, ""); !slices.Equal(shortIDs(got), []string{"WEB-2", "WEB-1"}) || got.Total != 2 {
		t.Errorf("dev: %v total %d", shortIDs(got), got.Total)
	}
	for _, q := range []string{"project=api", "query=project:api", "query=API-1", "query=level:warning"} {
		if got := list(e.sDev, q); len(got.Issues) != 0 || got.Total != 0 {
			t.Errorf("dev %q: %v", q, shortIDs(got))
		}
	}
	if got := list(e.sNobody, ""); len(got.Issues) != 0 || got.Total != 0 {
		t.Errorf("member without access: %v", shortIDs(got))
	}
	e.expect(401, "GET", "/ui-api/orgs/acme/issues", "", nil)
	_, otherSess := e.otherOrg()
	e.expect(404, "GET", "/ui-api/orgs/acme/issues", otherSess, nil)
}

func TestBulkIssuesAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	b, _ := e.send(ev{fingerprint: "b"})
	c, _ := e.send(ev{fingerprint: "c", project: e.api})
	bulk := func(sess string, body any) *httptest.ResponseRecorder {
		return e.call("PUT", "/ui-api/orgs/acme/issues", sess, body)
	}
	updated := func(rec *httptest.ResponseRecorder) int {
		if rec.Code != 200 {
			t.Fatalf("bulk: %d %s", rec.Code, rec.Body)
		}
		return decode[struct{ Updated int }](t, rec).Updated
	}

	bookmark := true
	if n := updated(bulk(e.sOwner, map[string]any{"ids": []int64{a, b}, "status": "resolved", "bookmarked": bookmark})); n != 2 {
		t.Fatalf("owner updated %d, want 2", n)
	}
	for _, id := range []int64{a, b} {
		if is := e.issue(id); is.Status != "resolved" {
			t.Fatalf("issue %d: status %s", id, is.Status)
		}
		if got := e.activityTypes(id); !slices.Contains(got, "set_resolved") {
			t.Fatalf("issue %d: activity %v", id, got)
		}
	}
	if n := e.count(`SELECT count(*) FROM issue_bookmarks WHERE user_id=$1`, e.owner.ID); n != 2 {
		t.Fatalf("%d bookmarks, want 2", n)
	}

	// Ids of invisible projects are dropped silently.
	if n := updated(bulk(e.sDev, map[string]any{"ids": []int64{a, c}, "status": "ignored"})); n != 1 {
		t.Fatalf("dev updated %d, want 1", n)
	}
	if e.issue(a).Status != "ignored" || e.issue(c).Status != "unresolved" {
		t.Fatalf("dev: a=%s c=%s", e.issue(a).Status, e.issue(c).Status)
	}
	if n := updated(bulk(e.sNobody, map[string]any{"ids": []int64{a, b, c}, "status": "unresolved"})); n != 0 {
		t.Fatalf("member without access updated %d", n)
	}
	if e.issue(a).Status != "ignored" || e.issue(b).Status != "resolved" {
		t.Fatal("member without access changed issues")
	}

	for _, body := range []any{
		map[string]any{"ids": []int64{}, "status": "resolved"},
		map[string]any{"status": "resolved"},
		"not an object",
		map[string]any{"ids": []int64{a}, "status": "bogus"},
		map[string]any{"ids": []int64{a}, "status": "resolved", "resolveMode": "someday"},
		map[string]any{"ids": []int64{a}, "assignee": "user:999999"},
		map[string]any{"ids": []int64{a}, "assignee": "team:999999"},
	} {
		if rec := bulk(e.sOwner, body); rec.Code != 400 {
			t.Errorf("%v: %d %s, want 400", body, rec.Code, rec.Body)
		}
	}
	if is := e.issue(a); is.Status != "ignored" || is.AssignedUser != nil {
		t.Fatalf("rejected bulk updates changed the issue: %+v", is)
	}
	if rec := bulk("", map[string]any{"ids": []int64{a}, "status": "resolved"}); rec.Code != 401 {
		t.Fatalf("unauthenticated: %d", rec.Code)
	}
}

func TestMergeIssuesAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	b, _ := e.send(ev{fingerprint: "b"})
	e.send(ev{fingerprint: "b"})
	c, _ := e.send(ev{fingerprint: "c", project: e.api})
	d, _ := e.send(ev{fingerprint: "d", project: e.api})
	merge := func(sess string, ids ...int64) *httptest.ResponseRecorder {
		return e.call("POST", "/ui-api/orgs/acme/issues/merge", sess, map[string]any{"ids": ids})
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"single issue":       merge(e.sOwner, a),
		"across projects":    merge(e.sOwner, a, c),
		"no access":          merge(e.sNobody, a, b),
		"partly visible":     merge(e.sDev, c, d),
		"invisible + single": merge(e.sDev, a, c),
	} {
		if rec.Code != 400 {
			t.Errorf("%s: %d %s, want 400", name, rec.Code, rec.Body)
		}
	}
	if n := e.count(`SELECT count(*) FROM issues`); n != 4 {
		t.Fatalf("%d issues after rejected merges, want 4", n)
	}
	if rec := e.call("POST", "/ui-api/orgs/acme/issues/merge", e.sOwner, "x"); rec.Code != 400 {
		t.Fatalf("invalid body: %d", rec.Code)
	}
	if rec := merge("", a, b); rec.Code != 401 {
		t.Fatalf("unauthenticated: %d", rec.Code)
	}

	rec := e.expect(200, "POST", "/ui-api/orgs/acme/issues/merge", e.sDev, map[string]any{"ids": []int64{a, b}})
	if id := decode[struct{ ID int64 }](t, rec).ID; id != b {
		t.Fatalf("merged into %d, want %d", id, b)
	}
	if n := e.count(`SELECT count(*) FROM issues WHERE id=$1`, a); n != 0 {
		t.Fatal("source issue still exists")
	}
	if n := e.count(`SELECT count(*) FROM events WHERE issue_id=$1`, b); n != 3 || e.issue(b).Count != 3 {
		t.Fatalf("target has %d events, count %d", n, e.issue(b).Count)
	}
	if got := e.activityTypes(b); !slices.Contains(got, "merge") {
		t.Fatalf("activity %v", got)
	}
}

func TestDeleteIssueAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	c, _ := e.send(ev{fingerprint: "c", project: e.api})

	e.expect(401, "DELETE", "/ui-api/issues/"+itoa(a), "", nil)
	e.expect(404, "DELETE", "/ui-api/issues/"+itoa(a), e.sNobody, nil)
	e.expect(404, "DELETE", "/ui-api/issues/"+itoa(c), e.sDev, nil)
	e.expect(404, "DELETE", "/ui-api/issues/abc", e.sOwner, nil)
	e.expect(404, "DELETE", "/ui-api/issues/999999", e.sOwner, nil)
	if n := e.count(`SELECT count(*) FROM issues`); n != 2 {
		t.Fatalf("%d issues, want 2", n)
	}

	e.expect(204, "DELETE", "/ui-api/issues/"+itoa(a), e.sDev, nil)
	if n := e.count(`SELECT count(*) FROM issues WHERE id=$1`, a) + e.count(`SELECT count(*) FROM events WHERE issue_id=$1`, a); n != 0 {
		t.Fatal("issue or its events survived the delete")
	}
	e.expect(404, "GET", "/ui-api/issues/"+itoa(a), e.sDev, nil)
	e.expect(204, "DELETE", "/ui-api/issues/"+itoa(c), e.sOwner, nil)
}

func TestUpdateIssueAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	c, _ := e.send(ev{fingerprint: "c", project: e.api})
	path := "/ui-api/issues/" + itoa(a)

	rec := e.expect(200, "PUT", path, e.sDev, map[string]any{"status": "ignored", "ignoreMinutes": 30, "bookmarked": true,
		"assignee": "team:" + itoa(e.team)})
	got := decode[Issue](t, rec)
	if got.Status != "ignored" || got.IgnoreUntil == nil || !got.IsBookmarked || got.AssignedTeam == nil || got.AssignedTeam.ID != e.team {
		t.Fatalf("response %+v", got)
	}
	if is := e.issue(a); is.Status != "ignored" || is.IgnoreUntil == nil || time.Until(*is.IgnoreUntil) < 29*time.Minute {
		t.Fatalf("stored %+v", is)
	}
	if n := e.count(`SELECT count(*) FROM issue_bookmarks WHERE issue_id=$1 AND user_id=$2`, a, e.dev.ID); n != 1 {
		t.Fatal("bookmark not stored")
	}

	got = decode[Issue](t, e.expect(200, "PUT", path, e.sOwner, map[string]any{"status": "resolved", "assignee": "dev@example.com"}))
	if got.Status != "resolved" || got.ResolvedAt == nil || got.IgnoreUntil != nil || got.AssignedUser == nil || got.AssignedUser.ID != e.dev.ID || got.IsBookmarked {
		t.Fatalf("owner update: %+v", got)
	}

	before := e.issue(a)
	for _, body := range []any{
		map[string]any{"status": "bogus"},
		map[string]any{"status": "resolved", "resolveMode": "someday"},
		map[string]any{"assignee": "user:999999"},
		map[string]any{"assignee": "nobody@example.com"},
		map[string]any{"assignee": "team:abc"},
		"not an object",
	} {
		if rec := e.call("PUT", path, e.sOwner, body); rec.Code != 400 {
			t.Errorf("%v: %d %s, want 400", body, rec.Code, rec.Body)
		}
	}
	if is := e.issue(a); is.Status != before.Status || is.AssignedUser == nil || is.AssignedUser.ID != e.dev.ID {
		t.Fatalf("rejected updates changed the issue: %+v", is)
	}

	e.expect(404, "PUT", path, e.sNobody, map[string]any{"status": "unresolved"})
	e.expect(404, "PUT", "/ui-api/issues/"+itoa(c), e.sDev, map[string]any{"status": "resolved"})
	e.expect(401, "PUT", path, "", map[string]any{"status": "unresolved"})
	if e.issue(a).Status != "resolved" || e.issue(c).Status != "unresolved" {
		t.Fatal("unauthorized updates changed issues")
	}

	// A read-only API token may read but not change the issue.
	ro := e.token(e.dev, true)
	if rec := e.call("GET", path, "", nil, "Authorization", "Bearer "+ro); rec.Code != 200 {
		t.Fatalf("read-only GET: %d", rec.Code)
	}
	if rec := e.call("PUT", path, "", map[string]any{"status": "unresolved"}, "Authorization", "Bearer "+ro); rec.Code != 403 {
		t.Fatalf("read-only PUT: %d %s", rec.Code, rec.Body)
	}
	if e.issue(a).Status != "resolved" {
		t.Fatal("read-only token changed the issue")
	}
}

func TestIssueEventAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	var a int64
	for _, rel := range []string{"1.0", "1.1", "1.2"} {
		a, _ = e.send(ev{fingerprint: "a", release: rel})
	}
	other, _ := e.send(ev{fingerprint: "other"})
	c, _ := e.send(ev{fingerprint: "c", project: e.api})
	ids := e.eventIDs(a)
	otherID := e.eventIDs(other)[0]

	type resp struct {
		Event       Event
		Prev, Next  *string
		Attachments []attachmentInfo
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	base := "/ui-api/issues/" + itoa(a) + "/events/"
	dashed := ids[1][:8] + "-" + ids[1][8:12] + "-" + ids[1][12:16] + "-" + ids[1][16:20] + "-" + ids[1][20:]
	cases := []struct {
		which, want, release, prev, next string
	}{
		{"latest", ids[2], "1.2", ids[1], ""},
		{"recommended", ids[2], "1.2", ids[1], ""},
		{"oldest", ids[0], "1.0", "", ids[1]},
		{ids[1], ids[1], "1.1", ids[0], ids[2]},
		{strings.ToUpper(dashed), ids[1], "1.1", ids[0], ids[2]},
	}
	for _, c := range cases {
		got := decode[resp](t, e.expect(200, "GET", base+c.which, e.sDev, nil))
		if got.Event.EventID != c.want || got.Event.Release != c.release || str(got.Prev) != c.prev || str(got.Next) != c.next {
			t.Errorf("%s: event %s (%s) prev %q next %q", c.which, got.Event.EventID, got.Event.Release, str(got.Prev), str(got.Next))
		}
		if len(got.Event.Data) == 0 || got.Event.IssueID != a || got.Attachments == nil {
			t.Errorf("%s: incomplete response %+v", c.which, got)
		}
	}

	e.expect(404, "GET", base+otherID, e.sOwner, nil) // event of another issue
	e.expect(404, "GET", base+"00000000000000000000000000000000", e.sOwner, nil)
	e.expect(404, "GET", base+"latest", e.sNobody, nil)
	e.expect(404, "GET", "/ui-api/issues/"+itoa(c)+"/events/latest", e.sDev, nil)
	e.expect(401, "GET", base+"latest", "", nil)
	if rec := e.call("GET", base+ids[0], e.sNobody, nil); strings.Contains(rec.Body.String(), ids[0]) {
		t.Fatal("event id leaked to a member without access")
	}
}

func TestIssueActivityAndCommentsAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	b, _ := e.send(ev{fingerprint: "b"})
	c, _ := e.send(ev{fingerprint: "c", project: e.api})
	comment := func(sess string, issue int64, text string) {
		t.Helper()
		e.expect(201, "POST", "/ui-api/issues/"+itoa(issue)+"/comments", sess, map[string]any{"text": text})
	}
	comment(e.sOwner, a, "owner note")
	comment(e.sDev, a, "dev note 1")
	comment(e.sDev, a, "dev note 2")
	comment(e.sDev, b, "on b")
	e.update([]int64{a}, issueUpdate{Status: "resolved"})

	acts := decode[[]Activity](t, e.expect(200, "GET", "/ui-api/issues/"+itoa(a)+"/activity", e.sDev, nil))
	var types []string
	notes := map[string]Activity{}
	for _, act := range acts {
		types = append(types, act.Type)
		if act.Type == "note" {
			var d struct{ Text string }
			json.Unmarshal(act.Data, &d)
			notes[d.Text] = act
		}
	}
	if !slices.Equal(types, []string{"set_resolved", "note", "note", "note", "first_seen"}) {
		t.Fatalf("activity types %v (want newest first)", types)
	}
	if n := notes["dev note 1"]; n.User == nil || n.User.ID != e.dev.ID || n.User.Email != "dev@example.com" {
		t.Fatalf("note author %+v", n.User)
	}
	if acts[len(acts)-1].User != nil {
		t.Fatalf("first_seen has user %+v", acts[len(acts)-1].User)
	}
	e.expect(404, "GET", "/ui-api/issues/"+itoa(a)+"/activity", e.sNobody, nil)
	e.expect(404, "GET", "/ui-api/issues/"+itoa(c)+"/activity", e.sDev, nil)
	e.expect(401, "GET", "/ui-api/issues/"+itoa(a)+"/activity", "", nil)

	del := func(sess string, issue, act int64) *httptest.ResponseRecorder {
		return e.call("DELETE", "/ui-api/issues/"+itoa(issue)+"/comments/"+itoa(act), sess, nil)
	}
	exists := func(act int64) bool { return e.count(`SELECT count(*) FROM issue_activity WHERE id=$1`, act) == 1 }
	ownerNote, dev1, dev2 := notes["owner note"].ID, notes["dev note 1"].ID, notes["dev note 2"].ID
	var firstSeen, onB int64
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT id FROM issue_activity WHERE issue_id=$1 AND type='first_seen'`, a).Scan(&firstSeen))
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT id FROM issue_activity WHERE issue_id=$1 AND type='note'`, b).Scan(&onB))

	for _, c := range []struct {
		name  string
		sess  string
		issue int64
		act   int64
		code  int
	}{
		{"someone else's comment", e.sDev, a, ownerNote, 403},
		{"comment through another issue", e.sDev, a, onB, 403},
		{"comment through another issue (admin)", e.sOwner, a, onB, 403},
		{"non-note activity", e.sOwner, a, firstSeen, 403},
		{"unknown activity", e.sOwner, a, 999999, 403},
		{"no project access", e.sNobody, a, ownerNote, 404},
		{"unauthenticated", "", a, dev1, 401},
	} {
		if rec := del(c.sess, c.issue, c.act); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", c.name, rec.Code, rec.Body, c.code)
		}
	}
	for _, id := range []int64{ownerNote, dev1, dev2, firstSeen, onB} {
		if !exists(id) {
			t.Fatalf("activity %d deleted by a rejected request", id)
		}
	}

	if rec := del(e.sDev, a, dev1); rec.Code != 204 || exists(dev1) {
		t.Fatalf("author delete: %d, exists %v", rec.Code, exists(dev1))
	}
	if rec := del(e.sOwner, a, dev2); rec.Code != 204 || exists(dev2) {
		t.Fatalf("admin delete: %d, exists %v", rec.Code, exists(dev2))
	}
	if rec := del(e.sOwner, a, ownerNote); rec.Code != 204 || exists(ownerNote) {
		t.Fatalf("own delete: %d", rec.Code)
	}
}

func TestAttachmentAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	queue := newTestQueue(t, e.s.pool)
	proc := ingest.NewProcessor(e.s.pool)
	proc.Start(queue, 1)
	t.Cleanup(proc.Stop)
	e.s.ingest = ingest.NewHandler(e.s.pool, queue, ingest.Limits{}, false)
	e.exec(`INSERT INTO project_keys (project_id, public_key, secret_key) VALUES ($1, 'pubkey123', 'secret')`, e.project)

	eventID := e.eventID()
	content := "<script>alert(1)</script>\n"
	event := `{"platform":"javascript","fingerprint":["att"],"exception":{"values":[{"type":"Error","value":"with attachment"}]}}`
	envelope := fmt.Sprintf("{\"event_id\":%q}\n{\"type\":\"event\",\"length\":%d}\n%s\n{\"type\":\"attachment\",\"length\":%d,\"filename\":\"crash \\\"log\\\".html\",\"content_type\":\"text/html\"}\n%s\n",
		eventID, len(event), event, len(content), content)
	req := httptest.NewRequest("POST", "/api/"+itoa(e.project)+"/envelope/", strings.NewReader(envelope))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=pubkey123, sentry_version=7")
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("envelope: %d %s", rec.Code, rec.Body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.count(`SELECT count(*) FROM attachments`) == 0 || e.count(`SELECT count(*) FROM events`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("envelope was not processed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var issueID int64
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT issue_id FROM events`).Scan(&issueID))

	type resp struct{ Attachments []attachmentInfo }
	atts := decode[resp](t, e.expect(200, "GET", "/ui-api/issues/"+itoa(issueID)+"/events/"+eventID, e.sDev, nil)).Attachments
	if len(atts) != 1 || atts[0].Filename != `crash "log".html` || atts[0].ContentType != "text/html" || atts[0].Size != int64(len(content)) ||
		atts[0].Type != "event.attachment" {
		t.Fatalf("attachments %+v", atts)
	}
	path := "/ui-api/attachments/" + itoa(atts[0].ID)

	rec = e.expect(200, "GET", path, e.sDev, nil)
	if rec.Body.String() != content {
		t.Fatalf("body %q", rec.Body)
	}
	h := rec.Header()
	if h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Content-Disposition") != `attachment; filename="crash log.html"` {
		t.Fatalf("headers %v", h)
	}

	for _, c := range []struct {
		sess string
		path string
		code int
	}{
		{e.sNobody, path, 404},
		{"", path, 401},
		{e.sOwner, "/ui-api/attachments/999999", 404},
		{e.sOwner, "/ui-api/attachments/abc", 404},
	} {
		rec := e.call("GET", c.path, c.sess, nil)
		if rec.Code != c.code || strings.Contains(rec.Body.String(), "script") {
			t.Errorf("%s as %q: %d %s, want %d", c.path, c.sess, rec.Code, rec.Body, c.code)
		}
	}
	_, otherSess := e.otherOrg()
	e.expect(404, "GET", path, otherSess, nil)
}

func TestAssigneesAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	gone := e.user("gone@example.com", "Gone", "member")
	e.exec(`UPDATE users SET is_active=false WHERE id=$1`, gone.ID)
	_, otherSess := e.otherOrg()

	type resp struct {
		Users []UserRef
		Teams []TeamRef
	}
	got := decode[resp](t, e.expect(200, "GET", "/ui-api/orgs/acme/assignees", e.sNobody, nil))
	var emails []string
	for _, u := range got.Users {
		emails = append(emails, u.Email)
	}
	slices.Sort(emails)
	if !slices.Equal(emails, []string{"dev@example.com", "member@example.com", "owner@example.com"}) {
		t.Fatalf("users %v", emails)
	}
	if len(got.Teams) != 1 || got.Teams[0].ID != e.team || got.Teams[0].Slug != "webteam" {
		t.Fatalf("teams %+v", got.Teams)
	}
	e.expect(401, "GET", "/ui-api/orgs/acme/assignees", "", nil)
	e.expect(404, "GET", "/ui-api/orgs/acme/assignees", otherSess, nil)
	if rec := e.expect(200, "GET", "/ui-api/orgs/other/assignees", otherSess, nil); strings.Contains(rec.Body.String(), "example.com\"") {
		t.Fatalf("other org lists acme users: %s", rec.Body)
	}
}

func TestSearchSuggestionsAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	e.send(ev{fingerprint: "a", environment: "production", user: "alice", tags: map[string]string{"browser": "Firefox"}})
	e.send(ev{fingerprint: "a", environment: "staging", user: "bob", tags: map[string]string{"browser": "Chrome", "os": "Linux"}})
	e.send(ev{fingerprint: "c", environment: "secret-env", user: "carol", project: e.api, tags: map[string]string{"apikey": "k1", "browser": "Safari"}})

	envs := func(sess, query string) []string {
		return decode[[]string](t, e.expect(200, "GET", "/ui-api/orgs/acme/environments?"+query, sess, nil))
	}
	sorted := func(s []string) []string { slices.Sort(s); return s }
	if got := sorted(envs(e.sOwner, "")); !slices.Equal(got, []string{"production", "secret-env", "staging"}) {
		t.Errorf("owner environments %v", got)
	}
	if got := sorted(envs(e.sOwner, "project=api")); !slices.Equal(got, []string{"secret-env"}) {
		t.Errorf("owner api environments %v", got)
	}
	if got := sorted(envs(e.sDev, "")); !slices.Equal(got, []string{"production", "staging"}) {
		t.Errorf("dev environments %v", got)
	}
	if got := envs(e.sDev, "project=api"); len(got) != 0 {
		t.Errorf("dev api environments %v", got)
	}
	if got := envs(e.sNobody, ""); got == nil || len(got) != 0 {
		t.Errorf("member environments %v", got)
	}

	keys := func(sess, query string) map[string]int64 {
		out := map[string]int64{}
		for _, k := range decode[[]tagKey](t, e.expect(200, "GET", "/ui-api/orgs/acme/tags?"+query, sess, nil)) {
			out[k.Key] = k.Count
		}
		return out
	}
	if got := keys(e.sOwner, ""); got["browser"] != 3 || got["os"] != 1 || got["apikey"] != 1 {
		t.Errorf("owner tag keys %v", got)
	}
	if got := keys(e.sOwner, "project=web"); got["browser"] != 2 || got["apikey"] != 0 {
		t.Errorf("owner web tag keys %v", got)
	}
	if got := keys(e.sDev, ""); got["browser"] != 2 || got["os"] != 1 || got["apikey"] != 0 {
		t.Errorf("dev tag keys %v", got)
	}
	if got := keys(e.sNobody, ""); len(got) != 0 {
		t.Errorf("member tag keys %v", got)
	}

	values := func(sess, key, query string) []string {
		var out []string
		for _, v := range decode[[]tagValueCount](t, e.expect(200, "GET", "/ui-api/orgs/acme/tags/"+key+"/values?query="+query, sess, nil)) {
			out = append(out, v.Value)
		}
		slices.Sort(out)
		return out
	}
	cases := []struct {
		sess, key, query string
		want             []string
	}{
		{e.sOwner, "browser", "", []string{"Chrome", "Firefox", "Safari"}},
		{e.sOwner, "browser", "fire", []string{"Firefox"}},
		{e.sDev, "browser", "", []string{"Chrome", "Firefox"}},
		{e.sNobody, "browser", "", nil},
		{e.sDev, "apikey", "", nil},
		{e.sOwner, "apikey", "", []string{"k1"}},
		{e.sDev, "is", "res", []string{"resolved", "unresolved"}},
		{e.sNobody, "level", "", []string{"debug", "error", "fatal", "info", "warning"}},
		{e.sDev, "times_seen", "100", []string{">100", ">1000"}},
		{e.sDev, "environment", "", []string{"production", "staging"}},
		{e.sOwner, "env", "sec", []string{"secret-env"}},
		{e.sDev, "project", "", []string{"web"}},
		{e.sOwner, "project", "", []string{"api", "web"}},
		{e.sDev, "user", "", []string{"id:alice", "id:bob"}},
		{e.sDev, "has", "o", []string{"browser", "os"}},
		{e.sDev, "error.type", "type", []string{"TypeError"}},
		{e.sOwner, "browser", "%25", nil}, // a literal % is not a wildcard
	}
	for _, c := range cases {
		got := values(c.sess, c.key, c.query)
		if c.key == "has" {
			got = slices.DeleteFunc(got, func(k string) bool { return k != "browser" && k != "os" })
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s?query=%s: %v, want %v", c.key, c.query, got, c.want)
		}
	}
	for _, p := range []string{"environments", "tags", "tags/browser/values"} {
		e.expect(401, "GET", "/ui-api/orgs/acme/"+p, "", nil)
	}
}

func TestFeedbackAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	webEvent := e.eventIDs(a)[0]
	c, _ := e.send(ev{fingerprint: "c", project: e.api})
	apiEvent := e.eventIDs(c)[0]
	e.process("user_report", e.project, map[string]any{"event_id": webEvent, "name": "Wendy", "email": "wendy@example.com", "comments": "It broke"})
	e.process("user_report", e.project, map[string]any{"name": "Nora", "comments": "No event"})
	e.process("user_report", e.api, map[string]any{"event_id": apiEvent, "name": "Ada", "comments": "Secret project"})

	type fb struct {
		ProjectSlug, EventID, Name, Email, Comments string
		IssueID                                     *int64
	}
	get := func(sess, query string) []fb {
		return decode[[]fb](t, e.expect(200, "GET", "/ui-api/orgs/acme/feedback?"+query, sess, nil))
	}
	names := func(l []fb) []string {
		out := []string{}
		for _, f := range l {
			out = append(out, f.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(get(e.sOwner, "")); !slices.Equal(got, []string{"Ada", "Nora", "Wendy"}) {
		t.Fatalf("owner feedback %v", got)
	}
	dev := get(e.sDev, "")
	if !slices.Equal(names(dev), []string{"Nora", "Wendy"}) {
		t.Fatalf("dev feedback %v", names(dev))
	}
	for _, f := range dev {
		switch f.Name {
		case "Wendy":
			if f.IssueID == nil || *f.IssueID != a || f.EventID != webEvent || f.ProjectSlug != "web" || f.Email != "wendy@example.com" || f.Comments != "It broke" {
				t.Errorf("linked feedback %+v", f)
			}
		case "Nora":
			if f.IssueID != nil || f.EventID != "" {
				t.Errorf("unlinked feedback %+v", f)
			}
		}
	}
	if got := get(e.sDev, "project=api"); len(got) != 0 {
		t.Errorf("dev api feedback %v", names(got))
	}
	if got := get(e.sOwner, "project=api"); !slices.Equal(names(got), []string{"Ada"}) {
		t.Errorf("owner api feedback %v", names(got))
	}
	if got := get(e.sOwner, "limit=1&offset=1"); len(got) != 1 {
		t.Errorf("paged feedback %v", names(got))
	}
	if got := get(e.sNobody, ""); len(got) != 0 {
		t.Errorf("member feedback %v", names(got))
	}
	e.expect(401, "GET", "/ui-api/orgs/acme/feedback", "", nil)
}

func TestOverviewAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	e.send(ev{fingerprint: "a"})
	b, _ := e.send(ev{fingerprint: "b"})
	e.send(ev{fingerprint: "c", project: e.api})
	e.update([]int64{b}, issueUpdate{Status: "resolved"})
	e.exec(`UPDATE events SET received_at = now() - interval '2 days' WHERE issue_id=$1 AND id = (SELECT min(id) FROM events WHERE issue_id=$1)`, a)

	type stat struct {
		Slug       string
		Unresolved int64
		Events24h  int64
		Series     []int64
	}
	get := func(sess string) map[string]stat {
		out := map[string]stat{}
		for _, p := range decode[struct{ Projects []stat }](t, e.expect(200, "GET", "/ui-api/orgs/acme/overview", sess, nil)).Projects {
			out[p.Slug] = p
		}
		return out
	}
	sum := func(s []int64) (n int64) {
		for _, v := range s {
			n += v
		}
		return
	}
	owner := get(e.sOwner)
	if web := owner["web"]; len(owner) != 2 || web.Unresolved != 1 || web.Events24h != 2 || len(web.Series) != 24 || sum(web.Series) != 2 || web.Series[23] != 2 {
		t.Fatalf("owner overview %+v", owner)
	}
	if api := owner["api"]; api.Unresolved != 1 || api.Events24h != 1 {
		t.Fatalf("api %+v", api)
	}
	if dev := get(e.sDev); len(dev) != 1 || dev["web"].Events24h != 2 {
		t.Fatalf("dev overview %+v", dev)
	}
	if rec := e.expect(200, "GET", "/ui-api/orgs/acme/overview", e.sNobody, nil); !strings.Contains(rec.Body.String(), `"projects":[]`) {
		t.Fatalf("member overview %s", rec.Body)
	}
	e.expect(401, "GET", "/ui-api/orgs/acme/overview", "", nil)
}

// txn stores a transaction through the processor and returns its row id.
func (e *apiIssuesEnv) txn(project int64, name, status, env, trace string, start time.Time, dur time.Duration) int64 {
	e.t.Helper()
	ts := func(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }
	id := e.eventID()
	e.process("transaction", project, map[string]any{
		"event_id": id, "type": "transaction", "transaction": name, "platform": "javascript", "environment": env, "release": "1.0",
		"start_timestamp": ts(start), "timestamp": ts(start.Add(dur)),
		"contexts": map[string]any{"trace": map[string]any{"trace_id": trace, "span_id": "a000000000000001", "op": "http.server", "status": status}},
		"spans": []any{map[string]any{"span_id": "b000000000000001", "parent_span_id": "a000000000000001", "trace_id": trace, "op": "db.query",
			"description": "SELECT 1", "start_timestamp": ts(start), "timestamp": ts(start.Add(dur / 2))}},
	})
	var rowID int64
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT id FROM transactions WHERE event_id=$1`, ingest.UUID(id)).Scan(&rowID))
	return rowID
}

func TestTransactionsAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	const trace = "0123456789abcdef0123456789abcdef"
	now := time.Now().Add(-time.Minute)
	t1 := e.txn(e.project, "GET /checkout", "ok", "production", trace, now.Add(-2*time.Minute), 100*time.Millisecond)
	e.txn(e.project, "GET /checkout", "internal_error", "production", "", now.Add(-time.Minute), 300*time.Millisecond)
	e.txn(e.project, "GET /checkout", "ok", "production", "", now.Add(-48*time.Hour), 50*time.Millisecond)
	e.txn(e.api, "GET /secret", "ok", "staging", trace, now, 10*time.Millisecond)
	for _, p := range []int64{e.project, e.api} {
		e.process("event", p, map[string]any{"event_id": e.eventID(), "platform": "javascript", "fingerprint": []string{"traced"},
			"exception": map[string]any{"values": []any{map[string]any{"type": "Error", "value": "in trace"}}},
			"contexts":  map[string]any{"trace": map[string]any{"trace_id": trace, "span_id": "b000000000000001"}}})
	}

	type row struct {
		Project, Name, Op string
		Count             int64
		Avg, P50, P95     float64
		FailureRate       float64
		LastSeen          time.Time
	}
	list := func(sess, query string) map[string]row {
		out := map[string]row{}
		for _, r := range decode[[]row](t, e.expect(200, "GET", "/ui-api/orgs/acme/transactions?"+query, sess, nil)) {
			out[r.Project+" "+r.Name] = r
		}
		return out
	}
	near := func(a, b float64) bool { return a-b < 0.01 && b-a < 0.01 }
	got := list(e.sOwner, "")
	co := got["web GET /checkout"]
	if len(got) != 2 || co.Count != 2 || co.Op != "http.server" || !near(co.Avg, 200) || !near(co.P50, 200) || co.FailureRate != 0.5 || got["api GET /secret"].Count != 1 {
		t.Fatalf("owner transactions %+v", got)
	}
	if got := list(e.sOwner, "period=7d"); got["web GET /checkout"].Count != 3 {
		t.Errorf("7d: %+v", got)
	}
	for _, c := range []struct {
		sess, query string
		want        []string
	}{
		{e.sOwner, "query=CHECK", []string{"web GET /checkout"}},
		{e.sOwner, "environment=staging", []string{"api GET /secret"}},
		{e.sOwner, "project=api", []string{"api GET /secret"}},
		{e.sDev, "", []string{"web GET /checkout"}},
		{e.sDev, "project=api", nil},
		{e.sDev, "query=secret", nil},
		{e.sNobody, "", nil},
	} {
		var keys []string
		for k := range list(c.sess, c.query) {
			keys = append(keys, k)
		}
		if !slices.Equal(keys, c.want) {
			t.Errorf("%q: %v, want %v", c.query, keys, c.want)
		}
	}
	e.expect(401, "GET", "/ui-api/orgs/acme/transactions", "", nil)

	type summary struct {
		Project Project
		Name    string
		Stats   struct {
			Count    int64
			P50, P95 float64
		}
		Events []struct {
			ID         int64
			Status     string
			TraceID    string
			DurationMs float64
		}
	}
	sum := decode[summary](t, e.expect(200, "GET", "/ui-api/orgs/acme/transactions/summary?project=web&name=GET+/checkout", e.sDev, nil))
	if sum.Project.Slug != "web" || sum.Stats.Count != 2 || !near(sum.Stats.P50, 200) || len(sum.Events) != 2 ||
		sum.Events[0].Status != "internal_error" || !near(sum.Events[0].DurationMs, 300) || sum.Events[1].ID != t1 || sum.Events[1].TraceID != trace {
		t.Fatalf("summary %+v", sum)
	}
	if sum := decode[summary](t, e.expect(200, "GET", "/ui-api/orgs/acme/transactions/summary?project=web&name=GET+/checkout&period=7d", e.sDev, nil)); sum.Stats.Count != 3 {
		t.Errorf("7d summary count %d", sum.Stats.Count)
	}
	if sum := decode[summary](t, e.expect(200, "GET", "/ui-api/orgs/acme/transactions/summary?project=web&name=nope", e.sDev, nil)); sum.Stats.Count != 0 || sum.Events == nil {
		t.Errorf("unknown name %+v", sum)
	}
	e.expect(404, "GET", "/ui-api/orgs/acme/transactions/summary?project=web&name=GET+/checkout", e.sNobody, nil)
	e.expect(404, "GET", "/ui-api/orgs/acme/transactions/summary?project=api&name=GET+/secret", e.sDev, nil)
	e.expect(404, "GET", "/ui-api/orgs/acme/transactions/summary?name=GET+/checkout", e.sOwner, nil)
	e.expect(401, "GET", "/ui-api/orgs/acme/transactions/summary?project=web", "", nil)

	type event struct {
		ID         int64
		Project    string
		Name       string
		DurationMs float64
		Data       struct {
			Spans    []struct{ Op, Description string }
			Contexts struct {
				Trace struct {
					TraceID string `json:"trace_id"`
				}
			}
		}
		Errors []traceError
	}
	path := "/ui-api/transactions/events/" + itoa(t1)
	dev := decode[event](t, e.expect(200, "GET", path, e.sDev, nil))
	if dev.ID != t1 || dev.Project != "web" || dev.Name != "GET /checkout" || !near(dev.DurationMs, 100) || len(dev.Data.Spans) != 1 ||
		dev.Data.Spans[0].Op != "db.query" || dev.Data.Contexts.Trace.TraceID != trace {
		t.Fatalf("transaction event %+v", dev)
	}
	// Errors of the trace are limited to the projects the caller can see.
	if len(dev.Errors) != 1 || dev.Errors[0].ShortID != "WEB-1" || dev.Errors[0].SpanID != "b000000000000001" {
		t.Fatalf("dev trace errors %+v", dev.Errors)
	}
	if owner := decode[event](t, e.expect(200, "GET", path, e.sOwner, nil)); len(owner.Errors) != 2 {
		t.Fatalf("owner trace errors %+v", owner.Errors)
	}
	var secret int64
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT id FROM transactions WHERE project_id=$1`, e.api).Scan(&secret))
	e.expect(404, "GET", "/ui-api/transactions/events/"+itoa(secret), e.sDev, nil)
	e.expect(404, "GET", path, e.sNobody, nil)
	e.expect(404, "GET", "/ui-api/transactions/events/999999", e.sOwner, nil)
	e.expect(401, "GET", path, "", nil)
	_, otherSess := e.otherOrg()
	e.expect(404, "GET", path, otherSess, nil)
}

func TestChannelsAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	otherOrg, otherSess := e.otherOrg()
	create := func(body map[string]any) int64 {
		return decode[AlertChannel](t, e.expect(201, "POST", "/ui-api/orgs/acme/alerts/channels", e.sOwner, body)).ID
	}
	hook := create(map[string]any{"name": "hook", "type": "webhook", "config": map[string]any{"url": "https://hooks.example.com/x", "secret": "topsecret1234"}})
	mm := create(map[string]any{"name": "mm", "type": "mattermost", "config": map[string]any{"webhookUrl": "https://mm.example.com/hooks/abcd9876"}})
	var foreign int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO alert_channels (org_id, name, type, config) VALUES ($1, 'theirs', 'webhook', '{"url":"https://other.example.com","secret":"othersecret"}') RETURNING id`,
		otherOrg).Scan(&foreign))
	stored := func(id int64) (name string, cfg map[string]any) {
		var raw []byte
		e.must(e.s.pool.QueryRow(context.Background(), `SELECT name, config FROM alert_channels WHERE id=$1`, id).Scan(&name, &raw))
		e.must(json.Unmarshal(raw, &cfg))
		return
	}
	channels := func(sess string) map[string]AlertChannel {
		out := map[string]AlertChannel{}
		for _, c := range decode[[]AlertChannel](t, e.expect(200, "GET", "/ui-api/orgs/acme/alerts/channels", sess, nil)) {
			out[c.Name] = c
		}
		return out
	}

	// Members may list channels, but secrets never leave the server; the
	// webhook URL (often with a token in it) only admins see.
	list := channels(e.sNobody)
	if len(list) != 2 || list["hook"].Config["secret"] != maskPrefix+"1234" || list["hook"].Config["url"] != maskPrefix+"om/x" ||
		list["mm"].Config["webhookUrl"] != maskPrefix+"9876" {
		t.Fatalf("channels %+v", list)
	}
	if rec := e.call("GET", "/ui-api/orgs/acme/alerts/channels", e.sOwner, nil); strings.Contains(rec.Body.String(), "topsecret") ||
		strings.Contains(rec.Body.String(), "abcd9876") || strings.Contains(rec.Body.String(), "theirs") {
		t.Fatalf("secret or foreign channel leaked: %s", rec.Body)
	}

	// Sending the masked value back keeps the stored secret.
	put := func(sess string, id int64, body any) *httptest.ResponseRecorder {
		return e.call("PUT", "/ui-api/orgs/acme/alerts/channels/"+itoa(id), sess, body)
	}
	masked := list["hook"].Config
	masked["url"] = "https://hooks.example.com/y"
	if rec := put(e.sOwner, hook, map[string]any{"name": " renamed ", "type": "email", "config": masked}); rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	name, cfg := stored(hook)
	if name != "renamed" || cfg["secret"] != "topsecret1234" || cfg["url"] != "https://hooks.example.com/y" {
		t.Fatalf("stored after update: %q %v", name, cfg)
	}
	var typ string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT type FROM alert_channels WHERE id=$1`, hook).Scan(&typ))
	if typ != "webhook" {
		t.Fatalf("type changed to %q", typ)
	}
	if got := channels(e.sOwner)["renamed"]; got.Config["secret"] != maskPrefix+"1234" {
		t.Fatalf("after update %+v", got)
	}
	e.expect(200, "PUT", "/ui-api/orgs/acme/alerts/channels/"+itoa(mm), e.sOwner, map[string]any{"name": "mm", "config": map[string]any{"webhookUrl": "https://mm.example.com/hooks/new0000"}})
	if _, cfg := stored(mm); cfg["webhookUrl"] != "https://mm.example.com/hooks/new0000" {
		t.Fatalf("new secret not stored: %v", cfg)
	}

	for _, c := range []struct {
		name string
		sess string
		id   int64
		body any
		code int
	}{
		{"empty name", e.sOwner, hook, map[string]any{"name": " ", "config": masked}, 400},
		{"bad url", e.sOwner, hook, map[string]any{"name": "x", "config": map[string]any{"url": "ftp://example.com"}}, 400},
		{"invalid body", e.sOwner, hook, "x", 400},
		{"member", e.sNobody, hook, map[string]any{"name": "pwned", "config": masked}, 403},
		{"unauthenticated", "", hook, map[string]any{"name": "pwned"}, 401},
		{"other org's channel", e.sOwner, foreign, map[string]any{"name": "pwned", "config": map[string]any{"url": "https://evil.example.com"}}, 404},
		{"unknown", e.sOwner, 999999, map[string]any{"name": "x"}, 404},
	} {
		if rec := put(c.sess, c.id, c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", c.name, rec.Code, rec.Body, c.code)
		}
	}
	if name, cfg := stored(hook); name != "renamed" || cfg["secret"] != "topsecret1234" {
		t.Fatalf("rejected updates changed the channel: %q %v", name, cfg)
	}
	if name, cfg := stored(foreign); name != "theirs" || cfg["url"] != "https://other.example.com" {
		t.Fatalf("foreign channel changed: %q %v", name, cfg)
	}

	rule := decode[AlertRule](t, e.expect(200, "POST", "/ui-api/orgs/acme/alerts/rules", e.sOwner, map[string]any{
		"name": "r", "enabled": true, "conditions": map[string]any{"firstSeen": true}, "channelIds": []int64{hook, mm}}))
	del := func(sess string, id int64) int {
		return e.call("DELETE", "/ui-api/orgs/acme/alerts/channels/"+itoa(id), sess, nil).Code
	}
	if code := del(e.sNobody, hook); code != 403 {
		t.Fatalf("member delete: %d", code)
	}
	if code := del("", hook); code != 401 {
		t.Fatalf("unauthenticated delete: %d", code)
	}
	del(e.sOwner, foreign)
	if n := e.count(`SELECT count(*) FROM alert_channels WHERE id = ANY($1)`, []int64{hook, foreign}); n != 2 {
		t.Fatalf("%d channels left after rejected deletes, want 2", n)
	}
	if code := del(e.sOwner, hook); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if n := e.count(`SELECT count(*) FROM alert_channels WHERE id=$1`, hook); n != 0 {
		t.Fatal("channel not deleted")
	}
	var ids []int64
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT channel_ids FROM alert_rules WHERE id=$1`, rule.ID).Scan(&ids))
	if !slices.Equal(ids, []int64{mm}) {
		t.Fatalf("rule channels %v, want [%d]", ids, mm)
	}
	e.expect(200, "GET", "/ui-api/orgs/other/alerts/channels", otherSess, nil)
}

func TestRulesAPI(t *testing.T) {
	e := newAPIIssuesEnv(t)
	otherOrg, otherSess := e.otherOrg()
	ch := decode[AlertChannel](t, e.expect(201, "POST", "/ui-api/orgs/acme/alerts/channels", e.sOwner,
		map[string]any{"name": "mail", "type": "email", "config": map[string]any{"members": true}})).ID
	for _, name := range []string{"zeta", "alpha"} {
		e.expect(200, "POST", "/ui-api/orgs/acme/alerts/rules", e.sOwner, map[string]any{
			"name": name, "enabled": true, "projectIds": []int64{e.project}, "conditions": map[string]any{"regression": true}, "channelIds": []int64{ch}})
	}
	var foreignCh, foreign int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO alert_channels (org_id, name, type, config) VALUES ($1, 'x', 'webhook', '{}') RETURNING id`, otherOrg).Scan(&foreignCh))
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO alert_rules (org_id, name, enabled, project_ids, conditions, filters, channel_ids)
		VALUES ($1, 'theirs', true, '{}', '{"firstSeen":true}', '{}', $2) RETURNING id`, otherOrg, []int64{foreignCh}).Scan(&foreign))

	if got := decode[[]AlertRule](t, e.expect(200, "GET", "/ui-api/orgs/acme/alerts/rules", e.sNobody, nil)); len(got) != 0 {
		t.Fatalf("rules of other projects listed for a member without access: %+v", got)
	}
	rules := decode[[]AlertRule](t, e.expect(200, "GET", "/ui-api/orgs/acme/alerts/rules", e.sDev, nil))
	if len(rules) != 2 || rules[0].Name != "alpha" || rules[1].Name != "zeta" || !rules[0].Conditions.Regression ||
		!slices.Equal(rules[0].ProjectIDs, []int64{e.project}) || !slices.Equal(rules[0].ChannelIDs, []int64{ch}) {
		t.Fatalf("rules %+v", rules)
	}
	e.expect(401, "GET", "/ui-api/orgs/acme/alerts/rules", "", nil)
	if got := decode[[]AlertRule](t, e.expect(200, "GET", "/ui-api/orgs/other/alerts/rules", otherSess, nil)); len(got) != 1 || got[0].ID != foreign {
		t.Fatalf("other org rules %+v", got)
	}

	path := "/ui-api/orgs/acme/alerts/rules/" + itoa(rules[0].ID)
	e.expect(403, "DELETE", path, e.sNobody, nil)
	e.expect(401, "DELETE", path, "", nil)
	e.expect(204, "DELETE", "/ui-api/orgs/acme/alerts/rules/"+itoa(foreign), e.sOwner, nil)
	if n := e.count(`SELECT count(*) FROM alert_rules`); n != 3 {
		t.Fatalf("%d rules after rejected deletes, want 3", n)
	}
	e.expect(204, "DELETE", path, e.sOwner, nil)
	if n := e.count(`SELECT count(*) FROM alert_rules WHERE id=$1`, rules[0].ID); n != 0 {
		t.Fatal("rule not deleted")
	}
	if got := decode[[]AlertRule](t, e.expect(200, "GET", "/ui-api/orgs/acme/alerts/rules", e.sOwner, nil)); len(got) != 1 || got[0].Name != "zeta" {
		t.Fatalf("rules after delete %+v", got)
	}
}

func TestAttachmentDownloadFormats(t *testing.T) {
	e := newAPIIssuesEnv(t)
	eventID := e.eventID()
	ctx := context.Background()
	// Stored before chunking: the data is in attachments.data.
	var legacy, chunked int64
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO attachments (project_id, event_id, filename, size, data) VALUES ($1, $2, 'old.txt', 3, 'old') RETURNING id`,
		e.project, eventID).Scan(&legacy))
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO attachments (project_id, event_id, filename, size) VALUES ($1, $2, 'new.bin', $3) RETURNING id`,
		e.project, eventID, 3<<20+5).Scan(&chunked))
	want := strings.Repeat("a", 1<<20) + strings.Repeat("b", 1<<20) + strings.Repeat("c", 1<<20) + "tail!"
	for i := 0; i*(1<<20) < len(want); i++ {
		e.exec(`INSERT INTO attachment_chunks (attachment_id, seq, data) VALUES ($1, $2, $3)`, chunked, i, []byte(want[i<<20:min(len(want), (i+1)<<20)]))
	}
	if rec := e.expect(200, "GET", "/ui-api/attachments/"+itoa(legacy), e.sDev, nil); rec.Body.String() != "old" {
		t.Fatalf("legacy: %q", rec.Body)
	}
	rec := e.expect(200, "GET", "/ui-api/attachments/"+itoa(chunked), e.sDev, nil)
	if rec.Body.String() != want || rec.Header().Get("Content-Length") != itoa(int64(len(want))) {
		t.Fatalf("chunked: %d bytes, length %s", rec.Body.Len(), rec.Header().Get("Content-Length"))
	}
}
