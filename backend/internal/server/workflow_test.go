package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"faultline/internal/ingest"
)

func TestEventsGroupIntoIssue(t *testing.T) {
	e := newEnv(t)
	id, state := e.send(ev{fingerprint: "a", user: "u1"})
	if state != ingest.StateNew {
		t.Fatalf("first event: state %q, want new", state)
	}
	id2, state := e.send(ev{fingerprint: "a", user: "u1"})
	if id2 != id || state != ingest.StateOngoing {
		t.Fatalf("second event: issue %d state %q, want %d ongoing", id2, state, id)
	}
	e.send(ev{fingerprint: "a", user: "u2"})
	e.send(ev{fingerprint: "a"})
	other, _ := e.send(ev{fingerprint: "b", user: "u1"})
	if other == id {
		t.Fatal("different fingerprint landed in the same issue")
	}

	is := e.issue(id)
	if is.Count != 4 || is.UserCount != 2 {
		t.Fatalf("count=%d users=%d, want 4 and 2", is.Count, is.UserCount)
	}
	if is.ShortID != "WEB-1" || e.issue(other).ShortID != "WEB-2" {
		t.Fatalf("short ids %q, %q", is.ShortID, e.issue(other).ShortID)
	}
	if got := e.activityTypes(id); !slices.Equal(got, []string{"first_seen"}) {
		t.Fatalf("activity %v", got)
	}
}

func TestDuplicateEventIDIsIgnored(t *testing.T) {
	e := newEnv(t)
	payload := []byte(`{"event_id":"0123456789abcdef0123456789abcdef","fingerprint":["x"],"message":"hi"}`)
	for range 2 {
		if err := e.proc.Process(context.Background(), ingest.Job{Kind: "event", ProjectID: e.project, Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM events`).Scan(&n))
	if n != 1 {
		t.Fatalf("%d events stored, want 1", n)
	}
}

func TestResolveThenRegression(t *testing.T) {
	e := newEnv(t)
	id, _ := e.send(ev{})
	e.update([]int64{id}, issueUpdate{Status: "resolved"})
	if is := e.issue(id); is.Status != "resolved" || is.ResolvedAt == nil {
		t.Fatalf("after resolve: %+v", is)
	}

	_, state := e.send(ev{})
	if state != ingest.StateRegression {
		t.Fatalf("state %q, want regression", state)
	}
	is := e.issue(id)
	if is.Status != "unresolved" || is.Substatus != "regressed" || is.ResolvedAt != nil {
		t.Fatalf("after regression: status=%s substatus=%s resolvedAt=%v", is.Status, is.Substatus, is.ResolvedAt)
	}
	if got := e.activityTypes(id); !slices.Equal(got, []string{"first_seen", "set_resolved", "regression"}) {
		t.Fatalf("activity %v", got)
	}
}

func TestResolveInRelease(t *testing.T) {
	e := newEnv(t)
	e.exec(`INSERT INTO releases (project_id, version, created_at) VALUES ($1, '1.0', now() - interval '2 days'), ($1, '2.0', now() - interval '1 day')`, e.project)
	id, _ := e.send(ev{release: "2.0"})
	e.update([]int64{id}, issueUpdate{Status: "resolved", ResolveMode: "in_release", Release: "2.0"})

	// The release the fix shipped in and older releases keep the issue resolved.
	for _, rel := range []string{"2.0", "1.0"} {
		if _, state := e.send(ev{release: rel}); state != ingest.StateOngoing || e.issue(id).Status != "resolved" {
			t.Fatalf("release %q: state %q, want issue to stay resolved", rel, state)
		}
	}
	// Events without a release cannot be compared and regress.
	if _, state := e.send(ev{}); state != ingest.StateRegression {
		t.Fatalf("event without release: state %q, want regression", state)
	}
}

func TestResolveInReleaseNewerReleaseRegresses(t *testing.T) {
	e := newEnv(t)
	e.exec(`INSERT INTO releases (project_id, version, created_at) VALUES ($1, '1.0', now() - interval '1 day')`, e.project)
	id, _ := e.send(ev{release: "1.0"})
	e.update([]int64{id}, issueUpdate{Status: "resolved", ResolveMode: "in_release"})
	if is := e.issue(id); is.ResolvedRelease == nil || *is.ResolvedRelease != "1.0" {
		t.Fatalf("resolved release %v, want latest release 1.0", is.ResolvedRelease)
	}
	if _, state := e.send(ev{release: "1.1"}); state != ingest.StateRegression {
		t.Fatalf("state %q, want regression", state)
	}
}

func TestResolveInNextRelease(t *testing.T) {
	e := newEnv(t)
	e.exec(`INSERT INTO releases (project_id, version, created_at) VALUES ($1, '1.0', now() - interval '1 day')`, e.project)
	id, _ := e.send(ev{release: "1.0"})
	e.update([]int64{id}, issueUpdate{Status: "resolved", ResolveMode: "in_next_release"})

	if _, state := e.send(ev{release: "1.0"}); state != ingest.StateOngoing || e.issue(id).Status != "resolved" {
		t.Fatalf("current release must not regress (state %q)", state)
	}
	// Created after the issue was resolved, i.e. the "next" release.
	if _, state := e.send(ev{release: "1.1"}); state != ingest.StateRegression {
		t.Fatalf("next release: state %q, want regression", state)
	}
}

func TestIgnoreForever(t *testing.T) {
	e := newEnv(t)
	id, _ := e.send(ev{})
	e.update([]int64{id}, issueUpdate{Status: "ignored"})
	for range 5 {
		if _, state := e.send(ev{}); state != ingest.StateOngoing {
			t.Fatalf("state %q, want ongoing", state)
		}
	}
	if is := e.issue(id); is.Status != "ignored" || is.Count != 6 {
		t.Fatalf("status=%s count=%d", is.Status, is.Count)
	}
}

func TestIgnoreForDuration(t *testing.T) {
	e := newEnv(t)
	id, _ := e.send(ev{})
	e.update([]int64{id}, issueUpdate{Status: "ignored", IgnoreMinutes: 60})
	if is := e.issue(id); is.IgnoreUntil == nil {
		t.Fatal("ignore_until not set")
	}
	if _, state := e.send(ev{}); state != ingest.StateOngoing || e.issue(id).Status != "ignored" {
		t.Fatalf("within the period: state %q", state)
	}

	e.exec(`UPDATE issues SET ignore_until = now() - interval '1 minute' WHERE id=$1`, id)
	if _, state := e.send(ev{}); state != ingest.StateReappeared {
		t.Fatalf("after the period: state %q, want reappeared", state)
	}
	is := e.issue(id)
	if is.Status != "unresolved" || is.Substatus != "escalating" || is.IgnoreUntil != nil {
		t.Fatalf("after reappearing: status=%s substatus=%s until=%v", is.Status, is.Substatus, is.IgnoreUntil)
	}
	if got := e.activityTypes(id); got[len(got)-1] != "set_unresolved" {
		t.Fatalf("activity %v", got)
	}
}

func TestIgnoreUntilCount(t *testing.T) {
	e := newEnv(t)
	id, _ := e.send(ev{})
	e.send(ev{})
	e.update([]int64{id}, issueUpdate{Status: "ignored", IgnoreCount: 3})
	for i := range 3 {
		if _, state := e.send(ev{}); state != ingest.StateOngoing {
			t.Fatalf("event %d: state %q, want ongoing", i+1, state)
		}
	}
	if _, state := e.send(ev{}); state != ingest.StateReappeared {
		t.Fatalf("4th event: state %q, want reappeared", state)
	}
	if is := e.issue(id); is.Status != "unresolved" || is.IgnoreCount != nil {
		t.Fatalf("status=%s ignoreCount=%v", is.Status, is.IgnoreCount)
	}
}

func TestStatusChangesClearEachOther(t *testing.T) {
	e := newEnv(t)
	id, _ := e.send(ev{})
	e.update([]int64{id}, issueUpdate{Status: "ignored", IgnoreMinutes: 10, IgnoreCount: 5})
	e.update([]int64{id}, issueUpdate{Status: "resolved"})
	if is := e.issue(id); is.IgnoreUntil != nil || is.IgnoreCount != nil {
		t.Fatal("resolving must clear ignore conditions")
	}
	e.update([]int64{id}, issueUpdate{Status: "unresolved"})
	if is := e.issue(id); is.Status != "unresolved" || is.ResolvedAt != nil {
		t.Fatalf("after unresolve: %+v", is)
	}
	if err := e.s.applyIssueUpdate(context.Background(), e.owner, e.org.ID, []int64{id}, issueUpdate{Status: "bogus"}); err == nil {
		t.Fatal("invalid status accepted")
	}
}

func TestMergeKeepsUsersAndFingerprints(t *testing.T) {
	e := newEnv(t)
	a, _ := e.send(ev{fingerprint: "a", user: "u1"})
	e.send(ev{fingerprint: "a", user: "u2"})
	b, _ := e.send(ev{fingerprint: "b", user: "u2"})
	e.send(ev{fingerprint: "b", user: "u3"})
	e.send(ev{fingerprint: "b", user: "u3"})

	target, err := e.s.mergeIssues(context.Background(), e.owner, []int64{a, b})
	e.must(err)
	if target != b {
		t.Fatalf("merged into %d, want %d (most events)", target, b)
	}
	if is := e.issue(target); is.Count != 5 || is.UserCount != 3 {
		t.Fatalf("count=%d users=%d, want 5 and 3", is.Count, is.UserCount)
	}
	// New events of the merged fingerprint go to the target.
	if id, _ := e.send(ev{fingerprint: "a", user: "u4"}); id != target {
		t.Fatalf("event went to %d, want %d", id, target)
	}
	if is := e.issue(target); is.UserCount != 4 {
		t.Fatalf("users=%d, want 4", is.UserCount)
	}
}

// grant gives u access to the env's project through a new team.
func (e *env) grant(u *User) int64 {
	e.t.Helper()
	var team int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) VALUES ($1, $2, $2) RETURNING id`,
		e.org.ID, "t"+itoa(u.ID)).Scan(&team))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, team, u.ID)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, team)
	return team
}

func TestAssignNotifiesByEmail(t *testing.T) {
	e := newEnv(t)
	e.grant(e.member)
	id, _ := e.send(ev{})
	assignee := "user:" + itoa(e.member.ID)
	e.update([]int64{id}, issueUpdate{Assignee: &assignee})

	msg := receive(t, e.smtp.msgs)
	if !slices.Equal(msg.to, []string{"member@example.com"}) {
		t.Fatalf("recipients %v", msg.to)
	}
	if !strings.Contains(msg.data, "Assigned to you") || !strings.Contains(msg.data, "http://faultline.test/o/acme/issues/"+itoa(id)) {
		t.Fatalf("unexpected mail:\n%s", msg.data)
	}
	if is := e.issue(id); is.AssignedUser == nil || is.AssignedUser.ID != e.member.ID {
		t.Fatal("assignee not stored")
	}

	// Assigning yourself sends nothing.
	self := "user:" + itoa(e.owner.ID)
	e.update([]int64{id}, issueUpdate{Assignee: &self})
	expectNone(t, e.smtp.msgs)
}

func TestCommentNotifiesSubscribers(t *testing.T) {
	e := newEnv(t)
	e.grant(e.member)
	id, _ := e.send(ev{})
	e.s.subscribe(context.Background(), id, e.member.ID)
	e.s.subscribe(context.Background(), id, e.owner.ID)

	e.s.notifyComment(context.Background(), e.issue(id), e.owner, "Looking <into> it", nil)
	msg := receive(t, e.smtp.msgs)
	if !slices.Equal(msg.to, []string{"member@example.com"}) {
		t.Fatalf("author must not be notified; recipients %v", msg.to)
	}
	if !strings.Contains(msg.data, "Looking &lt;into&gt; it") {
		t.Fatalf("comment not (escaped) in mail:\n%s", msg.data)
	}

	// Unsubscribed users get nothing.
	unsub := false
	e.s.applyIssueUpdate(context.Background(), e.member, e.org.ID, []int64{id}, issueUpdate{Subscribed: &unsub})
	e.s.notifyComment(context.Background(), e.issue(id), e.owner, "again", nil)
	expectNone(t, e.smtp.msgs)
}

func TestCommentMentions(t *testing.T) {
	e := newEnv(t)
	id, _ := e.send(ev{})
	dev := e.user("dev@example.com", "Dana Dev", "member")
	var team int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'web', 'Web') RETURNING id`, e.org.ID).Scan(&team))
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, team, dev.ID)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, team)
	e.s.subscribe(context.Background(), id, dev.ID) // already subscribed: must not get a second mail

	// e.member has no access to the project and is dropped silently.
	body := `{"text":"@Dana Dev @Max can you look?","mentions":[` + itoa(dev.ID) + `,` + itoa(e.member.ID) + `]}`
	r := httptest.NewRequest("POST", "/ui-api/issues/"+itoa(id)+"/comments", strings.NewReader(body))
	r.SetPathValue("id", itoa(id))
	r = r.WithContext(context.WithValue(r.Context(), userKey, e.owner))
	w := httptest.NewRecorder()
	e.s.uiAddComment(w, r)
	if w.Code != 201 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}

	msg := receive(t, e.smtp.msgs)
	if !slices.Equal(msg.to, []string{"dev@example.com"}) || !strings.Contains(msg.data, "mentioned you") {
		t.Fatalf("to=%v\n%s", msg.to, msg.data)
	}
	expectNone(t, e.smtp.msgs)

	var data []byte
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT data FROM issue_activity WHERE issue_id=$1 AND type='note'`, id).Scan(&data))
	var note struct{ Mentions []UserRef }
	json.Unmarshal(data, &note)
	if len(note.Mentions) != 1 || note.Mentions[0].ID != dev.ID {
		t.Fatalf("stored mentions %+v", note.Mentions)
	}
}
