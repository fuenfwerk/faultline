package server

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// Security review 2026-11-02, finding 3: a member could assign issues to
// colleagues without project access, who then received issue and comment mails.
func TestAssignRequiresProjectAccess(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	var apiTeam int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'apiteam', 'API team') RETURNING id`, e.org.ID).Scan(&apiTeam))
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.api, apiTeam)
	nobody := "user:" + itoa(e.member.ID)

	for _, body := range []map[string]any{
		{"assignee": nobody},
		{"assignee": "member@example.com"},
		{"assignee": "team:" + itoa(apiTeam)},
		{"assignee": nobody, "status": "resolved"},
	} {
		rec := e.call("PUT", "/ui-api/issues/"+itoa(a), e.sDev, body)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "no access") {
			t.Errorf("%v: %d %s, want 400", body, rec.Code, rec.Body)
		}
	}
	if rec := e.call("PUT", "/ui-api/orgs/acme/issues", e.sOwner, map[string]any{"ids": []int64{a}, "assignee": nobody}); rec.Code != 400 {
		t.Errorf("bulk: %d %s", rec.Code, rec.Body)
	}
	tok := e.token(e.dev, false)
	for _, path := range []string{"/api/0/issues/" + itoa(a) + "/", "/api/0/organizations/acme/issues/?id=" + itoa(a)} {
		if rec := e.call("PUT", path, "", map[string]any{"assignedTo": nobody}, "Authorization", "Bearer "+tok); rec.Code != 400 {
			t.Errorf("sentry api %s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if text, isErr := e.mcpTool(e.dev, "assign_issue", map[string]any{"issue": e.issue(a).ShortID, "assignee": "member@example.com"}); !isErr {
		t.Errorf("mcp: %q", text)
	}

	is := e.issue(a)
	if is.AssignedUser != nil || is.AssignedTeam != nil || is.Status != "unresolved" {
		t.Fatalf("rejected assignment changed the issue: %+v", is)
	}
	if n := e.count(`SELECT count(*) FROM issue_subscriptions WHERE user_id=$1`, e.member.ID); n != 0 {
		t.Fatal("rejected assignee was subscribed")
	}
	expectNone(t, e.smtp.msgs)

	e.expect(200, "PUT", "/ui-api/issues/"+itoa(a), e.sDev, map[string]any{"assignee": "owner@example.com"})
	e.expect(200, "PUT", "/ui-api/issues/"+itoa(a), e.sOwner, map[string]any{"assignee": "user:" + itoa(e.dev.ID)})
	e.expect(200, "PUT", "/ui-api/issues/"+itoa(a), e.sDev, map[string]any{"assignee": "team:" + itoa(e.team)})
}

func TestIssueMailsRequireProjectAccess(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	ctx := context.Background()
	for _, u := range []*User{e.member, e.dev, e.owner} {
		e.s.subscribe(ctx, a, u.ID)
	}

	e.s.notifyComment(ctx, e.issue(a), e.owner, "SECRET_COMMENT", nil)
	if msg := receive(t, e.smtp.msgs); !slices.Equal(msg.to, []string{"dev@example.com"}) {
		t.Fatalf("recipients %v", msg.to)
	}
	expectNone(t, e.smtp.msgs)

	e.s.notifyAssigned(ctx, a, e.member.ID, e.owner)
	expectNone(t, e.smtp.msgs)
}

func TestLosingAccessPrunesSubscriptionsAndAssignments(t *testing.T) {
	e := newAPIIssuesEnv(t)
	a, _ := e.send(ev{fingerprint: "a"})
	b, _ := e.send(ev{fingerprint: "b"})
	c, _ := e.send(ev{fingerprint: "c"})
	pat := e.user("pat@example.com", "Pat", "member")
	e.exec(`INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)`, e.team, pat.ID)
	sPat := e.session(pat)

	e.expect(200, "PUT", "/ui-api/issues/"+itoa(a), e.sOwner, map[string]any{"assignee": "user:" + itoa(e.dev.ID)})
	e.expect(200, "PUT", "/ui-api/issues/"+itoa(b), e.sOwner, map[string]any{"assignee": "user:" + itoa(pat.ID)})
	e.expect(200, "PUT", "/ui-api/issues/"+itoa(c), e.sOwner, map[string]any{"assignee": "team:" + itoa(e.team)})
	e.expect(200, "PUT", "/ui-api/issues/"+itoa(c), sPat, map[string]any{"subscribed": true})
	for range 2 {
		receive(t, e.smtp.msgs)
	}

	e.expect(204, "DELETE", "/ui-api/orgs/acme/members/"+itoa(e.dev.ID), e.sOwner, nil)
	if is := e.issue(a); is.AssignedUser != nil {
		t.Fatalf("removed member still assigned: %+v", is.AssignedUser)
	}
	if got := e.activityTypes(a); got[len(got)-1] != "unassigned" {
		t.Fatalf("activity %v", got)
	}
	if n := e.count(`SELECT count(*) FROM issue_subscriptions WHERE user_id=$1`, e.dev.ID); n != 0 {
		t.Fatalf("%d subscriptions survived the removal", n)
	}
	e.expect(201, "POST", "/ui-api/issues/"+itoa(a)+"/comments", e.sOwner, map[string]any{"text": "COMMENT_AFTER_DEV_LEFT_ORG"})
	expectNone(t, e.smtp.msgs)

	e.expect(200, "DELETE", "/ui-api/orgs/acme/teams/webteam/members/"+itoa(pat.ID), e.sOwner, nil)
	if is := e.issue(b); is.AssignedUser != nil {
		t.Fatal("assignment survived leaving the team")
	}
	if n := e.count(`SELECT count(*) FROM issue_subscriptions WHERE user_id=$1`, pat.ID); n != 0 {
		t.Fatal("subscriptions survived leaving the team")
	}

	e.expect(200, "PUT", "/ui-api/orgs/acme/projects/web/teams", e.sOwner, map[string]any{"teamIds": []int64{}})
	if is := e.issue(c); is.AssignedTeam != nil {
		t.Fatal("team assignment survived losing project access")
	}
	if n := e.count(`SELECT count(*) FROM issue_subscriptions WHERE user_id=$1`, e.owner.ID); n == 0 {
		t.Fatal("owner subscriptions were pruned")
	}
}

func TestAssigneesForProject(t *testing.T) {
	e := newAPIIssuesEnv(t)
	type resp struct {
		Users []UserRef
		Teams []TeamRef
	}
	got := decode[resp](t, e.expect(200, "GET", "/ui-api/orgs/acme/assignees?project="+itoa(e.project), e.sDev, nil))
	var emails []string
	for _, u := range got.Users {
		emails = append(emails, u.Email)
	}
	slices.Sort(emails)
	if !slices.Equal(emails, []string{"dev@example.com", "owner@example.com"}) || len(got.Teams) != 1 || got.Teams[0].ID != e.team {
		t.Fatalf("users %v teams %+v", emails, got.Teams)
	}
	e.expect(404, "GET", "/ui-api/orgs/acme/assignees?project="+itoa(e.api), e.sDev, nil)
	e.expect(404, "GET", "/ui-api/orgs/acme/assignees?project=abc", e.sDev, nil)
	_, otherSess := e.otherOrg()
	e.expect(404, "GET", "/ui-api/orgs/other/assignees?project="+itoa(e.project), otherSess, nil)
}
