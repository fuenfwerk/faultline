package server

import (
	"context"
	"slices"
	"testing"
)

// Security review 2026-11-02, finding 4: the team list and the alert rules
// showed members the projects of other teams.
func TestTeamsAndRulesHideInaccessibleProjects(t *testing.T) {
	e := newAPIIssuesEnv(t)
	var apiTeam int64
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'apiteam', 'API team') RETURNING id`, e.org.ID).Scan(&apiTeam))
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.api, apiTeam)
	e.exec(`INSERT INTO project_teams (project_id, team_id) VALUES ($1, $2)`, e.project, apiTeam)
	e.expect(404, "GET", "/ui-api/orgs/acme/projects/api", e.sDev, nil)

	projects := func(sess string) map[string][]string {
		out := map[string][]string{}
		for _, tm := range decode[[]Team](t, e.expect(200, "GET", "/ui-api/orgs/acme/teams", sess, nil)) {
			out[tm.Slug] = tm.ProjectSlugs
		}
		return out
	}
	if got := projects(e.sDev); !slices.Equal(got["apiteam"], []string{"web"}) || !slices.Equal(got["webteam"], []string{"web"}) {
		t.Fatalf("member sees %v", got)
	}
	if got := projects(e.sNobody); len(got["apiteam"]) != 0 || len(got["webteam"]) != 0 {
		t.Fatalf("member without projects sees %v", got)
	}
	if got := projects(e.sOwner); !slices.Equal(got["apiteam"], []string{"api", "web"}) {
		t.Fatalf("owner sees %v", got)
	}

	ch := decode[AlertChannel](t, e.expect(201, "POST", "/ui-api/orgs/acme/alerts/channels", e.sOwner,
		map[string]any{"name": "mail", "type": "email", "config": map[string]any{"members": true}})).ID
	for name, pids := range map[string][]int64{"all": {}, "api only": {e.api}, "both": {e.api, e.project}} {
		e.expect(200, "POST", "/ui-api/orgs/acme/alerts/rules", e.sOwner, map[string]any{
			"name": name, "enabled": true, "projectIds": pids, "conditions": map[string]any{"firstSeen": true}, "channelIds": []int64{ch}})
	}
	rules := func(sess string) map[string][]int64 {
		out := map[string][]int64{}
		for _, ru := range decode[[]AlertRule](t, e.expect(200, "GET", "/ui-api/orgs/acme/alerts/rules", sess, nil)) {
			out[ru.Name] = ru.ProjectIDs
		}
		return out
	}
	got := rules(e.sDev)
	if _, ok := got["api only"]; ok || len(got) != 2 || len(got["all"]) != 0 || !slices.Equal(got["both"], []int64{e.project}) {
		t.Fatalf("member sees rules %v", got)
	}
	if got := rules(e.sOwner); len(got) != 3 || len(got["both"]) != 2 {
		t.Fatalf("owner sees rules %v", got)
	}
}
