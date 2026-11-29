package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"faultline/internal/ingest"
)

func TestRuleFilters(t *testing.T) {
	event := ingest.EventInfo{Level: "warning", Tags: map[string]string{"browser": "Chrome 120", "region": "eu"}}
	cases := []struct {
		name string
		f    ruleFilters
		want bool
	}{
		{"no filters", ruleFilters{}, true},
		{"level reached", ruleFilters{LevelMin: "warning"}, true},
		{"level too low", ruleFilters{LevelMin: "error"}, false},
		{"eq", ruleFilters{Tags: []tagFilter{{Key: "region", Op: "eq", Value: "eu"}}}, true},
		{"eq is case sensitive", ruleFilters{Tags: []tagFilter{{Key: "region", Op: "eq", Value: "EU"}}}, false},
		{"default op is eq", ruleFilters{Tags: []tagFilter{{Key: "region", Value: "eu"}}}, true},
		{"eq on missing tag", ruleFilters{Tags: []tagFilter{{Key: "os", Op: "eq", Value: "x"}}}, false},
		{"ne", ruleFilters{Tags: []tagFilter{{Key: "region", Op: "ne", Value: "us"}}}, true},
		{"ne on missing tag", ruleFilters{Tags: []tagFilter{{Key: "os", Op: "ne", Value: "x"}}}, true},
		{"contains ignores case", ruleFilters{Tags: []tagFilter{{Key: "browser", Op: "contains", Value: "chrome"}}}, true},
		{"not_contains", ruleFilters{Tags: []tagFilter{{Key: "browser", Op: "not_contains", Value: "firefox"}}}, true},
		{"starts_with", ruleFilters{Tags: []tagFilter{{Key: "browser", Op: "starts_with", Value: "Chr"}}}, true},
		{"all tags must match", ruleFilters{Tags: []tagFilter{{Key: "region", Value: "eu"}, {Key: "browser", Op: "contains", Value: "safari"}}}, false},
	}
	for _, c := range cases {
		if got := c.f.match(event); got != c.want {
			t.Errorf("%s: match = %v, want %v", c.name, got, c.want)
		}
	}
}

// alertEnv adds a signed webhook channel whose deliveries arrive on hooks.
type alertEnv struct {
	*env
	channel int64
	hooks   chan hookRequest
}

func newAlertEnv(t *testing.T) *alertEnv {
	e := newEnv(t)
	url, hooks := newReceiver(t)
	a := &alertEnv{env: e, hooks: hooks}
	cfg, _ := json.Marshal(map[string]any{"url": url, "secret": "s3cret"})
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO alert_channels (org_id, name, type, config) VALUES ($1, 'hook', 'webhook', $2) RETURNING id`,
		e.org.ID, cfg).Scan(&a.channel))
	return a
}

func (a *alertEnv) rule(r AlertRule) int64 {
	a.t.Helper()
	if r.Name == "" {
		r.Name = "rule"
	}
	if r.ChannelIDs == nil {
		r.ChannelIDs = []int64{a.channel}
	}
	if r.ProjectIDs == nil {
		r.ProjectIDs = []int64{}
	}
	a.must(a.s.validateRule(context.Background(), a.org.ID, &r))
	conds, _ := json.Marshal(r.Conditions)
	filters, _ := json.Marshal(r.Filters)
	var id int64
	a.must(a.s.pool.QueryRow(context.Background(), `INSERT INTO alert_rules (org_id, name, enabled, project_ids, environment, conditions, filters, channel_ids, throttle_minutes)
		VALUES ($1,$2,true,$3,$4,$5,$6,$7,$8) RETURNING id`, a.org.ID, r.Name, r.ProjectIDs, r.Environment, conds, filters, r.ChannelIDs, r.ThrottleMinutes).Scan(&id))
	a.s.alerts.invalidate()
	return id
}

type webhookPayload struct {
	Rule  struct{ Name, Reason string }
	Issue struct {
		ID      int64
		ShortID string
		Count   int64
		URL     string
	}
	Event struct{ Environment, Release string }
}

func (a *alertEnv) alert() webhookPayload {
	a.t.Helper()
	req := receive(a.t, a.hooks)
	var p webhookPayload
	a.must(json.Unmarshal(req.body, &p))
	return p
}

func (a *alertEnv) history(ruleID int64) int {
	var n int
	a.must(a.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM alert_history WHERE rule_id=$1`, ruleID).Scan(&n))
	return n
}

func TestAlertNewIssue(t *testing.T) {
	a := newAlertEnv(t)
	rule := a.rule(AlertRule{Name: "new issues", Conditions: ruleConditions{FirstSeen: true}})

	id, _ := a.send(ev{environment: "prod", release: "1.0"})
	req := receive(t, a.hooks)
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(req.body)
	if got, want := req.header.Get("X-Faultline-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("signature %q, want %q", got, want)
	}
	var p webhookPayload
	a.must(json.Unmarshal(req.body, &p))
	if p.Rule.Name != "new issues" || p.Rule.Reason != "New issue" || p.Issue.ID != id || p.Issue.ShortID != "WEB-1" ||
		p.Event.Environment != "prod" || p.Event.Release != "1.0" || p.Issue.URL != "http://faultline.test/o/acme/issues/"+itoa(id) {
		t.Fatalf("payload %+v", p)
	}

	// Further events of the same issue are not "new".
	a.send(ev{})
	expectNone(t, a.hooks)
	if n := a.history(rule); n != 1 {
		t.Fatalf("%d history rows, want 1", n)
	}

	// Delivery results are recorded.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var results []deliveryResult
		var raw []byte
		a.must(a.s.pool.QueryRow(context.Background(), `SELECT results FROM alert_history WHERE rule_id=$1`, rule).Scan(&raw))
		json.Unmarshal(raw, &results)
		if len(results) == 1 {
			if !results[0].OK || results[0].Type != "webhook" {
				t.Fatalf("results %+v", results)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("delivery results were not recorded")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAlertRegressionAndReappeared(t *testing.T) {
	a := newAlertEnv(t)
	a.rule(AlertRule{Conditions: ruleConditions{Regression: true, Reappeared: true}})

	id, _ := a.send(ev{})
	expectNone(t, a.hooks)

	a.update([]int64{id}, issueUpdate{Status: "resolved"})
	a.send(ev{})
	if p := a.alert(); p.Rule.Reason != "Regression" {
		t.Fatalf("reason %q", p.Rule.Reason)
	}

	a.update([]int64{id}, issueUpdate{Status: "ignored", IgnoreCount: 1})
	a.send(ev{})
	expectNone(t, a.hooks)
	a.send(ev{})
	if p := a.alert(); p.Rule.Reason != "Issue reappeared" {
		t.Fatalf("reason %q", p.Rule.Reason)
	}
}

func TestAlertIgnoredAndResolvedIssuesStayQuiet(t *testing.T) {
	a := newAlertEnv(t)
	a.rule(AlertRule{Conditions: ruleConditions{EveryEvent: true}})
	ignored, _ := a.send(ev{fingerprint: "ignored"})
	a.alert()
	a.update([]int64{ignored}, issueUpdate{Status: "ignored"})
	a.send(ev{fingerprint: "ignored"})
	expectNone(t, a.hooks)

	// Resolved in the current release: events from that release stay quiet.
	a.exec(`INSERT INTO releases (project_id, version, created_at) VALUES ($1, '1.0', now() - interval '1 day')`, a.project)
	resolved, _ := a.send(ev{fingerprint: "resolved", release: "1.0"})
	a.alert()
	a.update([]int64{resolved}, issueUpdate{Status: "resolved", ResolveMode: "in_release", Release: "1.0"})
	a.send(ev{fingerprint: "resolved", release: "1.0"})
	expectNone(t, a.hooks)
}

func TestAlertThrottle(t *testing.T) {
	a := newAlertEnv(t)
	throttled := a.rule(AlertRule{Name: "throttled", Conditions: ruleConditions{EveryEvent: true}, ThrottleMinutes: 60})
	every := a.rule(AlertRule{Name: "every", Conditions: ruleConditions{EveryEvent: true}})
	for range 3 {
		a.send(ev{})
	}
	for range 4 {
		a.alert()
	}
	expectNone(t, a.hooks)
	if a.history(throttled) != 1 || a.history(every) != 3 {
		t.Fatalf("history: throttled=%d every=%d, want 1 and 3", a.history(throttled), a.history(every))
	}
	// Throttling is per issue.
	a.send(ev{fingerprint: "other"})
	a.alert()
	a.alert()
	if a.history(throttled) != 2 {
		t.Fatalf("other issue was throttled")
	}
}

func TestAlertFrequency(t *testing.T) {
	a := newAlertEnv(t)
	a.rule(AlertRule{Conditions: ruleConditions{Frequency: &frequencyCond{Count: 3, Minutes: 60}}})
	a.send(ev{})
	a.send(ev{})
	expectNone(t, a.hooks)
	a.send(ev{})
	if p := a.alert(); p.Rule.Reason != "Seen 3+ times in 60 min" {
		t.Fatalf("reason %q", p.Rule.Reason)
	}
}

func TestAlertUserFrequency(t *testing.T) {
	a := newAlertEnv(t)
	a.rule(AlertRule{Conditions: ruleConditions{UserFrequency: &frequencyCond{Count: 2, Minutes: 60}}})
	a.send(ev{user: "u1"})
	a.send(ev{user: "u1"})
	a.send(ev{})
	expectNone(t, a.hooks)
	a.send(ev{user: "u2"})
	if p := a.alert(); p.Rule.Reason != "Affected 2+ users in 60 min" {
		t.Fatalf("reason %q", p.Rule.Reason)
	}
}

func TestAlertScopeAndFilters(t *testing.T) {
	a := newAlertEnv(t)
	var other int64
	a.must(a.s.pool.QueryRow(context.Background(), `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'api', 'API') RETURNING id`, a.org.ID).Scan(&other))
	a.rule(AlertRule{
		Conditions: ruleConditions{EveryEvent: true}, ProjectIDs: []int64{a.project}, Environment: "prod",
		Filters: ruleFilters{LevelMin: "error", Tags: []tagFilter{{Key: "region", Op: "eq", Value: "eu"}}},
	})
	eu := map[string]string{"region": "eu"}
	a.send(ev{fingerprint: "1", environment: "prod", level: "error", tags: eu, project: other}) // other project
	a.send(ev{fingerprint: "2", environment: "staging", level: "error", tags: eu})              // other environment
	a.send(ev{fingerprint: "3", environment: "prod", level: "warning", tags: eu})               // level too low
	a.send(ev{fingerprint: "4", environment: "prod", level: "error"})                           // tag missing
	expectNone(t, a.hooks)
	a.send(ev{fingerprint: "5", environment: "prod", level: "fatal", tags: eu})
	a.alert()
}

func TestAlertDisabledRuleAndCacheInvalidation(t *testing.T) {
	a := newAlertEnv(t)
	rule := a.rule(AlertRule{Conditions: ruleConditions{EveryEvent: true}})
	a.send(ev{})
	a.alert()
	a.exec(`UPDATE alert_rules SET enabled=false WHERE id=$1`, rule)
	a.send(ev{}) // still cached
	a.alert()
	a.s.alerts.invalidate()
	a.send(ev{})
	expectNone(t, a.hooks)
}

func TestAlertEmailChannel(t *testing.T) {
	a := newAlertEnv(t)
	cfg, _ := json.Marshal(map[string]any{"to": "oncall@example.com, Owner@example.com", "members": true})
	var ch int64
	a.must(a.s.pool.QueryRow(context.Background(), `INSERT INTO alert_channels (org_id, name, type, config) VALUES ($1, 'mail', 'email', $2) RETURNING id`,
		a.org.ID, cfg).Scan(&ch))
	a.rule(AlertRule{Conditions: ruleConditions{FirstSeen: true}, ChannelIDs: []int64{ch}})

	a.send(ev{level: "fatal"})
	// Explicit recipients plus admins/owners and members of the project's teams
	// (the plain member has no team), case-insensitively deduplicated. Each gets
	// a mail of their own so nobody sees the other recipients.
	recipients := []string{"oncall@example.com", "Owner@example.com"}
	for i, rcpt := range recipients {
		msg := receive(t, a.smtp.msgs)
		if !slices.Equal(msg.to, []string{rcpt}) {
			t.Fatalf("mail %d: recipients %v, want %s", i, msg.to, rcpt)
		}
		for _, want := range []string{"To: " + rcpt + "\n", "Subject: [Web] New issue: TypeError", "Content-Type: multipart/alternative", "WEB-1"} {
			if !strings.Contains(msg.data, want) {
				t.Fatalf("mail lacks %q:\n%s", want, msg.data)
			}
		}
		if other := recipients[1-i]; strings.Contains(msg.data, other) {
			t.Fatalf("mail to %s reveals %s", rcpt, other)
		}
	}
	expectNone(t, a.smtp.msgs)
}

func TestValidateRule(t *testing.T) {
	a := newAlertEnv(t)
	ctx := context.Background()
	bad := []AlertRule{
		{Name: " ", Conditions: ruleConditions{FirstSeen: true}, ChannelIDs: []int64{a.channel}},
		{Name: "x", ChannelIDs: []int64{a.channel}},
		{Name: "x", Conditions: ruleConditions{FirstSeen: true}},
		{Name: "x", Conditions: ruleConditions{FirstSeen: true}, ChannelIDs: []int64{a.channel}, Filters: ruleFilters{LevelMin: "loud"}},
		{Name: "x", Conditions: ruleConditions{FirstSeen: true}, ChannelIDs: []int64{a.channel + 1000}},
		{Name: "x", Conditions: ruleConditions{FirstSeen: true}, ChannelIDs: []int64{a.channel}, ProjectIDs: []int64{a.project + 1000}},
	}
	for i, r := range bad {
		if err := a.s.validateRule(ctx, a.org.ID, &r); err == nil {
			t.Errorf("rule %d accepted: %+v", i, r)
		}
	}
	ok := AlertRule{Name: " ok ", Conditions: ruleConditions{FirstSeen: true}, ChannelIDs: []int64{a.channel}, ThrottleMinutes: -5}
	if err := a.s.validateRule(ctx, a.org.ID, &ok); err != nil {
		t.Fatal(err)
	}
	if ok.Name != "ok" || ok.ThrottleMinutes != 0 || ok.ProjectIDs == nil {
		t.Fatalf("not normalized: %+v", ok)
	}
}

func TestEmailChannelMembersOnly(t *testing.T) {
	e := newEnv(t)
	owner := e.session(e.owner)
	none := map[string]any{"name": "mail", "type": "email", "config": map[string]any{"to": ""}}
	if rec := e.call("POST", "/ui-api/orgs/acme/alerts/channels", owner, none); rec.Code != 400 {
		t.Fatalf("channel without recipients: %d %s", rec.Code, rec.Body)
	}
	bad := map[string]any{"name": "mail", "type": "email", "config": map[string]any{"to": "ops@example.com, oncall"}}
	if rec := e.call("POST", "/ui-api/orgs/acme/alerts/channels", owner, bad); rec.Code != 400 || !strings.Contains(rec.Body.String(), "oncall") {
		t.Fatalf("invalid address: %d %s", rec.Code, rec.Body)
	}
	members := map[string]any{"name": "mail", "type": "email", "config": map[string]any{"to": "", "members": true}}
	if rec := e.call("POST", "/ui-api/orgs/acme/alerts/channels", owner, members); rec.Code != 201 {
		t.Fatalf("members-only channel: %d %s", rec.Code, rec.Body)
	}
	// The test has no project; it goes to the person testing.
	if rec := e.call("POST", "/ui-api/orgs/acme/alerts/channels/test", owner, members); rec.Code != 200 {
		t.Fatalf("test: %d %s", rec.Code, rec.Body)
	}
	if msg := receive(t, e.smtp.msgs); !slices.Equal(msg.to, []string{e.owner.Email}) {
		t.Fatalf("test went to %v", msg.to)
	}
}

// The rule form posts the whole rule, including read-only fields of a new rule.
func TestCreateRuleFromForm(t *testing.T) {
	e := newEnv(t)
	owner := e.session(e.owner)
	var ids []int64
	for _, ch := range []map[string]any{
		{"name": "mail", "type": "email", "config": map[string]any{"members": true}},
		{"name": "mm", "type": "mattermost", "config": map[string]any{"webhookUrl": "https://mattermost.example.com/hooks/x"}},
	} {
		rec := e.call("POST", "/ui-api/orgs/acme/alerts/channels", owner, ch)
		if rec.Code != 201 {
			t.Fatalf("channel: %d %s", rec.Code, rec.Body)
		}
		ids = append(ids, decode[struct{ ID int64 }](t, rec).ID)
	}
	rule := map[string]any{
		"id": 0, "name": "critical", "enabled": true, "projectIds": []int64{}, "environment": "production",
		"conditions": map[string]any{"firstSeen": true, "regression": true, "reappeared": false, "everyEvent": false,
			"frequency": nil, "userFrequency": nil, "vulnerability": map[string]any{"minSeverity": "critical"}, "knownExploited": true},
		"filters": map[string]any{"levelMin": "", "tags": []any{}}, "channelIds": ids, "throttleMinutes": 30,
		"createdAt": "", "lastFiredAt": nil,
	}
	rec := e.call("POST", "/ui-api/orgs/acme/alerts/rules", owner, rule)
	if rec.Code != 200 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	saved := decode[AlertRule](t, rec)
	if saved.Environment != "production" || saved.Conditions.Vulnerability == nil || saved.Conditions.Vulnerability.MinSeverity != "critical" ||
		!saved.Conditions.KnownExploited || saved.ThrottleMinutes != 30 || len(saved.ChannelIDs) != 2 {
		t.Fatalf("saved %+v", saved)
	}
	if rec := e.call("PUT", "/ui-api/orgs/acme/alerts/rules/"+itoa(saved.ID), owner, rule); rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
}
