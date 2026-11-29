package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"faultline/internal/config"
)

func terms(n int) string {
	t := make([]string, n)
	for i := range t {
		t[i] = "level:error"
	}
	return strings.Join(t, " ")
}

func TestParseSearchLimits(t *testing.T) {
	cases := []struct {
		name  string
		query string
		ok    bool
	}{
		{"empty", "", true},
		{"19 terms", terms(19), true},
		{"20 terms", terms(20), true},
		{"21 terms", terms(21), false},
		{"1000 characters", strings.Repeat("a", 1000), true},
		{"1001 characters", strings.Repeat("a", 1001), false},
		// Characters, not bytes: 1000 umlauts are 2000 bytes.
		{"1000 multi-byte characters", strings.Repeat("ä", 1000), true},
		{"1001 multi-byte characters", strings.Repeat("ä", 1001), false},
		// Blanks count as characters but not as terms.
		{"20 terms padded to 1000", terms(20) + strings.Repeat(" ", 1000-len(terms(20))), true},
	}
	for _, c := range cases {
		_, err := parseSearch(c.query)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok=%v", c.name, err, c.ok)
		}
	}
	if _, err := parseSearch(terms(21)); err == nil || !strings.Contains(err.Error(), "at most 20") {
		t.Errorf("token limit message: %v", err)
	}
	if _, err := parseSearch(strings.Repeat("a", 1001)); err == nil || !strings.Contains(err.Error(), "at most 1000") {
		t.Errorf("length limit message: %v", err)
	}
}

func TestTokenizeSearch(t *testing.T) {
	cases := []struct {
		query string
		want  []searchToken
	}{
		{"", nil},
		{"   ", nil},
		{"boom", []searchToken{{value: "boom"}}},
		{`"boom c" x`, []searchToken{{value: "boom c"}, {value: "x"}}},
		{"!has:user", []searchToken{{neg: true, key: "has", value: "user"}}},
		{`user:"jane doe"`, []searchToken{{key: "user", value: "jane doe"}}},
		{"tags[os.name]:Linux", []searchToken{{key: "os.name", value: "Linux"}}},
		{"browser:", []searchToken{{key: "browser"}}},
		{"error.value:*timeout* level:error", []searchToken{{key: "error.value", value: "*timeout*"}, {key: "level", value: "error"}}},
	}
	for _, c := range cases {
		if got := tokenizeSearch(c.query); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %+v, want %+v", c.query, got, c.want)
		}
	}
}

// The ILIKE conditions on events end up in one EXISTS limited to the search
// period; negated ones get their own NOT EXISTS with the same bound.
func TestBuildIssueSearchEventConditions(t *testing.T) {
	since := time.Now().Add(-24 * time.Hour)
	b := &sqlBuilder{}
	pids := b.arg([]int64{1})
	f := &issueFilter{Query: "user:*a* browser:fire* user.email:*@example.com !os:*win* level:error", EventSince: since}
	if err := buildIssueSearch(b, f, pids); err != nil {
		t.Fatal(err)
	}
	sql := strings.Join(b.where, " AND ")
	if n := strings.Count(sql, "EXISTS (SELECT 1 FROM events e"); n != 2 {
		t.Fatalf("%d event subqueries, want 2 (one bundled, one negated): %s", n, sql)
	}
	if n := strings.Count(sql, "NOT (EXISTS"); n != 1 {
		t.Fatalf("negated condition: %s", sql)
	}
	if n := strings.Count(sql, "e.received_at >= "); n != 2 {
		t.Fatalf("time bound missing: %s", sql)
	}
	if strings.Contains(sql, "ILIKE") && strings.Contains(sql, "i.id IN (SELECT e.issue_id FROM events e WHERE e.project_id = ANY($1) AND e.tags->>") {
		t.Fatalf("wildcard tag still scans all events: %s", sql)
	}
	if !slices.Contains(b.args, any(since)) {
		t.Fatalf("since not bound: %v", b.args)
	}
	// Exact tags, has:, environment, release and the event part of free text
	// join the same EXISTS.
	b = &sqlBuilder{}
	pids = b.arg([]int64{1})
	f = &issueFilter{Query: "browser:Firefox has:device environment:prod release:1.0 user:*a* boom level:error", EventSince: since}
	if err := buildIssueSearch(b, f, pids); err != nil {
		t.Fatal(err)
	}
	sql = strings.Join(b.where, " AND ")
	// Free text: the event conditions alone in an EXISTS (title matches)
	// or with the message in the uncorrelated event branch.
	if n := strings.Count(sql, "FROM events e"); n != 2 || strings.Count(sql, "EXISTS") != 1 || strings.Count(sql, "e.environment =") != 2 {
		t.Fatalf("%d event subqueries, want 2: %s", n, sql)
	}
	for _, part := range []string{"e.tags @>", "e.tags ?", "e.environment =", "e.message ILIKE", "i.title ILIKE", "e.received_at >= "} {
		if !strings.Contains(sql, part) {
			t.Errorf("missing %q: %s", part, sql)
		}
	}
	// A single issue-or-event term keeps the issue part outside, the event
	// part bounded.
	b = &sqlBuilder{}
	pids = b.arg([]int64{1})
	if err := buildIssueSearch(b, &issueFilter{Query: "boom", EventSince: since}, pids); err != nil {
		t.Fatal(err)
	}
	if sql := strings.Join(b.where, " AND "); !strings.HasPrefix(sql, "((i.title ILIKE") || !strings.Contains(sql, "OR i.id IN (SELECT e.issue_id FROM events e WHERE e.project_id = ANY($1) AND e.received_at >= ") {
		t.Fatalf("free text: %s", sql)
	}
	// Without period the caller supplies the default bound; a zero bound means none.
	b = &sqlBuilder{}
	pids = b.arg([]int64{1})
	if err := buildIssueSearch(b, &issueFilter{Query: "user:x"}, pids); err != nil {
		t.Fatal(err)
	}
	if sql := strings.Join(b.where, " AND "); strings.Contains(sql, "received_at") || strings.Count(sql, "FROM events e") != 1 {
		t.Fatalf("unbounded: %s", sql)
	}
	// Free text next to event conditions: besides the shared EXISTS, each
	// term narrows the candidates with an uncorrelated subquery on the
	// message (trigram index).
	b = &sqlBuilder{}
	pids = b.arg([]int64{1})
	if err := buildIssueSearch(b, &issueFilter{Query: "boom bang environment:production", EventSince: since}, pids); err != nil {
		t.Fatal(err)
	}
	sql = strings.Join(b.where, " AND ")
	if !strings.Contains(sql, "OR i.id IN (SELECT e.issue_id FROM events e JOIN issues ii ON ii.id = e.issue_id WHERE e.project_id = ANY($1) AND e.received_at >= $") ||
		!strings.Contains(sql, "AND (e.message ILIKE $2 OR e.message ILIKE $3) AND ") ||
		strings.Count(sql, "EXISTS (SELECT 1 FROM events e") != 1 || strings.Count(sql, "e.environment = ") != 2 {
		t.Fatalf("mixed terms next to event conditions: %s", sql)
	}
	// Several free-text terms: the event branch is uncorrelated and selects
	// events matching one of the terms.
	b = &sqlBuilder{}
	pids = b.arg([]int64{1})
	if err := buildIssueSearch(b, &issueFilter{Query: "WEB-1 boom", EventSince: since}, pids); err != nil {
		t.Fatal(err)
	}
	sql = strings.Join(b.where, " AND ")
	if strings.Contains(sql, "EXISTS") || strings.Contains(sql, "e.issue_id = i.id") ||
		!strings.Contains(sql, "JOIN issues ii ON ii.id = e.issue_id JOIN projects pp ON pp.id = ii.project_id") ||
		!strings.Contains(sql, "(e.message ILIKE $2 OR e.message ILIKE $5)") {
		t.Fatalf("several terms: %s", sql)
	}
	// Only searches that read events are expensive.
	for q, want := range map[string]bool{"": false, "is:unresolved level:error firstSeen:-24h": false, "boom": true,
		"browser:Firefox": true, "!has:user": true, "!boom": true, "0123456789abcdef0123456789abcdef": true} {
		b = &sqlBuilder{}
		pids = b.arg([]int64{1})
		if err := buildIssueSearch(b, &issueFilter{Query: q}, pids); err != nil {
			t.Fatal(err)
		}
		if b.events != want {
			t.Errorf("%q: events %v, want %v", q, b.events, want)
		}
	}
	b = &sqlBuilder{}
	pids = b.arg([]int64{1})
	if err := buildIssueSearch(b, &issueFilter{Environments: []string{"prod"}}, pids); err != nil || !b.events {
		t.Errorf("environment selection: %v %v", err, b.events)
	}
}

func TestSearchLimitsAPI(t *testing.T) {
	e := newEnv(t)
	id, _ := e.send(ev{fingerprint: "a", user: "u1"})
	short := e.issue(id).ShortID
	sess := e.session(e.owner)
	tok := e.token(e.member, true)

	ok20 := short + strings.Repeat(" level:error", 19)
	for _, c := range []struct {
		query string
		code  int
	}{
		{ok20, 200},
		{ok20 + " level:error", 400},
		{strings.Repeat("a", 1001), 400},
	} {
		q := url.QueryEscape(c.query)
		rec := e.call("GET", "/ui-api/orgs/acme/issues?query="+q, sess, nil)
		if rec.Code != c.code {
			t.Errorf("ui-api %d terms: %d %s, want %d", len(tokenizeSearch(c.query)), rec.Code, rec.Body, c.code)
		}
		if c.code == 400 && decode[map[string]string](t, rec)["detail"] == "" {
			t.Errorf("ui-api: no detail in %s", rec.Body)
		}
		if c.code == 200 {
			if got := decode[apiIssueList](t, rec); got.Total != 1 {
				t.Errorf("20 terms: total %d", got.Total)
			}
		}
		rec = e.call("GET", "/api/0/organizations/acme/issues/?query="+q, "", nil, "Authorization", "Bearer "+tok)
		if rec.Code != c.code {
			t.Errorf("api/0 read-only token: %d %s, want %d", rec.Code, rec.Body, c.code)
		}
		if c.code == 400 && !strings.Contains(decode[map[string]string](t, rec)["detail"], "at most") {
			t.Errorf("api/0: detail %s", rec.Body)
		}
		text, isErr := e.mcpTool(e.owner, "search_issues", map[string]any{"query": c.query})
		if isErr != (c.code != 200) {
			t.Errorf("mcp: isError %v: %q", isErr, text)
		}
		if isErr && !strings.Contains(text, "at most") {
			t.Errorf("mcp message: %q", text)
		}
	}
}

// A search whose statements exceed the timeout fails fast with a clean error
// instead of holding the connection. The issues table is locked by another
// transaction so that the lock wait runs into the statement timeout.
func TestSearchTimeout(t *testing.T) {
	e := newEnv(t)
	e.send(ev{fingerprint: "a", user: "u1"})
	sess := e.session(e.owner)
	e.s.cfg.SearchTimeout = 200 * time.Millisecond
	ctx := context.Background()

	lock, err := e.s.pool.Begin(ctx)
	e.must(err)
	_, err = lock.Exec(ctx, `LOCK TABLE issues IN ACCESS EXCLUSIVE MODE`)
	e.must(err)

	start := time.Now()
	rec := e.call("GET", "/ui-api/orgs/acme/issues?query=user:*u*", sess, nil)
	if rec.Code != 503 || !strings.Contains(decode[map[string]string](t, rec)["detail"], "too expensive") {
		t.Errorf("ui-api: %d %s, want 503", rec.Code, rec.Body)
	}
	rec = e.call("GET", "/api/0/organizations/acme/issues/?query=user:*u*", "", nil, "Authorization", "Bearer "+e.token(e.owner, true))
	if rec.Code != 503 || !strings.Contains(decode[map[string]string](t, rec)["detail"], "too expensive") {
		t.Errorf("api/0: %d %s, want 503", rec.Code, rec.Body)
	}
	if text, isErr := e.mcpTool(e.owner, "search_issues", map[string]any{"query": "user:*u*"}); !isErr || !strings.Contains(text, "too expensive") {
		t.Errorf("mcp: isError %v %q", isErr, text)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("timeouts took %v", d)
	}
	e.must(lock.Rollback(ctx))

	// The timeout (and jit = off) is local to the search transaction:
	// pooled connections keep the server settings.
	var v, jit, wantJIT string
	e.must(e.s.pool.QueryRow(ctx, `SELECT reset_val FROM pg_settings WHERE name = 'jit'`).Scan(&wantJIT))
	for range 5 {
		e.must(e.s.pool.QueryRow(ctx, `SELECT current_setting('statement_timeout'), current_setting('jit')`).Scan(&v, &jit))
		if v != "0" || jit != wantJIT {
			t.Fatalf("search settings leaked into the pool: statement_timeout %s, jit %s", v, jit)
		}
	}
	if got := decode[apiIssueList](t, e.call("GET", "/ui-api/orgs/acme/issues?query=user:*u*", sess, nil)); got.Total != 1 {
		t.Fatalf("after lock: total %d", got.Total)
	}
}

// Event conditions only look at events of the search period (or, without
// period, of the retention period).
func TestSearchEventPeriod(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.owner)
	id, _ := e.send(ev{fingerprint: "a", user: "old-user", tags: map[string]string{"browser": "Firefox"}})
	e.send(ev{fingerprint: "a", user: "new-user"})
	e.exec(`UPDATE events SET received_at = now() - interval '10 days' WHERE issue_id=$1 AND user_key LIKE '%old-user%'`, id)

	total := func(q string) int64 {
		return decode[apiIssueList](t, e.call("GET", "/ui-api/orgs/acme/issues?"+q, sess, nil)).Total
	}
	for q, want := range map[string]int64{
		"query=user:old-user":                 1,
		"query=user:old-user&period=7d":       0,
		"query=user:new-user&period=7d":       1,
		"query=browser:fire*":                 1,
		"query=browser:fire*&period=7d":       0,
		"query=!user:old-user&period=7d":      1,
		"query=user:*-user":                   1,
		"query=user:new-user+browser:fire*":   0, // both on the same event
		"query=user:old-user+browser:fire*":   1,
		"query=user:old-user+browser:Firefox": 1,
		"query=user:old-user+!browser:fire*":  0,
	} {
		if got := total(q); got != want {
			t.Errorf("%s: total %d, want %d", q, got, want)
		}
	}
	// Without period the bound is the retention period; unlimited retention
	// (FAULTLINE_RETENTION_DAYS=0, the test default) means no bound.
	e.exec(`UPDATE events SET received_at = now() - interval '100 days' WHERE issue_id=$1 AND user_key LIKE '%old-user%'`, id)
	if got := total("query=user:old-user"); got != 1 {
		t.Errorf("unlimited retention: event older than 90 days not matched: %d", got)
	}
	e.s.cfg.RetentionDays = 90
	if got := total("query=user:old-user"); got != 0 {
		t.Errorf("retention 90 days: event older than 90 days matched: %d", got)
	}
	e.s.cfg.RetentionDays = 365
	if got := total("query=user:old-user"); got != 1 {
		t.Errorf("retention 365 days: %d", got)
	}
}

func TestParseSearchRejectsInvalidText(t *testing.T) {
	for _, q := range []string{"boom\x00", "user:\x00x", "\xff\xfe"} {
		if _, err := parseSearch(q); err == nil {
			t.Errorf("%q accepted", q)
		}
	}
	e := newEnv(t)
	e.send(ev{fingerprint: "a"})
	sess := e.session(e.owner)
	for _, q := range []string{"boom\x00", "tag:a\x00b", "\xff"} {
		rec := e.call("GET", "/ui-api/orgs/acme/issues?query="+url.QueryEscape(q), sess, nil)
		if rec.Code != 400 || decode[map[string]string](t, rec)["detail"] == "" {
			t.Errorf("ui-api %q: %d %s, want 400", q, rec.Code, rec.Body)
		}
		rec = e.call("GET", "/api/0/organizations/acme/issues/?query="+url.QueryEscape(q), "", nil, "Authorization", "Bearer "+e.token(e.owner, true))
		if rec.Code != 400 {
			t.Errorf("api/0 %q: %d %s, want 400", q, rec.Code, rec.Body)
		}
		if !utf8.ValidString(q) {
			continue // JSON (MCP) carries no invalid UTF-8
		}
		if text, isErr := e.mcpTool(e.owner, "search_issues", map[string]any{"query": q}); !isErr || !strings.Contains(text, "invalid query") {
			t.Errorf("mcp %q: isError %v %q", q, isErr, text)
		}
	}
}

// %, _ and \ in a search value are literal characters, only * is a wildcard.
func TestSearchILikeEscaping(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.owner)
	for _, v := range []string{`a%b`, `a_b`, `a\b`, `axb`} {
		e.send(ev{fingerprint: "fp " + v, user: "u-" + v, tags: map[string]string{"path": v}})
	}
	total := func(q string) int64 {
		rec := e.call("GET", "/ui-api/orgs/acme/issues?query="+url.QueryEscape(q), sess, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", q, rec.Code, rec.Body)
		}
		return decode[apiIssueList](t, rec).Total
	}
	for q, want := range map[string]int64{
		`path:a%*`:        1,
		`path:a_*`:        1,
		`path:a\*`:        1,
		`path:a*b`:        4,
		`path:a%b`:        1, // exact tag
		`user:u-a%b`:      1,
		`user:u-a_b`:      1,
		`user:u-a\b`:      1,
		`user:u-a*b`:      4,
		`user.id:u-a_*`:   1,
		`"boom fp a%b"`:   1,
		`"boom fp a_b"`:   1,
		`"boom fp a\b"`:   1,
		`error.value:a_b`: 1,
		`%`:               1,
		`_`:               1,
		`\`:               1,
	} {
		if got := total(q); got != want {
			t.Errorf("%s: total %d, want %d", q, got, want)
		}
	}
}

// Positive event conditions of a search must match the same event, issue
// conditions (title, level, …) the issue; negated event conditions exclude
// the issue if any event of the period matches.
func TestSearchSameEvent(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.owner)
	id, _ := e.send(ev{fingerprint: "a", environment: "prod", user: "jane", tags: map[string]string{"browser": "Firefox", "os": "Linux"}})
	e.send(ev{fingerprint: "a", environment: "staging", user: "joe", tags: map[string]string{"browser": "Chrome", "os": "Windows", "device": "phone"}})
	e.exec(`UPDATE events SET message = 'alpha' WHERE issue_id=$1 AND environment = 'prod'`, id)
	e.exec(`UPDATE events SET message = 'beta' WHERE issue_id=$1 AND environment = 'staging'`, id)
	// A second issue without events in the 7d period.
	old, _ := e.send(ev{fingerprint: "b", environment: "prod", tags: map[string]string{"browser": "Firefox"}})
	e.exec(`UPDATE events SET received_at = now() - interval '10 days', message = 'alpha' WHERE issue_id=$1`, old)

	total := func(q string, extra ...string) int64 {
		path := "/ui-api/orgs/acme/issues?query=" + url.QueryEscape(q) + strings.Join(extra, "")
		rec := e.call("GET", path, sess, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", q, rec.Code, rec.Body)
		}
		return decode[apiIssueList](t, rec).Total
	}
	for _, c := range []struct {
		q    string
		want int64
	}{
		// single conditions (unchanged)
		{"browser:Firefox", 2}, {"os:Win*", 1}, {"has:device", 1}, {"environment:staging", 1},
		{"alpha", 2}, {"beta", 1}, {"!beta", 1}, {"user:jo*", 1}, {"release:latest", 0},
		// exact tags on the same / different events
		{"browser:Firefox os:Linux", 1}, {"browser:Firefox os:Windows", 0},
		// exact + wildcard tag
		{"browser:Firefox os:Lin*", 1}, {"browser:Firefox os:Win*", 0}, {"browser:Chr* os:Windows", 1},
		// has:, environment, user
		{"has:device browser:Chrome", 1}, {"has:device browser:Firefox", 0},
		{"environment:prod browser:Firefox os:Linux", 1}, {"environment:prod browser:Chrome", 0},
		{"environment:staging user:joe", 1}, {"environment:staging user:jane", 0},
		// free text: event message on the same event, issue title on any
		{"alpha browser:Firefox", 2}, {"alpha browser:Chrome", 0}, {"boom browser:Chrome", 1},
		{"alpha beta", 0}, {"boom alpha", 2}, {"error.value:alpha os:Windows", 0}, {"error.value:beta os:Windows", 1},
		// issue conditions combine with event conditions as before
		{"level:error browser:Chrome", 1}, {"is:unresolved os:Windows has:device", 1},
		// negated event conditions look at all events of the issue in the period
		{"browser:Firefox !os:Win*", 1}, {"browser:Firefox !os:Windows", 1}, {"!has:device", 1},
		// several free-text terms: all on the issue, or each on the issue or the same event
		{"TypeError boom", 2}, {"TypeError alpha", 2}, {"TypeError beta", 1}, {"boom alpha beta", 0}, {"WEB-1 alpha", 1},
		{"WEB-1 beta", 1}, {"WEB-2 alpha", 1}, {"WEB-2 beta", 0}, {"WEB-1 WEB-2", 0}, {"alpha error.value:alpha", 2},
		{"alpha beta environment:prod", 0}, {"alpha boom environment:prod", 2}, {"beta boom environment:prod", 0},
	} {
		if got := total(c.q); got != c.want {
			t.Errorf("%s: total %d, want %d", c.q, got, c.want)
		}
	}
	// Within a period only events of the period count, also for exact tags,
	// has:, environment and the message part of free text.
	for _, c := range []struct {
		q    string
		want int64
	}{
		{"browser:Firefox", 1}, {"alpha", 1}, {"environment:prod", 1}, {"has:browser", 1},
		// b matches by title (issue level), its only event is outside the period
		{"\"boom b\"", 1}, {"\"boom b\" browser:Firefox", 0}, {"WEB-2 alpha", 0}, {"WEB-1 alpha", 1},
	} {
		if got := total(c.q, "&period=7d"); got != c.want {
			t.Errorf("%s (7d): total %d, want %d", c.q, got, c.want)
		}
	}
	// The environment selection constrains the events like environment:
	// (same event, within the period).
	for _, c := range []struct {
		q, extra string
		want     int64
	}{
		{"", "&environment=prod", 2}, {"", "&environment=prod&period=7d", 1}, {"", "&environment=staging", 1},
		{"beta", "&environment=prod", 0}, {"beta", "&environment=staging", 1}, {"alpha", "&environment=prod", 2},
		{"browser:Chrome", "&environment=prod", 0}, {"browser:Chrome", "&environment=prod&environment=staging", 1},
		{"\"boom b\"", "&environment=prod&period=7d", 0},
	} {
		if got := total(c.q, c.extra); got != c.want {
			t.Errorf("%q %s: total %d, want %d", c.q, c.extra, got, c.want)
		}
	}
}

// The event part of several free-text terms, and of free text next to
// event conditions, must not run as a correlated subquery per issue: that
// visits the events of every candidate issue without the trigram index (21 s
// instead of 90 ms on 1.5M events). With a few hundred issues a correlated
// subplan shows up as more than one loop over events.
func TestSearchPlanNoCorrelatedEventScan(t *testing.T) {
	e := newEnv(t)
	e.exec(`INSERT INTO issues (project_id, short_num, fingerprint, title, culprit, metadata, first_seen, last_seen, times_seen)
		SELECT $1, 100 + g, 'perf' || g, 'TypeError in handler ' || g, 'mod.f' || g, jsonb_build_object('value', 'v' || g), now(), now(), 3
		FROM generate_series(1, 200) g`, e.project)
	e.exec(`INSERT INTO events (event_id, project_id, issue_id, received_at, timestamp, level, environment, title, message, user_key, tags, data)
		SELECT gen_random_uuid(), i.project_id, i.id, now(), now(), 'error', (ARRAY['production', 'staging'])[1 + g % 2], i.title,
			'msg ' || md5(i.id || '-' || g) || CASE WHEN (i.id + g) % 97 = 0 THEN ' boom' ELSE '' END || CASE WHEN (i.id + g) % 89 = 0 THEN ' bang' ELSE '' END,
			'u' || g, jsonb_build_object('browser', 'Chrome'), '{}'
		FROM issues i CROSS JOIN generate_series(1, 100) g WHERE i.project_id = $1`, e.project)
	e.exec(`ANALYZE issues`)
	e.exec(`ANALYZE events`)

	type node struct {
		NodeType    string  `json:"Node Type"`
		Relation    string  `json:"Relation Name"`
		Parent      string  `json:"Parent Relationship"`
		SubplanName string  `json:"Subplan Name"`
		ActualLoops float64 `json:"Actual Loops"`
		Filter      string  `json:"Filter"`
		Recheck     string  `json:"Recheck Cond"`
		IndexCond   string  `json:"Index Cond"`
		Plans       []node  `json:"Plans"`
	}
	// correlated lists scans of events inside a subplan that run more than
	// once; messageScan reports whether an events scan checks the message
	// on its own (not ORed with issue columns), so that an index on the
	// message can select the candidate events.
	var correlated []string
	var messageScan bool
	var walk func(n node, inSubplan string)
	walk = func(n node, inSubplan string) {
		if n.Parent == "SubPlan" {
			inSubplan = n.SubplanName
		}
		if n.Relation == "events" {
			if inSubplan != "" && n.ActualLoops > 1 {
				correlated = append(correlated, fmt.Sprintf("%s: %s on events, %v loops", inSubplan, n.NodeType, n.ActualLoops))
			}
			for _, c := range []string{n.Filter, n.Recheck, n.IndexCond} {
				if strings.Contains(c, "message ~~*") && !strings.Contains(c, "title") {
					messageScan = true
				}
			}
		}
		for _, c := range n.Plans {
			walk(c, inSubplan)
		}
	}
	// The issue parts of these terms match no issue, so no per-issue
	// subquery is needed at all.
	for _, q := range []string{"boom bang", "boom bang crash", "WEB-1 boom", "error.value:boom bang",
		"boom environment:production", "boom bang browser:Chrome", "boom environment:production browser:Chrome"} {
		for _, since := range []time.Time{{}, time.Now().Add(-24 * time.Hour)} {
			f := issueFilter{ProjectIDs: []int64{e.project}, Query: q, Since: since}
			b, cond, err := e.s.issueSearchSQL(&f)
			e.must(err)
			var out []byte
			e.must(e.s.pool.QueryRow(context.Background(), `EXPLAIN (ANALYZE, FORMAT JSON) SELECT count(*) FROM issues i JOIN projects p ON p.id = i.project_id`+cond, b.args...).Scan(&out))
			var plans []struct{ Plan node }
			e.must(json.Unmarshal(out, &plans))
			correlated, messageScan = nil, false
			walk(plans[0].Plan, "")
			if len(correlated) > 0 {
				t.Errorf("%q (period %v): correlated scan of events: %v\n%s", q, !since.IsZero(), correlated, out)
			}
			if !messageScan {
				t.Errorf("%q (period %v): no scan selects events by message:\n%s", q, !since.IsZero(), out)
			}
		}
	}
}

// One user runs at most searchPerUser expensive searches at a time; others
// still get the remaining slots, and plain issue lists need no slot at all.
func TestSearchPerUserLimit(t *testing.T) {
	e := newEnv(t)
	e.send(ev{fingerprint: "a", user: "u1"})
	sess := e.session(e.owner)
	other := e.session(e.user("other@example.com", "Otto Other", "member"))
	e.s.searchSlots = make(chan struct{}, searchPerUser+1)
	e.s.searchWait = 100 * time.Millisecond
	e.s.cfg.SearchTimeout = 3 * time.Second
	unlock := e.lockIssues()

	var wg sync.WaitGroup
	search := func(sess string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.call("GET", "/ui-api/orgs/acme/issues?query=user:u1", sess, nil)
		}()
	}
	waitSlots := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); len(e.s.searchSlots) < n && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		if len(e.s.searchSlots) != n {
			t.Fatalf("slots taken: %d, want %d", len(e.s.searchSlots), n)
		}
	}
	for range searchPerUser {
		search(sess)
	}
	waitSlots(searchPerUser)
	// The owner is at their limit although a global slot is free.
	if rec := e.call("GET", "/ui-api/orgs/acme/issues?query=user:u1", sess, nil); rec.Code != 503 {
		t.Errorf("owner beyond the per-user limit: %d %s", rec.Code, rec.Body)
	}
	if len(e.s.searchSlots) != searchPerUser {
		t.Errorf("a waiting search holds a global slot: %d", len(e.s.searchSlots))
	}
	// Another user gets the free slot.
	search(other)
	waitSlots(searchPerUser + 1)
	unlock()
	wg.Wait()
	if len(e.s.searchSlots) != 0 || len(e.s.userSearches.users) != 0 {
		t.Errorf("slots not released: %d global, %v users", len(e.s.searchSlots), e.s.userSearches.users)
	}

	// All slots taken: a list without event conditions still answers.
	for range cap(e.s.searchSlots) {
		e.s.searchSlots <- struct{}{}
	}
	defer func() {
		for range cap(e.s.searchSlots) {
			<-e.s.searchSlots
		}
	}()
	for _, q := range []string{"", "is:unresolved", "level:error firstSeen:-24h"} {
		if rec := e.call("GET", "/ui-api/orgs/acme/issues?query="+url.QueryEscape(q), sess, nil); rec.Code != 200 {
			t.Errorf("plain list %q while busy: %d %s", q, rec.Code, rec.Body)
		}
	}
	if rec := e.call("GET", "/ui-api/orgs/acme/issues?query=boom", sess, nil); rec.Code != 503 {
		t.Errorf("free text while busy: %d", rec.Code)
	}
}

// A client that goes away during any other request is no server error
// either: with CancelOnContext the statement fails with 57014.
func TestClientCancelOtherHandler(t *testing.T) {
	e := newEnv(t)
	e.send(ev{fingerprint: "a"})
	sess := e.session(e.owner)
	e.lockIssues()

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	req := httptest.NewRequest("GET", "/ui-api/orgs/acme/counts", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	ctx, cancel := context.WithCancel(req.Context())
	time.AfterFunc(150*time.Millisecond, cancel)
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req.WithContext(ctx))
	if rec.Code != 499 {
		t.Errorf("%d %s, want 499", rec.Code, rec.Body)
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("client cancel logged as error:\n%s", logs.String())
	}
}

// Another organization stays invisible, even with a query the limits reject.
func TestSearchForeignOrgTooLong(t *testing.T) {
	e := newEnv(t)
	e.send(ev{fingerprint: "a"})
	e.exec(`INSERT INTO organizations (slug, name) VALUES ('other', 'Other')`)
	sess := e.session(e.owner)
	long := url.QueryEscape(strings.Repeat("a", 1001))
	if rec := e.call("GET", "/ui-api/orgs/other/issues?query="+long, sess, nil); rec.Code != 404 {
		t.Errorf("ui-api: %d %s, want 404", rec.Code, rec.Body)
	}
	if rec := e.call("GET", "/api/0/organizations/other/issues/?query="+long, "", nil, "Authorization", "Bearer "+e.token(e.owner, true)); rec.Code != 404 {
		t.Errorf("api/0: %d %s, want 404", rec.Code, rec.Body)
	}
	if text, isErr := e.mcpTool(e.owner, "search_issues", map[string]any{"org": "other", "query": strings.Repeat("a", 1001)}); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("mcp: isError %v %q", isErr, text)
	}
}

func TestSearchConcurrencyDefault(t *testing.T) {
	if n := searchConcurrency(&config.Config{SearchConcurrency: 3}, nil); n != 3 {
		t.Errorf("configured: %d", n)
	}
	if n := searchConcurrency(&config.Config{}, nil); n != searchPerUser {
		t.Errorf("no pool: %d, want at least the per-user limit %d", n, searchPerUser)
	}
	e := newEnv(t)
	want := max(searchPerUser, int(e.s.pool.Config().MaxConns)/2)
	if n := cap(e.s.searchSlots); n != want {
		t.Errorf("slots %d, want %d (half the pool)", n, want)
	}
}

// activeSearches counts statements of the search on the server.
func (e *env) activeSearches() int {
	var n int
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid() AND state = 'active' AND query LIKE '%FROM issues i JOIN projects p%'`).Scan(&n))
	return n
}

// lockIssues holds an ACCESS EXCLUSIVE lock on issues until the test ends,
// so that searches wait.
func (e *env) lockIssues() (unlock func()) {
	ctx := context.Background()
	lock, err := e.s.pool.Begin(ctx)
	e.must(err)
	_, err = lock.Exec(ctx, `LOCK TABLE issues IN ACCESS EXCLUSIVE MODE`)
	e.must(err)
	var once sync.Once
	unlock = func() { once.Do(func() { lock.Rollback(ctx) }) }
	e.t.Cleanup(unlock)
	return unlock
}

// Searches beyond the limit wait briefly, then get 503; the pool keeps free
// connections for ingest and the rest of the API.
func TestSearchConcurrencyLimit(t *testing.T) {
	e := newEnv(t)
	e.send(ev{fingerprint: "a", user: "u1"})
	sess := e.session(e.owner)
	tok := e.token(e.owner, true)
	e.s.searchSlots = make(chan struct{}, 2)
	e.s.searchWait = 100 * time.Millisecond
	e.s.cfg.SearchTimeout = 3 * time.Second
	unlock := e.lockIssues()

	// Two searches take the slots and wait for the lock.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.call("GET", "/ui-api/orgs/acme/issues?query=user:u1", sess, nil).Code
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(e.s.searchSlots) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(e.s.searchSlots) != 2 {
		t.Fatalf("slots taken: %d", len(e.s.searchSlots))
	}

	start := time.Now()
	rec := e.call("GET", "/ui-api/orgs/acme/issues?query=user:u1", sess, nil)
	if rec.Code != 503 || !strings.Contains(decode[map[string]string](t, rec)["detail"], "too many searches") {
		t.Errorf("ui-api: %d %s, want 503", rec.Code, rec.Body)
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > time.Second {
		t.Errorf("busy answer after %v, want the wait of 100ms", d)
	}
	if rec := e.call("GET", "/api/0/organizations/acme/issues/?query=user:u1", "", nil, "Authorization", "Bearer "+tok); rec.Code != 503 {
		t.Errorf("api/0: %d %s, want 503", rec.Code, rec.Body)
	}
	if text, isErr := e.mcpTool(e.owner, "search_issues", map[string]any{"query": "user:u1"}); !isErr || !strings.Contains(text, "too many searches") {
		t.Errorf("mcp: isError %v %q", isErr, text)
	}
	// Invalid queries are rejected without a slot.
	if rec := e.call("GET", "/ui-api/orgs/acme/issues?query="+url.QueryEscape(terms(21)), sess, nil); rec.Code != 400 {
		t.Errorf("invalid query while busy: %d", rec.Code)
	}
	// Other database work still gets a connection right away.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var one int
	if err := e.s.pool.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil {
		t.Errorf("pool starved: %v", err)
	}
	if st := e.s.pool.Stat(); st.AcquiredConns() > 3 {
		t.Errorf("%d connections in use, want at most 2 searches + lock", st.AcquiredConns())
	}

	// A search waiting for a slot gets it when one frees up.
	e.s.searchWait = 5 * time.Second
	done := make(chan int)
	go func() { done <- e.call("GET", "/ui-api/orgs/acme/issues?query=user:u1", sess, nil).Code }()
	time.Sleep(50 * time.Millisecond)
	unlock()
	wg.Wait()
	if code := <-done; code != 200 {
		t.Errorf("queued search: %d", code)
	}
	if codes[0] != 200 || codes[1] != 200 {
		t.Errorf("running searches: %v", codes)
	}
	if len(e.s.searchSlots) != 0 {
		t.Errorf("%d slots not released", len(e.s.searchSlots))
	}
}

// One deadline covers the whole search; it cancels the statement on the
// server before the statement_timeout backstop (deadline + 1s) fires.
func TestSearchDeadline(t *testing.T) {
	e := newEnv(t)
	e.send(ev{fingerprint: "a", user: "u1"})
	sess := e.session(e.owner)
	e.s.cfg.SearchTimeout = 200 * time.Millisecond
	e.lockIssues()

	start := time.Now()
	rec := e.call("GET", "/ui-api/orgs/acme/issues?query=user:u1", sess, nil)
	d := time.Since(start)
	if rec.Code != 503 || !strings.Contains(decode[map[string]string](t, rec)["detail"], "too expensive") {
		t.Errorf("%d %s, want 503", rec.Code, rec.Body)
	}
	if d > time.Second {
		t.Errorf("answer after %v: deadline not applied (statement_timeout would be 1.2s)", d)
	}
	waitNoActiveSearch(t, e)
	if n := e.s.pool.Stat().AcquiredConns(); n != 1 {
		t.Errorf("%d connections in use, want only the lock", n)
	}
}

func waitNoActiveSearch(t *testing.T, e *env) {
	t.Helper()
	for range 50 {
		if e.activeSearches() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("search statement still running on the server: %d", e.activeSearches())
}

// A client that goes away is no server error: no ERROR log, 499, the
// statement is cancelled and the connection returns to the pool.
func TestSearchClientCancel(t *testing.T) {
	e := newEnv(t)
	e.send(ev{fingerprint: "a", user: "u1"})
	sess := e.session(e.owner)
	e.s.cfg.SearchTimeout = 5 * time.Second
	e.lockIssues()

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	run := func(req *http.Request) *httptest.ResponseRecorder {
		ctx, cancel := context.WithCancel(req.Context())
		time.AfterFunc(150*time.Millisecond, cancel)
		req = req.WithContext(ctx)
		req.Header.Set("X-Faultline-CSRF", "1")
		rec := httptest.NewRecorder()
		start := time.Now()
		e.s.Handler().ServeHTTP(rec, req)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: cancelled request took %v", req.URL.Path, d)
		}
		return rec
	}
	req := httptest.NewRequest("GET", "/ui-api/orgs/acme/issues?query=user:u1", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	if rec := run(req); rec.Code != 499 {
		t.Errorf("ui-api: %d %s, want 499", rec.Code, rec.Body)
	}
	req = httptest.NewRequest("GET", "/api/0/organizations/acme/issues/?query=user:u1", nil)
	req.Header.Set("Authorization", "Bearer "+e.token(e.owner, true))
	if rec := run(req); rec.Code != 499 {
		t.Errorf("api/0: %d %s, want 499", rec.Code, rec.Body)
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("client cancel logged as error:\n%s", logs.String())
	}
	waitNoActiveSearch(t, e)
	if n := e.s.pool.Stat().AcquiredConns(); n != 1 {
		t.Errorf("%d connections in use, want only the lock", n)
	}
	if len(e.s.searchSlots) != 0 {
		t.Errorf("%d slots not released", len(e.s.searchSlots))
	}
}
