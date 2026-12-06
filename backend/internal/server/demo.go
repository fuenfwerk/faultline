package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"time"

	"faultline/internal/ingest"
)

// Demo data for development (FAULTLINE_DEMO_DATA=true): on an instance without
// projects it creates an organization with teammates, two projects, releases,
// ~30 days of errors and transactions, workflow history and user feedback.
// Everything goes through the regular ingest pipeline.

const demoPassword = "faultline"

type demoIssue struct {
	project     string // webshop | api
	typ, value  string // exception (empty typ: plain log message)
	file, fn    string
	line        int
	context     string
	level       string
	firstDays   float64 // first seen, days ago
	lastDays    float64 // last seen, days ago
	events      int
	users       int
	releases    []string
	environment string
}

var demoIssues = []demoIssue{
	{"webshop", "TypeError", "Cannot read properties of undefined (reading 'id')", "src/checkout/submitOrder.ts", "submitOrder", 42,
		"  const customerId = session.customer.id;", "error", 21, 0, 240, 90, []string{"1.4.0", "1.4.1"}, "production"},
	{"webshop", "ChunkLoadError", "Loading chunk 812 failed.", "src/router.ts", "loadRoute", 17,
		"  return import(`./pages/${name}.tsx`);", "error", 28, 9, 60, 40, []string{"1.3.0"}, "production"},
	{"webshop", "NetworkError", "NetworkError when attempting to fetch resource.", "src/api/client.ts", "request", 88,
		"  const res = await fetch(url, init);", "warning", 30, 0, 180, 110, []string{"1.3.0", "1.4.0", "1.4.1"}, "production"},
	{"webshop", "ReferenceError", "gtag is not defined", "src/analytics.ts", "track", 9,
		"  gtag('event', name, params);", "error", 14, 1, 35, 30, []string{"1.4.0"}, "production"},
	{"webshop", "RangeError", "Maximum call stack size exceeded", "src/catalog/categoryTree.ts", "walk", 23,
		"  return node.children.flatMap((c) => walk(c, depth + 1));", "fatal", 0.15, 0, 9, 4, []string{"1.4.1"}, "production"},
	{"webshop", "SyntaxError", "Unexpected token '<', \"<!DOCTYPE \"... is not valid JSON", "src/api/client.ts", "parseResponse", 104,
		"  return JSON.parse(text);", "error", 18, 0, 45, 25, []string{"1.4.0", "1.4.1"}, "staging"},
	{"api", "OperationalError", "could not connect to server: Connection refused", "app/db.py", "connect", 31,
		"    conn = psycopg2.connect(dsn, connect_timeout=3)", "fatal", 1.2, 0.9, 70, 55, []string{"2.8.0"}, "production"},
	{"api", "KeyError", "'customer_id'", "app/orders/views.py", "create_order", 57,
		"    customer = payload[\"customer_id\"]", "error", 9, 0, 85, 34, []string{"2.7.3", "2.8.0"}, "production"},
	{"api", "TimeoutError", "Payment provider did not respond within 10s", "app/payments/client.py", "charge", 112,
		"        resp = self.session.post(url, json=body, timeout=10)", "error", 6, 0, 50, 41, []string{"2.8.0"}, "production"},
	{"api", "", "Slow query detected: 2418 ms (orders by customer)", "", "", 0, "", "warning", 12, 0, 65, 0, []string{"2.7.3", "2.8.0"}, "production"},
}

// SeedDemo fills an empty instance with demo data. It is a no-op once any project exists.
func (s *Server) SeedDemo(ctx context.Context, proc *ingest.Processor) error {
	var projects int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM projects`).Scan(&projects); err != nil || projects > 0 {
		return err
	}
	orgID, ok := s.defaultOrgID(ctx)
	if !ok {
		return fmt.Errorf("demo data: no default organization")
	}
	slog.Info("seeding demo data")
	s.pool.Exec(ctx, `UPDATE organizations SET name='Acme', slug='acme' WHERE id=$1`, orgID)
	var team int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'shop', 'Shop team') RETURNING id`, orgID).Scan(&team); err != nil {
		return err
	}

	// Users: the bootstrap admin (or a demo admin) plus two teammates.
	admin, err := s.demoUser(ctx, orgID, team, "admin@example.com", "Alex Admin", "owner", true)
	if err != nil {
		return err
	}
	dana, err := s.demoUser(ctx, orgID, team, "dana@example.com", "Dana Developer", "member", false)
	if err != nil {
		return err
	}
	if _, err := s.demoUser(ctx, orgID, team, "max@example.com", "Max Mustermann", "admin", false); err != nil {
		return err
	}

	ids := map[string]int64{}
	for _, p := range []struct{ slug, name, platform string }{{"webshop", "Webshop", "javascript-react"}, {"api", "Orders API", "python-django"}} {
		pr, err := s.createProject(ctx, orgID, p.name, p.slug, p.platform, []int64{team})
		if err != nil {
			return err
		}
		ids[p.slug] = pr.ID
	}
	now := time.Now()
	for _, r := range []struct {
		project, version string
		days             float64
	}{{"webshop", "1.3.0", 30}, {"webshop", "1.4.0", 16}, {"webshop", "1.4.1", 3}, {"api", "2.7.3", 25}, {"api", "2.8.0", 5}} {
		s.pool.Exec(ctx, `INSERT INTO releases (project_id, version, created_at) VALUES ($1, $2, $3)`,
			ids[r.project], r.project+"@"+r.version, now.Add(-time.Duration(r.days*24*float64(time.Hour))))
	}

	rng := rand.New(rand.NewPCG(42, 7))
	issueIDs := make([]int64, len(demoIssues))
	var feedbackEvent string
	for i, d := range demoIssues {
		for n := 0; n < d.events; n++ {
			// Skew towards recent days so charts trend upwards.
			age := d.lastDays + (d.firstDays-d.lastDays)*math.Pow(rng.Float64(), 1.6)
			if n == 0 {
				age = d.firstDays
			}
			ts := now.Add(-time.Duration(age * 24 * float64(time.Hour)))
			ev, eventID := demoEvent(rng, d, ts, n)
			b, _ := json.Marshal(ev)
			if err := proc.Process(ctx, ingest.Job{Kind: "event", ProjectID: ids[d.project], Payload: b, Received: ts}); err != nil {
				return err
			}
			if i == 0 && n == 3 {
				feedbackEvent = eventID
			}
		}
		s.pool.QueryRow(ctx, `SELECT issue_id FROM events ORDER BY id DESC LIMIT 1`).Scan(&issueIDs[i])
	}

	// Workflow history.
	assign := func(issue int, who string) {
		s.applyIssueUpdate(ctx, admin, orgID, []int64{issueIDs[issue]}, issueUpdate{Assignee: &who})
	}
	assign(0, fmt.Sprintf("user:%d", dana.ID))
	assign(7, fmt.Sprintf("team:%d", team))
	assign(8, fmt.Sprintf("user:%d", admin.ID))
	s.applyIssueUpdate(ctx, admin, orgID, []int64{issueIDs[1]}, issueUpdate{Status: "resolved", ResolveMode: "in_release", Release: "webshop@1.4.0"})
	s.applyIssueUpdate(ctx, admin, orgID, []int64{issueIDs[2]}, issueUpdate{Status: "ignored", IgnoreCount: 500})
	s.applyIssueUpdate(ctx, dana, orgID, []int64{issueIDs[3]}, issueUpdate{Status: "ignored"})
	s.applyIssueUpdate(ctx, admin, orgID, []int64{issueIDs[6]}, issueUpdate{Status: "resolved"})
	bookmark := true
	s.applyIssueUpdate(ctx, admin, orgID, []int64{issueIDs[0]}, issueUpdate{Bookmarked: &bookmark})
	note := func(issue int, u *User, text string, mentions ...UserRef) {
		s.logActivity(ctx, issueIDs[issue], &u.ID, "note", map[string]any{"text": text, "mentions": append([]UserRef{}, mentions...)})
	}
	note(0, admin, "@Dana Developer this started with 1.4.0 – guest checkouts have no customer on the session.",
		UserRef{ID: dana.ID, Name: dana.Name, Email: dana.Email})
	note(0, dana, "Reproduced. Fix is in review, will ship with 1.4.2.")
	note(8, admin, "Provider status page reports degraded performance. Retrying with backoff for now.")

	// A regression: resolved last week, broke again in the current release.
	s.applyIssueUpdate(ctx, admin, orgID, []int64{issueIDs[5]}, issueUpdate{Status: "resolved"})
	// Events accepted before the resolve do not regress an issue.
	s.pool.Exec(ctx, `UPDATE issues SET resolved_at = now() - interval '7 days' WHERE id=$1`, issueIDs[5])
	d := demoIssues[5]
	d.releases = []string{"1.4.1"}
	for n := 0; n < 4; n++ {
		ts := now.Add(-time.Duration(rng.Float64() * 6 * float64(time.Hour)))
		ev, _ := demoEvent(rng, d, ts, n)
		b, _ := json.Marshal(ev)
		proc.Process(ctx, ingest.Job{Kind: "event", ProjectID: ids["webshop"], Payload: b, Received: ts})
	}

	// User feedback.
	for _, f := range []struct{ name, email, text, event string }{
		{"Jana K.", "jana@example.org", "Clicked 'Buy now' and nothing happened. Tried twice.", feedbackEvent},
		{"Tom", "tom@example.org", "Page went blank after choosing PayPal.", feedbackEvent},
		{"", "", "Search results load very slowly today.", ""},
	} {
		b, _ := json.Marshal(map[string]any{"event_id": f.event, "name": f.name, "email": f.email, "comments": f.text})
		proc.Process(ctx, ingest.Job{Kind: "user_report", ProjectID: ids["webshop"], Payload: b, Received: now})
	}

	// Transactions for the performance views.
	for _, t := range []struct {
		project, name, op string
		median            float64 // ms
		count             int
	}{
		{"webshop", "/checkout", "pageload", 1400, 160}, {"webshop", "/products/:id", "pageload", 650, 260}, {"webshop", "/cart", "navigation", 320, 120},
		{"api", "POST /api/orders", "http.server", 180, 220}, {"api", "GET /api/products", "http.server", 45, 300},
	} {
		for n := 0; n < t.count; n++ {
			end := now.Add(-time.Duration(rng.Float64() * 7 * 24 * float64(time.Hour)))
			dur := t.median * math.Exp(rng.NormFloat64()*0.45)
			b, _ := json.Marshal(demoTransaction(rng, t.name, t.op, t.project, end, dur))
			proc.Process(ctx, ingest.Job{Kind: "transaction", ProjectID: ids[t.project], Payload: b, Received: end})
		}
	}

	// An alert rule to look at (disabled: there is no channel to deliver to in dev).
	var channel int64
	cfg, _ := json.Marshal(map[string]any{"to": "oncall@example.com", "members": false})
	if s.pool.QueryRow(ctx, `INSERT INTO alert_channels (org_id, name, type, config) VALUES ($1, 'On-call e-mail', 'email', $2) RETURNING id`,
		orgID, cfg).Scan(&channel) == nil {
		s.pool.Exec(ctx, `INSERT INTO alert_rules (org_id, name, enabled, project_ids, environment, conditions, filters, channel_ids, throttle_minutes)
			VALUES ($1, 'New errors in production', false, '{}', 'production', '{"firstSeen":true,"regression":true}', '{"levelMin":"error"}', $2, 30)`,
			orgID, []int64{channel})
	}
	slog.Info("demo data ready", "login", admin.Email, "password", demoPasswordHint(s, admin.Email))
	return nil
}

func demoPasswordHint(s *Server, email string) string {
	if email == s.cfg.AdminEmail {
		return "(FAULTLINE_ADMIN_PASSWORD)"
	}
	return demoPassword
}

// demoUser returns the existing user with this email (or, for the admin, the
// bootstrap admin) or creates one with the demo password.
func (s *Server) demoUser(ctx context.Context, orgID, team int64, email, name, role string, admin bool) (*User, error) {
	u := &User{Email: email, Name: name}
	if admin && s.cfg.AdminEmail != "" {
		u.Email = s.cfg.AdminEmail
	}
	err := s.pool.QueryRow(ctx, `SELECT id, name FROM users WHERE lower(email)=lower($1)`, u.Email).Scan(&u.ID, &u.Name)
	if err != nil {
		hash, err := hashPassword(demoPassword)
		if err != nil {
			return nil, err
		}
		if err := s.pool.QueryRow(ctx, `INSERT INTO users (email, name, password_hash, is_admin) VALUES ($1,$2,$3,$4) RETURNING id`,
			u.Email, name, hash, admin).Scan(&u.ID); err != nil {
			return nil, err
		}
	}
	s.pool.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,$3) ON CONFLICT (org_id, user_id) DO UPDATE SET role=EXCLUDED.role`, orgID, u.ID, role)
	s.pool.Exec(ctx, `INSERT INTO team_members (team_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, team, u.ID)
	return u, nil
}

var (
	demoBrowsers = []string{"Chrome 129", "Chrome 128", "Firefox 131", "Safari 18.0", "Edge 129"}
	demoOS       = []string{"Windows 11", "macOS 15.0", "iOS 18.0", "Android 14", "Ubuntu 24.04"}
)

func demoHex(rng *rand.Rand, n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[rng.IntN(16)]
	}
	return string(b)
}

func demoEvent(rng *rand.Rand, d demoIssue, ts time.Time, n int) (map[string]any, string) {
	id := demoHex(rng, 32)
	release := d.releases[rng.IntN(len(d.releases))]
	env := d.environment
	if rng.IntN(10) == 0 {
		env = "staging"
	}
	ev := map[string]any{
		"event_id": id, "timestamp": float64(ts.UnixMilli()) / 1000, "level": d.level, "environment": env,
		"release": d.project + "@" + release, "server_name": "web-" + fmt.Sprint(1+rng.IntN(3)),
	}
	if d.users > 0 {
		u := rng.IntN(d.users)
		ev["user"] = map[string]any{"id": fmt.Sprintf("u-%04d", u), "email": fmt.Sprintf("customer%d@example.org", u), "ip_address": fmt.Sprintf("203.0.113.%d", u%250)}
	}
	if d.project == "webshop" {
		ev["platform"] = "javascript"
		ev["tags"] = map[string]any{"browser": demoBrowsers[rng.IntN(len(demoBrowsers))], "os": demoOS[rng.IntN(len(demoOS))], "page": "/checkout"}
		ev["request"] = map[string]any{"url": "https://shop.example.com/checkout", "headers": map[string]any{"User-Agent": "Mozilla/5.0"}}
		ev["breadcrumbs"] = map[string]any{"values": []any{
			map[string]any{"timestamp": float64(ts.Add(-9*time.Second).UnixMilli()) / 1000, "category": "navigation", "data": map[string]any{"from": "/cart", "to": "/checkout"}},
			map[string]any{"timestamp": float64(ts.Add(-4*time.Second).UnixMilli()) / 1000, "category": "ui.click", "message": "button#place-order"},
			map[string]any{"timestamp": float64(ts.Add(-2*time.Second).UnixMilli()) / 1000, "category": "fetch", "data": map[string]any{"method": "POST", "url": "/api/orders", "status_code": 200}},
		}}
	} else {
		ev["platform"] = "python"
		ev["tags"] = map[string]any{"runtime": "CPython 3.12.6", "transaction": "orders.create", "worker": fmt.Sprint("gunicorn-", rng.IntN(8))}
		ev["contexts"] = map[string]any{"runtime": map[string]any{"name": "CPython", "version": "3.12.6"}}
		ev["modules"] = map[string]any{"django": "5.1.4", "gunicorn": "23.0.0", "psycopg": "3.2.3", "redis": "5.2.1", "requests": "2.32.3",
			"sentry-sdk": "2.19.2", "celery": "5.4.0", "urllib3": "2.2.3", "certifi": "2024.8.30", "idna": "3.10", "sqlparse": "0.5.3",
			"asgiref": "3.8.1", "kombu": "5.4.2", "billiard": "4.2.1", "vine": "5.1.0", "click": "8.1.7", "packaging": "24.2",
			"python-dateutil": "2.9.0", "six": "1.17.0", "charset-normalizer": "3.4.0", "typing-extensions": "4.12.2", "pydantic": "2.10.3"}
	}
	if d.typ == "" {
		ev["logentry"] = map[string]any{"message": d.value}
		ev["logger"] = "app.db"
		return ev, id
	}
	ext := ".ts"
	if d.project == "api" {
		ext = ".py"
	}
	frames := []any{
		map[string]any{"filename": "node_modules/framework/runtime" + ext, "function": "dispatch", "lineno": 2100, "in_app": false},
		map[string]any{"filename": d.file, "function": d.fn, "lineno": d.line, "in_app": true,
			"pre_context": []string{"", "// " + d.fn}, "context_line": d.context, "post_context": []string{"  // …", ""},
			"vars": map[string]any{"attempt": n%3 + 1}},
	}
	ev["exception"] = map[string]any{"values": []any{map[string]any{
		"type": d.typ, "value": d.value, "mechanism": map[string]any{"type": "generic", "handled": n%4 != 0},
		"stacktrace": map[string]any{"frames": frames},
	}}}
	return ev, id
}

func demoTransaction(rng *rand.Rand, name, op, project string, end time.Time, ms float64) map[string]any {
	start := end.Add(-time.Duration(ms * float64(time.Millisecond)))
	sec := func(t time.Time) float64 { return float64(t.UnixMicro()) / 1e6 }
	trace, root := demoHex(rng, 32), demoHex(rng, 16)
	status := "ok"
	if rng.IntN(25) == 0 {
		status = "internal_error"
	}
	var spans []any
	cursor := start
	for _, sp := range []struct {
		op, desc string
		share    float64
	}{{"http.client", "GET /api/session", 0.15}, {"db", "SELECT * FROM orders WHERE customer_id = %s", 0.35}, {"resource.script", "main.js", 0.2}} {
		d := time.Duration(ms * sp.share * float64(time.Millisecond))
		spans = append(spans, map[string]any{"span_id": demoHex(rng, 16), "parent_span_id": root, "trace_id": trace, "op": sp.op,
			"description": sp.desc, "start_timestamp": sec(cursor), "timestamp": sec(cursor.Add(d))})
		cursor = cursor.Add(d + time.Duration(ms*0.05*float64(time.Millisecond)))
	}
	return map[string]any{
		"type": "transaction", "event_id": demoHex(rng, 32), "transaction": name, "release": project + "@" + map[string]string{"webshop": "1.4.1", "api": "2.8.0"}[project],
		"environment": "production", "start_timestamp": sec(start), "timestamp": sec(end),
		"contexts": map[string]any{"trace": map[string]any{"trace_id": trace, "span_id": root, "op": op, "status": status}},
		"spans":    spans,
	}
}
