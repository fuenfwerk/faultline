package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/ingest"
)

// ---------- rule model ----------

type frequencyCond struct {
	Count   int64 `json:"count"`
	Minutes int   `json:"minutes"`
}

type ruleConditions struct {
	FirstSeen     bool           `json:"firstSeen"`
	Regression    bool           `json:"regression"`
	Reappeared    bool           `json:"reappeared"`
	EveryEvent    bool           `json:"everyEvent"`
	Frequency     *frequencyCond `json:"frequency"`
	UserFrequency *frequencyCond `json:"userFrequency"`
	// Security conditions, evaluated on SBOM analysis instead of events.
	Vulnerability  *vulnCond `json:"vulnerability"`
	KnownExploited bool      `json:"knownExploited"`
}

// vulnCond fires when a vulnerability of at least MinSeverity appears in
// the latest SBOM of a project (or comes back after it was fixed).
type vulnCond struct {
	MinSeverity string `json:"minSeverity"`
}

type tagFilter struct {
	Key   string `json:"key"`
	Op    string `json:"op"` // eq | ne | contains | not_contains | starts_with
	Value string `json:"value"`
}

type ruleFilters struct {
	LevelMin string      `json:"levelMin"`
	Tags     []tagFilter `json:"tags"`
}

type AlertRule struct {
	ID              int64          `json:"id"`
	OrgID           int64          `json:"-"`
	Name            string         `json:"name"`
	Enabled         bool           `json:"enabled"`
	ProjectIDs      []int64        `json:"projectIds"`
	Environment     string         `json:"environment"`
	Conditions      ruleConditions `json:"conditions"`
	Filters         ruleFilters    `json:"filters"`
	ChannelIDs      []int64        `json:"channelIds"`
	ThrottleMinutes int            `json:"throttleMinutes"`
	CreatedAt       time.Time      `json:"createdAt"`
	LastFiredAt     *time.Time     `json:"lastFiredAt"`
}

const ruleColumns = `id, org_id, name, enabled, project_ids, environment, conditions, filters, channel_ids, throttle_minutes, created_at, last_fired_at`

func scanRule(row pgx.Row) (*AlertRule, error) {
	r := &AlertRule{}
	var conds, filters []byte
	err := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.Enabled, &r.ProjectIDs, &r.Environment, &conds, &filters, &r.ChannelIDs,
		&r.ThrottleMinutes, &r.CreatedAt, &r.LastFiredAt)
	if err != nil {
		return nil, err
	}
	json.Unmarshal(conds, &r.Conditions)
	json.Unmarshal(filters, &r.Filters)
	return r, nil
}

var levelRank = map[string]int{"debug": 1, "info": 2, "warning": 3, "error": 4, "fatal": 5}

func (f ruleFilters) match(ev ingest.EventInfo) bool {
	if f.LevelMin != "" && levelRank[ev.Level] < levelRank[f.LevelMin] {
		return false
	}
	for _, t := range f.Tags {
		v, has := ev.Tags[t.Key]
		lv, lt := strings.ToLower(v), strings.ToLower(t.Value)
		ok := false
		switch t.Op {
		case "ne":
			ok = !has || v != t.Value
		case "contains":
			ok = has && strings.Contains(lv, lt)
		case "not_contains":
			ok = !has || !strings.Contains(lv, lt)
		case "starts_with":
			ok = has && strings.HasPrefix(lv, lt)
		default:
			ok = has && v == t.Value
		}
		if !ok {
			return false
		}
	}
	return true
}

// ---------- engine ----------

type ruleCacheEntry struct {
	rules   []*AlertRule
	expires time.Time
}

type alertEngine struct {
	mu    sync.Mutex
	cache map[int64]ruleCacheEntry // project id -> rules
	sem   chan struct{}
}

func newAlertEngine() *alertEngine {
	return &alertEngine{cache: map[int64]ruleCacheEntry{}, sem: make(chan struct{}, 8)}
}

func (e *alertEngine) invalidate() {
	e.mu.Lock()
	e.cache = map[int64]ruleCacheEntry{}
	e.mu.Unlock()
}

func (s *Server) rulesForProject(ctx context.Context, projectID int64) []*AlertRule {
	e := s.alerts
	e.mu.Lock()
	c, ok := e.cache[projectID]
	e.mu.Unlock()
	if ok && time.Now().Before(c.expires) {
		return c.rules
	}
	rows, err := s.pool.Query(ctx, `SELECT `+ruleColumns+` FROM alert_rules r
		WHERE r.enabled AND r.org_id = (SELECT org_id FROM projects WHERE id=$1)
		AND (cardinality(r.project_ids) = 0 OR $1 = ANY(r.project_ids))`, projectID)
	if err != nil {
		slog.Error("loading alert rules failed", "err", err)
		return nil
	}
	defer rows.Close()
	var rules []*AlertRule
	for rows.Next() {
		if r, err := scanRule(rows); err == nil {
			rules = append(rules, r)
		}
	}
	e.mu.Lock()
	e.cache[projectID] = ruleCacheEntry{rules: rules, expires: time.Now().Add(30 * time.Second)}
	e.mu.Unlock()
	return rules
}

// OnEvent implements ingest.EventHook. It runs on ingest workers, so all
// network delivery happens asynchronously.
func (s *Server) OnEvent(ctx context.Context, ev ingest.EventInfo) {
	s.publishEvent(ctx, ev)
	s.runAlerts(ctx, ev)
}

func (s *Server) runAlerts(ctx context.Context, ev ingest.EventInfo) {
	rules := s.rulesForProject(ctx, ev.ProjectID)
	if len(rules) == 0 {
		return
	}
	if ev.State == ingest.StateOngoing {
		// Resolved-but-not-regressed and ignored issues stay quiet.
		var status string
		if s.pool.QueryRow(ctx, `SELECT status FROM issues WHERE id=$1`, ev.IssueID).Scan(&status) != nil || status != "unresolved" {
			return
		}
	}
	for _, r := range rules {
		if r.Environment != "" && r.Environment != ev.Environment {
			continue
		}
		if !r.Filters.match(ev) {
			continue
		}
		reason := s.ruleReason(ctx, r, ev)
		if reason == "" {
			continue
		}
		if ev.State != ingest.StateNew && r.ThrottleMinutes > 0 {
			var recent bool
			s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM alert_history WHERE rule_id=$1 AND issue_id=$2
				AND fired_at > now() - make_interval(mins => $3))`, r.ID, ev.IssueID, r.ThrottleMinutes).Scan(&recent)
			if recent {
				continue
			}
		}
		s.fireRule(ctx, r, ev, reason)
	}
}

func (s *Server) ruleReason(ctx context.Context, r *AlertRule, ev ingest.EventInfo) string {
	c := r.Conditions
	switch {
	case c.FirstSeen && ev.State == ingest.StateNew:
		return "New issue"
	case c.Regression && ev.State == ingest.StateRegression:
		return "Regression"
	case c.Reappeared && ev.State == ingest.StateReappeared:
		return "Issue reappeared"
	}
	if f := c.Frequency; f != nil && f.Count > 0 && f.Minutes > 0 {
		var n int64
		s.pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE issue_id=$1 AND received_at > now() - make_interval(mins => $2)`,
			ev.IssueID, f.Minutes).Scan(&n)
		if n >= f.Count {
			return fmt.Sprintf("Seen %d+ times in %d min", f.Count, f.Minutes)
		}
	}
	if f := c.UserFrequency; f != nil && f.Count > 0 && f.Minutes > 0 {
		var n int64
		s.pool.QueryRow(ctx, `SELECT count(DISTINCT user_key) FROM events WHERE issue_id=$1 AND user_key <> ''
			AND received_at > now() - make_interval(mins => $2)`, ev.IssueID, f.Minutes).Scan(&n)
		if n >= f.Count {
			return fmt.Sprintf("Affected %d+ users in %d min", f.Count, f.Minutes)
		}
	}
	if c.EveryEvent {
		return "New event"
	}
	return ""
}

type deliveryResult struct {
	ChannelID int64  `json:"channelId"`
	Channel   string `json:"channel"`
	Type      string `json:"type"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
}

func (s *Server) fireRule(ctx context.Context, r *AlertRule, ev ingest.EventInfo, reason string) {
	var histID int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO alert_history (rule_id, issue_id, event_id, reason) VALUES ($1,$2,$3,$4) RETURNING id`,
		r.ID, ev.IssueID, uuidString(ev.EventID), reason).Scan(&histID); err != nil {
		slog.Error("recording alert failed", "err", err)
		return
	}
	s.pool.Exec(ctx, `UPDATE alert_rules SET last_fired_at=now() WHERE id=$1`, r.ID)
	go func() {
		s.alerts.sem <- struct{}{}
		defer func() { <-s.alerts.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		m, err := s.buildAlertMessage(ctx, r, ev, reason)
		if err != nil {
			slog.Error("building alert failed", "err", err)
			return
		}
		results := s.deliver(ctx, r.OrgID, r.ChannelIDs, m)
		b, _ := json.Marshal(results)
		s.pool.Exec(ctx, `UPDATE alert_history SET results=$2 WHERE id=$1`, histID, b)
	}()
}

func (s *Server) buildAlertMessage(ctx context.Context, r *AlertRule, ev ingest.EventInfo, reason string) (alertMessage, error) {
	is, err := s.issueByID(ctx, ev.IssueID)
	if err != nil {
		return alertMessage{}, err
	}
	return alertMessage{
		RuleName: r.Name, Reason: reason, Title: is.Title, Culprit: is.Culprit, ShortID: is.ShortID, Level: ev.Level,
		Project: is.ProjectName, Environment: ev.Environment, Release: ev.Release, Count: is.Count, Users: is.UserCount,
		Context: eventContext(ev.Tags), URL: s.issueURL(ctx, is), OrgID: r.OrgID, ProjectID: is.ProjectID, IssueID: is.ID, EventID: ev.EventID,
	}, nil
}

type AlertChannel struct {
	ID        int64          `json:"id"`
	Name      string         `json:"name"`
	Type      string         `json:"type"`
	Config    map[string]any `json:"config"`
	CreatedAt time.Time      `json:"createdAt"`
}

func (s *Server) channel(ctx context.Context, orgID, id int64) (*AlertChannel, error) {
	c := &AlertChannel{}
	var cfg []byte
	err := s.pool.QueryRow(ctx, `SELECT id, name, type, config, created_at FROM alert_channels WHERE id=$1 AND org_id=$2`, id, orgID).
		Scan(&c.ID, &c.Name, &c.Type, &cfg, &c.CreatedAt)
	if err == nil {
		err = json.Unmarshal(cfg, &c.Config)
	}
	return c, err
}

func (s *Server) deliver(ctx context.Context, orgID int64, channelIDs []int64, m alertMessage) []deliveryResult {
	results := []deliveryResult{}
	for _, id := range channelIDs {
		c, err := s.channel(ctx, orgID, id)
		if err != nil {
			continue
		}
		res := deliveryResult{ChannelID: c.ID, Channel: c.Name, Type: c.Type, OK: true}
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := s.sendChannel(cctx, c.Type, c.Config, m); err != nil {
			res.OK, res.Error = false, err.Error()
			slog.Warn("alert delivery failed", "channel", c.Name, "type", c.Type, "err", errDetail(err))
		}
		cancel()
		results = append(results, res)
	}
	return results
}

// ---------- channel handlers ----------

func (s *Server) uiChannels(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `SELECT id, name, type, config, created_at FROM alert_channels WHERE org_id=$1 ORDER BY name`, ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []AlertChannel{}
	for rows.Next() {
		var c AlertChannel
		var cfg []byte
		if err := rows.Scan(&c.ID, &c.Name, &c.Type, &cfg, &c.CreatedAt); err != nil {
			s.serverError(w, err)
			return
		}
		json.Unmarshal(cfg, &c.Config)
		c.Config = maskConfigForRole(c.Config, ctxOrg(r).Role)
		out = append(out, c)
	}
	writeJSON(w, 200, out)
}

func validateChannel(c *AlertChannel) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return errors.New("name is required")
	}
	if !channelTypes[c.Type] {
		return fmt.Errorf("unknown channel type %q", c.Type)
	}
	if c.Config == nil {
		c.Config = map[string]any{}
	}
	if c.Type == "email" {
		entries := emailEntries(c.Config["to"])
		for _, a := range entries {
			if addr, err := mail.ParseAddress(a); err != nil || addr.Address != a {
				return fmt.Errorf("%q is not an e-mail address", a)
			}
		}
		if members, _ := c.Config["members"].(bool); !members && len(entries) == 0 {
			return errors.New("add recipients or notify the project members")
		}
	}
	for _, k := range []string{"webhookUrl", "url"} {
		v := cfgString(c.Config, k)
		if v == "" || strings.HasPrefix(v, maskPrefix) {
			continue
		}
		// Target addresses are checked when connecting (see newAlertClient).
		if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s must be an http(s) URL", k)
		}
	}
	return nil
}

func (s *Server) uiCreateChannel(w http.ResponseWriter, r *http.Request) {
	var c AlertChannel
	if err := readJSON(r, &c); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := validateChannel(&c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, _ := json.Marshal(c.Config)
	if err := s.pool.QueryRow(r.Context(), `INSERT INTO alert_channels (org_id, name, type, config) VALUES ($1,$2,$3,$4) RETURNING id, created_at`,
		ctxOrg(r).ID, c.Name, c.Type, cfg).Scan(&c.ID, &c.CreatedAt); err != nil {
		s.serverError(w, err)
		return
	}
	c.Config = maskConfig(c.Config)
	writeJSON(w, 201, c)
}

func (s *Server) uiUpdateChannel(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	old, err := s.channel(r.Context(), ctxOrg(r).ID, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var c AlertChannel
	if err := readJSON(r, &c); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	c.Type = old.Type
	if err := validateChannel(&c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c.Config = unmaskConfig(c.Config, old.Config)
	cfg, _ := json.Marshal(c.Config)
	if _, err := s.pool.Exec(r.Context(), `UPDATE alert_channels SET name=$2, config=$3 WHERE id=$1`, id, c.Name, cfg); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) uiDeleteChannel(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	o := ctxOrg(r)
	s.pool.Exec(r.Context(), `UPDATE alert_rules SET channel_ids = array_remove(channel_ids, $1) WHERE org_id=$2`, id, o.ID)
	s.pool.Exec(r.Context(), `DELETE FROM alert_channels WHERE id=$1 AND org_id=$2`, id, o.ID)
	s.alerts.invalidate()
	w.WriteHeader(http.StatusNoContent)
}

// uiTestChannel sends a sample notification. With {id} it uses the stored
// channel (optionally overridden by unsaved form values), otherwise the body.
func (s *Server) uiTestChannel(w http.ResponseWriter, r *http.Request) {
	o := ctxOrg(r)
	var c AlertChannel
	if err := readJSON(r, &c); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if id, ok := pathInt(r, "id"); ok {
		old, err := s.channel(r.Context(), o.ID, id)
		if err != nil {
			s.serverError(w, err)
			return
		}
		c.Type = old.Type
		if c.Config == nil {
			c.Config = old.Config
		} else {
			c.Config = unmaskConfig(c.Config, old.Config)
		}
	}
	if c.Name == "" {
		c.Name = "test"
	}
	if err := validateChannel(&c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m := alertMessage{
		RuleName: "Test notification", Reason: "Test notification", Title: "TypeError: Cannot read properties of undefined (reading 'id')",
		Culprit: "app/checkout.js in submitOrder", ShortID: "DEMO-1", Level: "error", Project: "demo", Environment: "production",
		Release: "1.0.0", Count: 42, Users: 7, Context: [][2]string{{"URL", "https://shop.example.com/checkout"}, {"Browser", "Chrome 131"}, {"OS", "Windows 11"}},
		URL: s.cfg.BaseURL + "/o/" + o.Slug + "/issues", OrgID: o.ID, Test: true,
	}
	cfg := c.Config
	if members, _ := cfg["members"].(bool); c.Type == "email" && members {
		// A test belongs to no project, so the person testing stands in for the project members.
		cfg = maps.Clone(cfg)
		cfg["to"] = append(emailList(cfg["to"]), currentUser(r).Email)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.sendChannel(ctx, c.Type, cfg, m); err != nil {
		slog.Warn("test notification failed", "org", o.Slug, "type", c.Type, "err", errDetail(err))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- rule handlers ----------

// uiRules lists alert rules. Members only see the projects they have access
// to, and no rules that are limited to other projects.
func (s *Server) uiRules(w http.ResponseWriter, r *http.Request) {
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT `+ruleColumns+` FROM alert_rules WHERE org_id=$1 ORDER BY name`, ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []*AlertRule{}
	for rows.Next() {
		ru, err := scanRule(rows)
		if err != nil {
			s.serverError(w, err)
			return
		}
		if len(ru.ProjectIDs) > 0 {
			ru.ProjectIDs = slices.DeleteFunc(ru.ProjectIDs, func(id int64) bool { return !slices.Contains(visible, id) })
			if len(ru.ProjectIDs) == 0 {
				continue
			}
		}
		out = append(out, ru)
	}
	writeJSON(w, 200, out)
}

func (s *Server) validateRule(ctx context.Context, orgID int64, ru *AlertRule) error {
	ru.Name = strings.TrimSpace(ru.Name)
	if ru.Name == "" {
		return errors.New("name is required")
	}
	c := ru.Conditions
	if !c.FirstSeen && !c.Regression && !c.Reappeared && !c.EveryEvent && c.Frequency == nil && c.UserFrequency == nil &&
		c.Vulnerability == nil && !c.KnownExploited {
		return errors.New("select at least one condition")
	}
	if v := c.Vulnerability; v != nil {
		if v.MinSeverity == "" {
			v.MinSeverity = "low"
		}
		if _, ok := severityByName[v.MinSeverity]; !ok {
			return errors.New("invalid minimum severity")
		}
	}
	if len(ru.ChannelIDs) == 0 {
		return errors.New("select at least one notification channel")
	}
	if ru.Filters.LevelMin != "" && levelRank[ru.Filters.LevelMin] == 0 {
		return errors.New("invalid level")
	}
	if ru.ThrottleMinutes < 0 {
		ru.ThrottleMinutes = 0
	}
	if ru.ProjectIDs == nil {
		ru.ProjectIDs = []int64{}
	}
	var bad int
	s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM unnest($2::bigint[]) x WHERE x NOT IN (SELECT id FROM projects WHERE org_id=$1)) +
		(SELECT count(*) FROM unnest($3::bigint[]) x WHERE x NOT IN (SELECT id FROM alert_channels WHERE org_id=$1))`,
		orgID, ru.ProjectIDs, ru.ChannelIDs).Scan(&bad)
	if bad > 0 {
		return errors.New("unknown project or channel")
	}
	return nil
}

func (s *Server) saveRule(w http.ResponseWriter, r *http.Request, id int64) {
	o := ctxOrg(r)
	// Only the editable fields; the UI sends the whole rule including read-only ones such as an empty createdAt.
	var in struct {
		Name            string         `json:"name"`
		Enabled         bool           `json:"enabled"`
		ProjectIDs      []int64        `json:"projectIds"`
		Environment     string         `json:"environment"`
		Conditions      ruleConditions `json:"conditions"`
		Filters         ruleFilters    `json:"filters"`
		ChannelIDs      []int64        `json:"channelIds"`
		ThrottleMinutes int            `json:"throttleMinutes"`
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	ru := AlertRule{Name: in.Name, Enabled: in.Enabled, ProjectIDs: in.ProjectIDs, Environment: in.Environment, Conditions: in.Conditions,
		Filters: in.Filters, ChannelIDs: in.ChannelIDs, ThrottleMinutes: in.ThrottleMinutes}
	if err := s.validateRule(r.Context(), o.ID, &ru); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	conds, _ := json.Marshal(ru.Conditions)
	filters, _ := json.Marshal(ru.Filters)
	var err error
	if id == 0 {
		err = s.pool.QueryRow(r.Context(), `INSERT INTO alert_rules (org_id, name, enabled, project_ids, environment, conditions, filters, channel_ids, throttle_minutes, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`, o.ID, ru.Name, ru.Enabled, ru.ProjectIDs, ru.Environment, conds, filters,
			ru.ChannelIDs, ru.ThrottleMinutes, currentUser(r).ID).Scan(&id)
	} else {
		var tag interface{ RowsAffected() int64 }
		tag, err = s.pool.Exec(r.Context(), `UPDATE alert_rules SET name=$3, enabled=$4, project_ids=$5, environment=$6, conditions=$7, filters=$8,
			channel_ids=$9, throttle_minutes=$10 WHERE id=$1 AND org_id=$2`, id, o.ID, ru.Name, ru.Enabled, ru.ProjectIDs, ru.Environment,
			conds, filters, ru.ChannelIDs, ru.ThrottleMinutes)
		if err == nil && tag.RowsAffected() == 0 {
			err = pgx.ErrNoRows
		}
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.alerts.invalidate()
	saved, err := scanRule(s.pool.QueryRow(r.Context(), `SELECT `+ruleColumns+` FROM alert_rules WHERE id=$1`, id))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, saved)
}

func (s *Server) uiCreateRule(w http.ResponseWriter, r *http.Request) { s.saveRule(w, r, 0) }

func (s *Server) uiUpdateRule(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	s.saveRule(w, r, id)
}

func (s *Server) uiDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	s.pool.Exec(r.Context(), `DELETE FROM alert_rules WHERE id=$1 AND org_id=$2`, id, ctxOrg(r).ID)
	s.alerts.invalidate()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) uiAlertHistory(w http.ResponseWriter, r *http.Request) {
	pids, err := s.visibleProjectIDs(r.Context(), currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT h.id, h.rule_id, ru.name, h.issue_id, h.project_vuln_id,
			COALESCE(i.title, pv.vuln_id || ' in ' || pk.name), p.slug, h.reason, h.results, h.fired_at
		FROM alert_history h JOIN alert_rules ru ON ru.id = h.rule_id
		LEFT JOIN issues i ON i.id = h.issue_id
		LEFT JOIN project_vulns pv ON pv.id = h.project_vuln_id LEFT JOIN packages pk ON pk.id = pv.package_id
		LEFT JOIN projects p ON p.id = COALESCE(i.project_id, h.project_id)
		WHERE ru.org_id = $1 AND (p.id IS NULL OR p.id = ANY($2))
		AND ($3::bigint = 0 OR h.rule_id = $3)
		ORDER BY h.fired_at DESC LIMIT 100`, ctxOrg(r).ID, pids, int64(queryInt(r, "rule", 0, 0, 1<<62)))
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	type item struct {
		ID       int64           `json:"id"`
		RuleID   int64           `json:"ruleId"`
		RuleName string          `json:"ruleName"`
		IssueID  *int64          `json:"issueId"`
		VulnID   *int64          `json:"vulnId"`
		Title    *string         `json:"title"`
		Project  *string         `json:"project"`
		Reason   string          `json:"reason"`
		Results  json.RawMessage `json:"results"`
		FiredAt  time.Time       `json:"firedAt"`
	}
	out := []item{}
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.ID, &it.RuleID, &it.RuleName, &it.IssueID, &it.VulnID, &it.Title, &it.Project, &it.Reason, &it.Results, &it.FiredAt); err != nil {
			s.serverError(w, err)
			return
		}
		out = append(out, it)
	}
	writeJSON(w, 200, out)
}
