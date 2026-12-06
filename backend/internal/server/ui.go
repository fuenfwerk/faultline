package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/ingest"
)

// routesUI registers the JSON API consumed by the bundled web frontend.
func (s *Server) routesUI(mux *http.ServeMux) {
	mux.HandleFunc("GET /ui-api/config", s.handleConfig)
	mux.HandleFunc("POST /ui-api/auth/login", requireCSRF(s.handleLogin))
	mux.HandleFunc("POST /ui-api/auth/logout", requireCSRF(s.handleLogout))
	mux.HandleFunc("POST /ui-api/setup", requireCSRF(s.handleSetup))
	mux.HandleFunc("GET /ui-api/invites/{token}", s.uiInviteInfo)
	mux.HandleFunc("POST /ui-api/invites/{token}/register", requireCSRF(s.uiInviteRegister))

	u, su, sess := s.requireUser, s.requireAdmin, s.requireSession
	// Instance user administration needs a browser session, see requireSession.
	suSess := func(h http.HandlerFunc) http.HandlerFunc { return s.requireSession(s.requireAdmin(h)) }
	member := func(h http.HandlerFunc) http.HandlerFunc { return s.inOrg("member", h) }
	admin := func(h http.HandlerFunc) http.HandlerFunc { return s.inOrg("admin", h) }
	manager := func(h http.HandlerFunc) http.HandlerFunc { return s.inOrg("manager", h) }
	owner := func(h http.HandlerFunc) http.HandlerFunc { return s.inOrg("owner", h) }

	// Only for signed-in users: the version tells attackers which flaws apply.
	mux.HandleFunc("GET /ui-api/version", u(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"version": s.cfg.Version})
	}))
	mux.HandleFunc("GET /ui-api/me", u(s.handleMe))
	mux.HandleFunc("PUT /ui-api/me", u(s.handleUpdateMe))
	mux.HandleFunc("POST /ui-api/me/password", sess(s.handleChangePassword))
	mux.HandleFunc("POST /ui-api/invites/{token}/accept", u(s.uiInviteAccept))

	mux.HandleFunc("GET /ui-api/orgs", u(s.uiOrgs))
	mux.HandleFunc("POST /ui-api/orgs", su(s.uiCreateOrg))
	mux.HandleFunc("GET /ui-api/orgs/{org}", member(s.uiOrg))
	mux.HandleFunc("PUT /ui-api/orgs/{org}", owner(s.uiUpdateOrg))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}", owner(s.uiDeleteOrg))
	mux.HandleFunc("GET /ui-api/orgs/{org}/overview", member(s.uiOverview))
	mux.HandleFunc("GET /ui-api/orgs/{org}/counts", member(s.uiCounts))
	mux.HandleFunc("GET /ui-api/orgs/{org}/live", member(s.uiLive))

	mux.HandleFunc("GET /ui-api/orgs/{org}/projects", member(s.uiProjects))
	mux.HandleFunc("POST /ui-api/orgs/{org}/projects", admin(s.uiCreateProject))
	mux.HandleFunc("GET /ui-api/orgs/{org}/projects/{slug}", member(s.uiProject))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/projects/{slug}", admin(s.uiUpdateProject))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/projects/{slug}", admin(s.uiDeleteProject))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/projects/{slug}/teams", admin(s.uiSetProjectTeams))
	mux.HandleFunc("GET /ui-api/orgs/{org}/projects/{slug}/logo", member(s.uiProjectLogo))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/projects/{slug}/logo", admin(s.uiUploadProjectLogo))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/projects/{slug}/logo", admin(s.uiDeleteProjectLogo))
	mux.HandleFunc("GET /ui-api/orgs/{org}/projects/{slug}/keys", member(s.uiKeys))
	mux.HandleFunc("POST /ui-api/orgs/{org}/projects/{slug}/keys", admin(s.uiCreateKey))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/projects/{slug}/keys/{id}", admin(s.uiUpdateKey))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/projects/{slug}/keys/{id}", admin(s.uiDeleteKey))

	mux.HandleFunc("GET /ui-api/orgs/{org}/issues", member(s.uiIssues))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/issues", member(s.uiBulkIssues))
	mux.HandleFunc("POST /ui-api/orgs/{org}/issues/merge", member(s.uiMergeIssues))
	mux.HandleFunc("GET /ui-api/orgs/{org}/assignees", member(s.uiAssignees))
	mux.HandleFunc("GET /ui-api/orgs/{org}/feedback", member(s.uiFeedback))
	mux.HandleFunc("GET /ui-api/orgs/{org}/environments", member(s.uiEnvironments))
	mux.HandleFunc("GET /ui-api/orgs/{org}/tags", member(s.uiTagKeys))
	mux.HandleFunc("GET /ui-api/orgs/{org}/tags/{key}/values", member(s.uiTagValues))
	mux.HandleFunc("GET /ui-api/orgs/{org}/transactions", member(s.uiTransactions))
	mux.HandleFunc("GET /ui-api/orgs/{org}/transactions/summary", member(s.uiTransactionSummary))

	mux.HandleFunc("GET /ui-api/orgs/{org}/alerts/channels", member(s.uiChannels))
	mux.HandleFunc("POST /ui-api/orgs/{org}/alerts/channels", admin(s.uiCreateChannel))
	mux.HandleFunc("POST /ui-api/orgs/{org}/alerts/channels/test", admin(s.uiTestChannel))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/alerts/channels/{id}", admin(s.uiUpdateChannel))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/alerts/channels/{id}", admin(s.uiDeleteChannel))
	mux.HandleFunc("POST /ui-api/orgs/{org}/alerts/channels/{id}/test", admin(s.uiTestChannel))
	mux.HandleFunc("GET /ui-api/orgs/{org}/alerts/rules", member(s.uiRules))
	mux.HandleFunc("POST /ui-api/orgs/{org}/alerts/rules", admin(s.uiCreateRule))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/alerts/rules/{id}", admin(s.uiUpdateRule))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/alerts/rules/{id}", admin(s.uiDeleteRule))
	mux.HandleFunc("GET /ui-api/orgs/{org}/alerts/history", member(s.uiAlertHistory))

	mux.HandleFunc("GET /ui-api/orgs/{org}/teams", member(s.uiTeams))
	mux.HandleFunc("POST /ui-api/orgs/{org}/teams", admin(s.uiCreateTeam))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/teams/{team}", admin(s.uiUpdateTeam))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/teams/{team}", admin(s.uiDeleteTeam))
	mux.HandleFunc("POST /ui-api/orgs/{org}/teams/{team}/members/{user}", member(s.uiAddTeamMember))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/teams/{team}/members/{user}", member(s.uiRemoveTeamMember))

	mux.HandleFunc("GET /ui-api/orgs/{org}/members", member(s.uiMembers))
	mux.HandleFunc("PUT /ui-api/orgs/{org}/members/{user}", manager(s.uiUpdateMember))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/members/{user}", member(s.uiRemoveMember))
	mux.HandleFunc("GET /ui-api/orgs/{org}/invites", manager(s.uiInvites))
	mux.HandleFunc("POST /ui-api/orgs/{org}/invites", manager(s.uiCreateInvite))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/invites/{id}", manager(s.uiDeleteInvite))

	// Object routes with global ids; access is checked per project.
	mux.HandleFunc("GET /ui-api/issues/{id}", u(s.uiIssue))
	mux.HandleFunc("PUT /ui-api/issues/{id}", u(s.uiUpdateIssueFull))
	mux.HandleFunc("GET /ui-api/issues/{id}/activity", u(s.uiIssueActivity))
	mux.HandleFunc("POST /ui-api/issues/{id}/comments", u(s.uiAddComment))
	mux.HandleFunc("DELETE /ui-api/issues/{id}/comments/{activity}", u(s.uiDeleteComment))
	mux.HandleFunc("DELETE /ui-api/issues/{id}", u(s.uiDeleteIssue))
	mux.HandleFunc("GET /ui-api/issues/{id}/events", u(s.uiIssueEvents))
	mux.HandleFunc("GET /ui-api/issues/{id}/events/{event}", u(s.uiIssueEvent))
	mux.HandleFunc("GET /ui-api/attachments/{id}", u(s.uiAttachment))
	mux.HandleFunc("GET /ui-api/transactions/events/{id}", u(s.uiTransactionEvent))

	mux.HandleFunc("GET /ui-api/tokens", u(s.uiTokens))
	mux.HandleFunc("POST /ui-api/tokens", sess(s.uiCreateToken))
	mux.HandleFunc("DELETE /ui-api/tokens/{id}", sess(s.uiDeleteToken))

	// Instance administration (superusers).
	mux.HandleFunc("GET /ui-api/users", suSess(s.uiUsers))
	mux.HandleFunc("POST /ui-api/users", suSess(s.uiCreateUser))
	mux.HandleFunc("PUT /ui-api/users/{id}", suSess(s.uiUpdateUser))
	mux.HandleFunc("DELETE /ui-api/users/{id}", suSess(s.uiDeleteUser))
}

// projectFilter resolves the optional ?project=slug parameter.
// It always returns the subset of projects visible to the user.
func (s *Server) projectFilter(r *http.Request) ([]int64, error) {
	o := ctxOrg(r)
	ids, err := s.visibleProjectIDs(r.Context(), currentUser(r), o)
	if err != nil {
		return nil, err
	}
	slug := r.URL.Query().Get("project")
	if slug == "" {
		return ids, nil
	}
	p, err := s.projectBySlug(r.Context(), o.ID, slug)
	if err != nil {
		return []int64{}, nil
	}
	for _, id := range ids {
		if id == p.ID {
			return []int64{id}, nil
		}
	}
	return []int64{}, nil
}

func periodSince(r *http.Request, def string) time.Time {
	p := r.URL.Query().Get("period")
	if p == "" {
		p = def
	}
	d := map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "14d": 14 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "90d": 90 * 24 * time.Hour}[p]
	if d == 0 {
		return time.Time{}
	}
	return time.Now().Add(-d)
}

// ---------- overview ----------

// uiCounts feeds the badges of the navigation: unresolved issues and open
// vulnerabilities (with those to act on now) of the visible projects.
func (s *Server) uiCounts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pids, err := s.visibleProjectIDs(ctx, currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	var issues, unseen, vulns, actNow int64
	// unseen: new, regressed or escalating issues with recent events the user has not opened (browser tab title).
	if err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE i.substatus IN ('new', 'regressed', 'escalating')
			AND i.last_seen > now() - interval '14 days'
			AND NOT EXISTS (SELECT 1 FROM issue_seen s WHERE s.issue_id = i.id AND s.user_id = $2))
		FROM issues i WHERE i.status='unresolved' AND i.project_id = ANY($1)`, pids, currentUser(r).ID).Scan(&issues, &unseen); err != nil {
		s.serverError(w, err)
		return
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE v.kev OR v.malicious) FROM project_vulns pv
		JOIN vulnerabilities v ON v.id = pv.vuln_id
		WHERE pv.project_id = ANY($1) AND pv.active AND pv.state NOT IN `+suppressedStates, pids).Scan(&vulns, &actNow); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]int64{"issues": issues, "unseen": unseen, "vulns": vulns, "actNow": actNow})
}

func (s *Server) uiOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	type projStat struct {
		Project
		Unresolved int64   `json:"unresolved"`
		Events24h  int64   `json:"events24h"`
		Series     []int64 `json:"series"`
	}
	ps, err := s.visibleProjects(ctx, currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	ids := make([]int64, len(ps))
	for i, p := range ps {
		ids[i] = p.ID
	}
	out := []projStat{}
	idx := map[int64]int{}
	for _, p := range ps {
		idx[p.ID] = len(out)
		out = append(out, projStat{Project: p, Series: make([]int64, 24)})
	}
	rows, err := s.pool.Query(ctx, `SELECT project_id, count(*) FROM issues WHERE status='unresolved' AND project_id = ANY($1) GROUP BY 1`, ids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	for rows.Next() {
		var id, c int64
		rows.Scan(&id, &c)
		if i, ok := idx[id]; ok {
			out[i].Unresolved = c
		}
	}
	rows.Close()
	start := time.Now().UTC().Truncate(time.Hour).Add(-23 * time.Hour)
	rows, err = s.pool.Query(ctx, `SELECT project_id, date_trunc('hour', received_at AT TIME ZONE 'UTC'), count(*) FROM events
		WHERE received_at >= $1 AND project_id = ANY($2) GROUP BY 1, 2`, start, ids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	for rows.Next() {
		var id, c int64
		var t time.Time
		rows.Scan(&id, &t, &c)
		if i, ok := idx[id]; ok {
			if h := int(t.Sub(start) / time.Hour); h >= 0 && h < 24 {
				out[i].Series[h] += c
				out[i].Events24h += c
			}
		}
	}
	rows.Close()
	writeJSON(w, 200, map[string]any{"projects": out})
}

// ---------- projects ----------

func (s *Server) uiProjects(w http.ResponseWriter, r *http.Request) {
	ps, err := s.visibleProjects(r.Context(), currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, ps)
}

func (s *Server) uiCreateProject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name, Slug, Platform string
		TeamIDs              []int64
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if len(in.TeamIDs) == 0 {
		// Default to the creator's teams so the project is reachable for them.
		rows, _ := s.pool.Query(r.Context(), `SELECT t.id FROM teams t JOIN team_members tm ON tm.team_id=t.id
			WHERE t.org_id=$1 AND tm.user_id=$2`, ctxOrg(r).ID, currentUser(r).ID)
		in.TeamIDs, _ = pgx.CollectRows(rows, pgx.RowTo[int64])
	}
	p, err := s.createProject(r.Context(), ctxOrg(r).ID, in.Name, in.Slug, in.Platform, in.TeamIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, 201, p)
}

func (s *Server) uiProject(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) uiUpdateProject(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in struct {
		Name, Slug, Platform string
		PassiveSBOM          *bool `json:"passiveSbom"` // nil keeps the setting
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" {
		in.Name = p.Name
	}
	slug := slugify(in.Slug)
	if slug == "" {
		slug = p.Slug
	}
	passive := p.PassiveSBOM
	if in.PassiveSBOM != nil {
		passive = *in.PassiveSBOM
	}
	_, err = s.pool.Exec(r.Context(), `UPDATE projects SET name=$2, slug=$3, platform=$4, passive_sbom=$5 WHERE id=$1`,
		p.ID, in.Name, slug, in.Platform, passive)
	if err == nil && p.PassiveSBOM && !passive && s.vulns != nil {
		// Switched off: the derived SBOM and the collected packages go at once.
		err = s.vulns.DisablePassive(r.Context(), p.ID)
	}
	if err == nil {
		p, err = s.projectByID(r.Context(), p.ID)
	}
	if err != nil {
		if strings.Contains(err.Error(), "projects_org_slug_key") {
			writeError(w, http.StatusBadRequest, "slug already in use")
			return
		}
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) uiDeleteProject(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM projects WHERE id=$1`, p.ID); err != nil {
		s.serverError(w, err)
		return
	}
	s.ingest.InvalidateKeys()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) uiSetProjectTeams(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in struct{ TeamIDs []int64 }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(r.Context())
	tx.Exec(r.Context(), `DELETE FROM project_teams WHERE project_id=$1`, p.ID)
	if _, err := tx.Exec(r.Context(), `INSERT INTO project_teams (project_id, team_id) SELECT $1, id FROM teams WHERE id = ANY($2) AND org_id=$3`,
		p.ID, in.TeamIDs, p.OrgID); err != nil {
		s.serverError(w, err)
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		s.serverError(w, err)
		return
	}
	s.pruneIssueAccess(r.Context(), p.OrgID, currentUser(r))
	p, _ = s.projectByID(r.Context(), p.ID)
	writeJSON(w, 200, p)
}

func (s *Server) uiKeys(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	keys, err := s.projectKeys(r.Context(), p.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, keys)
}

func (s *Server) uiCreateKey(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in struct{ Label string }
	readJSON(r, &in)
	k, err := s.createKey(r.Context(), p.ID, strings.TrimSpace(in.Label))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 201, k)
}

func (s *Server) uiUpdateKey(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	var in struct {
		Label    *string
		IsActive *bool
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	_, err = s.pool.Exec(r.Context(), `UPDATE project_keys SET label=COALESCE($3, label), is_active=COALESCE($4, is_active)
		WHERE id=$1 AND project_id=$2`, id, p.ID, in.Label, in.IsActive)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.ingest.InvalidateKeys()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) uiDeleteKey(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	_, err = s.pool.Exec(r.Context(), `DELETE FROM project_keys WHERE id=$1 AND project_id=$2`, id, p.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.ingest.InvalidateKeys()
	w.WriteHeader(http.StatusNoContent)
}

// ---------- issues ----------

func (s *Server) uiIssues(w http.ResponseWriter, r *http.Request) {
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	q := r.URL.Query()
	limit := queryInt(r, "limit", 25, 1, 100)
	f := issueFilter{
		UserID:     currentUser(r).ID,
		ProjectIDs: pids, Environments: q["environment"], Status: q.Get("status"), Query: q.Get("query"), Sort: q.Get("sort"),
		Since: periodSince(r, ""), Limit: limit, Offset: queryInt(r, "offset", 0, 0, 1<<30),
	}
	issues, total, err := s.queryIssues(r.Context(), f)
	if err != nil {
		s.serverError(w, err)
		return
	}
	ids := make([]int64, len(issues))
	for i, is := range issues {
		ids[i] = is.ID
	}
	s.withUserFlags(r.Context(), currentUser(r).ID, issues...)
	series, err := s.issueSeries(r.Context(), ids, "hour", 24)
	if err != nil {
		s.serverError(w, err)
		return
	}
	type row struct {
		*Issue
		Series []int64 `json:"series"`
	}
	out := make([]row, len(issues))
	for i, is := range issues {
		out[i] = row{is, series[is.ID]}
	}
	writeJSON(w, 200, map[string]any{"issues": out, "total": total})
}

func (s *Server) uiIssue(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	ctx := r.Context()
	is, _, err := s.accessibleIssue(r, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.withUserFlags(ctx, currentUser(r).ID, is) // before marking it seen, so the first visit still shows "new"
	if _, err := s.pool.Exec(ctx, `INSERT INTO issue_seen (issue_id, user_id) VALUES ($1, $2)
		ON CONFLICT (issue_id, user_id) DO UPDATE SET seen_at = now()`, id, currentUser(r).ID); err != nil {
		s.serverError(w, err)
		return
	}
	hourly, err := s.issueSeries(ctx, []int64{id}, "hour", 24)
	if err != nil {
		s.serverError(w, err)
		return
	}
	week, err := s.issueSeries(ctx, []int64{id}, "hour", 7*24)
	if err != nil {
		s.serverError(w, err)
		return
	}
	daily, err := s.issueSeries(ctx, []int64{id}, "day", 30)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var comments int64
	s.pool.QueryRow(ctx, `SELECT count(*) FROM issue_activity WHERE issue_id=$1 AND type='note'`, id).Scan(&comments)
	tags, err := s.issueTags(ctx, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	type report struct {
		ID        int64     `json:"id"`
		EventID   *string   `json:"eventId"`
		Name      string    `json:"name"`
		Email     string    `json:"email"`
		Comments  string    `json:"comments"`
		CreatedAt time.Time `json:"createdAt"`
	}
	reports := []report{}
	rows, err := s.pool.Query(ctx, `SELECT ur.id, replace(ur.event_id::text,'-',''), ur.name, ur.email, ur.comments, ur.created_at
		FROM user_reports ur JOIN events e ON e.event_id = ur.event_id AND e.project_id = ur.project_id
		WHERE e.issue_id=$1 ORDER BY ur.created_at DESC LIMIT 50`, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	for rows.Next() {
		var rp report
		rows.Scan(&rp.ID, &rp.EventID, &rp.Name, &rp.Email, &rp.Comments, &rp.CreatedAt)
		reports = append(reports, rp)
	}
	rows.Close()
	writeJSON(w, 200, map[string]any{
		"issue": is, "hourly": hourly[id], "weekly": foldSeries(week[id], 6), "daily": daily[id], "tags": tags, "userReports": reports,
		"commentCount": comments,
	})
}

// foldSeries sums every n consecutive buckets (e.g. hours into 6-hour bars).
func foldSeries(in []int64, n int) []int64 {
	out := make([]int64, 0, (len(in)+n-1)/n)
	for i := 0; i < len(in); i += n {
		var sum int64
		for _, v := range in[i:min(i+n, len(in))] {
			sum += v
		}
		out = append(out, sum)
	}
	return out
}

func (s *Server) uiDeleteIssue(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	is, _, err := s.accessibleIssue(r, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM issues WHERE id=$1`, id); err != nil {
		s.serverError(w, err)
		return
	}
	s.publishDeleted(r.Context(), is.ProjectID, []int64{id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) uiIssueEvents(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	if _, _, err := s.accessibleIssue(r, id); err != nil {
		s.serverError(w, err)
		return
	}
	limit := queryInt(r, "limit", 50, 1, 100)
	q := r.URL.Query()
	sortKey, dir := q.Get("sort"), q.Get("order")
	if sortKey == "oldest" { // older clients
		sortKey, dir = "time", "asc"
	}
	evs, total, err := s.issueEvents(r.Context(), id, q.Get("query"), sortKey, dir, limit, queryInt(r, "offset", 0, 0, 1<<30))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"events": evs, "total": total})
}

type attachmentInfo struct {
	ID          int64  `json:"id"`
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Type        string `json:"type"`
	Size        int64  `json:"size"`
}

func (s *Server) uiIssueEvent(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	if _, _, err := s.accessibleIssue(r, id); err != nil {
		s.serverError(w, err)
		return
	}
	ctx := r.Context()
	e, err := s.issueEvent(ctx, id, r.PathValue("event"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	prev, next := s.eventNeighbors(ctx, e)
	atts := []attachmentInfo{}
	rows, err := s.pool.Query(ctx, `SELECT id, filename, content_type, attachment_type, size FROM attachments
		WHERE project_id=$1 AND event_id=$2::uuid ORDER BY id`, e.ProjectID, uuidString(e.EventID))
	if err != nil {
		s.serverError(w, err)
		return
	}
	for rows.Next() {
		var a attachmentInfo
		rows.Scan(&a.ID, &a.Filename, &a.ContentType, &a.Type, &a.Size)
		atts = append(atts, a)
	}
	rows.Close()
	writeJSON(w, 200, map[string]any{"event": e, "prev": prev, "next": next, "attachments": atts})
}

func (s *Server) uiAttachment(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	var name string
	var pid int64
	if err := s.pool.QueryRow(r.Context(), `SELECT project_id, filename FROM attachments WHERE id=$1`, id).Scan(&pid, &name); err != nil {
		s.serverError(w, err)
		return
	}
	if _, err := s.projectAccess(r.Context(), currentUser(r), pid); err != nil {
		s.serverError(w, err)
		return
	}
	size, err := ingest.AttachmentSize(r.Context(), s.pool, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	// Always download; never render user supplied content inline on our origin.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", strings.ReplaceAll(name, `"`, "")))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	// Streamed chunk by chunk; once the body has started, an error can only
	// end the response early.
	if _, err := ingest.WriteAttachment(r.Context(), s.pool, id, w); err != nil && r.Context().Err() == nil {
		slog.Error("attachment download failed", "attachment", id, "err", err)
	}
}

// ---------- user feedback ----------

func (s *Server) uiFeedback(w http.ResponseWriter, r *http.Request) {
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	args := []any{queryInt(r, "limit", 50, 1, 200), queryInt(r, "offset", 0, 0, 1<<30), pids}
	cond := "WHERE ur.project_id = ANY($3)"
	rows, err := s.pool.Query(r.Context(), `SELECT ur.id, p.slug, p.name, replace(ur.event_id::text,'-',''), e.issue_id, ur.name, ur.email, ur.comments, ur.url, ur.created_at
		FROM user_reports ur JOIN projects p ON p.id = ur.project_id
		LEFT JOIN events e ON e.event_id = ur.event_id AND e.project_id = ur.project_id `+cond+`
		ORDER BY ur.created_at DESC LIMIT $1 OFFSET $2`, args...)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	type fb struct {
		ID          int64     `json:"id"`
		ProjectSlug string    `json:"projectSlug"`
		ProjectName string    `json:"projectName"`
		EventID     *string   `json:"eventId"`
		IssueID     *int64    `json:"issueId"`
		Name        string    `json:"name"`
		Email       string    `json:"email"`
		Comments    string    `json:"comments"`
		URL         string    `json:"url"`
		CreatedAt   time.Time `json:"createdAt"`
	}
	out := []fb{}
	for rows.Next() {
		var f fb
		if err := rows.Scan(&f.ID, &f.ProjectSlug, &f.ProjectName, &f.EventID, &f.IssueID, &f.Name, &f.Email, &f.Comments, &f.URL, &f.CreatedAt); err != nil {
			s.serverError(w, err)
			return
		}
		out = append(out, f)
	}
	writeJSON(w, 200, out)
}

// ---------- performance ----------

func (s *Server) uiTransactions(w http.ResponseWriter, r *http.Request) {
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	since := periodSince(r, "24h")
	args := []any{since, pids}
	cond := "t.start_ts >= $1 AND t.project_id = ANY($2)"
	if q := r.URL.Query().Get("query"); q != "" {
		args = append(args, "%"+q+"%")
		cond += fmt.Sprintf(" AND t.name ILIKE $%d", len(args))
	}
	if envs := r.URL.Query()["environment"]; len(envs) > 0 {
		args = append(args, envs)
		cond += fmt.Sprintf(" AND t.environment = ANY($%d)", len(args))
	}
	rows, err := s.pool.Query(r.Context(), `SELECT p.slug, t.name, mode() WITHIN GROUP (ORDER BY t.op), count(*),
		avg(t.duration_ms), percentile_cont(0.5) WITHIN GROUP (ORDER BY t.duration_ms),
		percentile_cont(0.95) WITHIN GROUP (ORDER BY t.duration_ms),
		avg(CASE WHEN t.status NOT IN ('', 'ok', 'cancelled', 'unknown', 'unknown_error') THEN 1.0 ELSE 0.0 END),
		max(t.start_ts)
		FROM transactions t JOIN projects p ON p.id = t.project_id WHERE `+cond+`
		GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 200`, args...)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	type txn struct {
		Project     string    `json:"project"`
		Name        string    `json:"name"`
		Op          string    `json:"op"`
		Count       int64     `json:"count"`
		Avg         float64   `json:"avg"`
		P50         float64   `json:"p50"`
		P95         float64   `json:"p95"`
		FailureRate float64   `json:"failureRate"`
		LastSeen    time.Time `json:"lastSeen"`
	}
	out := []txn{}
	for rows.Next() {
		var t txn
		if err := rows.Scan(&t.Project, &t.Name, &t.Op, &t.Count, &t.Avg, &t.P50, &t.P95, &t.FailureRate, &t.LastSeen); err != nil {
			s.serverError(w, err)
			return
		}
		out = append(out, t)
	}
	writeJSON(w, 200, out)
}

func (s *Server) uiTransactionSummary(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.URL.Query().Get("project"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	name := r.URL.Query().Get("name")
	since := periodSince(r, "24h")
	type item struct {
		ID         int64     `json:"id"`
		EventID    string    `json:"eventId"`
		Op         string    `json:"op"`
		Status     string    `json:"status"`
		Release    string    `json:"release"`
		Env        string    `json:"environment"`
		TraceID    string    `json:"traceId"`
		Start      time.Time `json:"start"`
		DurationMs float64   `json:"durationMs"`
	}
	rows, err := s.pool.Query(r.Context(), `SELECT id, replace(event_id::text,'-',''), op, status, release, environment, trace_id, start_ts, duration_ms
		FROM transactions WHERE project_id=$1 AND name=$2 AND start_ts >= $3 ORDER BY start_ts DESC LIMIT 100`, p.ID, name, since)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	items := []item{}
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.ID, &it.EventID, &it.Op, &it.Status, &it.Release, &it.Env, &it.TraceID, &it.Start, &it.DurationMs); err != nil {
			s.serverError(w, err)
			return
		}
		items = append(items, it)
	}
	rows.Close()
	var stats struct {
		Count int64   `json:"count"`
		P50   float64 `json:"p50"`
		P75   float64 `json:"p75"`
		P95   float64 `json:"p95"`
		P99   float64 `json:"p99"`
	}
	err = s.pool.QueryRow(r.Context(), `SELECT count(*),
		COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms), 0),
		COALESCE(percentile_cont(0.75) WITHIN GROUP (ORDER BY duration_ms), 0),
		COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms), 0),
		COALESCE(percentile_cont(0.99) WITHIN GROUP (ORDER BY duration_ms), 0)
		FROM transactions WHERE project_id=$1 AND name=$2 AND start_ts >= $3`, p.ID, name, since).
		Scan(&stats.Count, &stats.P50, &stats.P75, &stats.P95, &stats.P99)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"project": p, "name": name, "stats": stats, "events": items})
}

func (s *Server) uiTransactionEvent(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	var out struct {
		ProjectID  int64           `json:"-"`
		ID         int64           `json:"id"`
		EventID    string          `json:"eventId"`
		Project    string          `json:"project"`
		Name       string          `json:"name"`
		DurationMs float64         `json:"durationMs"`
		Start      time.Time       `json:"start"`
		Data       json.RawMessage `json:"data"`
		Errors     []traceError    `json:"errors"`
	}
	var traceID string
	err := s.pool.QueryRow(r.Context(), `SELECT t.project_id, t.id, replace(t.event_id::text,'-',''), p.slug, t.name, t.duration_ms, t.start_ts, t.data, t.trace_id
		FROM transactions t JOIN projects p ON p.id=t.project_id WHERE t.id=$1`, id).
		Scan(&out.ProjectID, &out.ID, &out.EventID, &out.Project, &out.Name, &out.DurationMs, &out.Start, &out.Data, &traceID)
	var o *Org
	if err == nil {
		o, err = s.projectAccess(r.Context(), currentUser(r), out.ProjectID)
	}
	if err == nil {
		out.Errors, err = s.traceErrors(r.Context(), currentUser(r), o, traceID)
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, out)
}

// traceError is an error event that happened in the same trace as a transaction.
type traceError struct {
	IssueID   int64     `json:"issueId"`
	ShortID   string    `json:"shortId"`
	Title     string    `json:"title"`
	Level     string    `json:"level"`
	EventID   string    `json:"eventId"`
	SpanID    string    `json:"spanId"`
	Timestamp time.Time `json:"timestamp"`
}

// traceErrors lists error events of a trace in projects of the org the user may see.
func (s *Server) traceErrors(ctx context.Context, u *User, o *Org, traceID string) ([]traceError, error) {
	out := []traceError{}
	if traceID == "" {
		return out, nil
	}
	pids, err := s.visibleProjectIDs(ctx, u, o)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT e.issue_id, p.slug, i.short_num, e.title, e.level, replace(e.event_id::text,'-',''),
		COALESCE(e.data->'contexts'->'trace'->>'span_id', ''), e.timestamp
		FROM events e JOIN issues i ON i.id = e.issue_id JOIN projects p ON p.id = e.project_id
		WHERE e.data->'contexts'->'trace'->>'trace_id' = $1 AND e.project_id = ANY($2)
		ORDER BY e.timestamp LIMIT 50`, traceID, pids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t traceError
		var slug string
		var num int64
		if err := rows.Scan(&t.IssueID, &slug, &num, &t.Title, &t.Level, &t.EventID, &t.SpanID, &t.Timestamp); err != nil {
			return nil, err
		}
		t.ShortID = shortID(slug, num)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---------- API tokens ----------

func (s *Server) uiTokens(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `SELECT id, name, token_prefix, read_only, created_at, last_used_at FROM api_tokens WHERE user_id=$1 ORDER BY id`, currentUser(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	type tok struct {
		ID         int64      `json:"id"`
		Name       string     `json:"name"`
		Prefix     string     `json:"prefix"`
		ReadOnly   bool       `json:"readOnly"`
		CreatedAt  time.Time  `json:"createdAt"`
		LastUsedAt *time.Time `json:"lastUsedAt"`
	}
	out := []tok{}
	for rows.Next() {
		var t tok
		rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.ReadOnly, &t.CreatedAt, &t.LastUsedAt)
		out = append(out, t)
	}
	writeJSON(w, 200, out)
}

func (s *Server) uiCreateToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string
		ReadOnly bool
	}
	if err := readJSON(r, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	tok := "flt_" + randomHex(32)
	var id int64
	if err := s.pool.QueryRow(r.Context(), `INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, read_only) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		currentUser(r).ID, strings.TrimSpace(in.Name), hashToken(tok), tok[:12], in.ReadOnly).Scan(&id); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "token": tok})
}

func (s *Server) uiDeleteToken(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM api_tokens WHERE id=$1 AND user_id=$2`, id, currentUser(r).ID); err != nil {
		s.serverError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- users (admin) ----------

func (s *Server) uiUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `SELECT `+userColumns+` FROM users ORDER BY email`)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			s.serverError(w, err)
			return
		}
		out = append(out, u)
	}
	writeJSON(w, 200, out)
}

func (s *Server) uiCreateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email, Name, Password string
		IsAdmin               bool
		Org, Role             string
	}
	if err := readJSON(r, &in); err != nil || !strings.Contains(in.Email, "@") {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}
	var hash *string
	if in.Password != "" {
		if err := validPassword(in.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h, err := hashPassword(in.Password)
		if err != nil {
			s.serverError(w, err)
			return
		}
		hash = &h
	}
	u, err := scanUser(s.pool.QueryRow(r.Context(), `INSERT INTO users (email, name, password_hash, is_admin) VALUES ($1,$2,$3,$4) RETURNING `+userColumns,
		strings.TrimSpace(in.Email), strings.TrimSpace(in.Name), hash, in.IsAdmin))
	if err != nil {
		if strings.Contains(err.Error(), "users_email_idx") {
			writeError(w, http.StatusBadRequest, "a user with this email already exists")
			return
		}
		s.serverError(w, err)
		return
	}
	if in.Org != "" {
		var orgID int64
		if s.pool.QueryRow(r.Context(), `SELECT id FROM organizations WHERE slug=$1`, in.Org).Scan(&orgID) == nil {
			if !validRole(in.Role) {
				in.Role = "member"
			}
			s.addMember(r.Context(), orgID, u.ID, in.Role, s.defaultTeamIDs(r.Context(), orgID))
		}
	}
	writeJSON(w, 201, u)
}

func (s *Server) uiUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	var in struct {
		Name     *string
		IsAdmin  *bool
		IsActive *bool
		Password *string
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if id == currentUser(r).ID && ((in.IsAdmin != nil && !*in.IsAdmin) || (in.IsActive != nil && !*in.IsActive)) {
		writeError(w, http.StatusBadRequest, "you cannot demote or disable yourself")
		return
	}
	var hash *string
	if in.Password != nil && *in.Password != "" {
		if err := validPassword(*in.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h, err := hashPassword(*in.Password)
		if err != nil {
			s.serverError(w, err)
			return
		}
		hash = &h
	}
	u, err := scanUser(s.pool.QueryRow(r.Context(), `UPDATE users SET name=COALESCE($2,name), is_admin=COALESCE($3,is_admin),
		is_active=COALESCE($4,is_active), password_hash=COALESCE($5,password_hash) WHERE id=$1 RETURNING `+userColumns,
		id, in.Name, in.IsAdmin, in.IsActive, hash))
	if err != nil {
		s.serverError(w, err)
		return
	}
	if in.IsAdmin != nil && !*in.IsAdmin {
		rows, err := s.pool.Query(r.Context(), `SELECT DISTINCT p.org_id FROM issue_subscriptions sub JOIN issues i ON i.id = sub.issue_id
			JOIN projects p ON p.id = i.project_id WHERE sub.user_id = $1
			UNION SELECT p.org_id FROM issues i JOIN projects p ON p.id = i.project_id WHERE i.assignee_user_id = $1`, id)
		if err == nil {
			orgs, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
			for _, o := range orgs {
				s.pruneIssueAccess(r.Context(), o, currentUser(r))
			}
		}
	}
	// A deactivated account or a password reset by an admin ends all sessions
	// (except the admin's own current one when resetting their own password).
	if !u.IsActive || hash != nil {
		var keep []byte
		if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" && id == currentUser(r).ID {
			keep = hashToken(c.Value)
		}
		if _, err := s.pool.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1 AND ($2::bytea IS NULL OR token_hash <> $2)`, id, keep); err != nil {
			s.serverError(w, err)
			return
		}
		// API tokens and OAuth grants would otherwise outlive the reset or
		// deactivation (a reactivated account must not get them back). An
		// admin resetting their own password is a normal password change:
		// only the OAuth grants go, their scripts keep working.
		onlyOAuth := u.IsActive && id == currentUser(r).ID
		if _, err := s.pool.Exec(r.Context(), `DELETE FROM api_tokens WHERE user_id=$1 AND (NOT $2 OR oauth_client_id IS NOT NULL)`, id, onlyOAuth); err != nil {
			s.serverError(w, err)
			return
		}
	}
	writeJSON(w, 200, u)
}

func (s *Server) uiDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	if id == currentUser(r).ID {
		writeError(w, http.StatusBadRequest, "you cannot delete yourself")
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM users WHERE id=$1`, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		s.serverError(w, pgx.ErrNoRows)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
