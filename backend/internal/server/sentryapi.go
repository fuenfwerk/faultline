package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// routesSentryAPI registers a subset of Sentry's web API (/api/0/) with
// compatible response shapes, so tools like sentry-cli or scripts keep working.
func (s *Server) routesSentryAPI(mux *http.ServeMux) {
	u := s.requireUser
	h := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, fn) }
	org := func(role string, fn http.HandlerFunc) http.HandlerFunc { return s.inOrg(role, fn) }
	proj := func(role string, fn http.HandlerFunc) http.HandlerFunc { return s.inOrg(role, s.proj(fn)) }

	h("GET /api/0/{$}", u(s.apiRoot))
	h("GET /api/0/organizations/", u(s.apiOrgs))
	h("GET /api/0/organizations/{org}/", org("member", s.apiOrg))
	h("GET /api/0/organizations/{org}/teams/", org("member", s.apiTeams))
	h("POST /api/0/organizations/{org}/teams/", org("admin", s.apiCreateTeam))
	h("GET /api/0/organizations/{org}/members/", org("member", s.apiMembers))
	h("GET /api/0/organizations/{org}/projects/", org("member", s.apiProjects))
	h("GET /api/0/projects/", u(s.apiAllProjects))
	h("GET /api/0/teams/{org}/{team}/", org("member", s.apiTeam))
	h("GET /api/0/teams/{org}/{team}/projects/", org("member", s.apiTeamProjects))
	h("POST /api/0/teams/{org}/{team}/projects/", org("admin", s.apiCreateProject))

	h("GET /api/0/projects/{org}/{proj}/", proj("member", s.apiProject))
	h("PUT /api/0/projects/{org}/{proj}/", proj("admin", s.apiUpdateProject))
	h("DELETE /api/0/projects/{org}/{proj}/", proj("admin", s.apiDeleteProject))
	h("GET /api/0/projects/{org}/{proj}/keys/", proj("member", s.apiKeys))
	h("POST /api/0/projects/{org}/{proj}/keys/", proj("admin", s.apiCreateKey))
	h("GET /api/0/projects/{org}/{proj}/issues/", proj("member", s.apiProjectIssues))
	h("PUT /api/0/projects/{org}/{proj}/issues/", proj("member", s.apiBulkIssues))
	h("DELETE /api/0/projects/{org}/{proj}/issues/", proj("member", s.apiBulkDeleteIssues))
	h("GET /api/0/projects/{org}/{proj}/events/", proj("member", s.apiProjectEvents))
	h("GET /api/0/projects/{org}/{proj}/events/{event}/", proj("member", s.apiProjectEvent))
	h("GET /api/0/projects/{org}/{proj}/user-feedback/", proj("member", s.apiUserFeedback))
	h("POST /api/0/projects/{org}/{proj}/user-feedback/", proj("member", s.apiCreateUserFeedback))
	h("GET /api/0/projects/{org}/{proj}/releases/", proj("member", s.apiProjectReleases))
	h("POST /api/0/projects/{org}/{proj}/releases/", proj("member", s.apiCreateProjectRelease))

	h("GET /api/0/organizations/{org}/issues/", org("member", s.apiOrgIssues))
	h("PUT /api/0/organizations/{org}/issues/", org("member", s.apiBulkIssues))
	h("GET /api/0/organizations/{org}/eventids/{event}/", org("member", s.apiResolveEventID))
	for _, prefix := range []string{"/api/0/issues/{id}/", "/api/0/organizations/{org}/issues/{id}/"} {
		h("GET "+prefix, u(s.apiIssue))
		h("PUT "+prefix, u(s.apiUpdateIssue))
		h("DELETE "+prefix, u(s.apiDeleteIssue))
		h("GET "+prefix+"events/", u(s.apiIssueEvents))
		h("GET "+prefix+"events/{event}/", u(s.apiIssueEvent))
		h("GET "+prefix+"tags/", u(s.apiIssueTags))
	}

	h("GET /api/0/organizations/{org}/releases/", org("member", s.apiReleases))
	h("POST /api/0/organizations/{org}/releases/", org("member", s.apiCreateRelease))
	h("GET /api/0/organizations/{org}/releases/{version}/", org("member", s.apiRelease))
	h("PUT /api/0/organizations/{org}/releases/{version}/", org("member", s.apiUpdateRelease))
	h("DELETE /api/0/organizations/{org}/releases/{version}/", org("admin", s.apiDeleteRelease))
	h("POST /api/0/organizations/{org}/releases/{version}/deploys/", org("member", s.apiCreateDeploy))
}

type projCtxKey struct{}

// proj resolves {proj} within the org of the request and checks access.
func (s *Server) proj(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.orgProject(r, r.PathValue("proj"))
		if err != nil {
			writeError(w, http.StatusNotFound, "The requested resource does not exist")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), projCtxKey{}, p)))
	}
}

func ctxProject(r *http.Request) *Project { return r.Context().Value(projCtxKey{}).(*Project) }

// ---------- serializers ----------

func (s *Server) sOrg(o *Org) map[string]any {
	return map[string]any{
		"id": strconv.FormatInt(o.ID, 10), "slug": o.Slug, "name": o.Name, "dateCreated": o.CreatedAt, "openMembership": o.OpenMembership,
		"status": map[string]string{"id": "active", "name": "active"}, "isEarlyAdopter": false, "require2FA": false,
		"avatar": map[string]any{"avatarType": "letter_avatar", "avatarUuid": nil}, "features": []string{}, "access": []string{},
	}
}

func sTeamRef(t TeamRef) map[string]any {
	return map[string]any{"id": strconv.FormatInt(t.ID, 10), "slug": t.Slug, "name": t.Name}
}

func (s *Server) sProject(p *Project, o *Org) map[string]any {
	teams := []map[string]any{}
	for _, t := range p.Teams {
		teams = append(teams, sTeamRef(t))
	}
	var team any
	if len(teams) > 0 {
		team = teams[0]
	}
	return map[string]any{
		"id": strconv.FormatInt(p.ID, 10), "slug": p.Slug, "name": p.Name, "platform": nilIfEmpty(p.Platform),
		"dateCreated": p.CreatedAt, "isMember": true, "hasAccess": true, "isBookmarked": false, "status": "active",
		"features": []string{}, "firstEvent": nil, "organization": s.sOrg(o), "team": team, "teams": teams,
	}
}

func sTeam(t Team) map[string]any {
	return map[string]any{"id": strconv.FormatInt(t.ID, 10), "slug": t.Slug, "name": t.Name, "dateCreated": t.CreatedAt,
		"isMember": t.IsMember, "hasAccess": true, "memberCount": t.MemberCount, "avatar": map[string]any{"avatarType": "letter_avatar"}}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Server) sKey(k ProjectKey) map[string]any {
	u, _ := url.Parse(s.cfg.BaseURL)
	base := fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, strings.TrimRight(u.Path, "/"))
	return map[string]any{
		"id": k.Public, "name": k.Label, "label": k.Label, "public": k.Public, "secret": k.Secret,
		"projectId": k.ProjectID, "isActive": k.IsActive, "dateCreated": k.CreatedAt, "rateLimit": nil,
		"browserSdkVersion": "latest", "browserSdk": map[string]any{"choices": [][]string{{"latest", "latest"}}},
		"dsn": map[string]any{
			"public":      k.DSN,
			"secret":      strings.Replace(k.DSN, k.Public+"@", k.Public+":"+k.Secret+"@", 1),
			"csp":         fmt.Sprintf("%s/api/%d/csp-report/?sentry_key=%s", base, k.ProjectID, k.Public),
			"security":    fmt.Sprintf("%s/api/%d/security/?sentry_key=%s", base, k.ProjectID, k.Public),
			"minidump":    fmt.Sprintf("%s/api/%d/minidump/?sentry_key=%s", base, k.ProjectID, k.Public),
			"unreal":      fmt.Sprintf("%s/api/%d/unreal/%s/", base, k.ProjectID, k.Public),
			"cdn":         "",
			"crons":       fmt.Sprintf("%s/api/%d/cron/___MONITOR_SLUG___/%s/", base, k.ProjectID, k.Public),
			"otlp_traces": fmt.Sprintf("%s/api/%d/otlp/v1/traces", base, k.ProjectID),
		},
	}
}

func (s *Server) sIssue(is *Issue) map[string]any {
	meta := map[string]any{}
	json.Unmarshal(is.Metadata, &meta)
	statusDetails := map[string]any{}
	switch {
	case is.ResolvedMode == "in_next_release":
		statusDetails["inNextRelease"] = true
	case is.ResolvedMode == "in_release" && is.ResolvedRelease != nil:
		statusDetails["inRelease"] = *is.ResolvedRelease
	case is.IgnoreUntil != nil:
		statusDetails["ignoreUntil"] = is.IgnoreUntil
	case is.IgnoreCount != nil:
		statusDetails["ignoreCount"] = *is.IgnoreCount
	}
	var assigned any
	if is.AssignedUser != nil {
		assigned = map[string]any{"type": "user", "id": strconv.FormatInt(is.AssignedUser.ID, 10), "name": is.AssignedUser.Name, "email": is.AssignedUser.Email}
	} else if is.AssignedTeam != nil {
		assigned = map[string]any{"type": "team", "id": strconv.FormatInt(is.AssignedTeam.ID, 10), "name": is.AssignedTeam.Slug}
	}
	return map[string]any{
		"id": strconv.FormatInt(is.ID, 10), "shortId": is.ShortID, "title": is.Title, "culprit": is.Culprit,
		"permalink": fmt.Sprintf("%s/issues/%d/", s.cfg.BaseURL, is.ID), "logger": nil, "level": is.Level,
		"status": is.Status, "statusDetails": statusDetails, "substatus": is.Substatus, "isPublic": false, "platform": is.Platform,
		"project": map[string]any{"id": strconv.FormatInt(is.ProjectID, 10), "name": is.ProjectName, "slug": is.ProjectSlug, "platform": is.Platform},
		"type":    is.Type, "issueType": "error", "issueCategory": "error", "metadata": meta, "numComments": 0, "assignedTo": assigned,
		"isBookmarked": is.IsBookmarked, "isSubscribed": is.IsSubscribed, "subscriptionDetails": nil, "hasSeen": false, "annotations": []string{},
		"shareId": nil, "isUnhandled": false, "count": strconv.FormatInt(is.Count, 10), "userCount": is.UserCount,
		"firstSeen": is.FirstSeen, "lastSeen": is.LastSeen, "stats": map[string]any{},
	}
}

// sEvent converts a stored event into Sentry's event API representation.
func (s *Server) sEvent(e *Event, projectSlug string) map[string]any {
	data := map[string]any{}
	dec := json.NewDecoder(strings.NewReader(string(e.Data)))
	dec.UseNumber()
	dec.Decode(&data)
	tags := []map[string]string{}
	var tagMap map[string]string
	json.Unmarshal(e.Tags, &tagMap)
	for _, t := range asSlice(data["tags"]) {
		if p := asSlice(t); len(p) == 2 {
			tags = append(tags, map[string]string{"key": fmt.Sprint(p[0]), "value": fmt.Sprint(p[1])})
		}
	}
	entries := []map[string]any{}
	if ex := data["exception"]; ex != nil {
		entries = append(entries, map[string]any{"type": "exception", "data": ex})
	}
	if st := data["stacktrace"]; st != nil {
		entries = append(entries, map[string]any{"type": "stacktrace", "data": st})
	}
	if th := data["threads"]; th != nil {
		entries = append(entries, map[string]any{"type": "threads", "data": th})
	}
	if le, ok := data["logentry"].(map[string]any); ok {
		entries = append(entries, map[string]any{"type": "message", "data": le})
	}
	if bc := data["breadcrumbs"]; bc != nil {
		if _, ok := bc.([]any); ok {
			bc = map[string]any{"values": bc}
		}
		entries = append(entries, map[string]any{"type": "breadcrumbs", "data": bc})
	}
	if rq := data["request"]; rq != nil {
		entries = append(entries, map[string]any{"type": "request", "data": rq})
	}
	return map[string]any{
		"id": e.EventID, "eventID": e.EventID, "groupID": strconv.FormatInt(e.IssueID, 10), "projectID": strconv.FormatInt(e.ProjectID, 10),
		"projectSlug": projectSlug, "title": e.Title, "message": e.Message, "platform": e.Platform, "type": "error",
		"dateCreated": e.Timestamp, "dateReceived": e.ReceivedAt, "culprit": data["culprit"], "location": data["culprit"],
		"tags": tags, "entries": entries, "contexts": orEmpty(data["contexts"]), "context": orEmpty(data["extra"]),
		"user": data["user"], "sdk": data["sdk"], "fingerprints": []string{}, "errors": []any{}, "metadata": map[string]any{},
		"release": releaseRef(e.Release), "environment": nilIfEmpty(e.Environment), "size": len(e.Data),
		"packages": orEmpty(data["modules"]), "dist": data["dist"], "occurrence": nil,
	}
}

func releaseRef(v string) any {
	if v == "" {
		return nil
	}
	return map[string]any{"version": v, "shortVersion": v}
}

func orEmpty(v any) any {
	if v == nil {
		return map[string]any{}
	}
	return v
}

func asSlice(v any) []any { a, _ := v.([]any); return a }

// ---------- pagination ----------

// pageParams reads Sentry style cursors ("<value>:<offset>:<is_prev>").
func pageParams(r *http.Request, def int) (limit, offset int) {
	limit = queryInt(r, "per_page", queryInt(r, "limit", def, 1, 100), 1, 100)
	if c := r.URL.Query().Get("cursor"); c != "" {
		parts := strings.Split(c, ":")
		if len(parts) >= 2 {
			offset, _ = strconv.Atoi(parts[1])
		}
	}
	if offset < 0 {
		offset = 0
	}
	return
}

func (s *Server) setLink(w http.ResponseWriter, r *http.Request, offset, limit int, hasMore bool) {
	base := s.cfg.BaseURL + r.URL.Path
	link := func(rel string, off int, results bool) string {
		q := r.URL.Query()
		cursor := fmt.Sprintf("0:%d:%d", off, map[bool]int{true: 1, false: 0}[rel == "previous"])
		q.Set("cursor", cursor)
		return fmt.Sprintf(`<%s?%s>; rel="%s"; results="%t"; cursor="%s"`, base, q.Encode(), rel, results, cursor)
	}
	prev := offset - limit
	if prev < 0 {
		prev = 0
	}
	w.Header().Set("Link", link("previous", prev, offset > 0)+", "+link("next", offset+limit, hasMore))
}

// ---------- handlers ----------

func (s *Server) apiRoot(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	writeJSON(w, 200, map[string]any{"version": "0", "auth": map[string]any{"scopes": []string{}},
		"user": map[string]any{"id": strconv.FormatInt(u.ID, 10), "email": u.Email, "name": u.Name, "username": u.Email}})
}

func (s *Server) apiOrgs(w http.ResponseWriter, r *http.Request) {
	orgs, err := s.userOrgs(r.Context(), currentUser(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]any, 0, len(orgs))
	for i := range orgs {
		out = append(out, s.sOrg(&orgs[i]))
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiOrg(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.sOrg(ctxOrg(r)))
}

func (s *Server) apiTeams(w http.ResponseWriter, r *http.Request) {
	ts, err := s.teams(r.Context(), ctxOrg(r).ID, currentUser(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]any, 0, len(ts))
	for _, t := range ts {
		out = append(out, sTeam(t))
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiCreateTeam(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Slug string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if in.Name == "" {
		in.Name = in.Slug
	}
	t, err := s.createTeam(r.Context(), ctxOrg(r).ID, in.Name, in.Slug)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, 201, sTeam(*t))
}

func (s *Server) apiTeam(w http.ResponseWriter, r *http.Request) {
	ts, err := s.teams(r.Context(), ctxOrg(r).ID, currentUser(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	for _, t := range ts {
		if t.Slug == r.PathValue("team") {
			writeJSON(w, 200, sTeam(t))
			return
		}
	}
	writeError(w, http.StatusNotFound, "The requested resource does not exist")
}

func (s *Server) apiMembers(w http.ResponseWriter, r *http.Request) {
	ms, err := s.members(r.Context(), ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]any, 0, len(ms))
	for _, m := range ms {
		out = append(out, map[string]any{"id": strconv.FormatInt(m.UserID, 10), "email": m.Email, "name": m.Name, "role": m.Role,
			"orgRole": m.Role, "teams": m.Teams, "dateCreated": m.CreatedAt, "pending": false, "expired": false,
			"user": map[string]any{"id": strconv.FormatInt(m.UserID, 10), "email": m.Email, "name": m.Name, "username": m.Email}})
	}
	writeJSON(w, 200, out)
}

func (s *Server) writeProjects(w http.ResponseWriter, r *http.Request, ps []Project, orgs map[int64]*Org) {
	out := make([]any, 0, len(ps))
	for i := range ps {
		out = append(out, s.sProject(&ps[i], orgs[ps[i].OrgID]))
	}
	s.setLink(w, r, 0, len(ps)+1, false)
	writeJSON(w, 200, out)
}

func (s *Server) apiProjects(w http.ResponseWriter, r *http.Request) {
	o := ctxOrg(r)
	ps, err := s.visibleProjects(r.Context(), currentUser(r), o)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.writeProjects(w, r, ps, map[int64]*Org{o.ID: o})
}

// apiAllProjects lists visible projects across all organizations of the user.
func (s *Server) apiAllProjects(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	orgs, err := s.userOrgs(r.Context(), u)
	if err != nil {
		s.serverError(w, err)
		return
	}
	byID := map[int64]*Org{}
	var all []Project
	for i := range orgs {
		byID[orgs[i].ID] = &orgs[i]
		ps, err := s.visibleProjects(r.Context(), u, &orgs[i])
		if err != nil {
			s.serverError(w, err)
			return
		}
		all = append(all, ps...)
	}
	s.writeProjects(w, r, all, byID)
}

func (s *Server) apiTeamProjects(w http.ResponseWriter, r *http.Request) {
	o := ctxOrg(r)
	rows, err := s.pool.Query(r.Context(), `SELECT pt.project_id FROM project_teams pt JOIN teams t ON t.id=pt.team_id
		WHERE t.org_id=$1 AND t.slug=$2`, o.ID, r.PathValue("team"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	ids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), o)
	if err != nil {
		s.serverError(w, err)
		return
	}
	ps, err := s.projectsByIDs(r.Context(), intersect(ids, visible))
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.writeProjects(w, r, ps, map[int64]*Org{o.ID: o})
}

func intersect(a, b []int64) []int64 {
	set := map[int64]bool{}
	for _, x := range b {
		set[x] = true
	}
	out := []int64{}
	for _, x := range a {
		if set[x] {
			out = append(out, x)
		}
	}
	return out
}

func (s *Server) apiCreateProject(w http.ResponseWriter, r *http.Request) {
	o := ctxOrg(r)
	var teamID int64
	if err := s.pool.QueryRow(r.Context(), `SELECT id FROM teams WHERE org_id=$1 AND slug=$2`, o.ID, r.PathValue("team")).Scan(&teamID); err != nil {
		writeError(w, http.StatusNotFound, "The requested resource does not exist")
		return
	}
	var in struct{ Name, Slug, Platform string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	p, err := s.createProject(r.Context(), o.ID, in.Name, in.Slug, in.Platform, []int64{teamID})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, 201, s.sProject(p, o))
}

func (s *Server) apiProject(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.sProject(ctxProject(r), ctxOrg(r)))
}

func (s *Server) apiUpdateProject(w http.ResponseWriter, r *http.Request) {
	p := ctxProject(r)
	var in struct {
		Name, Slug, Platform *string
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if in.Slug != nil {
		*in.Slug = slugify(*in.Slug)
	}
	_, err := s.pool.Exec(r.Context(), `UPDATE projects SET name=COALESCE($2,name), slug=COALESCE(NULLIF($3,''),slug), platform=COALESCE($4,platform)
		WHERE id=$1`, p.ID, in.Name, in.Slug, in.Platform)
	if err == nil {
		p, err = s.projectByID(r.Context(), p.ID)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not update project")
		return
	}
	writeJSON(w, 200, s.sProject(p, ctxOrg(r)))
}

func (s *Server) apiDeleteProject(w http.ResponseWriter, r *http.Request) {
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM projects WHERE id=$1`, ctxProject(r).ID); err != nil {
		s.serverError(w, err)
		return
	}
	s.ingest.InvalidateKeys()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.projectKeys(r.Context(), ctxProject(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, s.sKey(k))
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiCreateKey(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	readJSON(r, &in)
	k, err := s.createKey(r.Context(), ctxProject(r).ID, in.Name)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 201, s.sKey(*k))
}

func statsSince(r *http.Request) time.Time {
	p := r.URL.Query().Get("statsPeriod")
	if p == "" {
		return time.Time{}
	}
	n, err := strconv.Atoi(p[:len(p)-1])
	if err != nil || n <= 0 {
		return time.Time{}
	}
	switch p[len(p)-1] {
	case 'h':
		return time.Now().Add(-time.Duration(n) * time.Hour)
	case 'd':
		return time.Now().AddDate(0, 0, -n)
	case 'w':
		return time.Now().AddDate(0, 0, -7*n)
	case 'm':
		return time.Now().Add(-time.Duration(n) * time.Minute)
	}
	return time.Time{}
}

func (s *Server) listIssues(w http.ResponseWriter, r *http.Request, pids []int64) {
	limit, offset := pageParams(r, 100)
	q := r.URL.Query()
	query, ok := q["query"]
	f := issueFilter{UserID: currentUser(r).ID, ProjectIDs: pids, Query: "is:unresolved", Sort: q.Get("sort"), Since: statsSince(r), Limit: limit + 1, Offset: offset}
	if ok {
		f.Query = strings.Join(query, " ")
	}
	if f.Sort == "date" {
		f.Sort = ""
	}
	issues, _, err := s.queryIssues(r.Context(), f)
	if err != nil {
		s.serverError(w, err)
		return
	}
	more := len(issues) > limit
	if more {
		issues = issues[:limit]
	}
	out := make([]any, 0, len(issues))
	for _, is := range issues {
		out = append(out, s.sIssue(is))
	}
	s.setLink(w, r, offset, limit, more)
	writeJSON(w, 200, out)
}

func (s *Server) apiProjectIssues(w http.ResponseWriter, r *http.Request) {
	s.listIssues(w, r, []int64{ctxProject(r).ID})
}

func (s *Server) apiOrgIssues(w http.ResponseWriter, r *http.Request) {
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	var pids []int64
	for _, p := range r.URL.Query()["project"] {
		if id, err := strconv.ParseInt(p, 10, 64); err == nil && id > 0 {
			pids = append(pids, id)
		}
	}
	if len(pids) > 0 {
		visible = intersect(pids, visible)
	}
	s.listIssues(w, r, visible)
}

func queryIDs(r *http.Request) []int64 {
	var ids []int64
	for _, v := range r.URL.Query()["id"] {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// sentryUpdate is Sentry's issue update payload (single and bulk).
type sentryUpdate struct {
	Status        string `json:"status"`
	StatusDetails struct {
		InNextRelease  bool   `json:"inNextRelease"`
		InRelease      string `json:"inRelease"`
		IgnoreDuration int    `json:"ignoreDuration"`
		IgnoreCount    int64  `json:"ignoreCount"`
	} `json:"statusDetails"`
	IgnoreDuration *int    `json:"ignoreDuration"`
	AssignedTo     *string `json:"assignedTo"`
	IsBookmarked   *bool   `json:"isBookmarked"`
	IsSubscribed   *bool   `json:"isSubscribed"`
	Merge          bool    `json:"merge"`
}

func (in sentryUpdate) toUpdate() issueUpdate {
	up := issueUpdate{Status: in.Status, Bookmarked: in.IsBookmarked, Subscribed: in.IsSubscribed}
	switch in.Status {
	case "resolvedInNextRelease":
		up.Status, up.ResolveMode = "resolved", "in_next_release"
	case "resolved":
		if in.StatusDetails.InNextRelease {
			up.ResolveMode = "in_next_release"
		} else if in.StatusDetails.InRelease != "" {
			up.ResolveMode, up.Release = "in_release", in.StatusDetails.InRelease
		}
	case "ignored", "archived":
		up.Status = "ignored"
		up.IgnoreMinutes, up.IgnoreCount = in.StatusDetails.IgnoreDuration, in.StatusDetails.IgnoreCount
		if in.IgnoreDuration != nil {
			up.IgnoreMinutes = *in.IgnoreDuration
		}
	}
	// "user:ID", "team:ID", an email, or "" to unassign (resolved in assign()).
	up.Assignee = in.AssignedTo
	return up
}

func (s *Server) apiBulkIssues(w http.ResponseWriter, r *http.Request) {
	var in sentryUpdate
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	ids := queryIDs(r)
	if len(ids) == 0 {
		writeError(w, http.StatusBadRequest, "at least one id is required")
		return
	}
	// Restrict to the project in the URL, or the projects visible in the org.
	var allowed []int64
	if v, ok := r.Context().Value(projCtxKey{}).(*Project); ok {
		allowed = []int64{v.ID}
	} else {
		var err error
		if allowed, err = s.visibleProjectIDs(r.Context(), currentUser(r), ctxOrg(r)); err != nil {
			s.serverError(w, err)
			return
		}
	}
	rows, err := s.pool.Query(r.Context(), `SELECT id FROM issues WHERE id = ANY($1) AND project_id = ANY($2)`, ids, allowed)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if ids, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
		s.serverError(w, err)
		return
	}
	if in.Merge {
		target, err := s.mergeIssues(r.Context(), currentUser(r), ids)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"merge": map[string]any{"parent": strconv.FormatInt(target, 10), "children": ids}})
		return
	}
	if err := s.applyIssueUpdate(r.Context(), currentUser(r), ctxOrg(r).ID, ids, in.toUpdate()); err != nil {
		s.writeUpdateError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"status": in.Status, "statusDetails": map[string]any{}})
}

func (s *Server) apiBulkDeleteIssues(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `DELETE FROM issues WHERE id = ANY($1) AND project_id=$2 RETURNING id`, queryIDs(r), ctxProject(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	deleted, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.publishDeleted(r.Context(), ctxProject(r).ID, deleted)
	w.WriteHeader(http.StatusNoContent)
}

// issueFromPath loads the issue and checks the optional org slug.
func (s *Server) issueFromPath(w http.ResponseWriter, r *http.Request) (*Issue, bool) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusNotFound, "The requested resource does not exist")
		return nil, false
	}
	is, o, err := s.accessibleIssue(r, id)
	if err != nil {
		s.serverError(w, err)
		return nil, false
	}
	if slug := r.PathValue("org"); slug != "" && slug != o.Slug {
		writeError(w, http.StatusNotFound, "The requested resource does not exist")
		return nil, false
	}
	return is, true
}

func (s *Server) apiIssue(w http.ResponseWriter, r *http.Request) {
	is, ok := s.issueFromPath(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, s.sIssue(is))
}

func (s *Server) apiUpdateIssue(w http.ResponseWriter, r *http.Request) {
	is, ok := s.issueFromPath(w, r)
	if !ok {
		return
	}
	var in sentryUpdate
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var orgID int64
	s.pool.QueryRow(r.Context(), `SELECT org_id FROM projects WHERE id=$1`, is.ProjectID).Scan(&orgID)
	if err := s.applyIssueUpdate(r.Context(), currentUser(r), orgID, []int64{is.ID}, in.toUpdate()); err != nil {
		s.writeUpdateError(w, err)
		return
	}
	is, err := s.issueByID(r.Context(), is.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.withUserFlags(r.Context(), currentUser(r).ID, is)
	writeJSON(w, 200, s.sIssue(is))
}

func (s *Server) apiDeleteIssue(w http.ResponseWriter, r *http.Request) {
	is, ok := s.issueFromPath(w, r)
	if !ok {
		return
	}
	s.pool.Exec(r.Context(), `DELETE FROM issues WHERE id=$1`, is.ID)
	s.publishDeleted(r.Context(), is.ProjectID, []int64{is.ID})
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) apiIssueEvents(w http.ResponseWriter, r *http.Request) {
	is, ok := s.issueFromPath(w, r)
	if !ok {
		return
	}
	limit, offset := pageParams(r, 100)
	full := r.URL.Query().Get("full") == "true" || r.URL.Query().Get("full") == "1"
	evs, total, err := s.issueEvents(r.Context(), is.ID, r.URL.Query().Get("query"), "time", "desc", limit, offset)
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]any, 0, len(evs))
	for _, e := range evs {
		if full {
			if fe, err := s.issueEvent(r.Context(), is.ID, e.EventID); err == nil {
				e = fe
			}
		}
		out = append(out, s.sEvent(e, is.ProjectSlug))
	}
	s.setLink(w, r, offset, limit, int64(offset+limit) < total)
	writeJSON(w, 200, out)
}

func (s *Server) apiIssueEvent(w http.ResponseWriter, r *http.Request) {
	is, ok := s.issueFromPath(w, r)
	if !ok {
		return
	}
	e, err := s.issueEvent(r.Context(), is.ID, r.PathValue("event"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, s.sEvent(e, is.ProjectSlug))
}

func (s *Server) apiIssueTags(w http.ResponseWriter, r *http.Request) {
	is, ok := s.issueFromPath(w, r)
	if !ok {
		return
	}
	tags, err := s.issueTags(r.Context(), is.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := []map[string]any{}
	for _, t := range tags {
		top := []map[string]any{}
		for _, v := range t.TopValues {
			top = append(top, map[string]any{"key": t.Key, "value": v.Value, "name": v.Value, "count": v.Count})
		}
		out = append(out, map[string]any{"key": t.Key, "name": t.Key, "totalValues": t.TotalValues, "topValues": top})
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiProjectEvents(w http.ResponseWriter, r *http.Request) {
	p := ctxProject(r)
	limit, offset := pageParams(r, 100)
	rows, err := s.pool.Query(r.Context(), `SELECT `+eventColumns+`, data FROM events WHERE project_id=$1
		ORDER BY timestamp DESC, id DESC LIMIT $2 OFFSET $3`, p.ID, limit+1, offset)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		e, err := scanEvent(rows, true)
		if err != nil {
			s.serverError(w, err)
			return
		}
		out = append(out, s.sEvent(e, p.Slug))
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	s.setLink(w, r, offset, limit, more)
	writeJSON(w, 200, out)
}

func (s *Server) apiProjectEvent(w http.ResponseWriter, r *http.Request) {
	p := ctxProject(r)
	id, ok := parseEventID(r.PathValue("event"))
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	e, err := scanEvent(s.pool.QueryRow(r.Context(), `SELECT `+eventColumns+`, data FROM events WHERE project_id=$1 AND event_id=$2::uuid`,
		p.ID, id), true)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, s.sEvent(e, p.Slug))
}

func (s *Server) apiResolveEventID(w http.ResponseWriter, r *http.Request) {
	var slug string
	id, ok := parseEventID(r.PathValue("event"))
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	e, err := scanEvent(s.pool.QueryRow(r.Context(), `SELECT e.id, replace(e.event_id::text, '-', ''), e.issue_id, e.project_id, e.timestamp, e.received_at,
		e.level, e.platform, e.release, e.environment, e.title, e.message, e.user_key, e.tags, e.data
		FROM events e WHERE e.event_id=$1::uuid AND e.project_id = ANY($2) LIMIT 1`, id, visible), true)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.pool.QueryRow(r.Context(), `SELECT slug FROM projects WHERE id=$1`, e.ProjectID).Scan(&slug)
	writeJSON(w, 200, map[string]any{"organizationSlug": ctxOrg(r).Slug, "projectSlug": slug,
		"groupId": strconv.FormatInt(e.IssueID, 10), "eventId": e.EventID, "event": s.sEvent(e, slug)})
}

func (s *Server) apiUserFeedback(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `SELECT id, replace(event_id::text,'-',''), name, email, comments, created_at
		FROM user_reports WHERE project_id=$1 ORDER BY created_at DESC LIMIT 100`, ctxProject(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var id int64
		var eid *string
		var name, email, comments string
		var created time.Time
		rows.Scan(&id, &eid, &name, &email, &comments, &created)
		out = append(out, map[string]any{"id": strconv.FormatInt(id, 10), "eventID": eid, "name": name, "email": email,
			"comments": comments, "dateCreated": created, "user": nil, "event": map[string]any{"id": eid, "eventID": eid}})
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiCreateUserFeedback(w http.ResponseWriter, r *http.Request) {
	var in struct {
		EventID  string `json:"event_id"`
		Name     string `json:"name"`
		Email    string `json:"email"`
		Comments string `json:"comments"`
	}
	if err := readJSON(r, &in); err != nil || in.Comments == "" {
		writeError(w, http.StatusBadRequest, "comments are required")
		return
	}
	var eid *string
	if in.EventID != "" {
		u := uuidString(in.EventID)
		eid = &u
	}
	var id int64
	var created time.Time
	if err := s.pool.QueryRow(r.Context(), `INSERT INTO user_reports (project_id, event_id, name, email, comments) VALUES ($1,$2,$3,$4,$5) RETURNING id, created_at`,
		ctxProject(r).ID, eid, in.Name, in.Email, in.Comments).Scan(&id, &created); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": strconv.FormatInt(id, 10), "eventID": in.EventID, "name": in.Name,
		"email": in.Email, "comments": in.Comments, "dateCreated": created})
}

// ---------- releases ----------

type release struct {
	Version      string
	Ref, URL     *string
	Created      time.Time
	Released     *time.Time
	FirstEvent   *time.Time
	LastEvent    *time.Time
	ProjectSlugs []string
	ProjectNames []string
}

func (s *Server) sRelease(rl release) map[string]any {
	projects := []map[string]any{}
	for i, slug := range rl.ProjectSlugs {
		projects = append(projects, map[string]any{"slug": slug, "name": rl.ProjectNames[i], "newGroups": 0})
	}
	return map[string]any{
		"version": rl.Version, "shortVersion": rl.Version, "ref": rl.Ref, "url": rl.URL, "dateCreated": rl.Created,
		"dateReleased": rl.Released, "firstEvent": rl.FirstEvent, "lastEvent": rl.LastEvent, "newGroups": 0,
		"commitCount": 0, "deployCount": 0, "authors": []any{}, "projects": projects, "data": map[string]any{},
		"status": "open", "versionInfo": map[string]any{"version": map[string]any{"raw": rl.Version}, "buildHash": nil, "description": rl.Version, "package": nil},
	}
}

// queryReleases lists the releases of the request's org, restricted to the
// projects the current user may see.
func (s *Server) queryReleases(r *http.Request, projectID int64, version string, limit, offset int) ([]release, error) {
	ctx, o := r.Context(), ctxOrg(r)
	visible, err := s.visibleProjectIDs(ctx, currentUser(r), o)
	if err != nil {
		return nil, err
	}
	args := []any{limit, offset, o.ID, visible}
	cond := []string{"p.org_id=$3", "r.project_id = ANY($4)"}
	if projectID > 0 {
		args = append(args, projectID)
		cond = append(cond, fmt.Sprintf("r.project_id=$%d", len(args)))
	}
	if version != "" {
		args = append(args, version)
		cond = append(cond, fmt.Sprintf("r.version=$%d", len(args)))
	}
	where := "WHERE " + strings.Join(cond, " AND ")
	rows, err := s.pool.Query(ctx, `SELECT r.version, max(r.ref), max(r.url), min(r.created_at), max(r.date_released),
		min(r.first_event), max(r.last_event), array_agg(p.slug ORDER BY p.slug), array_agg(p.name ORDER BY p.slug)
		FROM releases r JOIN projects p ON p.id=r.project_id `+where+`
		GROUP BY r.version ORDER BY min(r.created_at) DESC LIMIT $1 OFFSET $2`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []release{}
	for rows.Next() {
		var rl release
		if err := rows.Scan(&rl.Version, &rl.Ref, &rl.URL, &rl.Created, &rl.Released, &rl.FirstEvent, &rl.LastEvent, &rl.ProjectSlugs, &rl.ProjectNames); err != nil {
			return nil, err
		}
		out = append(out, rl)
	}
	return out, rows.Err()
}

func (s *Server) apiReleases(w http.ResponseWriter, r *http.Request) {
	limit, offset := pageParams(r, 100)
	rels, err := s.queryReleases(r, 0, "", limit+1, offset)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.writeReleases(w, r, rels, limit, offset)
}

func (s *Server) apiProjectReleases(w http.ResponseWriter, r *http.Request) {
	limit, offset := pageParams(r, 100)
	rels, err := s.queryReleases(r, ctxProject(r).ID, "", limit+1, offset)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.writeReleases(w, r, rels, limit, offset)
}

func (s *Server) writeReleases(w http.ResponseWriter, r *http.Request, rels []release, limit, offset int) {
	more := len(rels) > limit
	if more {
		rels = rels[:limit]
	}
	out := make([]any, 0, len(rels))
	for _, rl := range rels {
		out = append(out, s.sRelease(rl))
	}
	s.setLink(w, r, offset, limit, more)
	writeJSON(w, 200, out)
}

type releaseInput struct {
	Version      string     `json:"version"`
	Ref          *string    `json:"ref"`
	URL          *string    `json:"url"`
	Projects     []string   `json:"projects"`
	DateReleased *time.Time `json:"dateReleased"`
}

func (s *Server) upsertRelease(ctx context.Context, in releaseInput, projectIDs []int64) error {
	for _, pid := range projectIDs {
		if _, err := s.pool.Exec(ctx, `INSERT INTO releases (project_id, version, ref, url, date_released) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (project_id, version) DO UPDATE SET ref=COALESCE(EXCLUDED.ref, releases.ref),
			url=COALESCE(EXCLUDED.url, releases.url), date_released=COALESCE(EXCLUDED.date_released, releases.date_released)`,
			pid, in.Version, in.Ref, in.URL, in.DateReleased); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) respondRelease(w http.ResponseWriter, r *http.Request, version string, code int) {
	rels, err := s.queryReleases(r, 0, version, 1, 0)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if len(rels) == 0 {
		writeError(w, http.StatusNotFound, "The requested resource does not exist")
		return
	}
	writeJSON(w, code, s.sRelease(rels[0]))
}

func (s *Server) apiCreateRelease(w http.ResponseWriter, r *http.Request) {
	var in releaseInput
	if err := readJSON(r, &in); err != nil || in.Version == "" || len(in.Projects) == 0 {
		writeError(w, http.StatusBadRequest, "version and projects are required")
		return
	}
	var pids []int64
	for _, slug := range in.Projects {
		p, err := s.orgProject(r, slug)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid project slugs")
			return
		}
		pids = append(pids, p.ID)
	}
	if err := s.upsertRelease(r.Context(), in, pids); err != nil {
		s.serverError(w, err)
		return
	}
	s.respondRelease(w, r, in.Version, 201)
}

func (s *Server) apiCreateProjectRelease(w http.ResponseWriter, r *http.Request) {
	var in releaseInput
	if err := readJSON(r, &in); err != nil || in.Version == "" {
		writeError(w, http.StatusBadRequest, "version is required")
		return
	}
	if err := s.upsertRelease(r.Context(), in, []int64{ctxProject(r).ID}); err != nil {
		s.serverError(w, err)
		return
	}
	s.respondRelease(w, r, in.Version, 201)
}

func (s *Server) apiRelease(w http.ResponseWriter, r *http.Request) {
	s.respondRelease(w, r, r.PathValue("version"), 200)
}

func (s *Server) apiUpdateRelease(w http.ResponseWriter, r *http.Request) {
	var in releaseInput
	readJSON(r, &in)
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), ctxOrg(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	_, err = s.pool.Exec(r.Context(), `UPDATE releases SET ref=COALESCE($2, ref), url=COALESCE($3, url),
		date_released=COALESCE($4, date_released) WHERE version=$1 AND project_id IN (SELECT id FROM projects WHERE org_id=$5)
		AND project_id = ANY($6)`,
		r.PathValue("version"), in.Ref, in.URL, in.DateReleased, ctxOrg(r).ID, visible)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.respondRelease(w, r, r.PathValue("version"), 200)
}

func (s *Server) apiDeleteRelease(w http.ResponseWriter, r *http.Request) {
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM releases WHERE version=$1 AND project_id IN (SELECT id FROM projects WHERE org_id=$2)`, r.PathValue("version"), ctxOrg(r).ID); err != nil {
		s.serverError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiCreateDeploy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Environment string `json:"environment"`
		Name        string `json:"name"`
	}
	readJSON(r, &in)
	now := time.Now().UTC()
	writeJSON(w, 201, map[string]any{"id": "1", "environment": in.Environment, "name": nilIfEmpty(in.Name),
		"dateStarted": nil, "dateFinished": now, "url": nil})
}
