package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// issueUpdate is the body of single and bulk issue updates. All fields are optional.
type issueUpdate struct {
	Status        string  `json:"status"`        // resolved | unresolved | ignored
	ResolveMode   string  `json:"resolveMode"`   // "" | in_next_release | in_release
	Release       string  `json:"release"`       // for in_release (defaults to latest release)
	IgnoreMinutes int     `json:"ignoreMinutes"` // ignore for a duration
	IgnoreCount   int64   `json:"ignoreCount"`   // ignore until N more events
	Assignee      *string `json:"assignee"`      // "user:ID" | "team:ID" | "" (unassign)
	Bookmarked    *bool   `json:"bookmarked"`
	Subscribed    *bool   `json:"subscribed"`
}

func (s *Server) logActivity(ctx context.Context, issueID int64, userID *int64, typ string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	b, _ := json.Marshal(data)
	s.pool.Exec(ctx, `INSERT INTO issue_activity (issue_id, user_id, type, data) VALUES ($1,$2,$3,$4)`, issueID, userID, typ, b)
}

func (s *Server) subscribe(ctx context.Context, issueID, userID int64) {
	s.pool.Exec(ctx, `INSERT INTO issue_subscriptions (issue_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, issueID, userID)
}

// updateError is an issue update rejected for its input: its text is meant
// for the caller. Any other error of applyIssueUpdate is internal (database)
// and is logged, not shown.
type updateError string

func (e updateError) Error() string { return string(e) }

// writeUpdateError answers a failed applyIssueUpdate.
func (s *Server) writeUpdateError(w http.ResponseWriter, err error) {
	var ue updateError
	if errors.As(err, &ue) {
		writeError(w, http.StatusBadRequest, ue.Error())
		return
	}
	s.serverError(w, err)
}

// applyIssueUpdate applies an update to issues the caller already has access to.
func (s *Server) applyIssueUpdate(ctx context.Context, u *User, orgID int64, ids []int64, in issueUpdate) error {
	if len(ids) == 0 {
		return nil
	}
	var target *assigneeTarget
	if in.Assignee != nil {
		var err error
		if target, err = s.resolveAssignee(ctx, orgID, ids, *in.Assignee); err != nil {
			return err
		}
	}
	defer s.publishIssues(ctx, ids)
	uid := &u.ID
	switch in.Status {
	case "":
	case "resolved":
		var err error
		switch in.ResolveMode {
		case "":
			_, err = s.pool.Exec(ctx, `UPDATE issues SET status='resolved', resolved_at=now(), resolved_mode='', resolved_release=NULL,
				resolved_release_at=NULL, ignore_until=NULL, ignore_count=NULL WHERE id = ANY($1)`, ids)
		case "in_next_release":
			// Events from releases created after the current latest release regress the issue.
			_, err = s.pool.Exec(ctx, `UPDATE issues i SET status='resolved', resolved_at=now(), resolved_mode='in_next_release',
				resolved_release = (SELECT version FROM releases r WHERE r.project_id=i.project_id ORDER BY created_at DESC LIMIT 1),
				resolved_release_at = COALESCE((SELECT max(created_at) FROM releases r WHERE r.project_id=i.project_id), now()),
				ignore_until=NULL, ignore_count=NULL WHERE id = ANY($1)`, ids)
		case "in_release":
			_, err = s.pool.Exec(ctx, `UPDATE issues i SET status='resolved', resolved_at=now(), resolved_mode='in_release',
				resolved_release = COALESCE(NULLIF($2,''), (SELECT version FROM releases r WHERE r.project_id=i.project_id ORDER BY created_at DESC LIMIT 1)),
				resolved_release_at = COALESCE((SELECT created_at FROM releases r WHERE r.project_id=i.project_id
					AND r.version = COALESCE(NULLIF($2,''), i.last_release)), now()),
				ignore_until=NULL, ignore_count=NULL WHERE id = ANY($1)`, ids, in.Release)
		default:
			return updateError(fmt.Sprintf("invalid resolve mode %q", in.ResolveMode))
		}
		if err != nil {
			return err
		}
		for _, id := range ids {
			s.logActivity(ctx, id, uid, "set_resolved", map[string]any{"mode": in.ResolveMode, "release": in.Release})
			s.subscribe(ctx, id, u.ID)
		}
	case "unresolved":
		if _, err := s.pool.Exec(ctx, `UPDATE issues SET status='unresolved', substatus='ongoing', resolved_at=NULL, resolved_mode='',
			ignore_until=NULL, ignore_count=NULL WHERE id = ANY($1)`, ids); err != nil {
			return err
		}
		for _, id := range ids {
			s.logActivity(ctx, id, uid, "set_unresolved", nil)
		}
	case "ignored":
		var until *time.Time
		if in.IgnoreMinutes > 0 {
			t := time.Now().Add(time.Duration(in.IgnoreMinutes) * time.Minute)
			until = &t
		}
		var count *int64
		if in.IgnoreCount > 0 {
			count = &in.IgnoreCount
		}
		if _, err := s.pool.Exec(ctx, `UPDATE issues SET status='ignored', resolved_at=NULL, resolved_mode='',
			ignore_until=$2, ignore_count=$3, ignore_count_base=times_seen WHERE id = ANY($1)`, ids, until, count); err != nil {
			return err
		}
		for _, id := range ids {
			s.logActivity(ctx, id, uid, "set_ignored", map[string]any{"minutes": in.IgnoreMinutes, "count": in.IgnoreCount})
		}
	default:
		return updateError(fmt.Sprintf("invalid status %q", in.Status))
	}

	if target != nil {
		if err := s.assign(ctx, u, ids, target); err != nil {
			return err
		}
	}
	if in.Bookmarked != nil {
		for _, id := range ids {
			if *in.Bookmarked {
				s.pool.Exec(ctx, `INSERT INTO issue_bookmarks (issue_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, u.ID)
			} else {
				s.pool.Exec(ctx, `DELETE FROM issue_bookmarks WHERE issue_id=$1 AND user_id=$2`, id, u.ID)
			}
		}
	}
	if in.Subscribed != nil {
		for _, id := range ids {
			s.pool.Exec(ctx, `INSERT INTO issue_subscriptions (issue_id, user_id, is_subscribed) VALUES ($1,$2,$3)
				ON CONFLICT (issue_id, user_id) DO UPDATE SET is_subscribed=EXCLUDED.is_subscribed`, id, u.ID, *in.Subscribed)
		}
	}
	return nil
}

type assigneeTarget struct {
	user, team *int64
	label      string
	clear      bool
}

// resolveAssignee parses an assignee ("user:ID", "team:ID", an email, or "" to
// clear) and checks that it may access the projects of all issues.
func (s *Server) resolveAssignee(ctx context.Context, orgID int64, ids []int64, assignee string) (*assigneeTarget, error) {
	t := &assigneeTarget{}
	switch {
	case assignee == "":
		t.clear = true
		return t, nil
	case strings.HasPrefix(assignee, "team:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(assignee, "team:"), 10, 64)
		if err != nil || s.pool.QueryRow(ctx, `SELECT slug FROM teams WHERE id=$1 AND org_id=$2`, id, orgID).Scan(&t.label) != nil {
			return nil, updateError("unknown team")
		}
		var ok bool
		if err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM issues i WHERE i.id = ANY($1) AND NOT EXISTS (
			SELECT 1 FROM project_teams pt WHERE pt.project_id = i.project_id AND pt.team_id = $2))`, ids, id).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, updateError("team has no access to this project")
		}
		t.label = "#" + t.label
		t.team = &id
	default:
		var id int64
		var err error
		if strings.HasPrefix(assignee, "user:") {
			id, err = strconv.ParseInt(strings.TrimPrefix(assignee, "user:"), 10, 64)
			if err == nil {
				err = s.pool.QueryRow(ctx, `SELECT u.email FROM users u JOIN org_members m ON m.user_id=u.id AND m.org_id=$2 WHERE u.id=$1`, id, orgID).Scan(&t.label)
			}
		} else {
			err = s.pool.QueryRow(ctx, `SELECT u.id, u.email FROM users u JOIN org_members m ON m.user_id=u.id AND m.org_id=$2
				WHERE lower(u.email)=lower($1) OR u.id::text=$1`, assignee, orgID).Scan(&id, &t.label)
		}
		if err != nil {
			return nil, updateError("assignee is not a member of this organization")
		}
		var ok bool
		if err := s.pool.QueryRow(ctx, `SELECT u.is_active AND NOT EXISTS (SELECT 1 FROM issues i WHERE i.id = ANY($1) AND NOT `+
			projectAccessSQL("u.id", "i.project_id")+`) FROM users u WHERE u.id = $2`, ids, id).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, updateError("assignee has no access to this project")
		}
		t.user = &id
	}
	return t, nil
}

// assign sets a resolved assignee, subscribes and notifies an assigned user.
func (s *Server) assign(ctx context.Context, actor *User, ids []int64, t *assigneeTarget) error {
	if _, err := s.pool.Exec(ctx, `UPDATE issues SET assignee_user_id=$2, assignee_team_id=$3 WHERE id = ANY($1)`, ids, t.user, t.team); err != nil {
		return err
	}
	for _, id := range ids {
		if t.clear {
			s.logActivity(ctx, id, &actor.ID, "unassigned", nil)
			continue
		}
		s.logActivity(ctx, id, &actor.ID, "assigned", map[string]any{"assignee": t.label})
		if t.user != nil {
			s.subscribe(ctx, id, *t.user)
			if *t.user != actor.ID {
				s.notifyAssigned(ctx, id, *t.user, actor)
			}
		}
	}
	return nil
}

// ---------- handlers ----------

func (s *Server) uiUpdateIssueFull(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	_, o, err := s.accessibleIssue(r, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in issueUpdate
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.applyIssueUpdate(r.Context(), currentUser(r), o.ID, []int64{id}, in); err != nil {
		s.writeUpdateError(w, err)
		return
	}
	is, err := s.issueByID(r.Context(), id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.withUserFlags(r.Context(), currentUser(r).ID, is)
	writeJSON(w, 200, is)
}

// visibleIssueIDs filters ids down to issues in projects the caller may access.
func (s *Server) visibleIssueIDs(r *http.Request, ids []int64) ([]int64, error) {
	pids, err := s.visibleProjectIDs(r.Context(), currentUser(r), ctxOrg(r))
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(r.Context(), `SELECT id FROM issues WHERE id = ANY($1) AND project_id = ANY($2)`, ids, pids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

func (s *Server) uiBulkIssues(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []int64 `json:"ids"`
		issueUpdate
	}
	if err := readJSON(r, &in); err != nil || len(in.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	ids, err := s.visibleIssueIDs(r, in.IDs)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if err := s.applyIssueUpdate(r.Context(), currentUser(r), ctxOrg(r).ID, ids, in.issueUpdate); err != nil {
		s.writeUpdateError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"updated": len(ids)})
}

// mergeIssues merges issues of the same project into the one with most events.
func (s *Server) mergeIssues(ctx context.Context, u *User, ids []int64) (int64, error) {
	if len(ids) < 2 {
		return 0, errors.New("select at least two issues to merge")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var projects int
	var target int64
	var projectID int64
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT project_id), min(project_id),
		(SELECT id FROM issues WHERE id = ANY($1) ORDER BY times_seen DESC, id LIMIT 1) FROM issues WHERE id = ANY($1)`, ids).Scan(&projects, &projectID, &target); err != nil {
		return 0, err
	}
	if projects != 1 {
		return 0, errors.New("only issues of the same project can be merged")
	}
	sources := []int64{}
	for _, id := range ids {
		if id != target {
			sources = append(sources, id)
		}
	}
	steps := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO issue_fingerprints (project_id, fingerprint, issue_id)
			SELECT project_id, fingerprint, $1 FROM issues WHERE id = ANY($2)
			ON CONFLICT (project_id, fingerprint) DO UPDATE SET issue_id = EXCLUDED.issue_id`, []any{target, sources}},
		{`UPDATE issue_fingerprints SET issue_id = $1 WHERE issue_id = ANY($2)`, []any{target, sources}},
		{`UPDATE events SET issue_id = $1 WHERE issue_id = ANY($2)`, []any{target, sources}},
		{`UPDATE issue_activity SET issue_id = $1 WHERE issue_id = ANY($2) AND type = 'note'`, []any{target, sources}},
		{`UPDATE issues t SET times_seen = t.times_seen + s.n, first_seen = LEAST(t.first_seen, s.f), last_seen = GREATEST(t.last_seen, s.l)
			FROM (SELECT sum(times_seen) n, min(first_seen) f, max(last_seen) l FROM issues WHERE id = ANY($2)) s WHERE t.id = $1`, []any{target, sources}},
		{`INSERT INTO issue_users (issue_id, user_key) SELECT $1, user_key FROM issue_users WHERE issue_id = ANY($2)
			ON CONFLICT DO NOTHING`, []any{target, sources}},
		{`UPDATE issues SET user_count = (SELECT count(*) FROM issue_users WHERE issue_id = $1) WHERE id = $1`, []any{target}},
		{`DELETE FROM issues WHERE id = ANY($1)`, []any{sources}},
	}
	for _, st := range steps {
		if _, err := tx.Exec(ctx, st.q, st.args...); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	s.logActivity(ctx, target, &u.ID, "merge", map[string]any{"merged": len(sources)})
	s.publishDeleted(ctx, projectID, ids)
	return target, nil
}

func (s *Server) uiMergeIssues(w http.ResponseWriter, r *http.Request) {
	var in struct{ IDs []int64 }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	ids, err := s.visibleIssueIDs(r, in.IDs)
	if err != nil {
		s.serverError(w, err)
		return
	}
	target, err := s.mergeIssues(r.Context(), currentUser(r), ids)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int64{"id": target})
}

type Activity struct {
	ID        int64           `json:"id"`
	Type      string          `json:"type"`
	Data      json.RawMessage `json:"data"`
	User      *UserRef        `json:"user"`
	CreatedAt time.Time       `json:"createdAt"`
}

func (s *Server) uiIssueActivity(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	if _, _, err := s.accessibleIssue(r, id); err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT a.id, a.type, a.data, a.created_at, u.id, u.name, u.email
		FROM issue_activity a LEFT JOIN users u ON u.id = a.user_id WHERE a.issue_id=$1 ORDER BY a.created_at DESC LIMIT 200`, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		var uid *int64
		var name, email *string
		if err := rows.Scan(&a.ID, &a.Type, &a.Data, &a.CreatedAt, &uid, &name, &email); err != nil {
			s.serverError(w, err)
			return
		}
		if uid != nil {
			a.User = &UserRef{ID: *uid, Name: *name, Email: *email}
		}
		out = append(out, a)
	}
	writeJSON(w, 200, out)
}

func (s *Server) uiAddComment(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	is, o, err := s.accessibleIssue(r, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in struct {
		Text     string
		Mentions []int64 // user ids mentioned with @
	}
	if err := readJSON(r, &in); err != nil || strings.TrimSpace(in.Text) == "" {
		writeError(w, http.StatusBadRequest, "comment text is required")
		return
	}
	s.addComment(r.Context(), currentUser(r), is, o.ID, in.Text, in.Mentions)
	writeJSON(w, 201, map[string]bool{"ok": true})
}

// addComment stores a note on an issue the author may access and notifies
// mentioned users and subscribers.
func (s *Server) addComment(ctx context.Context, u *User, is *Issue, orgID int64, text string, mentions []int64) {
	text = strings.TrimSpace(text)
	if len(text) > 10000 {
		text = text[:10000]
	}
	mentioned := s.mentionableUsers(ctx, orgID, is.ProjectID, mentions)
	refs := []UserRef{}
	for _, m := range mentioned {
		refs = append(refs, UserRef{ID: m.ID, Name: m.Name, Email: m.Email})
	}
	s.logActivity(ctx, is.ID, &u.ID, "note", map[string]any{"text": text, "mentions": refs})
	s.subscribe(ctx, is.ID, u.ID)
	skip := map[int64]bool{}
	for _, m := range mentioned {
		s.subscribe(ctx, is.ID, m.ID)
		if m.ID != u.ID {
			skip[m.ID] = true
			s.notifyMention(ctx, is, u, m, text)
		}
	}
	s.notifyComment(ctx, is, u, text, skip)
	s.publishIssues(ctx, []int64{is.ID})
}

// mentionableUsers filters ids down to active members who can see the project.
func (s *Server) mentionableUsers(ctx context.Context, orgID, projectID int64, ids []int64) []User {
	if len(ids) == 0 {
		return nil
	}
	rows, err := s.pool.Query(ctx, `SELECT u.id, u.email, u.name FROM users u JOIN org_members m ON m.user_id = u.id AND m.org_id = $1
		WHERE u.id = ANY($3) AND u.is_active AND `+projectAccessSQL("u.id", "$2")+`
		ORDER BY u.id`, orgID, projectID, ids)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if rows.Scan(&u.ID, &u.Email, &u.Name) == nil {
			out = append(out, u)
		}
	}
	return out
}

func (s *Server) uiDeleteComment(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	actID, _ := pathInt(r, "activity")
	_, o, err := s.accessibleIssue(r, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	u := currentUser(r)
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM issue_activity WHERE id=$1 AND issue_id=$2 AND type='note' AND (user_id=$3 OR $4)`,
		actID, id, u.ID, roleAtLeast(o.Role, "admin"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, http.StatusForbidden, "you can only delete your own comments")
		return
	}
	s.publishIssues(r.Context(), []int64{id})
	w.WriteHeader(http.StatusNoContent)
}

// uiAssignees lists members and teams an issue can be assigned to.
func (s *Server) uiAssignees(w http.ResponseWriter, r *http.Request) {
	o := ctxOrg(r)
	ms, err := s.members(r.Context(), o.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	ts, err := s.teams(r.Context(), o.ID, currentUser(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var allowedUsers, allowedTeams map[int64]bool
	if v := r.URL.Query().Get("project"); v != "" {
		pid, err := strconv.ParseInt(v, 10, 64)
		var po *Org
		if err == nil {
			po, err = s.projectAccess(r.Context(), currentUser(r), pid)
		}
		if err != nil || po.ID != o.ID {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		if allowedUsers, err = s.idSet(r.Context(), `SELECT u.id FROM users u JOIN org_members m ON m.user_id = u.id AND m.org_id = $1
			WHERE `+projectAccessSQL("u.id", "$2"), o.ID, pid); err != nil {
			s.serverError(w, err)
			return
		}
		if allowedTeams, err = s.idSet(r.Context(), `SELECT team_id FROM project_teams WHERE project_id = $1`, pid); err != nil {
			s.serverError(w, err)
			return
		}
	}
	users := []UserRef{}
	for _, m := range ms {
		if m.IsActive && (allowedUsers == nil || allowedUsers[m.UserID]) {
			users = append(users, UserRef{ID: m.UserID, Name: m.Name, Email: m.Email})
		}
	}
	teams := []TeamRef{}
	for _, t := range ts {
		if allowedTeams == nil || allowedTeams[t.ID] {
			teams = append(teams, TeamRef{ID: t.ID, Slug: t.Slug, Name: t.Name})
		}
	}
	writeJSON(w, 200, map[string]any{"users": users, "teams": teams})
}

func (s *Server) idSet(ctx context.Context, sql string, args ...any) (map[int64]bool, error) {
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	out := map[int64]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out, err
}

// ---------- workflow e-mails ----------

func (s *Server) issueURL(ctx context.Context, is *Issue) string {
	var org string
	s.pool.QueryRow(ctx, `SELECT o.slug FROM projects p JOIN organizations o ON o.id=p.org_id WHERE p.id=$1`, is.ProjectID).Scan(&org)
	return fmt.Sprintf("%s/o/%s/issues/%d", s.cfg.BaseURL, org, is.ID)
}

func (s *Server) notifyAssigned(ctx context.Context, issueID, userID int64, actor *User) {
	if s.mailer == nil {
		return
	}
	is, err := s.issueByID(ctx, issueID)
	if err != nil {
		return
	}
	var email string
	if s.pool.QueryRow(ctx, `SELECT u.email FROM users u WHERE u.id=$1 AND u.is_active AND `+projectAccessSQL("u.id", "$2"),
		userID, is.ProjectID).Scan(&email) != nil {
		return
	}
	link := s.issueURL(ctx, is)
	who := actor.Name
	if who == "" {
		who = actor.Email
	}
	subject := fmt.Sprintf("[%s] Assigned to you: %s", is.ShortID, is.Title)
	doc := mailDoc{
		Preheader: who + " assigned " + is.ShortID + " to you.",
		Kicker:    joinMeta("Assigned to you", is.ShortID),
		Heading:   truncateRunes(is.Title, 200),
		IntroHTML: html.EscapeString(joinMeta(is.ProjectName, "assigned by "+who)),
		BodyHTML:  mailMonoLine(is.Culprit),
		Button:    "View issue",
		URL:       link,
	}
	s.mailer.sendAsync([]string{email}, subject, fmt.Sprintf("%s assigned %s to you.\n%s\n\n%s\n", who, is.ShortID, is.Title, link), doc.render())
}

func (s *Server) notifyMention(ctx context.Context, is *Issue, author *User, to User, text string) {
	if s.mailer == nil {
		return
	}
	link := s.issueURL(ctx, is)
	who := author.Name
	if who == "" {
		who = author.Email
	}
	doc := mailDoc{
		Preheader: who + ": " + truncateRunes(text, 120),
		Kicker:    joinMeta(who+" mentioned you", is.ShortID),
		Heading:   truncateRunes(is.Title, 200),
		IntroHTML: html.EscapeString(is.ProjectName),
		BodyHTML:  mailQuote(text),
		Button:    "Reply",
		URL:       link,
	}
	s.mailer.sendAsync([]string{to.Email}, fmt.Sprintf("[%s] %s mentioned you: %s", is.ShortID, who, is.Title),
		fmt.Sprintf("%s mentioned you on %s %s:\n\n%s\n\n%s\n", who, is.ShortID, is.Title, text, link), doc.render())
}

// notifyComment mails subscribers except the author and users in skip (already notified).
func (s *Server) notifyComment(ctx context.Context, is *Issue, author *User, text string, skip map[int64]bool) {
	if s.mailer == nil {
		return
	}
	skipIDs := []int64{author.ID}
	for id := range skip {
		skipIDs = append(skipIDs, id)
	}
	rows, err := s.pool.Query(ctx, `SELECT u.email FROM issue_subscriptions sub JOIN users u ON u.id=sub.user_id
		WHERE sub.issue_id=$1 AND sub.is_subscribed AND u.is_active AND u.id <> ALL($2) AND `+projectAccessSQL("u.id", "$3"),
		is.ID, skipIDs, is.ProjectID)
	if err != nil {
		return
	}
	to, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	if len(to) == 0 {
		return
	}
	link := s.issueURL(ctx, is)
	who := author.Name
	if who == "" {
		who = author.Email
	}
	doc := mailDoc{
		Preheader:  who + ": " + truncateRunes(text, 120),
		Kicker:     joinMeta(who+" commented", is.ShortID),
		Heading:    truncateRunes(is.Title, 200),
		IntroHTML:  html.EscapeString(is.ProjectName),
		BodyHTML:   mailQuote(text),
		Button:     "Reply",
		URL:        link,
		FooterHTML: "You get this e-mail because you are subscribed to this issue.",
	}
	s.mailer.sendAsync(to, fmt.Sprintf("[%s] New comment: %s", is.ShortID, is.Title),
		fmt.Sprintf("%s commented on %s %s:\n\n%s\n\n%s\n", who, is.ShortID, is.Title, text, link), doc.render())
}
