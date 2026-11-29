package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Roles within an organization, ordered by privilege.
//
//	member  – work on issues of projects their teams have access to
//	admin   – manage all projects and teams of the organization
//	manager – admin + manage members and invites
//	owner   – manager + organization settings and owner roles
var roleRank = map[string]int{"member": 1, "admin": 2, "manager": 3, "owner": 4}

func validRole(r string) bool { _, ok := roleRank[r]; return ok }

func roleAtLeast(have, want string) bool { return roleRank[have] >= roleRank[want] }

type Org struct {
	ID             int64     `json:"id"`
	Slug           string    `json:"slug"`
	Name           string    `json:"name"`
	OpenMembership bool      `json:"openMembership"`
	CreatedAt      time.Time `json:"createdAt"`
	Role           string    `json:"role"` // role of the current user
}

var errForbidden = errors.New("forbidden")

// orgForUser loads an organization the user is a member of. Instance admins
// (superusers) act as owner in every organization.
func (s *Server) orgForUser(ctx context.Context, u *User, slug string) (*Org, error) {
	o := &Org{}
	var role *string
	err := s.pool.QueryRow(ctx, `SELECT o.id, o.slug, o.name, o.open_membership, o.created_at, m.role
		FROM organizations o LEFT JOIN org_members m ON m.org_id = o.id AND m.user_id = $2
		WHERE o.slug = $1`, slug, u.ID).Scan(&o.ID, &o.Slug, &o.Name, &o.OpenMembership, &o.CreatedAt, &role)
	if err != nil {
		return nil, err
	}
	switch {
	case u.IsAdmin:
		o.Role = "owner"
	case role != nil:
		o.Role = *role
	default:
		return nil, pgx.ErrNoRows
	}
	return o, nil
}

func (s *Server) userOrgs(ctx context.Context, u *User) ([]Org, error) {
	rows, err := s.pool.Query(ctx, `SELECT o.id, o.slug, o.name, o.open_membership, o.created_at, COALESCE(m.role, 'owner')
		FROM organizations o LEFT JOIN org_members m ON m.org_id = o.id AND m.user_id = $1
		WHERE m.user_id IS NOT NULL OR $2 ORDER BY o.name`, u.ID, u.IsAdmin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Org{}
	for rows.Next() {
		var o Org
		if err := rows.Scan(&o.ID, &o.Slug, &o.Name, &o.OpenMembership, &o.CreatedAt, &o.Role); err != nil {
			return nil, err
		}
		if u.IsAdmin {
			o.Role = "owner"
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

type orgCtxKey struct{}

func ctxOrg(r *http.Request) *Org { return r.Context().Value(orgCtxKey{}).(*Org) }

// inOrg wraps a handler for routes containing {org}: it requires a logged in
// member with at least minRole.
func (s *Server) inOrg(minRole string, h http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		o, err := s.orgForUser(r.Context(), currentUser(r), r.PathValue("org"))
		if err != nil {
			writeError(w, http.StatusNotFound, "organization not found")
			return
		}
		if !roleAtLeast(o.Role, minRole) {
			writeError(w, http.StatusForbidden, "insufficient permissions")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), orgCtxKey{}, o)))
	})
}

// visibleProjectIDs returns the projects of an org the user may see.
func (s *Server) visibleProjectIDs(ctx context.Context, u *User, o *Org) ([]int64, error) {
	var rows pgx.Rows
	var err error
	if roleAtLeast(o.Role, "admin") {
		rows, err = s.pool.Query(ctx, `SELECT id FROM projects WHERE org_id=$1`, o.ID)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT DISTINCT pt.project_id FROM project_teams pt
			JOIN team_members tm ON tm.team_id = pt.team_id JOIN projects p ON p.id = pt.project_id
			WHERE tm.user_id = $1 AND p.org_id = $2`, u.ID, o.ID)
	}
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if ids == nil {
		ids = []int64{}
	}
	return ids, err
}

// projectAccess checks that the user may access a project and returns its org.
func (s *Server) projectAccess(ctx context.Context, u *User, projectID int64) (*Org, error) {
	var slug string
	if err := s.pool.QueryRow(ctx, `SELECT o.slug FROM projects p JOIN organizations o ON o.id = p.org_id WHERE p.id=$1`, projectID).Scan(&slug); err != nil {
		return nil, err
	}
	o, err := s.orgForUser(ctx, u, slug)
	if err != nil {
		return nil, pgx.ErrNoRows
	}
	if roleAtLeast(o.Role, "admin") {
		return o, nil
	}
	var ok bool
	err = s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM project_teams pt JOIN team_members tm ON tm.team_id = pt.team_id
		WHERE pt.project_id=$1 AND tm.user_id=$2)`, projectID, u.ID).Scan(&ok)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, pgx.ErrNoRows // hide existence
	}
	return o, nil
}

// projectAccessSQL is the SQL form of projectAccess for a user and a project
// given as SQL expressions. Both expressions must be trusted (column names or
// placeholders), never user input.
func projectAccessSQL(user, project string) string {
	return `(EXISTS (SELECT 1 FROM users pa_u WHERE pa_u.id = ` + user + ` AND pa_u.is_admin) OR EXISTS (
		SELECT 1 FROM org_members pa_m JOIN projects pa_p ON pa_p.org_id = pa_m.org_id
		WHERE pa_m.user_id = ` + user + ` AND pa_p.id = ` + project + ` AND (pa_m.role IN ('admin','manager','owner') OR EXISTS (
			SELECT 1 FROM team_members pa_tm JOIN project_teams pa_pt ON pa_pt.team_id = pa_tm.team_id
			WHERE pa_tm.user_id = ` + user + ` AND pa_pt.project_id = ` + project + `))))`
}

// pruneIssueAccess drops subscriptions and assignments in an organization that
// no longer match project access, after members, teams or project teams changed.
func (s *Server) pruneIssueAccess(ctx context.Context, orgID int64, actor *User) {
	s.pool.Exec(ctx, `DELETE FROM issue_subscriptions sub USING issues i JOIN projects p ON p.id = i.project_id
		WHERE sub.issue_id = i.id AND p.org_id = $1 AND NOT `+projectAccessSQL("sub.user_id", "i.project_id"), orgID)
	rows, err := s.pool.Query(ctx, `UPDATE issues i SET assignee_user_id = NULL, assignee_team_id = NULL FROM projects p
		WHERE p.id = i.project_id AND p.org_id = $1 AND (
			(i.assignee_user_id IS NOT NULL AND NOT `+projectAccessSQL("i.assignee_user_id", "i.project_id")+`) OR
			(i.assignee_team_id IS NOT NULL AND NOT EXISTS (
				SELECT 1 FROM project_teams pt WHERE pt.team_id = i.assignee_team_id AND pt.project_id = i.project_id)))
		RETURNING i.id`, orgID)
	if err != nil {
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(ids) == 0 {
		return
	}
	for _, id := range ids {
		s.logActivity(ctx, id, &actor.ID, "unassigned", nil)
	}
	s.publishIssues(ctx, ids)
}

// accessibleIssue loads an issue after checking project access (404 otherwise).
func (s *Server) accessibleIssue(r *http.Request, id int64) (*Issue, *Org, error) {
	return s.issueForUser(r.Context(), currentUser(r), id)
}

// issueForUser loads an issue and checks that the user may access its project.
func (s *Server) issueForUser(ctx context.Context, u *User, id int64) (*Issue, *Org, error) {
	is, err := s.issueByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	o, err := s.projectAccess(ctx, u, is.ProjectID)
	if err != nil {
		return nil, nil, err
	}
	return is, o, nil
}

// orgProject resolves {slug} inside the org from the context and checks access.
func (s *Server) orgProject(r *http.Request, slug string) (*Project, error) {
	o := ctxOrg(r)
	p, err := s.projectBySlug(r.Context(), o.ID, slug)
	if err != nil {
		return nil, err
	}
	if _, err := s.projectAccess(r.Context(), currentUser(r), p.ID); err != nil {
		return nil, err
	}
	return p, nil
}

// execer is the part of a pool or transaction that statements need.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// addMember adds (or upgrades) an org membership and optional team memberships.
func (s *Server) addMember(ctx context.Context, orgID, userID int64, role string, teamIDs []int64) error {
	return addMemberWith(ctx, s.pool, orgID, userID, role, teamIDs)
}

func addMemberWith(ctx context.Context, db execer, orgID, userID int64, role string, teamIDs []int64) error {
	if _, err := db.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,$3)
		ON CONFLICT (org_id, user_id) DO UPDATE SET role = CASE
			WHEN array_position(ARRAY['member','admin','manager','owner'], EXCLUDED.role) >
			     array_position(ARRAY['member','admin','manager','owner'], org_members.role)
			THEN EXCLUDED.role ELSE org_members.role END`, orgID, userID, role); err != nil {
		return err
	}
	if len(teamIDs) > 0 {
		_, err := db.Exec(ctx, `INSERT INTO team_members (team_id, user_id)
			SELECT id, $2 FROM teams WHERE id = ANY($1) AND org_id = $3 ON CONFLICT DO NOTHING`, teamIDs, userID, orgID)
		return err
	}
	return nil
}
