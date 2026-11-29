package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---------- organizations ----------

func (s *Server) uiOrgs(w http.ResponseWriter, r *http.Request) {
	orgs, err := s.userOrgs(r.Context(), currentUser(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, orgs)
}

func (s *Server) createOrg(ctx context.Context, name, slug string, ownerID int64) (*Org, error) {
	name = strings.TrimSpace(name)
	if slug = slugify(slug); slug == "" {
		slug = slugify(name)
	}
	if name == "" || slug == "" {
		return nil, errors.New("name is required")
	}
	o := &Org{Name: name, Slug: slug, OpenMembership: true, Role: "owner"}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if err := tx.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ($1,$2) RETURNING id, created_at`, slug, name).Scan(&o.ID, &o.CreatedAt); err != nil {
		if strings.Contains(err.Error(), "organizations_slug_key") {
			return nil, fmt.Errorf("an organization with slug %q already exists", slug)
		}
		return nil, err
	}
	var teamID int64
	if err := tx.QueryRow(ctx, `INSERT INTO teams (org_id, slug, name) VALUES ($1, 'default', 'Default') RETURNING id`, o.ID).Scan(&teamID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,'owner')`, o.ID, ownerID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO team_members (team_id, user_id) VALUES ($1,$2)`, teamID, ownerID); err != nil {
		return nil, err
	}
	return o, tx.Commit(ctx)
}

func (s *Server) uiCreateOrg(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Slug string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	o, err := s.createOrg(r.Context(), in.Name, in.Slug, currentUser(r).ID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, 201, o)
}

func (s *Server) uiOrg(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, ctxOrg(r))
}

func (s *Server) uiUpdateOrg(w http.ResponseWriter, r *http.Request) {
	o := ctxOrg(r)
	var in struct {
		Name           *string
		Slug           *string
		OpenMembership *bool
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if in.Slug != nil {
		if *in.Slug = slugify(*in.Slug); *in.Slug == "" {
			in.Slug = nil
		}
	}
	err := s.pool.QueryRow(r.Context(), `UPDATE organizations SET name=COALESCE(NULLIF($2,''),name), slug=COALESCE($3,slug),
		open_membership=COALESCE($4,open_membership) WHERE id=$1 RETURNING slug, name, open_membership`,
		o.ID, in.Name, in.Slug, in.OpenMembership).Scan(&o.Slug, &o.Name, &o.OpenMembership)
	if err != nil {
		if strings.Contains(err.Error(), "organizations_slug_key") {
			writeError(w, http.StatusBadRequest, "slug already in use")
			return
		}
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, o)
}

func (s *Server) uiDeleteOrg(w http.ResponseWriter, r *http.Request) {
	if _, err := s.pool.Exec(r.Context(), `DELETE FROM organizations WHERE id=$1`, ctxOrg(r).ID); err != nil {
		s.serverError(w, err)
		return
	}
	s.ingest.InvalidateKeys()
	w.WriteHeader(http.StatusNoContent)
}

// ---------- teams ----------

type Team struct {
	ID           int64     `json:"id"`
	Slug         string    `json:"slug"`
	Name         string    `json:"name"`
	CreatedAt    time.Time `json:"createdAt"`
	MemberCount  int64     `json:"memberCount"`
	IsMember     bool      `json:"isMember"`
	ProjectSlugs []string  `json:"projects"`
}

// teams lists the teams of an organization. With visibleProjects set, project
// slugs are limited to those projects.
func (s *Server) teams(ctx context.Context, orgID, userID int64, visibleProjects ...[]int64) ([]Team, error) {
	all, visible := true, []int64{}
	if len(visibleProjects) > 0 {
		all, visible = false, visibleProjects[0]
	}
	rows, err := s.pool.Query(ctx, `SELECT t.id, t.slug, t.name, t.created_at,
		(SELECT count(*) FROM team_members tm WHERE tm.team_id=t.id),
		EXISTS(SELECT 1 FROM team_members tm WHERE tm.team_id=t.id AND tm.user_id=$2),
		COALESCE((SELECT array_agg(p.slug ORDER BY p.slug) FROM project_teams pt JOIN projects p ON p.id=pt.project_id
			WHERE pt.team_id=t.id AND ($3 OR p.id = ANY($4))), '{}')
		FROM teams t WHERE t.org_id=$1 ORDER BY t.name`, orgID, userID, all, visible)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Team{}
	for rows.Next() {
		var t Team
		if err := rows.Scan(&t.ID, &t.Slug, &t.Name, &t.CreatedAt, &t.MemberCount, &t.IsMember, &t.ProjectSlugs); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Server) uiTeams(w http.ResponseWriter, r *http.Request) {
	o, u := ctxOrg(r), currentUser(r)
	visible, err := s.visibleProjectIDs(r.Context(), u, o)
	if err != nil {
		s.serverError(w, err)
		return
	}
	ts, err := s.teams(r.Context(), o.ID, u.ID, visible)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) createTeam(ctx context.Context, orgID int64, name, slug string) (*Team, error) {
	name = strings.TrimSpace(name)
	if slug = slugify(slug); slug == "" {
		slug = slugify(name)
	}
	if name == "" || slug == "" {
		return nil, errors.New("name is required")
	}
	t := &Team{Name: name, Slug: slug, ProjectSlugs: []string{}}
	err := s.pool.QueryRow(ctx, `INSERT INTO teams (org_id, slug, name) VALUES ($1,$2,$3) RETURNING id, created_at`, orgID, slug, name).Scan(&t.ID, &t.CreatedAt)
	if err != nil && strings.Contains(err.Error(), "teams_org_id_slug_key") {
		return nil, fmt.Errorf("a team with slug %q already exists", slug)
	}
	return t, err
}

func (s *Server) uiCreateTeam(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Slug string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	t, err := s.createTeam(r.Context(), ctxOrg(r).ID, in.Name, in.Slug)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The creator joins the team.
	s.pool.Exec(r.Context(), `INSERT INTO team_members (team_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, t.ID, currentUser(r).ID)
	t.MemberCount, t.IsMember = 1, true
	writeJSON(w, 201, t)
}

func (s *Server) teamID(r *http.Request) (int64, error) {
	var id int64
	err := s.pool.QueryRow(r.Context(), `SELECT id FROM teams WHERE org_id=$1 AND slug=$2`, ctxOrg(r).ID, r.PathValue("team")).Scan(&id)
	return id, err
}

func (s *Server) uiUpdateTeam(w http.ResponseWriter, r *http.Request) {
	id, err := s.teamID(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var in struct{ Name, Slug string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if _, err := s.pool.Exec(r.Context(), `UPDATE teams SET name=COALESCE(NULLIF($2,''),name), slug=COALESCE(NULLIF($3,''),slug) WHERE id=$1`,
		id, strings.TrimSpace(in.Name), slugify(in.Slug)); err != nil {
		writeError(w, http.StatusBadRequest, "could not update team (slug in use?)")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) uiDeleteTeam(w http.ResponseWriter, r *http.Request) {
	id, err := s.teamID(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.pool.Exec(r.Context(), `DELETE FROM teams WHERE id=$1`, id)
	s.pruneIssueAccess(r.Context(), ctxOrg(r).ID, currentUser(r))
	w.WriteHeader(http.StatusNoContent)
}

// teamMemberChange lets users join/leave teams themselves (if open membership)
// while admins manage anybody.
func (s *Server) teamMemberChange(w http.ResponseWriter, r *http.Request, add bool) {
	o, u := ctxOrg(r), currentUser(r)
	id, err := s.teamID(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	target, ok := pathInt(r, "user")
	if !ok {
		target = u.ID
	}
	self := target == u.ID
	if !roleAtLeast(o.Role, "admin") && !(self && (o.OpenMembership || !add)) {
		writeError(w, http.StatusForbidden, "insufficient permissions")
		return
	}
	if add {
		var isMember bool
		s.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM org_members WHERE org_id=$1 AND user_id=$2)`, o.ID, target).Scan(&isMember)
		if !isMember {
			writeError(w, http.StatusBadRequest, "user is not a member of this organization")
			return
		}
		_, err = s.pool.Exec(r.Context(), `INSERT INTO team_members (team_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, target)
	} else {
		_, err = s.pool.Exec(r.Context(), `DELETE FROM team_members WHERE team_id=$1 AND user_id=$2`, id, target)
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	if !add {
		s.pruneIssueAccess(r.Context(), o.ID, u)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) uiAddTeamMember(w http.ResponseWriter, r *http.Request) {
	s.teamMemberChange(w, r, true)
}
func (s *Server) uiRemoveTeamMember(w http.ResponseWriter, r *http.Request) {
	s.teamMemberChange(w, r, false)
}

// ---------- members ----------

type Member struct {
	UserID    int64     `json:"userId"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	SSO       bool      `json:"sso"`
	IsActive  bool      `json:"isActive"`
	Teams     []string  `json:"teams"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *Server) members(ctx context.Context, orgID int64) ([]Member, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.id, u.email, u.name, m.role, u.oidc_subject IS NOT NULL, u.is_active, m.created_at,
		COALESCE((SELECT array_agg(t.slug ORDER BY t.slug) FROM team_members tm JOIN teams t ON t.id=tm.team_id
			WHERE tm.user_id=u.id AND t.org_id=m.org_id), '{}')
		FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=$1 ORDER BY lower(u.email)`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Email, &m.Name, &m.Role, &m.SSO, &m.IsActive, &m.CreatedAt, &m.Teams); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Server) uiMembers(w http.ResponseWriter, r *http.Request) {
	ms, err := s.members(r.Context(), ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, ms)
}

// lockMember locks the org's owner rows and the target's row for the rest of
// tx and returns the target's role and the number of owners. All rows are
// locked in user id order, so two owners demoting (or removing) each other at
// the same time are serialized instead of both seeing two owners, and cannot
// deadlock. pgx.ErrNoRows: the target is not a member.
func lockMember(ctx context.Context, tx pgx.Tx, orgID, userID int64) (role string, owners int, err error) {
	rows, err := tx.Query(ctx, `SELECT user_id, role FROM org_members WHERE org_id=$1 AND (role='owner' OR user_id=$2)
		ORDER BY user_id FOR UPDATE`, orgID, userID)
	if err != nil {
		return "", 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var r string
		if err := rows.Scan(&id, &r); err != nil {
			return "", 0, err
		}
		if r == "owner" {
			owners++
		}
		if id == userID {
			role = r
		}
	}
	if err := rows.Err(); err != nil {
		return "", 0, err
	}
	if role == "" {
		return "", 0, pgx.ErrNoRows
	}
	return role, owners, nil
}

func (s *Server) uiUpdateMember(w http.ResponseWriter, r *http.Request) {
	o, ctx := ctxOrg(r), r.Context()
	target, _ := pathInt(r, "user")
	var in struct {
		Role  string
		Teams *[]string
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	cur, owners, err := lockMember(ctx, tx, o.ID, target)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "member not found")
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	if in.Role != "" && in.Role != cur {
		if !validRole(in.Role) {
			writeError(w, http.StatusBadRequest, "invalid role")
			return
		}
		// Only owners may grant or revoke the owner role.
		if (in.Role == "owner" || cur == "owner") && o.Role != "owner" {
			writeError(w, http.StatusForbidden, "only owners can change owner roles")
			return
		}
		if cur == "owner" && owners <= 1 {
			writeError(w, http.StatusBadRequest, "an organization needs at least one owner")
			return
		}
		if _, err := tx.Exec(ctx, `UPDATE org_members SET role=$3 WHERE org_id=$1 AND user_id=$2`, o.ID, target, in.Role); err != nil {
			s.serverError(w, err)
			return
		}
		// Invites the member created with their old role must not hand it back.
		if err := pruneInvites(ctx, tx, o.ID); err != nil {
			s.serverError(w, err)
			return
		}
	}
	if in.Teams != nil {
		if _, err := tx.Exec(ctx, `DELETE FROM team_members WHERE user_id=$1 AND team_id IN (SELECT id FROM teams WHERE org_id=$2)`, target, o.ID); err != nil {
			s.serverError(w, err)
			return
		}
		if _, err := tx.Exec(ctx, `INSERT INTO team_members (team_id, user_id) SELECT id, $1 FROM teams WHERE org_id=$2 AND slug = ANY($3)`,
			target, o.ID, *in.Teams); err != nil {
			s.serverError(w, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		s.serverError(w, err)
		return
	}
	s.pruneIssueAccess(ctx, o.ID, currentUser(r))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) uiRemoveMember(w http.ResponseWriter, r *http.Request) {
	o, u, ctx := ctxOrg(r), currentUser(r), r.Context()
	target, _ := pathInt(r, "user")
	if target != u.ID && !roleAtLeast(o.Role, "manager") {
		writeError(w, http.StatusForbidden, "insufficient permissions")
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	cur, owners, err := lockMember(ctx, tx, o.ID, target)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "member not found")
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	if cur == "owner" {
		if o.Role != "owner" {
			writeError(w, http.StatusForbidden, "only owners can remove owners")
			return
		}
		if owners <= 1 {
			writeError(w, http.StatusBadRequest, "an organization needs at least one owner")
			return
		}
	}
	for _, q := range []string{
		`DELETE FROM team_members WHERE user_id=$2 AND team_id IN (SELECT id FROM teams WHERE org_id=$1)`,
		`DELETE FROM org_members WHERE org_id=$1 AND user_id=$2`,
	} {
		if _, err := tx.Exec(ctx, q, o.ID, target); err != nil {
			s.serverError(w, err)
			return
		}
	}
	if err := pruneInvites(ctx, tx, o.ID); err != nil {
		s.serverError(w, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.serverError(w, err)
		return
	}
	s.pruneIssueAccess(ctx, o.ID, u)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- invites ----------

type Invite struct {
	ID        int64     `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	Teams     []string  `json:"teams"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Link      string    `json:"link,omitempty"`
}

func (s *Server) uiInvites(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `SELECT i.id, i.email, i.role, i.created_at, i.expires_at,
		COALESCE((SELECT array_agg(t.slug) FROM teams t WHERE t.id = ANY(i.team_ids)), '{}')
		FROM invites i WHERE i.org_id=$1 ORDER BY i.created_at DESC`, ctxOrg(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []Invite{}
	for rows.Next() {
		var iv Invite
		rows.Scan(&iv.ID, &iv.Email, &iv.Role, &iv.CreatedAt, &iv.ExpiresAt, &iv.Teams)
		out = append(out, iv)
	}
	writeJSON(w, 200, out)
}

// uiCreateInvite always creates an invite link, also for existing users: they
// have to accept it, and the response does not reveal whether the email has an
// account on this instance.
func (s *Server) uiCreateInvite(w http.ResponseWriter, r *http.Request) {
	o := ctxOrg(r)
	var in struct {
		Email string
		Role  string
		Teams []string
	}
	if err := readJSON(r, &in); err != nil || !strings.Contains(in.Email, "@") {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}
	in.Email = strings.TrimSpace(in.Email)
	if in.Role == "" {
		in.Role = "member"
	}
	if !validRole(in.Role) || (in.Role == "owner" && o.Role != "owner") {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT id FROM teams WHERE org_id=$1 AND slug = ANY($2)`, o.ID, in.Teams)
	if err != nil {
		s.serverError(w, err)
		return
	}
	teamIDs, _ := pgx.CollectRows(rows, pgx.RowTo[int64])

	tok := randomToken(32)
	iv := Invite{Email: in.Email, Role: in.Role, Teams: in.Teams, Link: s.cfg.BaseURL + "/invite/" + tok}
	if teamIDs == nil {
		teamIDs = []int64{}
	}
	err = s.pool.QueryRow(r.Context(), `INSERT INTO invites (org_id, email, role, team_ids, token_hash, invited_by, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6, now() + interval '14 days')
		ON CONFLICT (org_id, lower(email)) DO UPDATE SET role=EXCLUDED.role, team_ids=EXCLUDED.team_ids,
			token_hash=EXCLUDED.token_hash, expires_at=EXCLUDED.expires_at
		RETURNING id, created_at, expires_at`, o.ID, in.Email, in.Role, teamIDs, hashToken(tok), currentUser(r).ID).
		Scan(&iv.ID, &iv.CreatedAt, &iv.ExpiresAt)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if s.mailer != nil {
		go s.mailer.sendInvite(iv.Email, o.Name, iv.Link)
		// With e-mail the link goes only to the invited address. Handing it
		// to the manager too would let them open it themselves and create a
		// local account for an address they do not own.
		iv.Link = ""
	}
	writeJSON(w, 201, map[string]any{"invite": iv})
}

func (s *Server) uiDeleteInvite(w http.ResponseWriter, r *http.Request) {
	id, _ := pathInt(r, "id")
	s.pool.Exec(r.Context(), `DELETE FROM invites WHERE id=$1 AND org_id=$2`, id, ctxOrg(r).ID)
	w.WriteHeader(http.StatusNoContent)
}

type inviteRow struct {
	ID      int64
	OrgID   int64
	OrgSlug string
	OrgName string
	Email   string
	Role    string
	TeamIDs []int64
}

// inviterMayGrant is true while the user who created invite i may still
// grant its role: an active instance admin, an owner, or a manager for roles
// below owner. An invite outlives neither its creator's demotion nor removal,
// otherwise a demoted manager could accept their own earlier invite.
const inviterMayGrant = `EXISTS (SELECT 1 FROM users iu LEFT JOIN org_members im ON im.org_id = i.org_id AND im.user_id = iu.id
	WHERE iu.id = i.invited_by AND iu.is_active
	  AND (iu.is_admin OR im.role = 'owner' OR (i.role <> 'owner' AND im.role = 'manager')))`

var errInviteInvalid = errors.New("this invitation is invalid or has expired")

func (s *Server) inviteByToken(ctx context.Context, tok string) (*inviteRow, error) {
	iv := &inviteRow{}
	err := s.pool.QueryRow(ctx, `SELECT i.id, i.org_id, o.slug, o.name, i.email, i.role, i.team_ids
		FROM invites i JOIN organizations o ON o.id=i.org_id WHERE i.token_hash=$1 AND i.expires_at > now() AND `+inviterMayGrant, hashToken(tok)).
		Scan(&iv.ID, &iv.OrgID, &iv.OrgSlug, &iv.OrgName, &iv.Email, &iv.Role, &iv.TeamIDs)
	return iv, err
}

// pruneInvites deletes the pending invites of an org that their creator may
// no longer grant (after a demotion or removal).
func pruneInvites(ctx context.Context, db execer, orgID int64) error {
	_, err := db.Exec(ctx, `DELETE FROM invites i WHERE i.org_id = $1 AND NOT `+inviterMayGrant, orgID)
	return err
}

func (s *Server) uiInviteInfo(w http.ResponseWriter, r *http.Request) {
	iv, err := s.inviteByToken(r.Context(), r.PathValue("token"))
	if err != nil {
		writeError(w, http.StatusNotFound, "this invitation is invalid or has expired")
		return
	}
	var exists bool
	s.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE lower(email)=lower($1))`, iv.Email).Scan(&exists)
	writeJSON(w, 200, map[string]any{"org": iv.OrgName, "orgSlug": iv.OrgSlug, "email": iv.Email, "role": iv.Role, "userExists": exists})
}

// acceptInvite spends the invite and adds the membership in tx. The grant
// check is repeated in the DELETE so that a demotion between loading and
// accepting the invite still wins.
func acceptInvite(ctx context.Context, tx pgx.Tx, iv *inviteRow, userID int64) error {
	tag, err := tx.Exec(ctx, `DELETE FROM invites i WHERE i.id=$1 AND i.expires_at > now() AND `+inviterMayGrant, iv.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errInviteInvalid
	}
	return addMemberWith(ctx, tx, iv.OrgID, userID, iv.Role, iv.TeamIDs)
}

// uiInviteAccept joins the org with the currently logged in account.
func (s *Server) uiInviteAccept(w http.ResponseWriter, r *http.Request) {
	iv, err := s.inviteByToken(r.Context(), r.PathValue("token"))
	if err != nil {
		writeError(w, http.StatusNotFound, "this invitation is invalid or has expired")
		return
	}
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	if err := acceptInvite(ctx, tx, iv, currentUser(r).ID); errors.Is(err, errInviteInvalid) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"org": iv.OrgSlug})
}

// uiInviteRegister creates a local account for the invited email and logs in.
func (s *Server) uiInviteRegister(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.LocalLogin {
		writeError(w, http.StatusForbidden, "local accounts are disabled, please sign in with SSO")
		return
	}
	iv, err := s.inviteByToken(r.Context(), r.PathValue("token"))
	if err != nil {
		writeError(w, http.StatusNotFound, "this invitation is invalid or has expired")
		return
	}
	var in struct{ Name, Password string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := validPassword(in.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		s.serverError(w, err)
		return
	}
	// The account exists only if the invite could be accepted.
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO users (email, name, password_hash) VALUES ($1,$2,$3)
		ON CONFLICT DO NOTHING RETURNING id`, iv.Email, strings.TrimSpace(in.Name), hash).Scan(&id); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "an account with this email already exists, please sign in")
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	if err := acceptInvite(ctx, tx, iv, id); errors.Is(err, errInviteInvalid) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.serverError(w, err)
		return
	}
	if err := s.createSession(r.Context(), w, id); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"org": iv.OrgSlug})
}

// ---------- onboarding ----------

// defaultTeamIDs returns the "default" team of an org if present.
func (s *Server) defaultTeamIDs(ctx context.Context, orgID int64) []int64 {
	var id int64
	if s.pool.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND slug='default'`, orgID).Scan(&id) != nil {
		return nil
	}
	return []int64{id}
}

// defaultOrgID returns FAULTLINE_DEFAULT_ORG, or the only org if there is exactly one.
func (s *Server) defaultOrgID(ctx context.Context) (int64, bool) {
	var id int64
	if s.cfg.DefaultOrg != "" {
		return id, s.pool.QueryRow(ctx, `SELECT id FROM organizations WHERE slug=$1`, s.cfg.DefaultOrg).Scan(&id) == nil
	}
	var n int
	s.pool.QueryRow(ctx, `SELECT count(*), COALESCE(min(id), 0) FROM organizations`).Scan(&n, &id)
	return id, n == 1
}

// onboardUser puts a newly created user into the default organization.
func (s *Server) onboardUser(ctx context.Context, userID int64, role string) {
	if orgID, ok := s.defaultOrgID(ctx); ok {
		s.addMember(ctx, orgID, userID, role, s.defaultTeamIDs(ctx, orgID))
	}
}
