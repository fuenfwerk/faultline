package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"faultline/internal/config"
)

// Shared data access used by both the UI API and the Sentry compatible API.

type TeamRef struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type Project struct {
	ID        int64     `json:"id"`
	OrgID     int64     `json:"orgId"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Platform  string    `json:"platform"`
	CreatedAt time.Time `json:"createdAt"`
	Teams     []TeamRef `json:"teams"`
	// LogoVersion changes with every logo upload (cache busting); nil without a logo.
	LogoVersion *int64 `json:"logoVersion"`
	// PassiveSBOM: derive an SBOM from the modules SDKs report in events.
	PassiveSBOM bool `json:"passiveSbom"`
}

const projectColumns = `p.id, p.org_id, p.slug, p.name, p.platform, p.created_at, p.passive_sbom,
	(SELECT (extract(epoch FROM l.updated_at) * 1000)::bigint FROM project_logos l WHERE l.project_id = p.id),
	COALESCE((SELECT json_agg(json_build_object('id', t.id, 'slug', t.slug, 'name', t.name) ORDER BY t.name)
		FROM project_teams pt JOIN teams t ON t.id = pt.team_id WHERE pt.project_id = p.id), '[]')`

func scanProject(row interface{ Scan(...any) error }) (*Project, error) {
	p := &Project{}
	var teams []byte
	err := row.Scan(&p.ID, &p.OrgID, &p.Slug, &p.Name, &p.Platform, &p.CreatedAt, &p.PassiveSBOM, &p.LogoVersion, &teams)
	if err == nil {
		err = json.Unmarshal(teams, &p.Teams)
	}
	return p, err
}

func (s *Server) projectBySlug(ctx context.Context, orgID int64, slug string) (*Project, error) {
	return scanProject(s.pool.QueryRow(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.org_id=$1 AND p.slug=$2`, orgID, slug))
}

func (s *Server) projectByID(ctx context.Context, id int64) (*Project, error) {
	return scanProject(s.pool.QueryRow(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.id=$1`, id))
}

// projectsByIDs lists the given projects ordered by name.
func (s *Server) projectsByIDs(ctx context.Context, ids []int64) ([]Project, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.id = ANY($1) ORDER BY p.name`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Project{}
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// visibleProjects lists the org's projects visible to the current user.
func (s *Server) visibleProjects(ctx context.Context, u *User, o *Org) ([]Project, error) {
	ids, err := s.visibleProjectIDs(ctx, u, o)
	if err != nil {
		return nil, err
	}
	return s.projectsByIDs(ctx, ids)
}

type ProjectKey struct {
	ID        int64     `json:"id"`
	ProjectID int64     `json:"projectId"`
	Label     string    `json:"label"`
	Public    string    `json:"public"`
	Secret    string    `json:"secret"`
	IsActive  bool      `json:"isActive"`
	CreatedAt time.Time `json:"createdAt"`
	DSN       string    `json:"dsn"`
}

func (s *Server) dsn(publicKey string, projectID int64) string {
	u, err := url.Parse(s.cfg.BaseURL)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s://%s@%s%s/%d", u.Scheme, publicKey, u.Host, strings.TrimRight(u.Path, "/"), projectID)
}

func (s *Server) projectKeys(ctx context.Context, projectID int64) ([]ProjectKey, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, project_id, label, public_key, secret_key, is_active, created_at
		FROM project_keys WHERE project_id=$1 ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectKey{}
	for rows.Next() {
		var k ProjectKey
		if err := rows.Scan(&k.ID, &k.ProjectID, &k.Label, &k.Public, &k.Secret, &k.IsActive, &k.CreatedAt); err != nil {
			return nil, err
		}
		k.DSN = s.dsn(k.Public, k.ProjectID)
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Server) createKey(ctx context.Context, projectID int64, label string) (*ProjectKey, error) {
	if label == "" {
		label = "Default"
	}
	k := &ProjectKey{ProjectID: projectID, Label: label, Public: randomHex(16), Secret: randomHex(16), IsActive: true}
	err := s.pool.QueryRow(ctx, `INSERT INTO project_keys (project_id, label, public_key, secret_key) VALUES ($1,$2,$3,$4) RETURNING id, created_at`,
		projectID, label, k.Public, k.Secret).Scan(&k.ID, &k.CreatedAt)
	k.DSN = s.dsn(k.Public, projectID)
	s.ingest.InvalidateKeys()
	return k, err
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 50 {
		s = strings.Trim(s[:50], "-")
	}
	return s
}

func (s *Server) createProject(ctx context.Context, orgID int64, name, slug, platform string, teamIDs []int64) (*Project, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if slug == "" {
		slug = slugify(name)
	} else {
		slug = slugify(slug)
	}
	if slug == "" {
		return nil, fmt.Errorf("invalid slug")
	}
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name, platform) VALUES ($1,$2,$3,$4) RETURNING id`,
		orgID, slug, name, platform).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "projects_org_slug_key") {
			return nil, fmt.Errorf("a project with slug %q already exists", slug)
		}
		return nil, err
	}
	if len(teamIDs) > 0 {
		if _, err := s.pool.Exec(ctx, `INSERT INTO project_teams (project_id, team_id)
			SELECT $1, id FROM teams WHERE id = ANY($2) AND org_id = $3`, id, teamIDs, orgID); err != nil {
			return nil, err
		}
	}
	if _, err := s.createKey(ctx, id, "Default"); err != nil {
		return nil, err
	}
	return s.projectByID(ctx, id)
}

// ---------- issues ----------

type UserRef struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

type Issue struct {
	ID              int64           `json:"id"`
	ShortID         string          `json:"shortId"`
	ProjectID       int64           `json:"projectId"`
	ProjectSlug     string          `json:"projectSlug"`
	ProjectName     string          `json:"projectName"`
	Type            string          `json:"type"`
	Title           string          `json:"title"`
	Culprit         string          `json:"culprit"`
	Level           string          `json:"level"`
	Platform        string          `json:"platform"`
	Status          string          `json:"status"`
	Substatus       string          `json:"substatus"`
	Metadata        json.RawMessage `json:"metadata"`
	FirstSeen       time.Time       `json:"firstSeen"`
	LastSeen        time.Time       `json:"lastSeen"`
	Count           int64           `json:"count"`
	UserCount       int64           `json:"userCount"`
	FirstRelease    *string         `json:"firstRelease"`
	LastRelease     *string         `json:"lastRelease"`
	ResolvedAt      *time.Time      `json:"resolvedAt"`
	ResolvedMode    string          `json:"resolvedMode"`
	ResolvedRelease *string         `json:"resolvedRelease"`
	IgnoreUntil     *time.Time      `json:"ignoreUntil"`
	IgnoreCount     *int64          `json:"ignoreCount"`
	AssignedUser    *UserRef        `json:"assignedUser"`
	AssignedTeam    *TeamRef        `json:"assignedTeam"`
	IsBookmarked    bool            `json:"isBookmarked"`
	IsSubscribed    bool            `json:"isSubscribed"`
	HasSeen         bool            `json:"hasSeen"` // the current user opened the issue (since its last regression)
}

const issueSelect = `SELECT i.id, i.short_num, i.project_id, p.slug, p.name, i.type, i.title, i.culprit, i.level, i.platform,
	i.status, i.substatus, i.metadata, i.first_seen, i.last_seen, i.times_seen,
	i.user_count,
	i.first_release, i.last_release, i.resolved_at, i.resolved_mode, i.resolved_release, i.ignore_until, i.ignore_count,
	au.id, au.name, au.email, at.id, at.slug, at.name
	FROM issues i JOIN projects p ON p.id = i.project_id
	LEFT JOIN users au ON au.id = i.assignee_user_id
	LEFT JOIN teams at ON at.id = i.assignee_team_id`

func scanIssue(row interface{ Scan(...any) error }) (*Issue, error) {
	is := &Issue{}
	var shortNum int64
	var auID, atID *int64
	var auName, auEmail, atSlug, atName *string
	err := row.Scan(&is.ID, &shortNum, &is.ProjectID, &is.ProjectSlug, &is.ProjectName, &is.Type, &is.Title, &is.Culprit,
		&is.Level, &is.Platform, &is.Status, &is.Substatus, &is.Metadata, &is.FirstSeen, &is.LastSeen, &is.Count, &is.UserCount,
		&is.FirstRelease, &is.LastRelease, &is.ResolvedAt, &is.ResolvedMode, &is.ResolvedRelease, &is.IgnoreUntil, &is.IgnoreCount,
		&auID, &auName, &auEmail, &atID, &atSlug, &atName)
	if auID != nil {
		is.AssignedUser = &UserRef{ID: *auID, Name: *auName, Email: *auEmail}
	}
	if atID != nil {
		is.AssignedTeam = &TeamRef{ID: *atID, Slug: *atSlug, Name: *atName}
	}
	is.ShortID = shortID(is.ProjectSlug, shortNum)
	return is, err
}

// shortID formats the human issue id, e.g. WEB-1A.
func shortID(projectSlug string, num int64) string {
	return strings.ToUpper(projectSlug) + "-" + strings.ToUpper(strconv.FormatInt(num, 36))
}

// withUserFlags fills the per-user bookmark, subscription and seen flags.
func (s *Server) withUserFlags(ctx context.Context, userID int64, issues ...*Issue) {
	if len(issues) == 0 {
		return
	}
	ids := make([]int64, len(issues))
	byID := map[int64]*Issue{}
	for i, is := range issues {
		ids[i] = is.ID
		byID[is.ID] = is
	}
	rows, err := s.pool.Query(ctx, `SELECT issue_id, 'b' FROM issue_bookmarks WHERE user_id=$1 AND issue_id = ANY($2)
		UNION ALL SELECT issue_id, 's' FROM issue_subscriptions WHERE user_id=$1 AND issue_id = ANY($2) AND is_subscribed
		UNION ALL SELECT issue_id, 'v' FROM issue_seen WHERE user_id=$1 AND issue_id = ANY($2)`, userID, ids)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var kind string
		if rows.Scan(&id, &kind) == nil {
			switch kind {
			case "b":
				byID[id].IsBookmarked = true
			case "s":
				byID[id].IsSubscribed = true
			case "v":
				byID[id].HasSeen = true
			}
		}
	}
}

type issueFilter struct {
	UserID       int64 // current user (for assigned:me, bookmarks:me)
	ProjectIDs   []int64
	Environments []string
	Status       string
	Query        string
	Sort         string
	Since        time.Time
	EventSince   time.Time // lower bound of received_at for event conditions (set by queryIssues)
	Limit        int
	Offset       int
}

// searchError is a user error in the search query (reported as 400).
type searchError struct{ error }

// errSearchTimeout reports a search that ran out of time (503).
var errSearchTimeout = errors.New("search query too expensive, please narrow it down (fewer terms, fewer wildcards or a shorter period)")

// errSearchBusy reports a search that found no free search slot (503).
var errSearchBusy = errors.New("too many searches running, please try again in a moment")

const (
	// defaultSearchTimeout caps a whole issue search (count and page) when
	// FAULTLINE_SEARCH_TIMEOUT_SECONDS is not set.
	defaultSearchTimeout = 10 * time.Second
	// defaultSearchWait is how long a search waits for a free slot.
	defaultSearchWait = 2 * time.Second
	// searchStatementGrace: the statement_timeout of a search is the
	// deadline plus this, a backstop in case the cancel request on the
	// deadline does not reach the server.
	searchStatementGrace = time.Second
)

func (s *Server) searchTimeout() time.Duration {
	if s.cfg != nil && s.cfg.SearchTimeout > 0 {
		return s.cfg.SearchTimeout
	}
	return defaultSearchTimeout
}

// searchConcurrency is the number of expensive issue searches (with
// conditions on events) running at the same time in this process:
// FAULTLINE_SEARCH_CONCURRENCY, else half the pool but at least
// searchPerUser, so that searches never take all connections from ingest
// and the rest of the API.
func searchConcurrency(cfg *config.Config, pool *pgxpool.Pool) int {
	if cfg != nil && cfg.SearchConcurrency > 0 {
		return cfg.SearchConcurrency
	}
	n := 2
	if pool != nil {
		n = int(pool.Config().MaxConns)
	}
	return max(searchPerUser, n/2)
}

// searchPerUser is how many expensive searches one user (session or any of
// their API tokens) runs at the same time, so that one user cannot take all
// search slots.
const searchPerUser = 2

// searchLimiter holds the per-user search slots.
type searchLimiter struct {
	mu    sync.Mutex
	users map[int64]*userSlots
}

type userSlots struct {
	slots chan struct{}
	refs  int
}

func (l *searchLimiter) get(uid int64) *userSlots {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users == nil {
		l.users = map[int64]*userSlots{}
	}
	u := l.users[uid]
	if u == nil {
		u = &userSlots{slots: make(chan struct{}, searchPerUser)}
		l.users[uid] = u
	}
	u.refs++
	return u
}

func (l *searchLimiter) put(uid int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if u := l.users[uid]; u != nil {
		if u.refs--; u.refs <= 0 {
			delete(l.users, uid)
		}
	}
}

// acquireSearch takes a slot of the user (uid 0: none) and a global search
// slot, waiting at most searchWait for both together.
func (s *Server) acquireSearch(ctx context.Context, uid int64) (release func(), err error) {
	wait := s.searchWait
	if wait <= 0 {
		wait = defaultSearchWait
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	take := func(slots chan struct{}) error {
		select {
		case slots <- struct{}{}:
			return nil
		default:
		}
		select {
		case slots <- struct{}{}:
			return nil
		case <-t.C:
			return errSearchBusy
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	releaseUser := func() {}
	if uid != 0 {
		// The user's slot first: a user at their limit waits without
		// holding a global slot.
		u := s.userSearches.get(uid)
		if err := take(u.slots); err != nil {
			s.userSearches.put(uid)
			return nil, err
		}
		releaseUser = func() { <-u.slots; s.userSearches.put(uid) }
	}
	if err := take(s.searchSlots); err != nil {
		releaseUser()
		return nil, err
	}
	return func() { <-s.searchSlots; releaseUser() }, nil
}

// searchEventSince is the oldest received_at the event conditions of a
// search look at: the period of the search, else the retention period. With
// unlimited retention (FAULTLINE_RETENTION_DAYS=0) there is no bound.
func (s *Server) searchEventSince(since time.Time) time.Time {
	if !since.IsZero() || s.cfg == nil || s.cfg.RetentionDays <= 0 {
		return since
	}
	return time.Now().AddDate(0, 0, -s.cfg.RetentionDays)
}

// issueSearchSQL builds the WHERE clause (on issues i JOIN projects p) of an
// issue search. A parse error is a searchError.
func (s *Server) issueSearchSQL(f *issueFilter) (*sqlBuilder, string, error) {
	f.EventSince = s.searchEventSince(f.Since)
	b := &sqlBuilder{}
	// Always restrict to the caller's visible projects (empty slice = nothing).
	if f.ProjectIDs == nil {
		f.ProjectIDs = []int64{}
	}
	pids := b.arg(f.ProjectIDs)
	b.add(false, "i.project_id = ANY("+pids+")")
	if err := buildIssueSearch(b, f, pids); err != nil {
		return nil, "", searchError{err}
	}
	if f.Status != "" && f.Status != "all" {
		b.add(false, "i.status = "+b.arg(f.Status))
	}
	if !f.Since.IsZero() {
		b.add(false, "i.last_seen >= "+b.arg(f.Since))
	}
	return b, " WHERE " + strings.Join(b.where, " AND "), nil
}

// queryIssues runs an issue search. At most searchConcurrency searches with
// event conditions run at once (searchPerUser per user); count and page share one deadline (searchTimeout) and run in one
// read-only transaction whose statement_timeout backs the deadline up on the
// server. Errors: searchError (400), errSearchBusy and errSearchTimeout (503),
// context.Canceled when the client went away.
// searchErr maps the error of a search run under searchTx: the client went
// away (context.Canceled) or the search ran out of time (errSearchTimeout).
func searchErr(parent, sctx context.Context, err error) error {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, new(searchError)), errors.Is(err, errSearchBusy):
	case errors.Is(parent.Err(), context.Canceled):
		// The client is gone; a cancelled query also reports 57014.
		return context.Canceled
	case errors.Is(sctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &pgErr) && pgErr.Code == "57014":
		return errSearchTimeout
	}
	return err
}

// searchTx starts the read-only transaction of a search: ctx should carry
// the searchTimeout deadline, which statement_timeout backs up on the server.
// done rolls it back.
func (s *Server) searchTx(ctx context.Context) (tx pgx.Tx, done func(), err error) {
	tx, err = s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, nil, err
	}
	done = func() {
		// Not with ctx: after a cancelled statement the connection is
		// still usable and goes back to the pool once rolled back.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		tx.Rollback(rctx)
	}
	// No JIT: the cost estimates of ILIKE, jsonb and subplan branches that
	// never run are high enough to trigger it, and compiling takes 200-300 ms
	// of searches that run in well under 100 ms without it.
	if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true), set_config('jit', 'off', true)`,
		fmt.Sprintf("%dms", (s.searchTimeout()+searchStatementGrace).Milliseconds())); err != nil {
		done()
		return nil, nil, err
	}
	return tx, done, nil
}

func (s *Server) queryIssues(ctx context.Context, f issueFilter) (issues []*Issue, total int64, err error) {
	parent, sctx := ctx, ctx
	defer func() {
		if err != nil {
			issues, total = nil, 0
			err = searchErr(parent, sctx, err)
		}
	}()
	b, cond, err := s.issueSearchSQL(&f)
	if err != nil {
		return nil, 0, err
	}
	order := "i.last_seen DESC"
	switch f.Sort {
	case "new", "first_seen":
		order = "i.first_seen DESC"
	case "freq":
		order = "i.times_seen DESC"
	case "user", "users":
		order = "i.user_count DESC"
	}
	if b.events {
		// Only searches with conditions on events are expensive; plain
		// issue lists use the issue indexes and run without a slot.
		release, err := s.acquireSearch(ctx, f.UserID)
		if err != nil {
			return nil, 0, err
		}
		defer release()
	}
	var cancel context.CancelFunc
	sctx, cancel = context.WithTimeout(ctx, s.searchTimeout())
	defer cancel()
	ctx = sctx
	tx, done, err := s.searchTx(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer done()
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM issues i JOIN projects p ON p.id = i.project_id`+cond, b.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 {
		f.Limit = 25
	}
	lim, off := b.arg(f.Limit), b.arg(f.Offset)
	rows, err := tx.Query(ctx, issueSelect+cond+" ORDER BY "+order+", i.id DESC LIMIT "+lim+" OFFSET "+off, b.args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*Issue{}
	for rows.Next() {
		is, err := scanIssue(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, is)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (s *Server) issueByID(ctx context.Context, id int64) (*Issue, error) {
	return scanIssue(s.pool.QueryRow(ctx, issueSelect+` WHERE i.id=$1`, id))
}

// issueSeries returns event counts per bucket for the given issues.
func (s *Server) issueSeries(ctx context.Context, ids []int64, bucket string, n int) (map[int64][]int64, error) {
	step := time.Hour
	if bucket == "day" {
		step = 24 * time.Hour
	}
	end := time.Now().UTC().Truncate(step)
	if bucket == "day" {
		y, m, d := time.Now().UTC().Date()
		end = time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}
	start := end.Add(-step * time.Duration(n-1))
	rows, err := s.pool.Query(ctx, `SELECT issue_id, date_trunc($3, received_at AT TIME ZONE 'UTC'), count(*)
		FROM events WHERE issue_id = ANY($1) AND received_at >= $2 GROUP BY 1, 2`, ids, start, bucket)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]int64{}
	for _, id := range ids {
		out[id] = make([]int64, n)
	}
	for rows.Next() {
		var id, c int64
		var t time.Time
		if err := rows.Scan(&id, &t, &c); err != nil {
			return nil, err
		}
		i := int(t.UTC().Sub(start) / step)
		if i >= 0 && i < n {
			out[id][i] += c
		}
	}
	return out, rows.Err()
}

// ---------- events ----------

type Event struct {
	ID          int64           `json:"id"`
	EventID     string          `json:"eventId"`
	IssueID     int64           `json:"issueId"`
	ProjectID   int64           `json:"projectId"`
	Timestamp   time.Time       `json:"timestamp"`
	ReceivedAt  time.Time       `json:"receivedAt"`
	Level       string          `json:"level"`
	Platform    string          `json:"platform"`
	Release     string          `json:"release"`
	Environment string          `json:"environment"`
	Title       string          `json:"title"`
	Message     string          `json:"message"`
	UserKey     string          `json:"user"`
	Tags        json.RawMessage `json:"tags"`
	Data        json.RawMessage `json:"data,omitempty"`
}

const eventColumns = `id, replace(event_id::text, '-', ''), issue_id, project_id, timestamp, received_at, level, platform, release, environment, title, message, user_key, tags`

func scanEvent(row interface{ Scan(...any) error }, withData bool) (*Event, error) {
	e := &Event{}
	dest := []any{&e.ID, &e.EventID, &e.IssueID, &e.ProjectID, &e.Timestamp, &e.ReceivedAt, &e.Level, &e.Platform,
		&e.Release, &e.Environment, &e.Title, &e.Message, &e.UserKey, &e.Tags}
	if withData {
		dest = append(dest, &e.Data)
	}
	return e, row.Scan(dest...)
}

// eventSorts maps the sort keys of an issue's event list to columns.
var eventSorts = map[string]string{"time": "timestamp", "release": "release", "environment": "environment", "user": "user_key"}

// eventOrder is the ORDER BY for an event list sorted by key (see eventSorts, default time) in the given direction
// (default: newest first for time, A to Z otherwise). Ties go newest first.
func eventOrder(key, dir string) string {
	col, ok := eventSorts[key]
	if !ok {
		key, col = "time", "timestamp"
	}
	if dir != "asc" && dir != "desc" {
		dir = "asc"
		if key == "time" {
			dir = "desc"
		}
	}
	if key == "time" {
		return fmt.Sprintf("timestamp %s, id %s", dir, dir)
	}
	// Events without a value go last in both directions.
	return fmt.Sprintf("NULLIF(%s, '') %s NULLS LAST, timestamp DESC, id DESC", col, dir)
}

// issueEvents lists an issue's events in the order of eventOrder.
func (s *Server) issueEvents(ctx context.Context, issueID int64, query, sortKey, dir string, limit, offset int) (_ []*Event, total int64, err error) {
	args := []any{issueID}
	cond := "issue_id=$1"
	var db interface {
		QueryRow(context.Context, string, ...any) pgx.Row
		Query(context.Context, string, ...any) (pgx.Rows, error)
	} = s.pool
	if query != "" {
		args = append(args, "%"+query+"%")
		cond += " AND (message ILIKE $2 OR title ILIKE $2 OR tags::text ILIKE $2)"
		// A text search reads every event of the issue (tags::text has no
		// index): it takes a search slot and runs under the search timeout
		// like the issue search.
		release, err := s.acquireSearch(ctx, 0)
		if err != nil {
			return nil, 0, err
		}
		defer release()
		parent := ctx
		sctx, cancel := context.WithTimeout(ctx, s.searchTimeout())
		defer cancel()
		ctx = sctx
		defer func() {
			if err != nil {
				err = searchErr(parent, sctx, err)
			}
		}()
		tx, done, err := s.searchTx(ctx)
		if err != nil {
			return nil, 0, err
		}
		defer done()
		db = tx
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM events WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := eventOrder(sortKey, dir)
	args = append(args, limit, offset)
	rows, err := db.Query(ctx, fmt.Sprintf(`SELECT `+eventColumns+` FROM events WHERE %s ORDER BY %s LIMIT $%d OFFSET $%d`,
		cond, order, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*Event{}
	for rows.Next() {
		e, err := scanEvent(rows, false)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// issueEvent resolves "latest", "oldest" or a concrete event id within an issue.
func (s *Server) issueEvent(ctx context.Context, issueID int64, which string) (*Event, error) {
	q := `SELECT ` + eventColumns + `, data FROM events WHERE issue_id=$1 `
	switch which {
	case "latest", "recommended":
		return scanEvent(s.pool.QueryRow(ctx, q+`ORDER BY timestamp DESC, id DESC LIMIT 1`, issueID), true)
	case "oldest":
		return scanEvent(s.pool.QueryRow(ctx, q+`ORDER BY timestamp ASC, id ASC LIMIT 1`, issueID), true)
	}
	id, ok := parseEventID(which)
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return scanEvent(s.pool.QueryRow(ctx, q+`AND event_id = $2::uuid`, issueID, id), true)
}

func (s *Server) eventNeighbors(ctx context.Context, e *Event) (prev, next *string) {
	var p, n string
	if s.pool.QueryRow(ctx, `SELECT replace(event_id::text,'-','') FROM events WHERE issue_id=$1 AND (timestamp, id) < ($2, $3)
		ORDER BY timestamp DESC, id DESC LIMIT 1`, e.IssueID, e.Timestamp, e.ID).Scan(&p) == nil {
		prev = &p
	}
	if s.pool.QueryRow(ctx, `SELECT replace(event_id::text,'-','') FROM events WHERE issue_id=$1 AND (timestamp, id) > ($2, $3)
		ORDER BY timestamp ASC, id ASC LIMIT 1`, e.IssueID, e.Timestamp, e.ID).Scan(&n) == nil {
		next = &n
	}
	return
}

// parseEventID accepts an event id as 32 hex digits or in the dashed UUID
// form and returns the dashed form. Lookups compare event_id = $n::uuid with
// it, which uses the (project_id, event_id) index; comparing event_id::text
// would scan all events of the project.
func parseEventID(id string) (string, bool) {
	if len(id) == 36 {
		if id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
			return "", false
		}
		id = id[:8] + id[9:13] + id[14:18] + id[19:23] + id[24:]
	}
	if len(id) != 32 || !isHex(id) {
		return "", false
	}
	return uuidString(id), true
}

func uuidString(id string) string {
	id = strings.ToLower(strings.ReplaceAll(id, "-", ""))
	if len(id) != 32 {
		return id
	}
	return id[0:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

type TagValue struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

type TagSummary struct {
	Key         string     `json:"key"`
	TotalValues int64      `json:"totalValues"`
	TopValues   []TagValue `json:"topValues"`
}

// issueTags aggregates tag distributions over the most recent events.
func (s *Server) issueTags(ctx context.Context, issueID int64) ([]TagSummary, error) {
	rows, err := s.pool.Query(ctx, `SELECT t.key, t.value, count(*) FROM
		(SELECT tags FROM events WHERE issue_id=$1 ORDER BY timestamp DESC LIMIT 5000) e,
		jsonb_each_text(e.tags) t GROUP BY 1, 2 ORDER BY 1, 3 DESC`, issueID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TagSummary{}
	idx := map[string]int{}
	for rows.Next() {
		var k, v string
		var c int64
		if err := rows.Scan(&k, &v, &c); err != nil {
			return nil, err
		}
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, TagSummary{Key: k})
		}
		out[i].TotalValues += c
		if len(out[i].TopValues) < 10 {
			out[i].TopValues = append(out[i].TopValues, TagValue{v, c})
		}
	}
	return out, rows.Err()
}
