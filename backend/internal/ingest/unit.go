package ingest

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// dbtx is the pool or a transaction; Begin on a transaction opens a savepoint.
type dbtx interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// unit is the context items are stored in: one job (Process) or a whole
// batch. Release and environment bookkeeping is collected and written once,
// in a fixed order, and hooks run only after the data is committed.
type unit struct {
	db       dbtx
	releases map[releaseKey]releaseSpan
	envs     map[envKey]time.Time
	after    []func(context.Context)
}

type releaseKey struct {
	project int64
	version string
}

type releaseSpan struct{ first, last time.Time }

type envKey struct {
	project int64
	name    string
}

func newUnit(db dbtx) *unit {
	return &unit{db: db, releases: map[releaseKey]releaseSpan{}, envs: map[envKey]time.Time{}}
}

func (u *unit) release(project int64, version string, ts time.Time) {
	if version == "" {
		return
	}
	k := releaseKey{project, version}
	s, ok := u.releases[k]
	if !ok {
		s = releaseSpan{ts, ts}
	}
	if ts.Before(s.first) {
		s.first = ts
	}
	if ts.After(s.last) {
		s.last = ts
	}
	u.releases[k] = s
}

func (u *unit) environment(project int64, name string, ts time.Time) {
	if name == "" {
		return
	}
	k := envKey{project, name}
	if cur, ok := u.envs[k]; !ok || ts.After(cur) {
		u.envs[k] = ts
	}
}

func (u *unit) afterCommit(fn func(context.Context)) { u.after = append(u.after, fn) }

// merge takes over the bookkeeping of a stored item (see storeBatch).
func (u *unit) merge(o *unit) {
	for k, s := range o.releases {
		u.release(k.project, k.version, s.first)
		u.release(k.project, k.version, s.last)
	}
	for k, ts := range o.envs {
		u.environment(k.project, k.name, ts)
	}
	u.after = append(u.after, o.after...)
}

// flush writes releases and environments, sorted so that concurrent batches
// lock the rows in the same order.
func (u *unit) flush(ctx context.Context, db execer) error {
	rks := make([]releaseKey, 0, len(u.releases))
	for k := range u.releases {
		rks = append(rks, k)
	}
	sort.Slice(rks, func(i, j int) bool {
		if rks[i].project != rks[j].project {
			return rks[i].project < rks[j].project
		}
		return rks[i].version < rks[j].version
	})
	for _, k := range rks {
		s := u.releases[k]
		if _, err := db.Exec(ctx, `INSERT INTO releases (project_id, version, first_event, last_event) VALUES ($1,$2,$3,$4)
			ON CONFLICT (project_id, version) DO UPDATE SET
			first_event = LEAST(COALESCE(releases.first_event, EXCLUDED.first_event), EXCLUDED.first_event),
			last_event = GREATEST(COALESCE(releases.last_event, EXCLUDED.last_event), EXCLUDED.last_event)`,
			k.project, k.version, s.first, s.last); err != nil {
			return err
		}
	}
	eks := make([]envKey, 0, len(u.envs))
	for k := range u.envs {
		eks = append(eks, k)
	}
	sort.Slice(eks, func(i, j int) bool {
		if eks[i].project != eks[j].project {
			return eks[i].project < eks[j].project
		}
		return eks[i].name < eks[j].name
	})
	for _, k := range eks {
		if err := touchEnvironment(ctx, db, k.project, k.name, u.envs[k]); err != nil {
			return err
		}
	}
	return nil
}

// runAfter calls the hooks (alerts, live updates) once the data is visible.
func (u *unit) runAfter() {
	if len(u.after) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, fn := range u.after {
		func() {
			defer func() {
				if v := recover(); v != nil {
					slog.Error("event hook panic", "err", v)
				}
			}()
			fn(ctx)
		}()
	}
}
