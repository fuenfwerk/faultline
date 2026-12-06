package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Job is one envelope item (or store payload) waiting to be persisted.
type Job struct {
	Kind      string // event | transaction | attachment | user_report | feedback | span
	ProjectID int64
	EventID   string // event id from the envelope header
	Header    map[string]any
	Payload   []byte
	ClientIP  string
	Received  time.Time
	// Queued is when the item entered the queue, by the database clock (zero
	// for jobs not taken from the queue).
	Queued time.Time
}

// accepted returns when the item was accepted, preferring the database
// clock: it is compared with times the database set (resolved_at), and
// the clocks of several Faultline instances may disagree.
func (j Job) accepted() time.Time {
	if !j.Queued.IsZero() {
		return j.Queued
	}
	return j.Received
}

// Processor stores queued items. Workers take them from the durable Queue;
// Process can also be called directly (demo data, tests).
type Processor struct {
	pool *pgxpool.Pool
	wg   sync.WaitGroup
	stop context.CancelFunc

	// Hook is notified after each stored error event (alerts, live updates; optional).
	Hook EventHook

	// Modules optionally collects the "modules" of error events for the
	// passive SBOM (in memory; written in the background).
	Modules *ModuleTracker

	// Symbolicator optionally de-minifies stack traces before normalization.
	Symbolicator interface {
		Symbolicate(ctx context.Context, projectID int64, ev map[string]any)
	}
}

func NewProcessor(pool *pgxpool.Pool) *Processor {
	return &Processor{pool: pool}
}

// Start runs workers that drain the queue until Stop.
func (p *Processor) Start(q *Queue, workers int) {
	ctx, cancel := context.WithCancel(context.Background())
	p.stop = cancel
	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.work(ctx, q)
		}()
	}
}

// Stop lets the workers finish their current item and waits for them.
// Remaining items stay queued for the next start.
func (p *Processor) Stop() {
	if p.stop != nil {
		p.stop()
	}
	p.wg.Wait()
}

func (p *Processor) work(ctx context.Context, q *Queue) {
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		jobs, err := q.claim(ctx, claimBatch)
		if err != nil && ctx.Err() == nil {
			slog.Error("ingest queue: claim failed", "err", err)
		}
		if len(jobs) > 0 && ctx.Err() != nil {
			q.release(jobs)
			return
		}
		p.handleBatch(ctx, q, jobs)
		if len(jobs) > 0 {
			continue // more work may be waiting (batches are also cut by cost)
		}
		select {
		case <-ctx.Done():
			return
		case <-q.wake:
		case <-t.C:
		}
	}
}

// handleBatch stores the claimed items: everything but spooled
// attachments in one transaction, then the attachments one by one. ctx is
// the worker's: when it ends, items not stored yet are released for the
// next start. So are items whose claim deadline passed before their turn.
func (p *Processor) handleBatch(ctx context.Context, q *Queue, jobs []queuedJob) {
	var inline, spooled []queuedJob
	for _, qj := range jobs {
		if qj.spoolFile != "" {
			spooled = append(spooled, qj)
		} else {
			inline = append(inline, qj)
		}
	}
	if len(inline) > 0 {
		p.storeBatch(ctx, q, inline)
	}
	for i, qj := range spooled {
		if pastDeadline(qj) {
			q.release(spooled[i:])
			return
		}
		p.handleSpooled(ctx, q, qj)
	}
}

// pastDeadline reports whether there is no time left to work on a claimed
// item (see queuedJob.deadline).
func pastDeadline(qj queuedJob) bool {
	return !qj.deadline.IsZero() && !time.Now().Before(qj.deadline)
}

// workContext bounds work on claimed items by timeout and by the claim's
// deadline, whichever comes first; byClaim reports that the claim's.
func workContext(worker context.Context, timeout time.Duration, qj queuedJob) (ctx context.Context, cancel context.CancelFunc, byClaim bool) {
	end := time.Now().Add(timeout)
	if !qj.deadline.IsZero() && qj.deadline.Before(end) {
		end, byClaim = qj.deadline, true
	}
	ctx, cancel = context.WithDeadline(worker, end)
	return ctx, cancel, byClaim
}

type batchItem struct {
	qj queuedJob
	pr *prepared
}

type batchFailure struct {
	qj  queuedJob
	err error
}

// storeBatch stores items in one transaction with one commit, instead of
// several commits per item. Each item gets a savepoint, so a bad item only
// discards itself. Items are stored in lock order (see lockBefore). If the
// transaction fails as a whole, each item gets one of its own. A shutdown
// (worker ctx done) aborts the batch and releases its items.
func (p *Processor) storeBatch(worker context.Context, q *Queue, jobs []queuedJob) {
	// The items of a batch were claimed together: one deadline.
	if pastDeadline(jobs[0]) {
		q.release(jobs)
		return
	}
	ctx, cancel, _ := workContext(worker, 2*time.Minute, jobs[0])
	defer cancel()
	var items []batchItem
	var failed []batchFailure
	for _, qj := range jobs {
		var pr *prepared
		err := p.safely(qj.job, func() (err error) {
			pr, err = p.prepare(ctx, qj.job)
			return err
		})
		if worker.Err() != nil {
			q.release(jobs)
			return
		}
		if err != nil {
			failed = append(failed, batchFailure{qj, err})
			continue
		}
		if pr.n != nil {
			// Decoded: the raw payload is not needed any more.
			pr.job.Payload, qj.job.Payload = nil, nil
		}
		items = append(items, batchItem{qj, pr})
	}
	lookupIssues(ctx, p.pool, items)
	sort.SliceStable(items, func(a, b int) bool { return items[a].pr.lockBefore(items[b].pr) })

	err := p.commitItems(worker, q, items)
	switch {
	case err == nil:
	case worker.Err() != nil:
		q.release(batchJobs(items))
	case len(items) > 0 && pastDeadline(items[0].qj):
		// Cut off by the claim's deadline: released, not an attempt.
		q.release(batchJobs(items))
	case len(items) == 1 || !itemError(err):
		// The database could not be reached: storing the items one by one
		// would only add load. They are retried after the backoff.
		for _, it := range items {
			failed = append(failed, batchFailure{it.qj, err})
		}
	default:
		// The batch transaction failed as a whole (deadlock with another
		// batch, timeout, failed flush), which says nothing about a single
		// item: store the items one by one, so only an item that fails on
		// its own counts an attempt.
		slog.Warn("ingest batch failed, storing its items one by one", "items", len(items), "err", err)
		for i, it := range items {
			if pastDeadline(it.qj) {
				q.release(batchJobs(items[i:]))
				break
			}
			err := p.commitItems(worker, q, []batchItem{it})
			if err == nil {
				continue
			}
			if worker.Err() != nil {
				q.release(batchJobs(items[i:]))
				break
			}
			if !itemError(err) {
				for _, rest := range items[i:] {
					failed = append(failed, batchFailure{rest.qj, err})
				}
				break
			}
			failed = append(failed, batchFailure{it.qj, err})
		}
	}
	p.recordFailures(q, failed)
}

func batchJobs(items []batchItem) []queuedJob {
	out := make([]queuedJob, len(items))
	for i, it := range items {
		out[i] = it.qj
	}
	return out
}

// itemError reports whether an error came from storing the items (the
// database answered, or the time ran out) rather than from reaching the
// database at all.
func itemError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) || errors.Is(err, context.DeadlineExceeded)
}

// commitItems stores items in one transaction and does the bookkeeping. An
// error means nothing was stored; items whose savepoint failed are
// recorded as failed only when the rest committed.
func (p *Processor) commitItems(worker context.Context, q *Queue, items []batchItem) error {
	if len(items) == 0 {
		return nil
	}
	ctx, cancel, _ := workContext(worker, 2*time.Minute, items[0].qj)
	defer cancel()
	stored, itemFailures, err := p.storeItems(ctx, q, items)
	if err != nil {
		return err
	}
	for project, n := range stored.projects {
		q.removed(project, n, 0)
	}
	stored.unit.runAfter()
	p.recordFailures(q, itemFailures)
	return nil
}

// recordFailures schedules retries with a context of its own: the one the
// items were stored with may have run out.
func (p *Processor) recordFailures(q *Queue, failed []batchFailure) {
	if len(failed) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, f := range failed {
		q.failed(ctx, f.qj, f.err)
	}
}

type batchResult struct {
	unit     *unit
	ids      []int64
	projects map[int64]int64 // stored items per project
}

// storeItems returns the items whose savepoint failed separately: they
// only count as failed when the batch commits.
func (p *Processor) storeItems(ctx context.Context, q *Queue, items []batchItem) (res *batchResult, failed []batchFailure, err error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	// Only items still held by this claim are stored, and their rows stay
	// locked until the commit, so no item is stored twice.
	owned, err := q.lockOwned(ctx, tx, batchJobs(items))
	if err != nil {
		return nil, nil, err
	}
	if err := lockNewIssueProjects(ctx, tx, items); err != nil {
		return nil, nil, err
	}
	res = &batchResult{unit: newUnit(tx), projects: map[int64]int64{}}
	for _, it := range items {
		if !owned[it.qj.id] {
			claimLost(it.qj)
			continue
		}
		sp, err := tx.Begin(ctx) // savepoint
		if err != nil {
			return nil, nil, err
		}
		iu := newUnit(sp)
		err = p.safely(it.qj.job, func() error { return p.store(ctx, iu, it.pr) })
		if err == nil {
			err = sp.Commit(ctx)
		}
		if err != nil {
			sp.Rollback(ctx)
			failed = append(failed, batchFailure{it.qj, err})
			continue
		}
		res.unit.merge(iu)
		res.ids = append(res.ids, it.qj.id)
		res.projects[it.qj.job.ProjectID]++
	}
	if err := res.unit.flush(ctx, tx); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ingest_queue WHERE id = ANY($1)`, res.ids); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return res, failed, nil
}

// handleSpooled stores one spooled attachment. A shutdown (worker ctx
// done) aborts it: the transaction is rolled back and the item released
// without counting the attempt, so stopping never waits for a large upload.
func (p *Processor) handleSpooled(worker context.Context, q *Queue, qj queuedJob) {
	if worker.Err() != nil {
		q.release([]queuedJob{qj})
		return
	}
	ctx, cancel, byClaim := workContext(worker, 5*time.Minute, qj)
	defer cancel()
	err := p.safely(qj.job, func() error { return p.storeSpooledAttachment(ctx, q, qj) })
	if err == nil {
		return
	}
	// Cut off by shutdown or by the claim's deadline (the batch took too
	// long, not this item): not an attempt.
	if worker.Err() != nil || (byClaim && ctx.Err() != nil) {
		q.release([]queuedJob{qj})
		return
	}
	p.recordFailures(q, []batchFailure{{qj, err}})
}

// safely turns a panic into an error so a bad payload cannot kill a worker.
func (p *Processor) safely(j Job, fn func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			slog.Error("processing panic", "kind", j.Kind, "project", j.ProjectID, "err", v, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", v)
		}
	}()
	return fn()
}

// storeSpooledAttachment moves a spooled attachment into the database,
// streamed in chunks, and removes the queue row in the same transaction,
// then deletes the file.
func (p *Processor) storeSpooledAttachment(ctx context.Context, q *Queue, qj queuedJob) error {
	f, err := q.openSpoolFile(qj.spoolFile)
	if errors.Is(err, os.ErrNotExist) {
		slog.Error("ingest: spooled attachment is missing, dropping it", "file", qj.spoolFile, "project", qj.job.ProjectID)
		counters.dropped.Add(1)
		q.done(ctx, qj)
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if owned, err := q.lockOwned(ctx, tx, []queuedJob{qj}); err != nil {
		return err
	} else if !owned[qj.id] {
		claimLost(qj) // the file belongs to the new claim now
		return nil
	}
	if err := storeAttachment(ctx, tx, qj.job, f, qj.size); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ingest_queue WHERE id=$1`, qj.id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	q.removed(qj.job.ProjectID, 1, spoolBytes(qj.spoolFile, qj.size))
	q.removeSpoolFile(qj.spoolFile)
	return nil
}

// Process stores one job synchronously (demo data, tests). Workers store
// queued items in batches instead (see storeBatch).
func (p *Processor) Process(ctx context.Context, j Job) error {
	pr, err := p.prepare(ctx, j)
	if err != nil {
		return err
	}
	// One transaction, like a batch: an attachment is never left without
	// its chunks, nor an event without its release bookkeeping.
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	u := newUnit(tx)
	if err := p.store(ctx, u, pr); err != nil {
		return err
	}
	if err := u.flush(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	u.runAfter()
	return nil
}

// prepared is a decoded and normalized job, ready to be stored.
type prepared struct {
	job Job
	n   *Normalized // event, transaction and feedback items
	// issue the event will update, if it existed when the batch was
	// prepared (see lookupIssues); 0 for a new issue
	issueID int64
}

// prepare decodes and normalizes a job. It needs no database transaction, so
// a batch is prepared before its transaction starts.
func (p *Processor) prepare(ctx context.Context, j Job) (*prepared, error) {
	pr := &prepared{job: j}
	switch j.Kind {
	case "event", "transaction", "feedback":
		ev, err := decodeJSON(j.Payload)
		if err != nil {
			return nil, err
		}
		if ev["event_id"] == nil && j.EventID != "" {
			ev["event_id"] = j.EventID
		}
		if j.Kind == "transaction" && ev["type"] == nil {
			ev["type"] = "transaction"
		}
		if j.Kind == "feedback" {
			ev["type"] = "feedback"
		}
		if p.Symbolicator != nil && j.Kind == "event" {
			p.Symbolicator.Symbolicate(ctx, j.ProjectID, ev)
		}
		pr.n = Normalize(ev, j.ClientIP, j.Received)
	}
	return pr, nil
}

// updatesIssue reports whether storing the item locks an issue row.
func (pr *prepared) updatesIssue() bool {
	return pr.n != nil && pr.n.Type != "transaction" && pr.n.Type != "feedback"
}

// lockRank orders what an item locks within its project: existing issues
// (by id), then new issues, then items that lock no issue.
func (pr *prepared) lockRank() int {
	switch {
	case !pr.updatesIssue():
		return 2
	case pr.issueID == 0:
		return 1
	}
	return 0
}

// lockBefore sorts a batch so that all workers lock rows in the same order:
// by project, existing issues by id (merged fingerprints share their
// issue's place), then the new issues. Concurrent batches then wait for
// each other instead of deadlocking. The project rows of new issues are
// locked before all of them (lockNewIssueProjects).
func (pr *prepared) lockBefore(o *prepared) bool {
	if pr.job.ProjectID != o.job.ProjectID {
		return pr.job.ProjectID < o.job.ProjectID
	}
	if a, b := pr.lockRank(), o.lockRank(); a != b {
		return a < b
	}
	if pr.issueID != o.issueID {
		return pr.issueID < o.issueID
	}
	if pr.updatesIssue() {
		return pr.n.Fingerprint < o.n.Fingerprint
	}
	return false
}

// lockNewIssueProjects locks the project rows of the batch's new issues
// (ascending ids) before any issue row: creating an issue increments the
// project's issue counter, and a batch that waited for the project row
// while holding an issue row could deadlock with one that holds the
// project row and waits for that issue. With the project rows held, no
// other batch can create issues in those projects, so a second lookup
// finds the issues created since the first one, and the items are sorted
// again: every batch then locks issues in id order and project rows first.
func lockNewIssueProjects(ctx context.Context, tx pgx.Tx, items []batchItem) error {
	var projects []int64
	for _, it := range items {
		if it.pr.updatesIssue() && it.pr.issueID == 0 {
			projects = append(projects, it.pr.job.ProjectID)
		}
	}
	if len(projects) == 0 {
		return nil
	}
	// FOR NO KEY UPDATE, the lock of the counter update: unlike FOR UPDATE it
	// does not block inserts that reference the project (FOR KEY SHARE).
	if _, err := tx.Exec(ctx, `SELECT 1 FROM projects WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE`, projects); err != nil {
		return err
	}
	lookupIssues(ctx, tx, items)
	sort.SliceStable(items, func(a, b int) bool { return items[a].pr.lockBefore(items[b].pr) })
	return nil
}

// lookupIssues finds the issues the batch's events will update (through
// merged fingerprints too), so they can be locked in id order. Without
// the lookup (error) new and existing issues are sorted by fingerprint.
func lookupIssues(ctx context.Context, db dbtx, items []batchItem) {
	var projects []int64
	var fingerprints []string
	var index []int
	for i, it := range items {
		if it.pr.updatesIssue() {
			projects = append(projects, it.pr.job.ProjectID)
			fingerprints = append(fingerprints, it.pr.n.Fingerprint)
			index = append(index, i)
		}
	}
	if len(index) == 0 {
		return
	}
	rows, err := db.Query(ctx, `SELECT x.i, COALESCE(
			(SELECT f.issue_id FROM issue_fingerprints f WHERE f.project_id = x.project_id AND f.fingerprint = x.fp),
			(SELECT s.id FROM issues s WHERE s.project_id = x.project_id AND s.fingerprint = x.fp), 0)
		FROM unnest($1::bigint[], $2::text[]) WITH ORDINALITY AS x(project_id, fp, i)`, projects, fingerprints)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("ingest: looking up issues for the lock order failed", "err", err)
		}
		return
	}
	defer rows.Close()
	for rows.Next() {
		var i, id int64
		if rows.Scan(&i, &id) == nil && i >= 1 && int(i) <= len(index) {
			items[index[i-1]].pr.issueID = id
		}
	}
}

func (p *Processor) store(ctx context.Context, u *unit, pr *prepared) error {
	j := pr.job
	if pr.n != nil {
		switch pr.n.Type {
		case "transaction":
			return p.storeTransaction(ctx, u, j, pr.n)
		case "feedback":
			return p.storeFeedback(ctx, u, j, pr.n)
		}
		return p.storeEvent(ctx, u, j, pr.n)
	}
	switch j.Kind {
	case "attachment":
		return storeAttachment(ctx, u.db, j, bytes.NewReader(j.Payload), int64(len(j.Payload)))
	case "user_report":
		return p.storeUserReport(ctx, u, j)
	case "span":
		return p.storeSpans(ctx, u, j)
	}
	return nil
}

func (p *Processor) storeEvent(ctx context.Context, u *unit, j Job, n *Normalized) error {
	tx, err := u.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE project_id=$1 AND event_id=$2)`,
		j.ProjectID, UUID(n.EventID)).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	issueID, state, err := upsertIssue(ctx, tx, j.ProjectID, n, j.accepted())
	if err != nil {
		return err
	}
	data, err := json.Marshal(n.Data)
	if err != nil {
		return err
	}
	tags, _ := json.Marshal(n.Tags)
	if _, err := tx.Exec(ctx, `INSERT INTO events
		(event_id, project_id, issue_id, received_at, timestamp, level, platform, release, environment, title, message, user_key, tags, data)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (project_id, event_id) DO NOTHING`,
		UUID(n.EventID), j.ProjectID, issueID, j.Received, n.Timestamp, n.Level, n.Platform, n.Release,
		n.Environment, n.Title, truncate(n.Message, 2000), n.UserKey, tags, data); err != nil {
		return err
	}
	if n.UserKey != "" {
		// Keeps issues.user_count without counting over events on every read.
		if _, err := tx.Exec(ctx, `WITH ins AS (
			INSERT INTO issue_users (issue_id, user_key) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING 1)
			UPDATE issues SET user_count = user_count + 1 WHERE id = $1 AND EXISTS (SELECT 1 FROM ins)`,
			issueID, truncate(n.UserKey, 200)); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	u.release(j.ProjectID, n.Release, n.Timestamp)
	u.environment(j.ProjectID, n.Environment, n.Timestamp)
	if mods, ok := n.Data["modules"]; ok && p.Modules != nil {
		pid, platform, release, ts := j.ProjectID, n.Platform, n.Release, n.Timestamp
		u.afterCommit(func(context.Context) { p.Modules.Observe(pid, platform, release, ts, mods) })
	}
	if p.Hook != nil {
		info := EventInfo{ProjectID: j.ProjectID, IssueID: issueID, EventID: n.EventID, State: state, Level: n.Level,
			Environment: n.Environment, Release: n.Release, Title: n.Title, Culprit: n.Culprit, Tags: n.Tags, Received: j.Received}
		u.afterCommit(func(ctx context.Context) { p.Hook.OnEvent(ctx, info) })
	}
	return nil
}

// IssueState describes what happened to an issue when an event was added.
type IssueState string

const (
	StateNew        IssueState = "new"        // first event of a new issue
	StateRegression IssueState = "regression" // a resolved issue reoccurred
	StateReappeared IssueState = "reappeared" // ignore condition expired
	StateOngoing    IssueState = "ongoing"
)

// EventInfo is passed to the event hook after an event was stored.
type EventInfo struct {
	ProjectID   int64
	IssueID     int64
	EventID     string
	State       IssueState
	Level       string
	Environment string
	Release     string
	Title       string
	Culprit     string
	Tags        map[string]string
	Received    time.Time
}

// EventHook is implemented by the server (alerting and live updates).
type EventHook interface {
	OnEvent(ctx context.Context, ev EventInfo)
}

func upsertIssue(ctx context.Context, tx pgx.Tx, projectID int64, n *Normalized, received time.Time) (int64, IssueState, error) {
	var id int64
	meta, _ := json.Marshal(n.Metadata)
	release := &n.Release
	if n.Release == "" {
		release = nil
	}
	// Merged issues keep their old fingerprints as aliases.
	err := tx.QueryRow(ctx, `SELECT issue_id FROM issue_fingerprints WHERE project_id=$1 AND fingerprint=$2`, projectID, n.Fingerprint).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT id FROM issues WHERE project_id=$1 AND fingerprint=$2`, projectID, n.Fingerprint).Scan(&id)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		var shortNum int64
		if err := tx.QueryRow(ctx, `UPDATE projects SET issue_counter = issue_counter + 1 WHERE id=$1 RETURNING issue_counter`,
			projectID).Scan(&shortNum); err != nil {
			return 0, "", err
		}
		err = tx.QueryRow(ctx, `INSERT INTO issues
			(project_id, short_num, fingerprint, type, title, culprit, level, platform, metadata, first_seen, last_seen, times_seen, first_release, last_release)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,1,$11,$11)
			ON CONFLICT (project_id, fingerprint) DO NOTHING RETURNING id`,
			projectID, shortNum, n.Fingerprint, n.Type, n.Title, n.Culprit, n.Level, n.Platform, meta, n.Timestamp, release).Scan(&id)
		if err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO issue_activity (issue_id, type, data) VALUES ($1, 'first_seen', '{}')`, id)
			return id, StateNew, err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, "", err
		}
		// Lost a race against another worker; fall through to update.
		err = tx.QueryRow(ctx, `SELECT id FROM issues WHERE project_id=$1 AND fingerprint=$2`, projectID, n.Fingerprint).Scan(&id)
	}
	if err != nil {
		return 0, "", err
	}

	var (
		status, mode            string
		resolvedRelease         *string
		resolvedAt, ignoreTill  *time.Time
		resolvedSince           *time.Time
		ignoreCount, ignoreBase *int64
		timesSeen               int64
	)
	if err := tx.QueryRow(ctx, `SELECT status, resolved_mode, resolved_release, resolved_release_at, ignore_until, ignore_count, ignore_count_base, times_seen, resolved_at
		FROM issues WHERE id=$1 FOR UPDATE`, id).Scan(&status, &mode, &resolvedRelease, &resolvedAt, &ignoreTill, &ignoreCount, &ignoreBase, &timesSeen, &resolvedSince); err != nil {
		return 0, "", err
	}

	state := StateOngoing
	switch status {
	case "resolved":
		// An event accepted before the issue was resolved (e.g. still queued
		// during an incident) does not regress it.
		receivedBefore := !received.IsZero() && resolvedSince != nil && received.Before(*resolvedSince)
		if !receivedBefore && !stillResolved(ctx, tx, projectID, mode, resolvedRelease, resolvedAt, n.Release) {
			state = StateRegression
		}
	case "ignored":
		if (ignoreTill != nil && time.Now().After(*ignoreTill)) ||
			(ignoreCount != nil && ignoreBase != nil && timesSeen+1 > *ignoreBase+*ignoreCount) {
			state = StateReappeared
		}
	}

	_, err = tx.Exec(ctx, `UPDATE issues SET
		last_seen = GREATEST(last_seen, $2),
		first_seen = LEAST(first_seen, $2),
		times_seen = times_seen + 1,
		level = $3, title = $4, culprit = $5, metadata = $6,
		last_release = COALESCE($7, last_release),
		first_release = COALESCE(first_release, $7),
		status = CASE WHEN $8 IN ('regression', 'reappeared') THEN 'unresolved' ELSE status END,
		substatus = CASE WHEN $8 = 'regression' THEN 'regressed' WHEN $8 = 'reappeared' THEN 'escalating'
			WHEN substatus = 'new' AND first_seen < now() - interval '3 days' THEN 'ongoing' ELSE substatus END,
		resolved_at = CASE WHEN $8 = 'regression' THEN NULL ELSE resolved_at END,
		resolved_mode = CASE WHEN $8 = 'regression' THEN '' ELSE resolved_mode END,
		ignore_until = CASE WHEN $8 = 'reappeared' THEN NULL ELSE ignore_until END,
		ignore_count = CASE WHEN $8 = 'reappeared' THEN NULL ELSE ignore_count END
		WHERE id = $1`, id, n.Timestamp, n.Level, n.Title, n.Culprit, meta, release, string(state))
	if err != nil {
		return 0, "", err
	}
	if state == StateRegression || state == StateReappeared {
		// Back on everyone's radar: the issue counts as unseen again.
		if _, err := tx.Exec(ctx, `DELETE FROM issue_seen WHERE issue_id = $1`, id); err != nil {
			return 0, "", err
		}
	}
	switch state {
	case StateRegression:
		_, err = tx.Exec(ctx, `INSERT INTO issue_activity (issue_id, type, data) VALUES ($1, 'regression', jsonb_build_object('release', $2::text))`, id, n.Release)
	case StateReappeared:
		_, err = tx.Exec(ctx, `INSERT INTO issue_activity (issue_id, type, data) VALUES ($1, 'set_unresolved', '{"reason":"ignore condition expired"}')`, id)
	}
	return id, state, err
}

// stillResolved decides whether an event keeps a resolved issue resolved
// ("resolved in release X" / "resolved in next release").
func stillResolved(ctx context.Context, tx pgx.Tx, projectID int64, mode string, resolvedRelease *string, resolvedAt *time.Time, eventRelease string) bool {
	if mode == "" || eventRelease == "" {
		return false
	}
	if mode == "in_release" && resolvedRelease != nil && *resolvedRelease == eventRelease {
		return true
	}
	if resolvedAt == nil {
		return false
	}
	var created time.Time
	if err := tx.QueryRow(ctx, `SELECT created_at FROM releases WHERE project_id=$1 AND version=$2`, projectID, eventRelease).Scan(&created); err != nil {
		return false // unknown release: assume it is newer
	}
	if mode == "in_next_release" {
		return !created.After(*resolvedAt) // event from the release current at resolve time or older
	}
	return created.Before(*resolvedAt) // in_release: older releases do not regress
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// touchEnvironment records environments for the global environment filter.
func touchEnvironment(ctx context.Context, db execer, projectID int64, env string, ts time.Time) error {
	if env == "" {
		return nil
	}
	_, err := db.Exec(ctx, `INSERT INTO environments (project_id, name, first_seen, last_seen) VALUES ($1,$2,$3,$3)
		ON CONFLICT (project_id, name) DO UPDATE SET last_seen = EXCLUDED.last_seen
		WHERE environments.last_seen < EXCLUDED.last_seen - interval '1 minute'`, projectID, env, ts)
	return err
}

func (p *Processor) storeTransaction(ctx context.Context, u *unit, j Job, n *Normalized) error {
	return p.storeTransactionWithSpan(ctx, u, j, n, str(path(n.Data, "contexts", "trace", "span_id")))
}

func (p *Processor) storeTransactionWithSpan(ctx context.Context, u *unit, j Job, n *Normalized, spanID string) error {
	start, ok := parseTime(n.Data["start_timestamp"])
	if !ok {
		start = n.Timestamp
	}
	n.Data["start_timestamp"] = float64(start.UnixNano()) / 1e9
	// SDKs send span timestamps either as unix floats or RFC 3339 strings.
	for _, sp := range arr(n.Data["spans"]) {
		if m := obj(sp); m != nil {
			for _, k := range []string{"start_timestamp", "timestamp"} {
				if t, ok := parseTime(m[k]); ok {
					m[k] = float64(t.UnixNano()) / 1e9
				}
			}
		}
	}
	trace := obj(path(n.Data, "contexts", "trace"))
	name := n.Transaction
	if name == "" {
		name = "<unlabeled transaction>"
	}
	data, err := json.Marshal(n.Data)
	if err != nil {
		return err
	}
	duration := float64(n.Timestamp.Sub(start).Microseconds()) / 1000
	if duration < 0 {
		duration = 0
	}
	_, err = u.db.Exec(ctx, `INSERT INTO transactions
		(event_id, project_id, name, op, status, release, environment, trace_id, start_ts, end_ts, duration_ms, received_at, data, span_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (project_id, event_id) DO NOTHING`,
		UUID(n.EventID), j.ProjectID, truncate(name, 500), str(trace["op"]), str(trace["status"]), n.Release,
		n.Environment, str(trace["trace_id"]), start, n.Timestamp, duration, j.Received, data, spanID)
	if err != nil {
		return err
	}
	u.environment(j.ProjectID, n.Environment, start)
	return nil
}

func (p *Processor) storeFeedback(ctx context.Context, u *unit, j Job, n *Normalized) error {
	fb := obj(path(n.Data, "contexts", "feedback"))
	if fb == nil {
		return nil
	}
	var eventID *string
	if id := NormalizeEventID(str(fb["associated_event_id"])); id != "" {
		u := UUID(id)
		eventID = &u
	}
	_, err := u.db.Exec(ctx, `INSERT INTO user_reports (project_id, event_id, name, email, comments, url) VALUES ($1,$2,$3,$4,$5,$6)`,
		j.ProjectID, eventID, truncate(str(fb["name"]), 200), truncate(str(fb["contact_email"]), 200),
		truncate(str(fb["message"]), 5000), truncate(str(fb["url"]), 500))
	return err
}

func (p *Processor) storeUserReport(ctx context.Context, u *unit, j Job) error {
	r, err := decodeJSON(j.Payload)
	if err != nil {
		return err
	}
	var eventID *string
	if id := NormalizeEventID(str(r["event_id"])); id != "" {
		u := UUID(id)
		eventID = &u
	}
	_, err = u.db.Exec(ctx, `INSERT INTO user_reports (project_id, event_id, name, email, comments) VALUES ($1,$2,$3,$4,$5)`,
		j.ProjectID, eventID, truncate(str(r["name"]), 200), truncate(str(r["email"]), 200), truncate(str(r["comments"]), 5000))
	return err
}

// Cleanup removes data older than the retention period.
func Cleanup(ctx context.Context, pool *pgxpool.Pool, days int) {
	if days <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	stmts := []string{
		`DELETE FROM events WHERE received_at < $1`,
		`DELETE FROM transactions WHERE received_at < $1`,
		`DELETE FROM attachments WHERE created_at < $1`,
		`DELETE FROM user_reports WHERE created_at < $1`,
		`DELETE FROM issues WHERE last_seen < $1`,
	}
	if _, err := pool.Exec(ctx, `DELETE FROM pending_spans WHERE received_at < now() - interval '1 hour'`); err != nil {
		slog.Error("pending span cleanup failed", "err", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`); err != nil {
		slog.Error("session cleanup failed", "err", err)
	}
	for _, s := range stmts {
		if tag, err := pool.Exec(ctx, s, cutoff); err != nil {
			slog.Error("retention cleanup failed", "stmt", s, "err", err)
		} else if tag.RowsAffected() > 0 {
			slog.Info("retention cleanup", "stmt", s, "rows", tag.RowsAffected())
		}
	}
}
