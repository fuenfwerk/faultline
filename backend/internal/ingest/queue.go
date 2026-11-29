package ingest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Queue is the durable ingest queue: rows in ingest_queue plus attachment
// files in the spool directory. One Faultline process owns the directory;
// several processes can share the database, each with its own directory.
type Queue struct {
	pool     *pgxpool.Pool
	dir      string
	instance string // identifies the spool directory (see instanceID)
	maxRows  int64
	maxBytes int64

	rows atomic.Int64 // queued rows (approximate between refreshes)
	// queued rows per project, for maxProjectRows
	projMu         sync.Mutex
	projRows       map[int64]int64
	projSpool      map[int64]int64 // bytes of queued spool files per project
	projWriting    map[int64]int64 // bytes of spool files being written or not queued yet, per project
	maxProjectRows int64
	diskBytes      atomic.Int64 // bytes in the spool directory, including files being written
	wake           chan struct{}
	notifyc        chan struct{} // pending NOTIFY for other processes (see notifier)
	pushes         chan pushReq
}

// pushReq is one request's items waiting for a group commit.
type pushReq struct {
	items []QueuedItem
	done  chan error
}

const (
	pushers      = 2    // goroutines writing queued items
	maxGroupRows = 2000 // items per group commit
)

type QueueOptions struct {
	Dir     string // spool directory for attachments
	MaxRows int64  // queued items before ingest answers 429
	// MaxProjectRows is the share of MaxRows one project may use (default
	// half), so one flooding project does not get the others rejected.
	MaxProjectRows int64
	MaxBytes       int64 // spool directory size before ingest answers 429
}

// Spool files are written as <name>.tmp and renamed to <name>.item once
// they are complete and on disk; only .item files are referenced by rows.
const (
	spoolSuffix = ".item"
	tmpSuffix   = ".tmp"
)

// spoolFileOverhead is counted against the spool size for every file
// (block, inode), so many tiny files cannot evade the limit.
const spoolFileOverhead = 4 << 10

// isSpoolFile reports whether a directory entry was created by the queue
// (other files in the directory are left alone).
func isSpoolFile(name string) bool {
	return strings.HasSuffix(name, spoolSuffix) || strings.HasSuffix(name, tmpSuffix)
}

// NewQueue prepares the spool directory and loads the current queue size.
func NewQueue(ctx context.Context, pool *pgxpool.Pool, opt QueueOptions) (*Queue, error) {
	if err := os.MkdirAll(opt.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("spool directory: %w", err)
	}
	if err := checkSpoolDir(opt.Dir); err != nil {
		return nil, fmt.Errorf("spool directory: %w", err)
	}
	instance, err := instanceID(opt.Dir)
	if err != nil {
		return nil, fmt.Errorf("spool directory: %w", err)
	}
	if opt.MaxProjectRows <= 0 {
		opt.MaxProjectRows = opt.MaxRows / 2
	}
	q := &Queue{pool: pool, dir: opt.Dir, instance: instance, maxRows: opt.MaxRows, maxBytes: opt.MaxBytes,
		maxProjectRows: opt.MaxProjectRows, projRows: map[int64]int64{}, projSpool: map[int64]int64{}, projWriting: map[int64]int64{},
		wake: make(chan struct{}, 1), notifyc: make(chan struct{}, 1), pushes: make(chan pushReq, 4096)}
	// Items this process had claimed before a crash would otherwise wait for
	// their lock to expire. Claims of other processes stay.
	if _, err := pool.Exec(ctx, `UPDATE ingest_queue SET locked_until = NULL WHERE locked_until > now() AND claimed_by = $1`, instance); err != nil {
		return nil, err
	}
	if err := q.heartbeat(ctx); err != nil {
		return nil, err
	}
	if err := q.refresh(ctx); err != nil {
		return nil, err
	}
	for i := 0; i < pushers; i++ {
		go q.pusher()
	}
	go q.notifier()
	return q, nil
}

// instanceFile holds the id of the process that owns a spool directory. It
// lives in the directory, so the id follows the files (container recreated
// with the same volume) and not the host name.
const instanceFile = "instance"

func instanceID(dir string) (string, error) {
	p := filepath.Join(dir, instanceFile)
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		return strings.TrimSpace(string(b)), nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	b := make([]byte, 8)
	rand.Read(b)
	id := hex.EncodeToString(b)
	if err := os.WriteFile(p, []byte(id+"\n"), 0o600); err != nil {
		return "", err
	}
	return id, syncDir(dir)
}

// QueuedItem is one accepted envelope item waiting to be stored.
type QueuedItem struct {
	Kind      string
	ProjectID int64
	EventID   string
	Header    map[string]any
	Payload   []byte // inline payload (nil for spooled items)
	SpoolFile string // file name in the spool directory (attachments)
	Size      int64
	Cost      int64 // estimated memory for storing it (see checkJSON); 0 means Size
	ClientIP  string
	Received  time.Time
}

var errQueueFull = errors.New("ingest queue is full")

// Full reports whether items more queue rows of a project would exceed
// the queue or the project's share of it.
func (q *Queue) Full(project int64, items int) bool {
	if q.maxRows > 0 && q.rows.Load()+int64(items) > q.maxRows {
		return true
	}
	if q.maxProjectRows > 0 {
		q.projMu.Lock()
		n := q.projRows[project]
		q.projMu.Unlock()
		if n+int64(items) > q.maxProjectRows {
			return true
		}
	}
	return false
}

// SpoolFull reports whether extra bytes of a project's attachment would
// exceed the spool directory or the project's half of it (attachments of
// this instance, queued or still being uploaded).
func (q *Queue) SpoolFull(project, extra int64) bool {
	if q.maxBytes <= 0 {
		return false
	}
	if q.diskBytes.Load()+extra > q.maxBytes {
		return true
	}
	return q.projectSpool(project)+extra > q.maxBytes/2
}

func (q *Queue) projectSpool(project int64) int64 {
	q.projMu.Lock()
	defer q.projMu.Unlock()
	return q.projSpool[project] + q.projWriting[project]
}

// writing changes the bytes of a project's spool files that are not queued.
func (q *Queue) writing(project, n int64) {
	q.projMu.Lock()
	defer q.projMu.Unlock()
	if q.projWriting == nil {
		q.projWriting = map[int64]int64{}
	}
	if q.projWriting[project] += n; q.projWriting[project] <= 0 {
		delete(q.projWriting, project)
	}
}

// added and removed keep the row counters up to date; spool are the bytes
// of the rows' spool files in this instance's directory.
func (q *Queue) added(project, n, spool int64) {
	q.rows.Add(n)
	q.projMu.Lock()
	if q.projRows == nil {
		q.projRows, q.projSpool = map[int64]int64{}, map[int64]int64{}
	}
	if q.projRows[project] += n; q.projRows[project] <= 0 {
		delete(q.projRows, project)
	}
	if q.projSpool[project] += spool; q.projSpool[project] <= 0 {
		delete(q.projSpool, project)
	}
	q.projMu.Unlock()
}

func (q *Queue) removed(project, n, spool int64) { q.added(project, -n, -spool) }

// spoolBytes is what a spooled row counts against the spool size.
func spoolBytes(file string, size int64) int64 {
	if file == "" {
		return 0
	}
	return size + spoolFileOverhead
}

// Push stores items and wakes the workers. Items of concurrent requests are
// written with one commit (group commit); Push returns once they are durable.
// On error the caller removes its spool files.
func (q *Queue) Push(ctx context.Context, items []QueuedItem) error {
	if len(items) == 0 {
		return nil
	}
	if q.Full(items[0].ProjectID, len(items)) {
		return errQueueFull
	}
	req := pushReq{items: items, done: make(chan error, 1)}
	select {
	case q.pushes <- req:
	case <-ctx.Done():
		return ctx.Err()
	}
	return <-req.done
}

// pusher writes whatever requests are waiting in one transaction.
func (q *Queue) pusher() {
	for req := range q.pushes {
		group := []pushReq{req}
		n := len(req.items)
	collect:
		for n < maxGroupRows {
			select {
			case r := <-q.pushes:
				group = append(group, r)
				n += len(r.items)
			default:
				break collect
			}
		}
		err := q.insert(group)
		if err != nil && len(group) > 1 {
			// One bad request (e.g. its project was just deleted) must not
			// fail the others: write them one by one.
			for _, r := range group {
				r.done <- q.insert([]pushReq{r})
			}
		} else {
			for _, r := range group {
				r.done <- err
			}
		}
		q.signal()
		if err == nil || len(group) > 1 {
			q.requestNotify()
		}
	}
}

// requestNotify asks the notifier to wake other processes, without making
// the pusher wait for that round trip; requests made meanwhile coalesce.
func (q *Queue) requestNotify() {
	select {
	case q.notifyc <- struct{}{}:
	default:
	}
}

func (q *Queue) notifier() {
	for range q.notifyc {
		q.notify()
	}
}

// notifyChannel wakes the workers of other processes on the same database
// (see Listen); workers also poll, so a lost notification only delays.
const notifyChannel = "faultline_ingest"

// signal wakes a worker of this process.
func (q *Queue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *Queue) notify() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := q.pool.Exec(ctx, `SELECT pg_notify($1, '')`, notifyChannel); err != nil {
		slog.Warn("ingest queue: notify failed", "err", err)
	}
}

// Listen wakes the workers when another process queued items, until ctx is
// done. Without it, workers find those items by polling.
func (q *Queue) Listen(ctx context.Context) {
	for {
		err := q.listen(ctx)
		if ctx.Err() != nil {
			return
		}
		slog.Warn("ingest queue: LISTEN failed, polling until it reconnects", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (q *Queue) listen(ctx context.Context) error {
	pc, err := q.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	// The connection stays in LISTEN mode: take it out of the pool.
	conn := pc.Hijack()
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, `LISTEN `+notifyChannel); err != nil {
		return err
	}
	for {
		if _, err := conn.WaitForNotification(ctx); err != nil {
			return err
		}
		q.signal()
	}
}

var queueColumns = []string{"kind", "project_id", "event_id", "header", "payload", "spool_file", "size", "client_ip", "received_at", "instance", "cost"}

func (q *Queue) insert(group []pushReq) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var rows [][]any
	for _, r := range group {
		for _, it := range r.items {
			hdr, err := json.Marshal(it.Header)
			if err != nil || it.Header == nil {
				hdr = []byte("{}")
			}
			var file *string
			if it.SpoolFile != "" {
				file = &it.SpoolFile
			}
			rows = append(rows, []any{it.Kind, it.ProjectID, it.EventID, string(hdr), it.Payload, file, it.Size, it.ClientIP, it.Received, q.instance, it.Cost})
		}
	}
	if _, err := q.pool.CopyFrom(ctx, pgx.Identifier{"ingest_queue"}, queueColumns, pgx.CopyFromRows(rows)); err != nil {
		return err
	}
	for _, r := range group {
		for _, it := range r.items {
			q.added(it.ProjectID, 1, spoolBytes(it.SpoolFile, it.Size))
			// Queued: counted in projSpool from now on.
			q.writing(it.ProjectID, -spoolBytes(it.SpoolFile, it.Size))
		}
	}
	return nil
}

// ---------- spool files ----------

// spoolWriter streams one attachment into the spool directory and keeps the
// size accounting up to date.
type spoolWriter struct {
	q        *Queue
	project  int64
	f        *os.File
	name     string // final name (<id>.item)
	n        int64
	finished bool
}

// SpoolFile creates a spool file for one attachment of a project.
func (q *Queue) SpoolFile(project int64) (SpoolWriter, error) {
	b := make([]byte, 16)
	rand.Read(b)
	id := hex.EncodeToString(b)
	f, err := os.OpenFile(filepath.Join(q.dir, id+tmpSuffix), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	q.diskBytes.Add(spoolFileOverhead)
	q.writing(project, spoolFileOverhead)
	return &spoolWriter{q: q, project: project, f: f, name: id + spoolSuffix}, nil
}

func (w *spoolWriter) tmpPath() string {
	return filepath.Join(w.q.dir, strings.TrimSuffix(w.name, spoolSuffix)+tmpSuffix)
}

// Write fails with errQueueFull once the spool directory or the project's
// half of it is over its size limit, also for uploads that were already
// running when it filled up (concurrent uploads of one project count).
func (w *spoolWriter) Write(p []byte) (int, error) {
	if w.q.SpoolFull(w.project, int64(len(p))) {
		return 0, errQueueFull
	}
	n, err := w.f.Write(p)
	w.n += int64(n)
	w.q.diskBytes.Add(int64(n))
	w.q.writing(w.project, int64(n))
	return n, err
}

// Name returns the file name rows refer to.
func (w *spoolWriter) Name() string { return w.name }

// Finish flushes the file to disk and renames it to its final name, so a
// queue row never points to data that a crash could lose or to a partly
// written file.
func (w *spoolWriter) Finish() error {
	if err := w.f.Sync(); err != nil {
		w.f.Close()
		return err
	}
	if err := w.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(w.tmpPath(), filepath.Join(w.q.dir, w.name)); err != nil {
		return err
	}
	w.finished = true
	return syncDir(w.q.dir)
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Discard removes a file that will not be queued.
func (w *spoolWriter) Discard() {
	w.f.Close()
	w.q.writing(w.project, -w.n-spoolFileOverhead)
	if w.finished {
		w.q.removeSpoolFile(w.name)
		return
	}
	if os.Remove(w.tmpPath()) == nil {
		w.q.diskBytes.Add(-w.n - spoolFileOverhead)
	}
}

func (q *Queue) spoolPath(name string) (string, error) {
	// Names come from the database; never let one escape the directory.
	if name == "" || name != filepath.Base(name) || !strings.HasSuffix(name, spoolSuffix) {
		return "", fmt.Errorf("invalid spool file name %q", name)
	}
	return filepath.Join(q.dir, name), nil
}

func (q *Queue) removeSpoolFile(name string) {
	p, err := q.spoolPath(name)
	if err != nil {
		return
	}
	if st, err := os.Stat(p); err == nil {
		if os.Remove(p) == nil {
			q.diskBytes.Add(-st.Size() - spoolFileOverhead)
		}
	}
}

func (q *Queue) openSpoolFile(name string) (*os.File, error) {
	p, err := q.spoolPath(name)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

// ---------- workers ----------

const (
	claimBatch = 200
	// batchCost bounds the estimated memory of one claimed batch (decoded
	// payloads, see checkJSON); the first item is always taken.
	batchCost   = 16 << 20
	lockFor     = 10 * time.Minute
	maxAttempts = 3
	// lockMargin is left of a claim's lock when its batch stops working on
	// it (see queuedJob.deadline): commit and bookkeeping must finish before
	// another worker may claim the rows again.
	lockMargin = time.Minute
	pollEvery  = 2 * time.Second
)

// retryBackoff is multiplied by the attempt number (variable for tests).
var retryBackoff = 30 * time.Second

type queuedJob struct {
	id        int64
	attempts  int // with this instance in claimed_by, identifies the claim
	size      int64
	spoolFile string
	job       Job
	// deadline: work on the item must be done by then, or the item is
	// released (lockFor - lockMargin after the claim, by the local clock,
	// which started counting before the database set the lock).
	deadline time.Time
}

// ownedBy is the condition that a row (columns prefixed with t) is still
// held by the claim that returned it (id, attempts, instance). After its lock expired another
// worker may have claimed it again (attempts went up) or it was released
// or rescheduled (claimed_by cleared): then it is not ours to delete,
// reschedule or release.
func ownedBy(t, id, attempts, instance string) string {
	return t + `id = ` + id + ` AND ` + t + `attempts = ` + attempts + ` AND ` + t + `claimed_by = ` + instance
}

// A row is a crash suspect when it was claimed (claimed_by set, attempt
// counted) and its lock expired without a recorded failure or release:
// the process may have died storing it (out of memory). failed and release
// clear claimed_by. The partial index ingest_queue_suspect_idx covers it.
const suspect = `attempts > 0 AND claimed_by <> ''`

// claim locks due rows for this worker: a single crash suspect, so it
// cannot take a batch down with it again, or else up to n other rows
// within batchCost. Suspects whose attempts are used up are not claimed;
// dropExhausted removes them. Spooled attachments are only claimed by the
// process that has the file (rows queued before instances were recorded
// have none).
func (q *Queue) claim(ctx context.Context, n int) ([]queuedJob, error) {
	jobs, err := q.claimRows(ctx, suspect+` AND attempts < `+strconv.Itoa(maxAttempts), 1, 0)
	if err != nil || len(jobs) > 0 {
		return jobs, err
	}
	return q.claimRows(ctx, `NOT (`+suspect+`)`, n, batchCost)
}

func (q *Queue) claimRows(ctx context.Context, cond string, n int, maxCost int64) ([]queuedJob, error) {
	if maxCost <= 0 {
		maxCost = math.MaxInt64
	}
	deadline := time.Now().Add(lockFor - lockMargin)
	// The locked ids are materialized first: with "WHERE id IN (subquery)",
	// rows changed by another worker make PostgreSQL re-run the subquery for
	// every such row (EvalPlanQual), which turns a claim into minutes.
	// Locked rows beyond the cost budget stay unclaimed.
	rows, err := q.pool.Query(ctx, `WITH locked AS MATERIALIZED (
			SELECT id, GREATEST(cost, size) AS cost FROM ingest_queue WHERE (locked_until IS NULL OR locked_until < now())
				AND (spool_file IS NULL OR instance IN ($3, '')) AND `+cond+`
			ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED),
		claimed AS (
			SELECT id FROM (SELECT id, sum(cost) OVER (ORDER BY id) - cost AS before FROM locked) x WHERE before < $4)
		UPDATE ingest_queue q SET locked_until = now() + make_interval(secs => $2), attempts = q.attempts + 1, claimed_by = $3
		FROM claimed WHERE q.id = claimed.id
		RETURNING q.id, q.attempts, q.size, q.kind, q.project_id, q.event_id, q.header, q.payload, COALESCE(q.spool_file, ''), q.client_ip, q.received_at, q.queued_at`,
		n, lockFor.Seconds(), q.instance, maxCost)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []queuedJob
	for rows.Next() {
		var qj queuedJob
		var hdr []byte
		if err := rows.Scan(&qj.id, &qj.attempts, &qj.size, &qj.job.Kind, &qj.job.ProjectID, &qj.job.EventID, &hdr, &qj.job.Payload,
			&qj.spoolFile, &qj.job.ClientIP, &qj.job.Received, &qj.job.Queued); err != nil {
			return nil, err
		}
		json.Unmarshal(hdr, &qj.job.Header)
		qj.deadline = deadline
		out = append(out, qj)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Oldest first, as before the window function.
	sort.Slice(out, func(a, b int) bool { return out[a].id < out[b].id })
	return out, nil
}

// dropExhausted deletes crash suspects that were claimed maxAttempts
// times: the process died while storing them (maintenance loop).
func (q *Queue) dropExhausted(ctx context.Context) {
	rows, err := q.pool.Query(ctx, `DELETE FROM ingest_queue WHERE id IN (
			SELECT id FROM ingest_queue WHERE `+suspect+` AND attempts >= $1 AND (locked_until IS NULL OR locked_until < now())
				AND (spool_file IS NULL OR instance IN ($2, ''))
			LIMIT 100 FOR UPDATE SKIP LOCKED)
		RETURNING kind, project_id, attempts, COALESCE(spool_file, ''), size`, maxAttempts, q.instance)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("ingest queue: dropping exhausted items failed", "err", err)
		}
		return
	}
	defer rows.Close()
	for rows.Next() {
		var kind, file string
		var project, size int64
		var attempts int
		if rows.Scan(&kind, &project, &attempts, &file, &size) != nil {
			continue
		}
		slog.Error("ingest item dropped: the process stopped while storing it", "kind", kind, "project", project, "attempts", attempts)
		counters.dropped.Add(1)
		q.removed(project, 1, spoolBytes(file, size))
		if file != "" {
			q.removeSpoolFile(file)
		}
	}
}

// done removes a processed row and its spool file, unless the claim was
// lost (the other claimer does that).
func (q *Queue) done(ctx context.Context, qj queuedJob) {
	tag, err := q.pool.Exec(ctx, `DELETE FROM ingest_queue WHERE `+ownedBy("", "$1", "$2", "$3"), qj.id, qj.attempts, q.instance)
	if err != nil {
		slog.Error("ingest queue: delete failed", "id", qj.id, "err", err)
		return
	}
	if tag.RowsAffected() == 0 {
		claimLost(qj)
		return
	}
	q.removed(qj.job.ProjectID, 1, spoolBytes(qj.spoolFile, qj.size))
	if qj.spoolFile != "" {
		q.removeSpoolFile(qj.spoolFile)
	}
}

// failed schedules a retry, or drops the item after maxAttempts.
func (q *Queue) failed(ctx context.Context, qj queuedJob, err error) {
	if qj.attempts >= maxAttempts {
		slog.Error("ingest item dropped", "kind", qj.job.Kind, "project", qj.job.ProjectID, "attempts", qj.attempts, "err", err)
		counters.dropped.Add(1)
		q.done(ctx, qj)
		return
	}
	slog.Warn("ingest item failed, will retry", "kind", qj.job.Kind, "project", qj.job.ProjectID, "attempt", qj.attempts, "err", err)
	backoff := time.Duration(qj.attempts) * retryBackoff
	if _, e := q.pool.Exec(ctx, `UPDATE ingest_queue SET locked_until = now() + make_interval(secs => $4), claimed_by = ''
		WHERE `+ownedBy("", "$1", "$2", "$3"), qj.id, qj.attempts, q.instance, backoff.Seconds()); e != nil {
		slog.Error("ingest queue: reschedule failed", "id", qj.id, "err", e)
	}
}

// claimLost logs an item whose claim another worker took over after the
// lock expired; that worker stores it.
func claimLost(qj queuedJob) {
	slog.Warn("ingest queue: claim expired, item left to the worker that claimed it again", "kind", qj.job.Kind,
		"project", qj.job.ProjectID, "id", qj.id)
}

// release unlocks claimed rows that were not processed (shutdown), without
// counting the attempt.
func (q *Queue) release(jobs []queuedJob) {
	if len(jobs) == 0 {
		return
	}
	ids, attempts := claimIDs(jobs)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := q.pool.Exec(ctx, `UPDATE ingest_queue q SET locked_until = NULL, attempts = q.attempts - 1, claimed_by = ''
		FROM unnest($1::bigint[], $2::int[]) AS c(id, attempts) WHERE `+ownedBy("q.", "c.id", "c.attempts", "$3"), ids, attempts, q.instance); err != nil {
		slog.Error("ingest queue: release failed", "err", err)
	}
}

func claimIDs(jobs []queuedJob) (ids []int64, attempts []int32) {
	ids, attempts = make([]int64, len(jobs)), make([]int32, len(jobs))
	for i, qj := range jobs {
		ids[i], attempts[i] = qj.id, int32(qj.attempts)
	}
	return ids, attempts
}

// lockOwned locks the rows of jobs that are still held by their claim, in
// the transaction that stores them, and returns their ids. The row lock
// keeps them from being claimed again (claim skips locked rows) until the
// transaction ends, even if their lock time runs out meanwhile.
func (q *Queue) lockOwned(ctx context.Context, tx dbtx, jobs []queuedJob) (map[int64]bool, error) {
	ids, attempts := claimIDs(jobs)
	rows, err := tx.Query(ctx, `SELECT q.id FROM ingest_queue q JOIN unnest($1::bigint[], $2::int[]) AS c(id, attempts)
		ON `+ownedBy("q.", "c.id", "c.attempts", "$3")+` ORDER BY q.id FOR UPDATE OF q`, ids, attempts, q.instance)
	if err != nil {
		return nil, err
	}
	owned, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, err
	}
	out := make(map[int64]bool, len(owned))
	for _, id := range owned {
		out[id] = true
	}
	return out, nil
}

// ---------- maintenance ----------

// refresh recounts queued rows and spool bytes (corrects drift from rows
// removed by cascades and files removed by hand).
func (q *Queue) refresh(ctx context.Context) error {
	if err := q.refreshRows(ctx); err != nil {
		return err
	}
	return q.refreshDisk()
}

// refreshRows recounts the queued rows of all processes: the counters only
// see this process's own pushes in between, so with several processes the
// limits are kept within recountEvery.
func (q *Queue) refreshRows(ctx context.Context) error {
	rows, err := q.pool.Query(ctx, `SELECT project_id, count(*), COALESCE(sum(size + $2) FILTER (WHERE spool_file IS NOT NULL AND instance IN ($1, '')), 0)
		FROM ingest_queue GROUP BY project_id`, q.instance, spoolFileOverhead)
	if err != nil {
		return err
	}
	perProject, perProjectSpool := map[int64]int64{}, map[int64]int64{}
	var n int64
	for rows.Next() {
		var project, c, spool int64
		if err := rows.Scan(&project, &c, &spool); err != nil {
			rows.Close()
			return err
		}
		perProject[project], n = c, n+c
		if spool > 0 {
			perProjectSpool[project] = spool
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	q.projMu.Lock()
	q.projRows, q.projSpool = perProject, perProjectSpool
	q.projMu.Unlock()
	q.rows.Store(n)
	return nil
}

// refreshDisk recounts the bytes in the spool directory.
func (q *Queue) refreshDisk() error {
	var total int64
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && isSpoolFile(e.Name()) {
			total += info.Size() + spoolFileOverhead
		}
	}
	q.diskBytes.Store(total)
	return nil
}

// orphanAge protects files that a slow upload is still writing.
const orphanAge = time.Hour

// collectGarbage deletes spool files without a queue row (crash between
// writing and queueing, project deleted with items queued) and .tmp files
// left by uploads that were interrupted by a crash.
func (q *Queue) collectGarbage(ctx context.Context) {
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		slog.Error("spool gc: read dir", "err", err)
		return
	}
	var candidates []string
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || !isSpoolFile(e.Name()) || time.Since(info.ModTime()) < orphanAge {
			continue
		}
		candidates = append(candidates, e.Name())
	}
	if len(candidates) == 0 {
		return
	}
	rows, err := q.pool.Query(ctx, `SELECT spool_file FROM ingest_queue WHERE spool_file = ANY($1)`, candidates)
	if err != nil {
		slog.Error("spool gc: query", "err", err)
		return
	}
	referenced, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		slog.Error("spool gc: query", "err", err)
		return
	}
	keep := map[string]bool{}
	for _, n := range referenced {
		keep[n] = true
	}
	removed := 0
	for _, name := range candidates {
		if keep[name] {
			continue
		}
		if os.Remove(filepath.Join(q.dir, name)) == nil {
			removed++
		}
	}
	if removed > 0 {
		slog.Info("spool gc: removed orphaned files", "files", removed)
	}
}

// lostInstanceAge: spooled attachments of another instance that are older
// are dropped once that instance has not been seen for as long; it (or its
// spool directory) is gone. A running instance with a backlog keeps them.
const lostInstanceAge = 24 * time.Hour

// heartbeat records that this instance (and its spool directory) is alive.
func (q *Queue) heartbeat(ctx context.Context) error {
	_, err := q.pool.Exec(ctx, `INSERT INTO ingest_instances (instance, seen_at) VALUES ($1, now())
		ON CONFLICT (instance) DO UPDATE SET seen_at = now()`, q.instance)
	return err
}

func (q *Queue) dropLost(ctx context.Context) {
	rows, err := q.pool.Query(ctx, `DELETE FROM ingest_queue WHERE spool_file IS NOT NULL AND instance NOT IN ($1, '')
			AND received_at < now() - make_interval(secs => $2) AND (locked_until IS NULL OR locked_until < now())
			AND NOT EXISTS (SELECT 1 FROM ingest_instances i WHERE i.instance = ingest_queue.instance
				AND i.seen_at > now() - make_interval(secs => $2))
		RETURNING project_id, instance`, q.instance, lostInstanceAge.Seconds())
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("ingest queue: dropping attachments of lost instances failed", "err", err)
		}
		return
	}
	defer rows.Close()
	for rows.Next() {
		var project int64
		var instance string
		if rows.Scan(&project, &instance) != nil {
			continue
		}
		slog.Error("ingest item dropped: its spool file is on an instance that has been gone for a day", "kind", "attachment",
			"project", project, "instance", instance)
		counters.dropped.Add(1)
		q.removed(project, 1, 0) // the file was counted by its instance
	}
}

// recountEvery is how often the queued rows of all processes are recounted.
const recountEvery = 30 * time.Second

// RunMaintenance runs spool garbage collection and recounts periodically.
func (q *Queue) RunMaintenance(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	recount := time.NewTicker(recountEvery)
	defer recount.Stop()
	for {
		if err := q.heartbeat(ctx); err != nil && ctx.Err() == nil {
			slog.Error("ingest queue: heartbeat failed", "err", err)
		}
		q.collectGarbage(ctx)
		q.dropExhausted(ctx)
		q.dropLost(ctx)
		if err := q.refresh(ctx); err != nil && ctx.Err() == nil {
			slog.Error("ingest queue: refresh failed", "err", err)
		}
		q.logStats(ctx)
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case <-recount.C:
				if err := q.refreshRows(ctx); err != nil && ctx.Err() == nil {
					slog.Error("ingest queue: recount failed", "err", err)
				}
			case <-t.C:
				break wait
			}
		}
	}
}
