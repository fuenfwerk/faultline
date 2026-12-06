package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"faultline/internal/testutil"
)

type queueEnv struct {
	t       *testing.T
	pool    *pgxpool.Pool
	q       *Queue
	project int64
}

func newQueueEnv(t *testing.T, opt QueueOptions) *queueEnv {
	t.Helper()
	pool := testutil.DB(t)
	ctx := context.Background()
	e := &queueEnv{t: t, pool: pool}
	var org int64
	if err := pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ('o', 'O') RETURNING id`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'p', 'P') RETURNING id`, org).Scan(&e.project); err != nil {
		t.Fatal(err)
	}
	if opt.Dir == "" {
		opt.Dir = t.TempDir()
	}
	q, err := NewQueue(ctx, pool, opt)
	if err != nil {
		t.Fatal(err)
	}
	e.q = q
	return e
}

func (e *queueEnv) count(sql string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), sql).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *queueEnv) waitFor(sql string, want int) {
	e.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for e.count(sql) != want {
		if time.Now().After(deadline) {
			e.t.Fatalf("%s: got %d, want %d", sql, e.count(sql), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// spooled writes content like the handler does and returns the queue item.
func (e *queueEnv) spooled(content string) QueuedItem {
	e.t.Helper()
	w, err := e.q.SpoolFile(e.project)
	if err != nil {
		e.t.Fatal(err)
	}
	w.Write([]byte(content))
	if err := w.Finish(); err != nil {
		e.t.Fatal(err)
	}
	return QueuedItem{Kind: "attachment", ProjectID: e.project, EventID: "9ec79c33ec9942ab8353589fcb2e04dc",
		Header: map[string]any{"filename": "log.txt"}, SpoolFile: w.Name(), Size: int64(len(content)), Received: time.Now()}
}

func (e *queueEnv) spoolFiles() []string {
	e.t.Helper()
	entries, _ := os.ReadDir(e.q.dir)
	var out []string
	for _, x := range entries {
		if x.Name() != instanceFile {
			out = append(out, x.Name())
		}
	}
	return out
}

func TestQueueSurvivesRestartAndStoresItems(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	event := QueuedItem{Kind: "event", ProjectID: e.project, EventID: "9ec79c33ec9942ab8353589fcb2e04dc",
		Payload: []byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc","message":"queued"}`), Received: time.Now()}
	att := e.spooled("attachment content")
	if err := e.q.Push(ctx, []QueuedItem{event, att}); err != nil {
		t.Fatal(err)
	}

	// "Restart": a new queue on the same database and directory sees the items.
	q2, err := NewQueue(ctx, e.pool, QueueOptions{Dir: e.q.dir})
	if err != nil {
		t.Fatal(err)
	}
	if q2.rows.Load() != 2 || q2.diskBytes.Load() != int64(len("attachment content"))+spoolFileOverhead {
		t.Fatalf("restart counters: rows %d, bytes %d", q2.rows.Load(), q2.diskBytes.Load())
	}
	e.q = q2
	p := NewProcessor(e.pool)
	p.Start(q2, 2)
	defer p.Stop()
	e.waitFor(`SELECT count(*) FROM ingest_queue`, 0)
	if e.count(`SELECT count(*) FROM events`) != 1 {
		t.Fatal("event not stored")
	}
	if data := e.attachmentData("log.txt"); string(data) != "attachment content" {
		t.Fatalf("attachment %q", data)
	}
	if files := e.spoolFiles(); len(files) != 0 || q2.rows.Load() != 0 || q2.diskBytes.Load() != 0 {
		t.Fatalf("leftovers: files %v, rows %d, bytes %d", files, q2.rows.Load(), q2.diskBytes.Load())
	}
}

func TestQueueRetriesAndDrops(t *testing.T) {
	old := retryBackoff
	retryBackoff = 10 * time.Millisecond
	defer func() { retryBackoff = old }()
	e := newQueueEnv(t, QueueOptions{})
	bad := QueuedItem{Kind: "event", ProjectID: e.project, Payload: []byte(`null`), Received: time.Now()}
	missing := e.spooled("gone")
	if err := os.Remove(filepath.Join(e.q.dir, missing.SpoolFile)); err != nil {
		t.Fatal(err)
	}
	if err := e.q.Push(context.Background(), []QueuedItem{bad, missing}); err != nil {
		t.Fatal(err)
	}
	counters.dropped.Store(0)
	p := NewProcessor(e.pool)
	p.Start(e.q, 1)
	defer p.Stop()
	// The invalid event is tried maxAttempts times, the missing file dropped at once.
	e.waitFor(`SELECT count(*) FROM ingest_queue`, 0)
	if e.count(`SELECT count(*) FROM events`)+e.count(`SELECT count(*) FROM attachments`) != 0 {
		t.Fatal("bad items were stored")
	}
	if n := counters.dropped.Load(); n != 2 {
		t.Fatalf("%d items counted as dropped, want 2", n)
	}
}

func TestQueueStopReleasesClaims(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	if err := e.q.Push(ctx, []QueuedItem{{Kind: "user_report", ProjectID: e.project, Payload: []byte(`{}`), Received: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.q.claim(ctx, 5)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim: %d %v", len(jobs), err)
	}
	if again, _ := e.q.claim(ctx, 5); len(again) != 0 {
		t.Fatal("claimed row was handed out twice")
	}
	e.q.release(jobs)
	if e.count(`SELECT count(*) FROM ingest_queue WHERE locked_until IS NULL AND attempts = 0`) != 1 {
		t.Fatal("row not released")
	}

	// After a crash, a new process takes over rows its predecessor had claimed.
	if jobs, _ = e.q.claim(ctx, 5); len(jobs) != 1 {
		t.Fatal("claim after release")
	}
	if _, err := NewQueue(ctx, e.pool, QueueOptions{Dir: e.q.dir}); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM ingest_queue WHERE locked_until IS NULL`) != 1 {
		t.Fatal("stale claim not released on start")
	}
}

func TestSpoolFileIsRenamedWhenComplete(t *testing.T) {
	q := &Queue{dir: t.TempDir()}
	w, err := q.SpoolFile(1)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("content"))
	tmp := strings.TrimSuffix(w.Name(), spoolSuffix) + tmpSuffix
	if _, err := os.Stat(filepath.Join(q.dir, tmp)); err != nil {
		t.Fatalf("not written as .tmp: %v", err)
	}
	if _, err := os.Stat(filepath.Join(q.dir, w.Name())); !os.IsNotExist(err) {
		t.Fatal("final name exists before Finish")
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(q.dir, w.Name())); err != nil || string(got) != "content" {
		t.Fatalf("after Finish: %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(q.dir, tmp)); !os.IsNotExist(err) {
		t.Fatal(".tmp left after Finish")
	}

	// Discard removes the file before and after Finish.
	for _, finish := range []bool{false, true} {
		w, _ := q.SpoolFile(1)
		w.Write([]byte("x"))
		if finish {
			w.Finish()
		}
		w.Discard()
	}
	if entries, _ := os.ReadDir(q.dir); len(entries) != 1 || q.diskBytes.Load() != int64(len("content"))+spoolFileOverhead {
		t.Fatalf("after discard: %d files, %d bytes", len(entries), q.diskBytes.Load())
	}
}

func TestSpoolLimitWhileWriting(t *testing.T) {
	q := &Queue{dir: t.TempDir(), maxBytes: 2*spoolFileOverhead + 100}
	a, _ := q.SpoolFile(1)
	b, _ := q.SpoolFile(2)
	// Both uploads passed the check before they started; the second one
	// to cross the limit fails.
	if _, err := a.Write(make([]byte, 40)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write(make([]byte, 70)); err != errQueueFull {
		t.Fatalf("write beyond the spool limit: %v", err)
	}
	b.Discard()
	a.Discard()
	if entries, _ := os.ReadDir(q.dir); len(entries) != 0 || q.diskBytes.Load() != 0 {
		t.Fatalf("leftovers: %d files, %d bytes", len(entries), q.diskBytes.Load())
	}
}

func TestQueueLimits(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{MaxRows: 2, MaxProjectRows: 2, MaxBytes: 10})
	ctx := context.Background()
	item := QueuedItem{Kind: "user_report", ProjectID: e.project, Payload: []byte(`{}`), Received: time.Now()}
	if err := e.q.Push(ctx, []QueuedItem{item, item}); err != nil {
		t.Fatal(err)
	}
	if err := e.q.Push(ctx, []QueuedItem{item}); err != errQueueFull {
		t.Fatalf("third row: %v", err)
	}
	if e.q.SpoolFull(e.project, 5) || !e.q.SpoolFull(e.project, 11) {
		t.Fatal("spool byte limit")
	}
}

func TestSpoolGarbageCollection(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	referenced := e.spooled("keep me")
	if err := e.q.Push(ctx, []QueuedItem{referenced}); err != nil {
		t.Fatal(err)
	}
	orphan := e.spooled("orphan")
	fresh := e.spooled("upload in progress")
	// An upload interrupted by a crash leaves its .tmp file behind.
	crashed, err := e.q.SpoolFile(e.project)
	if err != nil {
		t.Fatal(err)
	}
	crashed.Write([]byte("half an attachment"))
	crashedTmp := strings.TrimSuffix(crashed.Name(), spoolSuffix) + tmpSuffix
	// Files the queue did not create are left alone.
	if err := os.WriteFile(filepath.Join(e.q.dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * orphanAge)
	for _, name := range []string{referenced.SpoolFile, orphan.SpoolFile, crashedTmp, "notes.txt"} {
		os.Chtimes(filepath.Join(e.q.dir, name), old, old)
	}
	e.q.collectGarbage(ctx)
	got := map[string]bool{}
	for _, f := range e.spoolFiles() {
		got[f] = true
	}
	if !got[referenced.SpoolFile] || got[orphan.SpoolFile] || !got[fresh.SpoolFile] || got[crashedTmp] || !got["notes.txt"] {
		t.Fatalf("after gc: %v", got)
	}
	os.Remove(filepath.Join(e.q.dir, "notes.txt"))

	// Deleting the project cascades to its rows; its files become orphans.
	if _, err := e.pool.Exec(ctx, `DELETE FROM projects WHERE id=$1`, e.project); err != nil {
		t.Fatal(err)
	}
	e.q.collectGarbage(ctx)
	if err := e.q.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if files := e.spoolFiles(); len(files) != 1 || files[0] != fresh.SpoolFile || e.q.rows.Load() != 0 {
		t.Fatalf("after project delete: %v, rows %d", files, e.q.rows.Load())
	}
}

type hookFunc func(context.Context, EventInfo)

func (f hookFunc) OnEvent(ctx context.Context, ev EventInfo) { f(ctx, ev) }

// eventItem is an error event of one of a few fingerprints.
func (e *queueEnv) eventItem(i, issues int) QueuedItem {
	id := fmt.Sprintf("%032x", i+1)
	ev := fmt.Sprintf(`{"event_id":%q,"fingerprint":["fp-%d"],"release":"r%d","environment":"env%d","user":{"id":"u%d"},`+
		`"exception":{"values":[{"type":"E%d","value":"boom"}]}}`, id, i%issues, i%3, i%2, i%7, i%issues)
	return QueuedItem{Kind: "event", ProjectID: e.project, EventID: id, Payload: []byte(ev), Received: time.Now()}
}

func TestQueueBatchesManyWorkersHotIssues(t *testing.T) {
	old := retryBackoff
	retryBackoff = 10 * time.Millisecond
	defer func() { retryBackoff = old }()
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	const n, issues = 3000, 5
	var items []QueuedItem
	for i := 0; i < n; i++ {
		items = append(items, e.eventItem(i, issues))
	}
	items = append(items, QueuedItem{Kind: "event", ProjectID: e.project, Payload: []byte(`[1,2]`), Received: time.Now()})
	rand.Shuffle(len(items), func(a, b int) { items[a], items[b] = items[b], items[a] })
	for i := 0; i < len(items); i += 300 {
		if err := e.q.Push(ctx, items[i:min(i+300, len(items))]); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	hooks := 0
	p := NewProcessor(e.pool)
	p.Hook = hookFunc(func(ctx context.Context, ev EventInfo) {
		// Hooks run after the commit: the event is visible.
		var ok bool
		e.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE event_id=$1)`, UUID(ev.EventID)).Scan(&ok)
		mu.Lock()
		defer mu.Unlock()
		if ok {
			hooks++
		}
	})
	p.Start(e.q, 6)
	defer p.Stop()
	e.waitFor(`SELECT count(*) FROM ingest_queue`, 0)
	if got := e.count(`SELECT count(*) FROM events`); got != n {
		t.Fatalf("%d events stored, want %d", got, n)
	}
	if got := e.count(`SELECT sum(times_seen)::int FROM issues`); got != n {
		t.Fatalf("times_seen sum %d, want %d", got, n)
	}
	if got := e.count(`SELECT count(*) FROM issues`); got != issues {
		t.Fatalf("%d issues", got)
	}
	if e.count(`SELECT count(*) FROM releases`) != 3 || e.count(`SELECT count(*) FROM environments`) != 2 {
		t.Fatal("releases/environments not recorded")
	}
	if e.count(`SELECT sum(user_count)::int FROM issues`) != e.count(`SELECT count(*) FROM issue_users`) {
		t.Fatal("user counts differ")
	}
	// Hooks of the last batch run right after its commit.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		h := hooks
		mu.Unlock()
		if h == n {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d hooks saw their event, want %d", h, n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRegressionOnlyForEventsAfterResolve(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	var states []IssueState
	p := NewProcessor(e.pool)
	p.Hook = hookFunc(func(_ context.Context, ev EventInfo) { states = append(states, ev.State) })
	send := func(i int, received time.Time) {
		it := e.eventItem(i, 1)
		if err := p.Process(ctx, Job{Kind: "event", ProjectID: e.project, EventID: it.EventID, Payload: it.Payload, Received: received}); err != nil {
			t.Fatal(err)
		}
	}
	send(0, time.Now().Add(-time.Hour))
	if _, err := e.pool.Exec(ctx, `UPDATE issues SET status='resolved', resolved_at=now()`); err != nil {
		t.Fatal(err)
	}
	send(1, time.Now().Add(-time.Minute)) // accepted before the resolve, stored after it
	if states[1] != StateOngoing || e.count(`SELECT count(*) FROM issues WHERE status='resolved'`) != 1 {
		t.Fatalf("queued event regressed the issue: %v", states)
	}
	send(2, time.Now().Add(time.Second))
	if states[2] != StateRegression {
		t.Fatalf("new event did not regress: %v", states)
	}
}

func TestQueueGroupCommit(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for g := 0; g < 100; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			errs <- e.q.Push(context.Background(), []QueuedItem{e.eventItem(g*2, 3), e.eventItem(g*2+1, 3)})
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if e.count(`SELECT count(*) FROM ingest_queue`) != 200 || e.q.rows.Load() != 200 {
		t.Fatalf("rows %d, counter %d", e.count(`SELECT count(*) FROM ingest_queue`), e.q.rows.Load())
	}
	// A request for a deleted project fails alone.
	bad := QueuedItem{Kind: "event", ProjectID: 999999, Payload: []byte(`{}`), Received: time.Now()}
	if err := e.q.Push(context.Background(), []QueuedItem{bad}); err == nil {
		t.Fatal("unknown project accepted")
	}
}

func TestQueueInstancesShareTheDatabase(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	other, err := NewQueue(ctx, e.pool, QueueOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if other.instance == e.q.instance || other.instance == "" {
		t.Fatalf("instance ids %q %q", e.q.instance, other.instance)
	}
	// The id belongs to the directory and survives a restart.
	if again, err := NewQueue(ctx, e.pool, QueueOptions{Dir: e.q.dir}); err != nil || again.instance != e.q.instance {
		t.Fatalf("instance after restart: %q (%v), want %q", again.instance, err, e.q.instance)
	}

	att := e.spooled("only here")
	event := e.eventItem(1, 1)
	if err := e.q.Push(ctx, []QueuedItem{att, event}); err != nil {
		t.Fatal(err)
	}
	// The other process cannot read our spool file: it only takes the event.
	jobs, err := other.claim(ctx, 10)
	if err != nil || len(jobs) != 1 || jobs[0].job.Kind != "event" {
		t.Fatalf("other instance claimed %+v (%v)", jobs, err)
	}
	// Restarting this process does not release the other one's claim.
	if _, err := NewQueue(ctx, e.pool, QueueOptions{Dir: e.q.dir}); err != nil {
		t.Fatal(err)
	}
	mine, err := e.q.claim(ctx, 10)
	if err != nil || len(mine) != 1 || mine[0].spoolFile != att.SpoolFile {
		t.Fatalf("own claim %+v (%v)", mine, err)
	}
	// Restarting the other process releases its claim.
	if _, err := NewQueue(ctx, e.pool, QueueOptions{Dir: other.dir}); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM ingest_queue WHERE locked_until IS NULL AND kind = 'event'`) != 1 {
		t.Fatal("claim of the restarted instance not released")
	}
}

func TestQueueNotifiesOtherInstances(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	other, err := NewQueue(ctx, e.pool, QueueOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { other.Listen(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	// LISTEN starts asynchronously: push until a notification arrives.
	deadline := time.Now().Add(10 * time.Second)
	for i := 0; ; i++ {
		if err := e.q.Push(context.Background(), []QueuedItem{e.eventItem(i, 1)}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-other.wake:
			return
		case <-time.After(200 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("other instance was not notified")
		}
	}
}

// TestSDKEnvelopeEndToEnd sends envelopes as current SDKs do through the
// handler, the queue and the workers into the database.
func TestSDKEnvelopeEndToEnd(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, `INSERT INTO project_keys (project_id, public_key, secret_key) VALUES ($1, 'sdkkey', 'secret')`, e.project); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(e.pool, e.q, Limits{}, false)
	p := NewProcessor(e.pool)
	p.Start(e.q, 2)
	defer p.Stop()

	const id = "4f1c2d3e4a5b46c7889900aabbccddee"
	event := fmt.Sprintf(`{"event_id":%q,"platform":"javascript","level":"error","release":"web@1.2.3","environment":"production",`+
		`"exception":{"values":[{"type":"TypeError","value":"x is undefined","stacktrace":{"frames":[{"filename":"app.js","function":"f","lineno":3,"in_app":true}]}}]},`+
		`"sdk":{"name":"sentry.javascript.browser","version":"8.40.0"}}`, id)
	attachment := strings.Repeat("log line\n", 1000)
	body := fmt.Sprintf(`{"event_id":%q,"sent_at":"2026-11-03T10:00:00.000Z","sdk":{"name":"sentry.javascript.browser","version":"8.40.0"},"dsn":"http://sdkkey@faultline.test/%d"}`+"\n"+
		`{"type":"event","length":%d}`+"\n%s\n"+
		`{"type":"attachment","length":%d,"filename":"console.log","content_type":"text/plain"}`+"\n%s\n"+
		`{"type":"session"}`+"\n"+`{"sid":"abc","status":"ok","errors":1}`+"\n"+
		`{"type":"client_report"}`+"\n"+`{"discarded_events":[]}`+"\n",
		id, e.project, len(event), event, len(attachment), attachment)
	var gzBody bytes.Buffer
	zw := gzip.NewWriter(&gzBody)
	zw.Write([]byte(body))
	zw.Close()
	req := httptest.NewRequest("POST", fmt.Sprintf("/api/%d/envelope/", e.project), &gzBody)
	req.SetPathValue("project_id", fmt.Sprint(e.project))
	req.Header.Set("Content-Type", "application/x-sentry-envelope")
	rec := httptest.NewRecorder()
	h.Envelope(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), id) {
		t.Fatalf("envelope: %d %s", rec.Code, rec.Body)
	}

	// Legacy /store/ with the key in the query string.
	req = httptest.NewRequest("POST", fmt.Sprintf("/api/%d/store/?sentry_key=sdkkey", e.project),
		strings.NewReader(`{"message":"legacy store","level":"warning"}`))
	req.SetPathValue("project_id", fmt.Sprint(e.project))
	rec = httptest.NewRecorder()
	h.Store(rec, req)
	if rec.Code != 200 {
		t.Fatalf("store: %d %s", rec.Code, rec.Body)
	}

	e.waitFor(`SELECT count(*) FROM ingest_queue`, 0)
	if n := e.count(`SELECT count(*) FROM events`); n != 2 {
		t.Fatalf("%d events stored", n)
	}
	if data := e.attachmentData("console.log"); string(data) != attachment {
		t.Fatalf("attachment: %d bytes", len(data))
	}
	if e.count(`SELECT count(*) FROM releases WHERE version='web@1.2.3'`) != 1 {
		t.Fatal("release not recorded")
	}
	if files := e.spoolFiles(); len(files) != 0 {
		t.Fatalf("spool files left: %v", files)
	}
}

func TestClaimLimitsBatchCost(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	var items []QueuedItem
	for i := 0; i < 10; i++ {
		it := e.eventItem(i, 1)
		it.Cost = 4 << 20
		items = append(items, it)
	}
	if err := e.q.Push(ctx, items); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.q.claim(ctx, claimBatch)
	if err != nil || len(jobs) != batchCost/(4<<20) {
		t.Fatalf("claimed %d (%v), want %d", len(jobs), err, batchCost/(4<<20))
	}
	// An item over the budget on its own is still claimed.
	e.exec(`UPDATE ingest_queue SET cost = $1 WHERE locked_until IS NULL`, 2*batchCost)
	if jobs, _ = e.q.claim(ctx, claimBatch); len(jobs) != 1 {
		t.Fatalf("claimed %d expensive items, want 1", len(jobs))
	}
}

func TestClaimIsolatesAndDropsCrashingItems(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	if err := e.q.Push(ctx, []QueuedItem{e.eventItem(0, 1), e.eventItem(1, 1), e.eventItem(2, 1)}); err != nil {
		t.Fatal(err)
	}
	// The process dies while storing the batch: its claims expire.
	crash := func() { e.exec(`UPDATE ingest_queue SET locked_until = now() - interval '1 second'`) }
	if jobs, _ := e.q.claim(ctx, claimBatch); len(jobs) != 3 {
		t.Fatalf("first claim: %d", len(jobs))
	}
	crash()
	// Items that were tried before come one at a time.
	jobs, _ := e.q.claim(ctx, claimBatch)
	if len(jobs) != 1 {
		t.Fatalf("retry claim: %d items, want 1", len(jobs))
	}
	poison := jobs[0].id
	e.exec(`DELETE FROM ingest_queue WHERE id <> $1`, poison)
	counters.dropped.Store(0)
	for i := 0; i < 5; i++ {
		crash()
		jobs, _ = e.q.claim(ctx, claimBatch)
		if len(jobs) == 0 {
			break
		}
	}
	// After maxAttempts crashes it is not claimed again; maintenance drops it.
	if len(jobs) != 0 {
		t.Fatal("exhausted item claimed again")
	}
	e.q.dropExhausted(ctx)
	if e.count(`SELECT count(*) FROM ingest_queue`) != 0 || counters.dropped.Load() != 1 {
		t.Fatalf("poison item: %d rows left, %d dropped", e.count(`SELECT count(*) FROM ingest_queue`), counters.dropped.Load())
	}
}

func (e *queueEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func TestQueueProjectQuota(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{MaxRows: 10, MaxProjectRows: 3})
	ctx := context.Background()
	var other int64
	if err := e.pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) SELECT org_id, 'p2', 'P2' FROM projects WHERE id=$1 RETURNING id`, e.project).Scan(&other); err != nil {
		t.Fatal(err)
	}
	item := func(project int64) QueuedItem {
		return QueuedItem{Kind: "user_report", ProjectID: project, Payload: []byte(`{}`), Received: time.Now()}
	}
	if err := e.q.Push(ctx, []QueuedItem{item(e.project), item(e.project), item(e.project)}); err != nil {
		t.Fatal(err)
	}
	// One flooding project does not fill the queue for the others.
	if err := e.q.Push(ctx, []QueuedItem{item(e.project)}); err != errQueueFull {
		t.Fatalf("over the project quota: %v", err)
	}
	if err := e.q.Push(ctx, []QueuedItem{item(other)}); err != nil {
		t.Fatalf("other project: %v", err)
	}
	// Stored items free the quota; the recount agrees.
	p := NewProcessor(e.pool)
	p.Start(e.q, 1)
	e.waitFor(`SELECT count(*) FROM ingest_queue`, 0)
	p.Stop()
	if err := e.q.Push(ctx, []QueuedItem{item(e.project)}); err != nil {
		t.Fatalf("after storing: %v", err)
	}
	if err := e.q.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if e.q.Full(e.project, 2) || !e.q.Full(e.project, 3) {
		t.Fatal("project count after refresh")
	}
}

func TestDropsAttachmentsOfLostInstances(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	gone, err := NewQueue(ctx, e.pool, QueueOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	// A running instance with a backlog keeps its old attachments.
	alive, err := NewQueue(ctx, e.pool, QueueOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	old, fresh, backlog := e.spooled("old"), e.spooled("fresh"), e.spooled("backlog")
	old.Received = time.Now().Add(-2 * lostInstanceAge)
	backlog.Received = old.Received
	if err := gone.Push(ctx, []QueuedItem{old, fresh}); err != nil {
		t.Fatal(err)
	}
	if err := alive.Push(ctx, []QueuedItem{backlog}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE ingest_instances SET seen_at = now() - make_interval(secs => $2) WHERE instance = $1`,
		gone.instance, 2*lostInstanceAge.Seconds()); err != nil {
		t.Fatal(err)
	}
	counters.dropped.Store(0)
	e.q.dropLost(ctx)
	if e.count(`SELECT count(*) FROM ingest_queue`) != 2 || counters.dropped.Load() != 1 {
		t.Fatalf("%d rows left, %d dropped", e.count(`SELECT count(*) FROM ingest_queue`), counters.dropped.Load())
	}
	if e.count(`SELECT count(*) FROM ingest_queue WHERE instance = '`+alive.instance+`'`) != 1 {
		t.Fatal("the backlog of a running instance was dropped")
	}
}

func TestSpoolDirectoryPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o777)
	if err := checkSpoolDir(dir); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v, want 0700", st.Mode().Perm())
	}
	// A symlink (e.g. planted in a shared /tmp) is refused.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := checkSpoolDir(link); err == nil {
		t.Fatal("symlinked spool directory accepted")
	}
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	if err := checkSpoolDir(file); err == nil {
		t.Fatal("file accepted as spool directory")
	}
}

func TestNULInEventIsStored(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	payload := []byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc","message":"a\u0000b","tags":{"k\u0000":"v"},"extra":{"lit":"\\u0000"}}`)
	if _, err := checkJSON(payload); err != nil {
		t.Fatal(err)
	}
	p := NewProcessor(e.pool)
	if err := p.Process(ctx, Job{Kind: "event", ProjectID: e.project, EventID: "9ec79c33ec9942ab8353589fcb2e04dc", Payload: payload, Received: time.Now()}); err != nil {
		t.Fatalf("event with NUL: %v", err)
	}
	var data string
	if err := e.pool.QueryRow(ctx, `SELECT data::text FROM events`).Scan(&data); err != nil {
		t.Fatal(err)
	}
	// An escaped backslash before u0000 is text, not a NUL.
	if !strings.Contains(data, "a�b") || !strings.Contains(data, `"\\u0000"`) {
		t.Fatalf("stored %s", data)
	}
}

func TestFailedItemsRejoinBatches(t *testing.T) {
	old := retryBackoff
	retryBackoff = 0
	defer func() { retryBackoff = old }()
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	if err := e.q.Push(ctx, []QueuedItem{e.eventItem(0, 1), e.eventItem(1, 1), e.eventItem(2, 1)}); err != nil {
		t.Fatal(err)
	}
	jobs, _ := e.q.claim(ctx, claimBatch)
	for _, qj := range jobs {
		e.q.failed(ctx, qj, errors.New("database hiccup"))
	}
	// A recorded failure is no crash suspect: the items come back together.
	if jobs, _ = e.q.claim(ctx, claimBatch); len(jobs) != 3 {
		t.Fatalf("retry claim: %d items, want 3", len(jobs))
	}
	// Released claims (shutdown) are no suspects either.
	e.q.release(jobs)
	if jobs, _ = e.q.claim(ctx, claimBatch); len(jobs) != 3 {
		t.Fatalf("after release: %d items, want 3", len(jobs))
	}
}

func TestSpoolQuotaCountsRunningUploads(t *testing.T) {
	q := &Queue{dir: t.TempDir(), maxBytes: 100 << 10}
	a, _ := q.SpoolFile(1)
	if _, err := a.Write(make([]byte, 40<<10)); err != nil {
		t.Fatal(err)
	}
	// Nothing is queued yet, but the running upload counts for its project.
	if !q.SpoolFull(1, 10<<10) || q.SpoolFull(2, 10<<10) {
		t.Fatal("running upload not counted")
	}
	b, _ := q.SpoolFile(1)
	if _, err := b.Write(make([]byte, 10<<10)); err != errQueueFull {
		t.Fatalf("second upload of the project beyond its half: %v", err)
	}
	b.Discard()
	a.Discard()
	if q.SpoolFull(1, 10<<10) || len(q.projWriting) != 0 {
		t.Fatalf("not freed after discard: %v", q.projWriting)
	}
}

func TestSpoolQuotaPerProject(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{MaxBytes: 100 << 10})
	ctx := context.Background()
	var other int64
	if err := e.pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) SELECT org_id, 'p2', 'P2' FROM projects WHERE id=$1 RETURNING id`, e.project).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if err := e.q.Push(ctx, []QueuedItem{e.spooled(strings.Repeat("x", 40<<10))}); err != nil {
		t.Fatal(err)
	}
	// A project may fill half of the spool directory.
	if !e.q.SpoolFull(e.project, 10<<10) || e.q.SpoolFull(other, 10<<10) {
		t.Fatal("project spool quota")
	}
	if err := e.q.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.q.SpoolFull(e.project, 10<<10) || e.q.SpoolFull(other, 10<<10) {
		t.Fatal("project spool quota after refresh")
	}
	p := NewProcessor(e.pool)
	p.Start(e.q, 1)
	e.waitFor(`SELECT count(*) FROM ingest_queue`, 0)
	p.Stop()
	if e.q.SpoolFull(e.project, 10<<10) {
		t.Fatal("quota not freed after storing")
	}
}

// attachmentData reads an attachment in either storage format.
func (e *queueEnv) attachmentData(filename string) []byte {
	e.t.Helper()
	data, err := ReadAttachment(context.Background(), e.pool, e.attachmentID(filename))
	if err != nil {
		e.t.Fatal(err)
	}
	return data
}

func (e *queueEnv) attachmentID(filename string) int64 {
	e.t.Helper()
	var id int64
	if err := e.pool.QueryRow(context.Background(), `SELECT id FROM attachments WHERE filename=$1`, filename).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// peakHeap runs fn and returns how far the heap grew above its start.
func peakHeap(fn func()) uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base, peak := m.HeapAlloc, m.HeapAlloc
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
		}
	}()
	fn()
	close(stop)
	<-done
	return peak - base
}

func TestSpooledAttachmentIsStreamed(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	const size = 40 << 20
	w, err := e.q.SpoolFile(e.project)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("0123456789abcdef"), 1<<12) // 64 KiB
	for written := 0; written < size; written += len(chunk) {
		w.Write(chunk)
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	it := QueuedItem{Kind: "attachment", ProjectID: e.project, EventID: "9ec79c33ec9942ab8353589fcb2e04dc",
		Header: map[string]any{"filename": "big.bin"}, SpoolFile: w.Name(), Size: size, Received: time.Now()}
	if err := e.q.Push(ctx, []QueuedItem{it}); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.q.claim(ctx, 1)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim %d %v", len(jobs), err)
	}
	p := NewProcessor(e.pool)
	grew := peakHeap(func() { p.handleBatch(context.Background(), e.q, jobs) })
	t.Logf("heap grew by %.1f MB while storing %d MB", float64(grew)/(1<<20), size>>20)
	if grew > 16<<20 {
		t.Fatalf("storing a %d MB attachment grew the heap by %d MB", size>>20, grew>>20)
	}
	got := e.attachmentData("big.bin")
	if len(got) != size || !bytes.Equal(got[:len(chunk)], chunk) || !bytes.Equal(got[size-len(chunk):], chunk) {
		t.Fatalf("stored %d bytes", len(got))
	}
	// The download streams chunk by chunk.
	var out bytes.Buffer
	n, err := WriteAttachment(ctx, e.pool, e.attachmentID("big.bin"), &out)
	if err != nil || n != size || out.Len() != size {
		t.Fatalf("WriteAttachment: %d %v", n, err)
	}
}

func TestLegacyAttachmentsAreRead(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	e.exec(`INSERT INTO attachments (project_id, event_id, filename, size, data) VALUES ($1, gen_random_uuid(), 'old.txt', 3, 'old')`, e.project)
	if got := e.attachmentData("old.txt"); string(got) != "old" {
		t.Fatalf("legacy attachment %q", got)
	}
}

func TestBatchFailureOnlyChargesTheBadItem(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	// Releases are written when the batch is flushed, outside the items'
	// savepoints: a failure there takes the whole batch transaction down.
	e.exec(`CREATE FUNCTION reject_release() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.version = 'r1' THEN RAISE EXCEPTION 'bad release'; END IF; RETURN NEW; END $$`)
	e.exec(`CREATE TRIGGER reject_release BEFORE INSERT ON releases FOR EACH ROW EXECUTE FUNCTION reject_release()`)
	items := []QueuedItem{e.eventItem(0, 3), e.eventItem(1, 3), e.eventItem(2, 3)} // releases r0, r1, r2
	if err := e.q.Push(ctx, items); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.q.claim(ctx, claimBatch)
	if err != nil || len(jobs) != 3 {
		t.Fatalf("claim: %d items, %v", len(jobs), err)
	}
	p := NewProcessor(e.pool)
	p.handleBatch(ctx, e.q, jobs)
	if n := e.count(`SELECT count(*) FROM events`); n != 2 {
		t.Fatalf("%d events stored, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM ingest_queue WHERE attempts = 1 AND claimed_by = ''`); n != 1 {
		t.Fatalf("%d items waiting for a retry, want only the bad one", n)
	}
}

func TestShutdownReleasesClaimedItems(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	if err := e.q.Push(ctx, []QueuedItem{e.eventItem(0, 1), e.eventItem(1, 1), e.spooled("attachment")}); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.q.claim(ctx, claimBatch)
	if err != nil || len(jobs) != 3 {
		t.Fatalf("claim: %d items, %v", len(jobs), err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	NewProcessor(e.pool).handleBatch(stopped, e.q, jobs)
	if n := e.count(`SELECT count(*) FROM events`) + e.count(`SELECT count(*) FROM attachments`); n != 0 {
		t.Fatalf("%d rows stored during shutdown", n)
	}
	// Released without counting the attempt.
	if n := e.count(`SELECT count(*) FROM ingest_queue WHERE attempts = 0 AND locked_until IS NULL AND claimed_by = ''`); n != 3 {
		t.Fatalf("%d of 3 items released", n)
	}
}

func TestRegressionUsesTheDatabaseClock(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	var states []IssueState
	p := NewProcessor(e.pool)
	p.Hook = hookFunc(func(_ context.Context, ev EventInfo) { states = append(states, ev.State) })
	first := e.eventItem(0, 1)
	if err := p.Process(ctx, Job{Kind: "event", ProjectID: e.project, EventID: first.EventID, Payload: first.Payload, Received: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// Queued before the resolve by an instance whose clock runs an hour ahead.
	queued := e.eventItem(1, 1)
	queued.Received = time.Now().Add(time.Hour)
	if err := e.q.Push(ctx, []QueuedItem{queued}); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE issues SET status='resolved', resolved_at=now()`)
	jobs, err := e.q.claim(ctx, claimBatch)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim: %d items, %v", len(jobs), err)
	}
	p.handleBatch(ctx, e.q, jobs)
	if len(states) != 2 || states[1] != StateOngoing || e.count(`SELECT count(*) FROM issues WHERE status='resolved'`) != 1 {
		t.Fatalf("event queued before the resolve regressed the issue: %v", states)
	}
}

// spanItem returns a span v2 item payload with the given spans.
func spanItem(t *testing.T, spans []map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"items": spans})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func childSpan(id, segment string) map[string]any {
	return map[string]any{"span_id": id, "parent_span_id": segment, "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
		"name": "db", "start_timestamp": 1700000000.0, "end_timestamp": 1700000000.5}
}

func segmentSpan(id string) map[string]any {
	return map[string]any{"span_id": id, "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "is_segment": true, "name": "GET /",
		"start_timestamp": 1700000000.0, "end_timestamp": 1700000001.0}
}

func TestSpanItemLimits(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	p := NewProcessor(e.pool)
	store := func(spans []map[string]any) {
		t.Helper()
		if err := p.Process(ctx, Job{Kind: "span", ProjectID: e.project, Payload: spanItem(t, spans), Received: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	counters.spansDropped.Store(0)
	// Children of a segment that has not arrived are buffered, at most
	// maxSpansPerItem of one item.
	var kids []map[string]any
	for i := 0; i < maxSpansPerItem+500; i++ {
		kids = append(kids, childSpan(fmt.Sprintf("c%d", i), "seg1"))
	}
	start := time.Now()
	store(kids)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("storing %d children took %v", maxSpansPerItem, d)
	}
	if n := e.count(`SELECT count(*) FROM pending_spans`); n != maxSpansPerItem || counters.spansDropped.Load() != 500 {
		t.Fatalf("%d buffered, %d dropped", n, counters.spansDropped.Load())
	}
	// The segment takes them over; later children are appended to it.
	store([]map[string]any{segmentSpan("seg1")})
	store([]map[string]any{childSpan("late", "seg1")})
	if n := e.count(`SELECT count(*) FROM pending_spans`); n != 0 {
		t.Fatalf("%d spans still buffered", n)
	}
	if n := e.count(`SELECT jsonb_array_length(data->'spans') FROM transactions WHERE span_id = 'seg1'`); n != maxSpansPerItem+1 {
		t.Fatalf("transaction has %d spans", n)
	}
	// Distinct segments are bounded too: segment spans and the segments
	// of buffered children.
	counters.spansDropped.Store(0)
	var segs, orphans []map[string]any
	for i := 0; i < maxSegmentsPerItem+8; i++ {
		segs = append(segs, segmentSpan(fmt.Sprintf("many%d", i)))
		orphans = append(orphans, childSpan(fmt.Sprintf("o%d", i), fmt.Sprintf("missing%d", i)))
	}
	store(segs)
	store(orphans)
	if n := e.count(`SELECT count(*) FROM transactions WHERE span_id LIKE 'many%'`); n != maxSegmentsPerItem {
		t.Fatalf("%d transactions from one item", n)
	}
	if n := e.count(`SELECT count(DISTINCT segment_id) FROM pending_spans`); n != maxSegmentsPerItem || counters.spansDropped.Load() != 16 {
		t.Fatalf("%d buffered segments, %d dropped", n, counters.spansDropped.Load())
	}
	// A child without a segment id is not appended to every transaction
	// without one.
	store([]map[string]any{childSpan("x", "")})
	if n := e.count(`SELECT count(*) FROM pending_spans WHERE segment_id = ''`); n != 0 {
		t.Fatal("child without segment buffered")
	}
}

func TestLostClaimIsNotStoredTwice(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	if err := e.q.Push(ctx, []QueuedItem{e.eventItem(0, 1), e.eventItem(1, 1), e.spooled("attachment")}); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.q.claim(ctx, claimBatch)
	if err != nil || len(jobs) != 3 {
		t.Fatalf("claim: %d items, %v", len(jobs), err)
	}
	// The lock expired and another worker claimed one event and the
	// attachment again.
	e.exec(`UPDATE ingest_queue SET attempts = attempts + 1 WHERE id IN ($1, $2)`, jobs[1].id, jobs[2].id)
	NewProcessor(e.pool).handleBatch(ctx, e.q, jobs)
	if n := e.count(`SELECT count(*) FROM events`); n != 1 {
		t.Fatalf("%d events stored, want only the one still claimed", n)
	}
	if n := e.count(`SELECT count(*) FROM attachments`); n != 0 {
		t.Fatal("attachment of a lost claim stored")
	}
	if n := e.count(`SELECT count(*) FROM ingest_queue WHERE attempts = 2 AND locked_until > now()`); n != 2 || len(e.spoolFiles()) != 1 {
		t.Fatalf("rows of the new claim: %d, files %v", n, e.spoolFiles())
	}
	// The old claim can neither delete, reschedule nor release them.
	e.q.done(ctx, jobs[1])
	e.q.failed(ctx, jobs[2], errors.New("boom"))
	e.q.release(jobs[1:])
	if n := e.count(`SELECT count(*) FROM ingest_queue WHERE attempts = 2 AND locked_until > now() AND claimed_by <> ''`); n != 2 || len(e.spoolFiles()) != 1 {
		t.Fatalf("old claim changed the new one's rows: %d, files %v", n, e.spoolFiles())
	}
}

func TestBatchStopsAtClaimDeadline(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	if err := e.q.Push(ctx, []QueuedItem{e.eventItem(0, 1), e.eventItem(1, 1), e.spooled("attachment")}); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.q.claim(ctx, claimBatch)
	if err != nil || len(jobs) != 3 {
		t.Fatalf("claim: %d items, %v", len(jobs), err)
	}
	if d := time.Until(jobs[0].deadline); d <= 0 || d > lockFor-lockMargin {
		t.Fatalf("deadline in %v", d)
	}
	for i := range jobs {
		jobs[i].deadline = time.Now().Add(-time.Second)
	}
	NewProcessor(e.pool).handleBatch(ctx, e.q, jobs)
	if n := e.count(`SELECT count(*) FROM events`) + e.count(`SELECT count(*) FROM attachments`); n != 0 {
		t.Fatalf("%d rows stored after the deadline", n)
	}
	// Released without counting the attempt, as at shutdown.
	if n := e.count(`SELECT count(*) FROM ingest_queue WHERE attempts = 0 AND locked_until IS NULL AND claimed_by = ''`); n != 3 {
		t.Fatalf("%d of 3 items released", n)
	}
}

func TestUnknownKeysDoNotEvictKnownOnes(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	e.exec(`INSERT INTO project_keys (project_id, public_key, secret_key) VALUES ($1, 'known', 's')`, e.project)
	h := NewHandler(e.pool, e.q, Limits{}, false)
	if k, err := h.lookupKey(ctx, "known"); err != nil || !k.found {
		t.Fatalf("known key: %+v %v", k, err)
	}
	// Unknown keys are cached apart, bounded, and evicted one by one.
	for i := 0; i < maxUnknownKeys+100; i++ {
		if k, err := h.lookupKey(ctx, fmt.Sprintf("random%d", i)); err != nil || k.found {
			t.Fatalf("random key: %+v %v", k, err)
		}
	}
	if len(h.unknown) != maxUnknownKeys || len(h.keys) != 1 {
		t.Fatalf("cache: %d unknown, %d known", len(h.unknown), len(h.keys))
	}
	// A cached unknown key is not looked up again...
	last := fmt.Sprintf("random%d", maxUnknownKeys+99)
	e.exec(`INSERT INTO project_keys (project_id, public_key, secret_key) VALUES ($1, $2, 's')`, e.project, last)
	if k, _ := h.lookupKey(ctx, last); k.found {
		t.Fatal("unknown key looked up again")
	}
	// ...until the keys change.
	h.InvalidateKeys()
	if k, _ := h.lookupKey(ctx, last); !k.found {
		t.Fatal("new key not found after InvalidateKeys")
	}
	// Known keys are bounded as well, without clearing the cache.
	exp := time.Now().Add(time.Hour)
	for i := 0; len(h.keys) < maxCachedKeys; i++ {
		h.keys[fmt.Sprintf("k%d", i)] = keyEntry{found: true, expires: exp}
	}
	if k, _ := h.lookupKey(ctx, "known"); !k.found || len(h.keys) != maxCachedKeys {
		t.Fatalf("full cache: %d entries", len(h.keys))
	}
	if _, ok := h.keys["known"]; !ok {
		t.Fatal("looked-up key not cached")
	}
}

// deadlockCounter counts log records that mention a PostgreSQL deadlock.
type deadlockCounter struct {
	slog.Handler
	n *atomic.Int64
}

func (h deadlockCounter) Handle(ctx context.Context, r slog.Record) error {
	found := strings.Contains(r.Message, "deadlock")
	r.Attrs(func(a slog.Attr) bool {
		if strings.Contains(a.Value.String(), "40P01") {
			found = true
		}
		return !found
	})
	if found {
		h.n.Add(1)
	}
	return h.Handler.Handle(ctx, r)
}

// Many workers storing batches in which issues are new at lookup time but
// get created by another batch before the store: the batches must wait for
// each other, not deadlock (issue row against project row).
func TestConcurrentNewIssuesDoNotDeadlock(t *testing.T) {
	old := retryBackoff
	retryBackoff = 10 * time.Millisecond
	defer func() { retryBackoff = old }()
	var deadlocks atomic.Int64
	prev := slog.Default()
	// A handler of its own: wrapping the default one would loop through package log.
	slog.SetDefault(slog.New(deadlockCounter{slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}), &deadlocks}))
	defer slog.SetDefault(prev)

	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	const n, issues = 4000, 800
	var items []QueuedItem
	for i := 0; i < n; i++ {
		items = append(items, e.eventItem(i, issues))
	}
	rand.Shuffle(len(items), func(a, b int) { items[a], items[b] = items[b], items[a] })
	for i := 0; i < len(items); i += 500 {
		if err := e.q.Push(ctx, items[i:min(i+500, len(items))]); err != nil {
			t.Fatal(err)
		}
	}
	p := NewProcessor(e.pool)
	p.Start(e.q, 8)
	defer p.Stop()
	e.waitFor(`SELECT count(*) FROM ingest_queue`, 0)
	if got := e.count(`SELECT count(*) FROM events`); got != n {
		t.Fatalf("%d events stored, want %d", got, n)
	}
	if got := e.count(`SELECT count(*) FROM issues`); got != issues {
		t.Fatalf("%d issues, want %d", got, issues)
	}
	if got := e.count(`SELECT count(DISTINCT short_num) FROM issues`); got != issues {
		t.Fatalf("%d distinct short numbers, want %d", got, issues)
	}
	if d := deadlocks.Load(); d > 0 {
		t.Fatalf("%d deadlocks logged", d)
	}
}
