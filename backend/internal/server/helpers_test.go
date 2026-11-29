package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"faultline/internal/config"
	"faultline/internal/ingest"
	"faultline/internal/testutil"
	"faultline/internal/vulndb"
)

// env is a server on a fresh database with one organization, an owner, a
// member without project access and one project.
type env struct {
	t       *testing.T
	s       *Server
	proc    *ingest.Processor
	org     *Org
	owner   *User
	member  *User
	project int64
	smtp    *fakeSMTP

	mu     sync.Mutex
	states []ingest.IssueState // issue state of every stored event
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := testutil.DB(t)
	ctx := context.Background()
	e := &env{t: t, smtp: newFakeSMTP(t)}
	host, port, _ := net.SplitHostPort(e.smtp.addr)
	p, _ := strconv.Atoi(port)
	// Webhook receivers are httptest servers on 127.0.0.1.
	cfg := &config.Config{BaseURL: "http://faultline.test", AlertAllowPrivate: true,
		SMTP: config.SMTP{Host: host, Port: p, From: "Faultline <faultline@example.com>"}}
	e.s = New(cfg, pool, nil)
	vulns := vulndb.New(pool, vulndb.Options{Offline: true})
	vulns.Hook = e.s
	e.s.SetVulnDB(vulns)
	e.proc = ingest.NewProcessor(pool)
	e.proc.Hook = hookFunc(func(ctx context.Context, ev ingest.EventInfo) {
		e.mu.Lock()
		e.states = append(e.states, ev.State)
		e.mu.Unlock()
		e.s.OnEvent(ctx, ev)
	})

	e.org = &Org{Slug: "acme", Name: "Acme", Role: "owner"}
	e.must(pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ('acme', 'Acme') RETURNING id`).Scan(&e.org.ID))
	e.owner = e.user("owner@example.com", "Olivia Owner", "owner")
	e.member = e.user("member@example.com", "Max Member", "member")
	e.must(pool.QueryRow(ctx, `INSERT INTO projects (org_id, slug, name) VALUES ($1, 'web', 'Web') RETURNING id`, e.org.ID).Scan(&e.project))
	return e
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	_, err := e.s.pool.Exec(context.Background(), sql, args...)
	e.must(err)
}

func (e *env) user(email, name, role string) *User {
	e.t.Helper()
	u := &User{Email: email, Name: name, IsActive: true}
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO users (email, name) VALUES ($1, $2) RETURNING id`, email, name).Scan(&u.ID))
	e.exec(`INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, $3)`, e.org.ID, u.ID, role)
	return u
}

type hookFunc func(ctx context.Context, ev ingest.EventInfo)

func (f hookFunc) OnEvent(ctx context.Context, ev ingest.EventInfo) { f(ctx, ev) }

// ev describes a test error event; zero values get sensible defaults.
type ev struct {
	fingerprint string
	level       string
	release     string
	environment string
	user        string
	tags        map[string]string
	project     int64
}

var eventSeq int

// send stores an event synchronously (including the event hook) and returns
// the issue id and the issue state the processor reported.
func (e *env) send(in ev) (int64, ingest.IssueState) {
	e.t.Helper()
	eventSeq++
	if in.fingerprint == "" {
		in.fingerprint = "default"
	}
	if in.project == 0 {
		in.project = e.project
	}
	payload := map[string]any{
		"event_id":    fmt.Sprintf("%032x", time.Now().UnixNano()+int64(eventSeq)),
		"platform":    "javascript",
		"fingerprint": []string{in.fingerprint},
		"exception":   map[string]any{"values": []any{map[string]any{"type": "TypeError", "value": "boom " + in.fingerprint}}},
	}
	if in.level != "" {
		payload["level"] = in.level
	}
	if in.release != "" {
		payload["release"] = in.release
	}
	if in.environment != "" {
		payload["environment"] = in.environment
	}
	if in.user != "" {
		payload["user"] = map[string]any{"id": in.user}
	}
	if in.tags != nil {
		payload["tags"] = in.tags
	}
	b, _ := json.Marshal(payload)
	if err := e.proc.Process(context.Background(), ingest.Job{Kind: "event", ProjectID: in.project, Payload: b, Received: time.Now()}); err != nil {
		e.t.Fatalf("process event: %v", err)
	}
	e.mu.Lock()
	state := e.states[len(e.states)-1]
	e.mu.Unlock()
	var id int64
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT issue_id FROM events ORDER BY id DESC LIMIT 1`).Scan(&id))
	return id, state
}

func (e *env) issue(id int64) *Issue {
	e.t.Helper()
	is, err := e.s.issueByID(context.Background(), id)
	e.must(err)
	return is
}

func (e *env) update(ids []int64, in issueUpdate) {
	e.t.Helper()
	e.must(e.s.applyIssueUpdate(context.Background(), e.owner, e.org.ID, ids, in))
}

func (e *env) activityTypes(issueID int64) []string {
	e.t.Helper()
	rows, err := e.s.pool.Query(context.Background(), `SELECT type FROM issue_activity WHERE issue_id=$1 ORDER BY id`, issueID)
	e.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		e.must(rows.Scan(&s))
		out = append(out, s)
	}
	return out
}

// ---------- webhook receiver ----------

type hookRequest struct {
	header http.Header
	body   []byte
}

// newReceiver returns an HTTP endpoint that records every request it gets.
func newReceiver(t *testing.T) (string, chan hookRequest) {
	ch := make(chan hookRequest, 50)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- hookRequest{header: r.Header.Clone(), body: b}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, ch
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for delivery")
	}
	var zero T
	return zero
}

// expectNone asserts that nothing arrives within a short grace period.
func expectNone[T any](t *testing.T, ch <-chan T) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("unexpected delivery: %+v", v)
	case <-time.After(300 * time.Millisecond):
	}
}

// ---------- fake SMTP server ----------

type smtpMessage struct {
	from string
	to   []string
	data string // headers and the decoded parts, so tests can search the text
}

// decodeMail returns the headers followed by every part with its transfer encoding removed.
func decodeMail(t *testing.T, raw string) string {
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Errorf("unparsable mail: %v\n%s", err, raw)
		return raw
	}
	var b strings.Builder
	for k, v := range msg.Header {
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(v, ", "))
	}
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		body, _ := io.ReadAll(msg.Body)
		return b.String() + "\n" + string(body)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for {
		part, err := mr.NextPart() // decodes quoted-printable
		if err != nil {
			break
		}
		body, _ := io.ReadAll(part)
		fmt.Fprintf(&b, "\n--- %s\n%s\n", part.Header.Get("Content-Type"), body)
	}
	return b.String()
}

type fakeSMTP struct {
	t    *testing.T
	addr string
	msgs chan smtpMessage
}

// newFakeSMTP starts a minimal SMTP server (no TLS, no auth) that records messages.
func newFakeSMTP(t *testing.T) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSMTP{t: t, addr: ln.Addr().String(), msgs: make(chan smtpMessage, 50)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	tp := textproto.NewConn(c)
	tp.PrintfLine("220 fake ESMTP")
	var msg smtpMessage
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			tp.PrintfLine("250 fake")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			msg = smtpMessage{from: strings.Trim(line[len("MAIL FROM:"):], "<> ")}
			tp.PrintfLine("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			msg.to = append(msg.to, strings.Trim(line[len("RCPT TO:"):], "<> "))
			tp.PrintfLine("250 ok")
		case cmd == "DATA":
			tp.PrintfLine("354 go ahead")
			b, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			msg.data = decodeMail(f.t, string(b))
			f.msgs <- msg
			tp.PrintfLine("250 queued")
		case cmd == "QUIT":
			tp.PrintfLine("221 bye")
			return
		default:
			tp.PrintfLine("250 ok")
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---------- HTTP helpers ----------

// session creates a login session for u and returns its cookie value.
func (e *env) session(u *User) string {
	e.t.Helper()
	tok := randomToken(32)
	e.exec(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '1 hour')`, hashToken(tok), u.ID)
	return tok
}

// call sends a request through the full handler; session may be empty.
func (e *env) call(method, path, session string, body any, header ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Faultline-CSRF", "1")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Add(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *env) sessionCount(u *User) int {
	e.t.Helper()
	var n int
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE user_id=$1`, u.ID).Scan(&n))
	return n
}

// newTestQueue returns an ingest queue with a temporary spool directory.
func newTestQueue(t *testing.T, pool *pgxpool.Pool) *ingest.Queue {
	t.Helper()
	q, err := ingest.NewQueue(context.Background(), pool, ingest.QueueOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return q
}
