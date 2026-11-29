package ingest

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
)

// fakeSink records queued items and spools attachments into a temp dir.
type fakeSink struct {
	q     *Queue
	items []QueuedItem
	full  bool
}

func (f *fakeSink) Full(int64, int) bool { return f.full }
func (f *fakeSink) SpoolFull(project, extra int64) bool {
	return f.q.SpoolFull(project, extra)
}
func (f *fakeSink) Push(_ context.Context, items []QueuedItem) error {
	f.items = append(f.items, items...)
	return nil
}
func (f *fakeSink) SpoolFile(project int64) (SpoolWriter, error) { return f.q.SpoolFile(project) }

func (f *fakeSink) files(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.q.dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// testHandler returns a handler whose key cache knows "good" (project 1) and
// "bad" (unknown), so no database is needed.
func testHandler(t *testing.T, limits Limits) (*Handler, *fakeSink) {
	sink := &fakeSink{q: &Queue{dir: t.TempDir()}}
	h := NewHandler(nil, sink, limits, false)
	exp := time.Now().Add(time.Hour)
	h.keys["good"] = keyEntry{projectID: 1, active: true, found: true, expires: exp}
	h.keys["bad"] = keyEntry{expires: exp}
	return h, sink
}

func gz(t *testing.T, parts ...[]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, p := range parts {
		zw.Write(p)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// countingReader records how many raw bytes the handler consumed.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func post(h http.HandlerFunc, path string, body io.Reader, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, body)
	req.SetPathValue("project_id", "1")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func postEnvelope(h *Handler, body io.Reader, header map[string]string) *httptest.ResponseRecorder {
	return post(h.Envelope, "/api/1/envelope/", body, header)
}

var goodAuth = map[string]string{"X-Sentry-Auth": "Sentry sentry_key=good"}

func TestEnvelopeAuthenticatesBeforeDecompressing(t *testing.T) {
	h, sink := testHandler(t, Limits{Envelope: 1 << 20})
	// ~50 MB of zeros after the header, a few KB compressed.
	bomb := func(header string) []byte {
		return gz(t, []byte(header+"\n"), make([]byte, 50<<20))
	}

	// Key in the header: an invalid key is rejected without reading the body.
	cr := &countingReader{r: bytes.NewReader(bomb(`{}`))}
	rec := postEnvelope(h, cr, map[string]string{"X-Sentry-Auth": "Sentry sentry_key=bad", "Content-Encoding": "gzip"})
	if rec.Code != http.StatusUnauthorized || cr.n != 0 {
		t.Fatalf("invalid header key: status %d, %d body bytes read", rec.Code, cr.n)
	}

	// Key only in the envelope header: just the first line is decompressed.
	raw := bomb(`{"dsn":"https://bad@faultline.test/1"}`)
	cr = &countingReader{r: bytes.NewReader(raw)}
	rec = postEnvelope(h, cr, map[string]string{"Content-Encoding": "gzip"})
	if rec.Code != http.StatusUnauthorized || cr.n > 16<<10 {
		t.Fatalf("invalid dsn key: status %d, %d of %d body bytes read", rec.Code, cr.n, len(raw))
	}

	// No newline within the header budget.
	rec = postEnvelope(h, bytes.NewReader(gz(t, bytes.Repeat([]byte("a"), 1<<20))), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "header too large") {
		t.Fatalf("endless header: status %d %s", rec.Code, rec.Body)
	}

	// Authenticated, but beyond the decompressed limit.
	for _, hdr := range []map[string]string{goodAuth, nil} {
		rec = postEnvelope(h, bytes.NewReader(bomb(`{"dsn":"https://good@faultline.test/1"}`)), hdr)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("decompression bomb (%v): status %d", hdr, rec.Code)
		}
	}
	if len(sink.items) != 0 || len(sink.files(t)) != 0 {
		t.Fatalf("%d items queued, files %v", len(sink.items), sink.files(t))
	}
}

func TestEnvelopeDSNAuthAndDroppedItems(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	event := []byte(`{"message":"hi"}`)
	big := bytes.Repeat([]byte("s"), 512<<10)
	body := gz(t, []byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc","dsn":"https://good@faultline.test/1"}`+"\n"),
		[]byte(`{"type":"session","length":524288}`+"\n"), big, []byte("\n"),
		[]byte(`{"type":"client_report"}`+"\n"), big, []byte("\n"),
		[]byte(`{"type":"event"}`+"\n"), event, []byte("\n"))
	rec := postEnvelope(h, bytes.NewReader(body), nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "9ec79c33ec9942ab8353589fcb2e04dc") {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if len(sink.items) != 1 {
		t.Fatalf("%d items queued, want 1", len(sink.items))
	}
	it := sink.items[0]
	if it.Kind != "event" || it.ProjectID != 1 || it.EventID != "9ec79c33ec9942ab8353589fcb2e04dc" || !bytes.Equal(it.Payload, event) ||
		it.Size != int64(len(event)) || it.SpoolFile != "" {
		t.Fatalf("unexpected item %+v", it)
	}
	if h.budget.used != 0 {
		t.Fatalf("budget not released: %d", h.budget.used)
	}
}

func TestEnvelopeItemLimits(t *testing.T) {
	h, sink := testHandler(t, Limits{Event: 1 << 10, Attachment: 4 << 10})
	head := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"
	cases := []struct {
		name string
		body string
	}{
		{"event with length", head + `{"type":"event","length":2048}` + "\n" + strings.Repeat("x", 2048) + "\n"},
		{"event without length", head + `{"type":"event"}` + "\n" + strings.Repeat("x", 2048) + "\n"},
		{"attachment with length", head + `{"type":"attachment","length":8192}` + "\n" + strings.Repeat("x", 8192) + "\n"},
		{"attachment without length", head + `{"type":"attachment"}` + "\n" + strings.Repeat("x", 8192) + "\n"},
		{"item header", head + `{"type":"event","x":"` + strings.Repeat("x", 70<<10) + `"}` + "\n{}\n"},
		// The limit applies after decompression.
		{"compressed event", string(gz(t, []byte(head+`{"type":"event"}`+"\n"), make([]byte, 4<<20)))},
		{"compressed attachment", string(gz(t, []byte(head+`{"type":"attachment","filename":"a.bin"}`+"\n"), make([]byte, 4<<20)))},
		{"compressed attachment with length", string(gz(t, []byte(head+`{"type":"attachment","length":4194304}`+"\n"), make([]byte, 4<<20)))},
	}
	for _, c := range cases {
		rec := postEnvelope(h, strings.NewReader(c.body), goodAuth)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: status %d %s", c.name, rec.Code, rec.Body)
		}
	}
	if len(sink.items) != 0 || len(sink.files(t)) != 0 || h.budget.used != 0 {
		t.Fatalf("leftovers: %d items, files %v, budget %d", len(sink.items), sink.files(t), h.budget.used)
	}

	// A full spool directory drops attachments, not the envelope: before
	// the upload, and when it fills up during the upload (with and
	// without length). The event and the item after it are kept.
	counters.attachmentsDropped.Store(0)
	sink.q.maxBytes = 6 << 10
	for i, att := range []string{
		`{"type":"attachment","length":4000}` + "\n" + strings.Repeat("x", 4000) + "\n",
		`{"type":"attachment","length":3072}` + "\n" + strings.Repeat("x", 3072) + "\n",
		`{"type":"attachment"}` + "\n" + strings.Repeat("x", 3072) + "\n",
	} {
		body := head + `{"type":"event"}` + "\n{}\n" + att + `{"type":"user_report"}` + "\n{}\n"
		before := len(sink.items)
		rec := postEnvelope(h, strings.NewReader(body), goodAuth)
		if rec.Code != http.StatusOK || len(sink.items) != before+2 || len(sink.files(t)) != 0 {
			t.Fatalf("spool full, case %d: %d %s, %d items, files %v", i, rec.Code, rec.Body, len(sink.items)-before, sink.files(t))
		}
	}
	if counters.attachmentsDropped.Load() != 3 {
		t.Fatalf("%d attachments counted as dropped", counters.attachmentsDropped.Load())
	}
	sink.items = nil
	sink.q.maxBytes = 0

	// A truncated payload is an error, not a short item.
	rec := postEnvelope(h, strings.NewReader(head+`{"type":"attachment","length":100}`+"\nshort"), goodAuth)
	if rec.Code != http.StatusBadRequest || len(sink.files(t)) != 0 {
		t.Fatalf("truncated attachment: %d, files %v", rec.Code, sink.files(t))
	}
}

func TestEnvelopeSpoolsAttachments(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	content := bytes.Repeat([]byte("0123456789"), 300<<10) // 3 MB
	body := fmt.Sprintf("{\"event_id\":\"9ec79c33ec9942ab8353589fcb2e04dc\"}\n{\"type\":\"event\"}\n{\"message\":\"x\"}\n"+
		"{\"type\":\"attachment\",\"length\":%d,\"filename\":\"a.txt\"}\n%s\n{\"type\":\"attachment\",\"filename\":\"b.txt\"}\nline payload\n",
		len(content), content)
	rec := postEnvelope(h, bytes.NewReader(gz(t, []byte(body))), goodAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if len(sink.items) != 3 {
		t.Fatalf("%d items", len(sink.items))
	}
	for i, want := range [][]byte{content, []byte("line payload")} {
		it := sink.items[i+1]
		if it.Kind != "attachment" || it.Payload != nil || it.SpoolFile == "" || it.Size != int64(len(want)) {
			t.Fatalf("attachment %d: %+v", i, it)
		}
		got, err := os.ReadFile(filepath.Join(sink.q.dir, it.SpoolFile))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("attachment %d: spool content differs (%v)", i, err)
		}
	}
	// Attachments are not held in memory.
	if h.budget.used != 0 {
		t.Fatalf("budget %d", h.budget.used)
	}
}

func TestEnvelopeAttachmentLinesWithCRLF(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	// Carriage returns everywhere, so chunk boundaries of the buffered
	// reader fall on one: those are data, only the final CRLF is not.
	long := append(bytes.Repeat([]byte("\r"), 150<<10), "end\r"...)
	body := "{\"event_id\":\"9ec79c33ec9942ab8353589fcb2e04dc\"}\r\n" +
		"{\"type\":\"attachment\",\"filename\":\"a.txt\"}\r\nline payload\r\n" +
		"{\"type\":\"attachment\",\"filename\":\"b.txt\"}\r\n" + string(long) + "\r\n"
	if rec := postEnvelope(h, strings.NewReader(body), goodAuth); rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if len(sink.items) != 2 {
		t.Fatalf("%d items", len(sink.items))
	}
	for i, want := range [][]byte{[]byte("line payload"), long} {
		got, err := os.ReadFile(filepath.Join(sink.q.dir, sink.items[i].SpoolFile))
		if err != nil || !bytes.Equal(got, want) || sink.items[i].Size != int64(len(want)) {
			t.Fatalf("attachment %d: %d bytes, want %d (%v)", i, len(got), len(want), err)
		}
	}
}

func TestEnvelopeBackpressure(t *testing.T) {
	head := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"
	event := head + `{"type":"event","length":200}` + "\n" + strings.Repeat("x", 200) + "\n"

	// Memory budget exhausted.
	h, sink := testHandler(t, Limits{Memory: 100})
	// Transient: a short pause, not a 60 s block of all categories (SDKs
	// apply X-Sentry-Rate-Limits, or else Retry-After, to everything).
	if rec := postEnvelope(h, strings.NewReader(event), goodAuth); rec.Code != http.StatusTooManyRequests ||
		rec.Header().Get("Retry-After") != "2" || rec.Header().Get("X-Sentry-Rate-Limits") != "" {
		t.Fatalf("budget: status %d, headers %v", rec.Code, rec.Header())
	}

	// Queue full: rejected before reading the body.
	h, sink = testHandler(t, Limits{})
	sink.full = true
	cr := &countingReader{r: strings.NewReader(event)}
	if rec := postEnvelope(h, cr, goodAuth); rec.Code != http.StatusTooManyRequests || cr.n > len(head)+4096 ||
		rec.Header().Get("X-Sentry-Rate-Limits") != "60::organization" {
		t.Fatalf("queue full: status %d, read %d, headers %v", rec.Code, cr.n, rec.Header())
	}
	if rec := post(h.Store, "/api/1/store/", strings.NewReader(`{}`), goodAuth); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("store, queue full: status %d", rec.Code)
	}
	if len(sink.items) != 0 {
		t.Fatalf("%d items", len(sink.items))
	}
}

func TestStoreLimits(t *testing.T) {
	h, sink := testHandler(t, Limits{Event: 4 << 10})
	if rec := post(h.Store, "/api/1/store/", strings.NewReader(`{"message":"`+strings.Repeat("x", 5<<10)+`"}`), goodAuth); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("plain: %d", rec.Code)
	}
	// Legacy base64(zlib(json)) that inflates beyond the limit.
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	zw.Write([]byte(`{"message":"` + strings.Repeat("x", 1<<20) + `"}`))
	zw.Close()
	legacy := base64.StdEncoding.EncodeToString(zb.Bytes())
	if rec := post(h.Store, "/api/1/store/", strings.NewReader(legacy), goodAuth); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("legacy bomb: %d %s", rec.Code, rec.Body)
	}
	// A small legacy payload works.
	zb.Reset()
	zw = zlib.NewWriter(&zb)
	zw.Write([]byte(`{"message":"ok","type":"transaction"}`))
	zw.Close()
	rec := post(h.Store, "/api/1/store/", strings.NewReader(base64.StdEncoding.EncodeToString(zb.Bytes())), goodAuth)
	if rec.Code != http.StatusOK || len(sink.items) != 1 || sink.items[0].Kind != "transaction" || sink.items[0].EventID == "" {
		t.Fatalf("legacy: %d %s %+v", rec.Code, rec.Body, sink.items)
	}
	if h.budget.used != 0 {
		t.Fatalf("budget %d", h.budget.used)
	}
}

func TestRejectionsAreCounted(t *testing.T) {
	counters.tooLarge.Store(0)
	counters.busy.Store(0)
	h, sink := testHandler(t, Limits{Event: 1 << 10})
	head := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"
	postEnvelope(h, strings.NewReader(head+`{"type":"event"}`+"\n"+strings.Repeat("x", 2048)+"\n"), goodAuth)
	sink.full = true
	postEnvelope(h, strings.NewReader(head), goodAuth)
	post(h.Store, "/api/1/store/", strings.NewReader(`{}`), goodAuth)
	if counters.tooLarge.Load() != 1 || counters.busy.Load() != 2 {
		t.Fatalf("too large %d, busy %d", counters.tooLarge.Load(), counters.busy.Load())
	}
}

// manyItems returns a gzipped envelope with n items of the given header line.
func manyItems(t *testing.T, n int, item string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"))
	line := []byte(item)
	for i := 0; i < n; i++ {
		zw.Write(line)
	}
	zw.Close()
	return b.Bytes()
}

func TestEnvelopeItemCountBomb(t *testing.T) {
	h, sink := testHandler(t, Limits{Envelope: 200 << 20})
	// A million empty events: a few hundred KB compressed.
	body := manyItems(t, 1_000_000, `{"type":"event","length":2}`+"\n{}\n")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	rec := postEnvelope(h, bytes.NewReader(body), goodAuth)
	runtime.ReadMemStats(&after)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Fatalf("rejecting the envelope allocated %d MB", alloc>>20)
	}
	if len(sink.items) != 0 || h.budget.used != 0 {
		t.Fatalf("leftovers: %d items, budget %d", len(sink.items), h.budget.used)
	}

	// Dropped item types count as well.
	rec = postEnvelope(h, bytes.NewReader(manyItems(t, 100_000, `{"type":"session"}`+"\n{}\n")), goodAuth)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("many sessions: status %d", rec.Code)
	}
}

func TestEnvelopeItemsAreChargedToTheBudget(t *testing.T) {
	// Each item costs at least itemOverhead, even with an empty payload.
	h, _ := testHandler(t, Limits{Memory: 50 * itemOverhead})
	rec := postEnvelope(h, bytes.NewReader(manyItems(t, 100, `{"type":"event","length":2}`+"\n{}\n")), goodAuth)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if h.budget.used != 0 {
		t.Fatalf("budget %d", h.budget.used)
	}
}

func TestEnvelopeItemHeaders(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	head := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"
	// Headers over maxItemHeader are rejected.
	big := head + `{"type":"event","x":"` + strings.Repeat("x", maxItemHeader) + `"}` + "\n{}\n"
	if rec := postEnvelope(h, strings.NewReader(big), goodAuth); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("big header: %d", rec.Code)
	}
	// Unknown keys are dropped, NUL characters removed (PostgreSQL rejects them in jsonb).
	body := head + `{"type":"attachment","length":2,"filename":"a\u0000.txt","content_type":"text/plain","attachment_type":"event.attachment","junk":{"deep":[1,2,3]}}` + "\nab\n"
	if rec := postEnvelope(h, strings.NewReader(body), goodAuth); rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	hdr := sink.items[0].Header
	if hdr["filename"] != "a.txt" || hdr["content_type"] != "text/plain" || hdr["attachment_type"] != "event.attachment" || hdr["junk"] != nil {
		t.Fatalf("header %v", hdr)
	}
}

func TestEnvelopeAttachmentCount(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	// Empty attachments are dropped without a spool file.
	rec := postEnvelope(h, bytes.NewReader(manyItems(t, 10, `{"type":"attachment","length":0}`+"\n\n")), goodAuth)
	if rec.Code != 200 || len(sink.items) != 0 || len(sink.files(t)) != 0 {
		t.Fatalf("empty attachments: %d, %d items, files %v", rec.Code, len(sink.items), sink.files(t))
	}
	// More attachments than allowed: 413, no files left.
	rec = postEnvelope(h, bytes.NewReader(manyItems(t, maxAttachments+1, `{"type":"attachment","length":1}`+"\nx\n")), goodAuth)
	if rec.Code != http.StatusRequestEntityTooLarge || len(sink.files(t)) != 0 {
		t.Fatalf("too many attachments: %d, files %v", rec.Code, len(sink.files(t)))
	}
}

func TestEnvelopeRejectsInvalidJSONItems(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	head := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"
	for name, c := range map[string]struct {
		payload string
		status  int
	}{
		"empty":       {"", 400},
		"not json":    {"hello", 400},
		"array":       {"[1,2]", 400},
		"null":        {"null", 400},
		"truncated":   {`{"a":`, 400},
		"too deep":    {strings.Repeat(`{"a":`, maxJSONDepth+1) + "1" + strings.Repeat("}", maxJSONDepth+1), 413},
		"many values": {`{"a":[` + strings.TrimSuffix(strings.Repeat("{},", maxJSONValues+1), ",") + `]}`, 413},
		"user_report": {"[]", 400},
	} {
		typ := "event"
		if name == "user_report" {
			typ = "user_report"
		}
		body := head + fmt.Sprintf(`{"type":%q,"length":%d}`, typ, len(c.payload)) + "\n" + c.payload + "\n"
		if rec := postEnvelope(h, strings.NewReader(body), goodAuth); rec.Code != c.status {
			t.Errorf("%s: status %d, want %d (%s)", name, rec.Code, c.status, rec.Body)
		}
	}
	if len(sink.items) != 0 || h.budget.used != 0 {
		t.Fatalf("leftovers: %d items, budget %d", len(sink.items), h.budget.used)
	}
	// A valid event records its estimated decoding cost.
	rec := postEnvelope(h, strings.NewReader(head+`{"type":"event"}`+"\n"+`{"a":[1,2,3],"b":{"c":"d"}}`+"\n"), goodAuth)
	if rec.Code != 200 || len(sink.items) != 1 || sink.items[0].Cost <= sink.items[0].Size {
		t.Fatalf("valid event: %d %+v", rec.Code, sink.items)
	}
}

// hold starts a request whose body blocks until the returned func is called.
func hold(t *testing.T, h *Handler, remote string) (release func(), done chan int) {
	t.Helper()
	pr, pw := io.Pipe()
	done = make(chan int, 1)
	req := httptest.NewRequest("POST", "/api/1/envelope/", pr)
	req.SetPathValue("project_id", "1")
	req.RemoteAddr = remote
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=good")
	go func() {
		rec := httptest.NewRecorder()
		h.Envelope(rec, req)
		done <- rec.Code
	}()
	pw.Write([]byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"))
	return func() { pw.Close() }, done
}

func TestConcurrentRequestLimit(t *testing.T) {
	h, _ := testHandler(t, Limits{Concurrency: 3, ConcurrencyPerIP: 2, ConcurrencyPerProject: 3})
	postFrom := func(remote string) int {
		req := httptest.NewRequest("POST", "/api/1/envelope/", strings.NewReader(`{}`+"\n"))
		req.SetPathValue("project_id", "1")
		req.RemoteAddr = remote
		req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=good")
		rec := httptest.NewRecorder()
		h.Envelope(rec, req)
		return rec.Code
	}
	r1, d1 := hold(t, h, "10.0.0.1:1000")
	r2, d2 := hold(t, h, "10.0.0.1:1001")
	time.Sleep(50 * time.Millisecond)
	if code := postFrom("10.0.0.1:1002"); code != http.StatusTooManyRequests {
		t.Fatalf("third request from one address: %d", code)
	}
	r3, d3 := hold(t, h, "10.0.0.2:1000")
	time.Sleep(50 * time.Millisecond)
	if code := postFrom("10.0.0.3:1000"); code != http.StatusTooManyRequests {
		t.Fatalf("request beyond the instance limit: %d", code)
	}
	for _, r := range []func(){r1, r2, r3} {
		r()
	}
	for _, d := range []chan int{d1, d2, d3} {
		<-d
	}
	if code := postFrom("10.0.0.1:1003"); code != http.StatusOK {
		t.Fatalf("after the others finished: %d", code)
	}
}

func TestBrotliWindowIsCharged(t *testing.T) {
	var b bytes.Buffer
	bw := brotli.NewWriterOptions(&b, brotli.WriterOptions{Quality: 5, LGWin: 24})
	bw.Write([]byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n" + `{"type":"event"}` + "\n{}\n"))
	bw.Close()
	hdr := map[string]string{"X-Sentry-Auth": "Sentry sentry_key=good", "Content-Encoding": "br"}
	// A 16 MiB window never fits a client's quarter of a 32 MiB budget.
	h, _ := testHandler(t, Limits{Memory: 32 << 20})
	if rec := postEnvelope(h, bytes.NewReader(b.Bytes()), hdr); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("16 MiB window, 32 MiB budget: %d %s", rec.Code, rec.Body)
	}
	h, _ = testHandler(t, Limits{Memory: 72 << 20})
	if rec := postEnvelope(h, bytes.NewReader(b.Bytes()), hdr); rec.Code != http.StatusOK || h.budget.used != 0 {
		t.Fatalf("72 MiB budget: %d, budget %d", rec.Code, h.budget.used)
	}
	// /store/ too: 413, not a 429 the SDK would retry forever.
	var sb bytes.Buffer
	sw := brotli.NewWriterOptions(&sb, brotli.WriterOptions{Quality: 5, LGWin: 24})
	sw.Write([]byte(`{"message":"hi"}`))
	sw.Close()
	h, _ = testHandler(t, Limits{Memory: 32 << 20})
	if rec := post(h.Store, "/api/1/store/", bytes.NewReader(sb.Bytes()), hdr); rec.Code != http.StatusRequestEntityTooLarge || h.budget.used != 0 {
		t.Fatalf("/store/ with a 16 MiB window: %d %s, budget %d", rec.Code, rec.Body, h.budget.used)
	}
}

func TestLinePayloadIsReservedWhileReading(t *testing.T) {
	// An event without length is charged as it is read, not afterwards.
	h, _ := testHandler(t, Limits{Memory: 256 << 10})
	body := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n" + `{"type":"event"}` + "\n" +
		`{"a":"` + strings.Repeat("x", 512<<10) + `"}` + "\n"
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	rec := postEnvelope(h, strings.NewReader(body), goodAuth)
	runtime.ReadMemStats(&after)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d", rec.Code)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 640<<10 {
		t.Fatalf("buffered %d KB beyond the budget", alloc>>10)
	}
	if h.budget.used != 0 {
		t.Fatalf("budget %d", h.budget.used)
	}
}

func TestSlowBodyIsCutOff(t *testing.T) {
	old := bodyGrace
	bodyGrace = 300 * time.Millisecond
	defer func() { bodyGrace = old }()
	h, _ := testHandler(t, Limits{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("project_id", "1")
		h.Envelope(w, r)
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n" + `{"type":"event","length":100}` + "\n{"))
	req, _ := http.NewRequest("POST", srv.URL+"/api/1/envelope/", pr)
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=good")
	client := &http.Client{Timeout: 5 * time.Second}
	start := time.Now()
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("stalled body held the request for %v (%v)", took, err)
	}
	if err == nil && resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("status %d", resp.StatusCode)
	}
	deadline := time.Now().Add(2 * time.Second)
	for h.budget.used != 0 || h.limiter.total != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("budget %d, requests %d after the cut-off", h.budget.used, h.limiter.total)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBodyDeadlineBeforeOrphanAge(t *testing.T) {
	// The spool GC must never see a file that an upload is still writing.
	if headerGrace+maxBodyTime >= orphanAge {
		t.Fatalf("headerGrace + maxBodyTime %v >= orphanAge %v", headerGrace+maxBodyTime, orphanAge)
	}
}

func TestStoreDoesNotDecodeTheEvent(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	// 45,000 small objects (~350 KB): decoded into maps this takes about 12 MB.
	ev := `{"message":"many values","extra":{"list":[` + strings.TrimSuffix(strings.Repeat(`{"a":1},`, 45_000), ",") + `]}}`
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	zw.Write([]byte(ev))
	zw.Close()
	legacy := base64.StdEncoding.EncodeToString(zb.Bytes())
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	rec := post(h.Store, "/api/1/store/", strings.NewReader(legacy), goodAuth)
	runtime.ReadMemStats(&after)
	if rec.Code != 200 || len(sink.items) != 1 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 6<<20 {
		t.Fatalf("store allocated %d MB for a %d KB event", alloc>>20, len(ev)>>10)
	}
	if h.budget.used != 0 {
		t.Fatalf("budget %d", h.budget.used)
	}
}

func TestStoreAddsEventID(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	for _, body := range []string{`{}`, ` { "message" : "x" } `, `{"event_id":"","type":"transaction"}`} {
		rec := post(h.Store, "/api/1/store/", strings.NewReader(body), goodAuth)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
		it := sink.items[len(sink.items)-1]
		var got struct {
			EventID string `json:"event_id"`
		}
		if err := json.Unmarshal(it.Payload, &got); err != nil || got.EventID != it.EventID || len(it.EventID) != 32 {
			t.Fatalf("%s: payload %s, id %q (%v)", body, it.Payload, it.EventID, err)
		}
	}
	if sink.items[2].Kind != "transaction" {
		t.Fatalf("kind %s", sink.items[2].Kind)
	}
	if rec := post(h.Store, "/api/1/store/", strings.NewReader(`[1]`), goodAuth); rec.Code != 400 {
		t.Fatalf("array: %d", rec.Code)
	}
}

func TestClientIPFromProxy(t *testing.T) {
	h := NewHandler(nil, &fakeSink{}, Limits{}, true)
	req := httptest.NewRequest("POST", "/api/1/envelope/", nil)
	req.RemoteAddr = "10.0.0.9:4000"
	// The client forges the left part; our proxy appends the real address.
	req.Header.Add("X-Forwarded-For", "1.2.3.4, 5.6.7.8")
	req.Header.Add("X-Forwarded-For", "198.51.100.7")
	if ip := h.clientIP(req); ip != "198.51.100.7" {
		t.Fatalf("client ip %q", ip)
	}
	req.Header.Del("X-Forwarded-For")
	req.Header.Set("X-Real-IP", "not an ip")
	if ip := h.clientIP(req); ip != "10.0.0.9" {
		t.Fatalf("invalid X-Real-IP: %q", ip)
	}
	// Limits group IPv6 addresses by /64.
	if limitKey("2001:db8:1:2:aaaa::1") != limitKey("2001:db8:1:2:bbbb::2") || limitKey("2001:db8:1:3::1") == limitKey("2001:db8:1:2::1") {
		t.Fatal("IPv6 not grouped by /64")
	}
	if limitKey("192.0.2.1") == limitKey("192.0.2.2") {
		t.Fatal("IPv4 addresses grouped")
	}
}

// holdUnauth starts a request without a key whose body stalls after data.
func holdUnauth(t *testing.T, h *Handler, remote, encoding string, data []byte) (release func(), done chan int) {
	t.Helper()
	pr, pw := io.Pipe()
	done = make(chan int, 1)
	req := httptest.NewRequest("POST", "/api/1/envelope/", pr)
	req.SetPathValue("project_id", "1")
	req.RemoteAddr = remote
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	go func() {
		rec := httptest.NewRecorder()
		h.Envelope(rec, req)
		done <- rec.Code
	}()
	go pw.Write(data)
	return func() { pw.Close() }, done
}

func TestUnauthenticatedRequestsHoldLittle(t *testing.T) {
	h, _ := testHandler(t, Limits{Concurrency: 8, ConcurrencyPerIP: 8, Memory: 4 << 20})
	var releases []func()
	var dones []chan int
	// Stalled requests without a key, before their envelope header ends.
	for i := 0; i < 8; i++ {
		r, d := holdUnauth(t, h, fmt.Sprintf("10.0.1.%d:1000", i), "", []byte("{"))
		releases, dones = append(releases, r), append(dones, d)
	}
	time.Sleep(100 * time.Millisecond)
	if h.budget.used != 0 {
		t.Fatalf("unauthenticated requests hold %d bytes of the budget", h.budget.used)
	}
	// They hold only the few unauthenticated slots: keyed requests still get in.
	if rec := postEnvelope(h, strings.NewReader(`{}`+"\n"), goodAuth); rec.Code != http.StatusOK {
		t.Fatalf("keyed request while unauthenticated ones stall: %d", rec.Code)
	}
	for _, r := range releases {
		r()
	}
	for _, d := range dones {
		<-d
	}
	if h.budget.used != 0 || h.limiter.total != 0 || h.preAuth.total != 0 {
		t.Fatalf("leftovers: budget %d, slots %d/%d", h.budget.used, h.limiter.total, h.preAuth.total)
	}
}

func TestBrotliNeedsTheKeyInTheHeader(t *testing.T) {
	h, _ := testHandler(t, Limits{})
	// 0x0F declares a 16 MiB window; without a key it must cost nothing.
	r, d := holdUnauth(t, h, "10.0.2.1:1000", "br", []byte{0x0f})
	code := <-d
	r()
	if code != http.StatusUnsupportedMediaType || h.budget.used != 0 {
		t.Fatalf("brotli without key: %d, budget %d", code, h.budget.used)
	}
}

func TestEnvelopeHeaderLimit(t *testing.T) {
	h, _ := testHandler(t, Limits{})
	hdr := `{"dsn":"https://good@faultline.test/1","sdk":{"x":"` + strings.Repeat("x", maxEnvelopeHeader) + `"}}`
	if rec := postEnvelope(h, strings.NewReader(hdr+"\n"), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("large envelope header: %d", rec.Code)
	}
	if maxEnvelopeHeader > 8<<10 {
		t.Fatalf("maxEnvelopeHeader %d", maxEnvelopeHeader)
	}
}

func TestBudgetSharePerClientAndProject(t *testing.T) {
	b := newBudget(400)
	if !b.take(100, "a", 1) {
		t.Fatal("first take")
	}
	if b.take(1, "a", 2) {
		t.Fatal("client over its quarter")
	}
	if b.take(1, "b", 1) {
		t.Fatal("project over its quarter")
	}
	if !b.take(100, "b", 2) {
		t.Fatal("other client and project")
	}
	b.give(100, "a", 1)
	if !b.take(100, "a", 1) || b.used != 200 {
		t.Fatalf("after give: used %d", b.used)
	}
}

func TestStoreChargesWhatItReads(t *testing.T) {
	// A small event must not need the worst case of a 1 MiB event.
	h, sink := testHandler(t, Limits{Memory: 1 << 20})
	if rec := post(h.Store, "/api/1/store/", strings.NewReader(`{"message":"small"}`), goodAuth); rec.Code != 200 || len(sink.items) != 1 {
		t.Fatalf("small event with a 1 MiB budget: %d %s", rec.Code, rec.Body)
	}
	if h.budget.used != 0 {
		t.Fatalf("budget %d", h.budget.used)
	}
}

func TestEnvelopeHeaderGrace(t *testing.T) {
	oldH, oldB := headerGrace, bodyGrace
	headerGrace, bodyGrace = 300*time.Millisecond, time.Minute
	defer func() { headerGrace, bodyGrace = oldH, oldB }()
	h, _ := testHandler(t, Limits{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("project_id", "1")
		h.Envelope(w, r)
	}))
	defer srv.Close()
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte(`{"dsn":"https://good@faultline.test/1"`)) // header never ends
	req, _ := http.NewRequest("POST", srv.URL+"/api/1/envelope/", pr)
	client := &http.Client{Timeout: 5 * time.Second}
	start := time.Now()
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("header stalled for %v (%v)", took, err)
	}
}

// holdProject is hold for another project (key "good<project>").
func holdProject(t *testing.T, h *Handler, remote string, project int64) (release func(), done chan int) {
	t.Helper()
	pr, pw := io.Pipe()
	done = make(chan int, 1)
	req := httptest.NewRequest("POST", fmt.Sprintf("/api/%d/envelope/", project), pr)
	req.SetPathValue("project_id", fmt.Sprint(project))
	req.RemoteAddr = remote
	req.Header.Set("X-Sentry-Auth", fmt.Sprintf("Sentry sentry_key=good%d", project))
	go func() {
		rec := httptest.NewRecorder()
		h.Envelope(rec, req)
		done <- rec.Code
	}()
	// A rejected request never reads its body: do not block on it.
	go pw.Write([]byte(`{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"))
	return func() { pw.Close() }, done
}

func TestConcurrentRequestLimitPerProject(t *testing.T) {
	h, _ := testHandler(t, Limits{Concurrency: 8, ConcurrencyPerIP: 8})
	if h.limits.ConcurrencyPerProject != 2 {
		t.Fatalf("default per project: %d, want a quarter", h.limits.ConcurrencyPerProject)
	}
	exp := time.Now().Add(time.Hour)
	h.keys["good1"] = keyEntry{projectID: 1, active: true, found: true, expires: exp}
	h.keys["good2"] = keyEntry{projectID: 2, active: true, found: true, expires: exp}
	// Slow uploads from several addresses with one project's DSN hold
	// only that project's share.
	r1, d1 := holdProject(t, h, "10.0.0.1:1000", 1)
	r2, d2 := holdProject(t, h, "10.0.0.2:1000", 1)
	time.Sleep(50 * time.Millisecond)
	r3, d3 := holdProject(t, h, "10.0.0.3:1000", 1)
	if code := <-d3; code != http.StatusTooManyRequests {
		t.Fatalf("third request of one project: %d", code)
	}
	r3()
	// Another project still gets a slot.
	r4, d4 := holdProject(t, h, "10.0.0.3:1000", 2)
	time.Sleep(50 * time.Millisecond)
	for _, r := range []func(){r1, r2, r4} {
		r()
	}
	for _, d := range []chan int{d1, d2, d4} {
		if code := <-d; code != http.StatusOK {
			t.Fatalf("held request: %d", code)
		}
	}
	h.limiter.mu.Lock()
	defer h.limiter.mu.Unlock()
	if h.limiter.total != 0 || len(h.limiter.ips) != 0 || len(h.limiter.projects) != 0 {
		t.Fatalf("slots not released: total %d, ips %v, projects %v", h.limiter.total, h.limiter.ips, h.limiter.projects)
	}
}

func TestItemLengthMustBeAWholeNumber(t *testing.T) {
	h, sink := testHandler(t, Limits{})
	head := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"
	for _, l := range []string{`"2"`, `"NaN"`, `"Infinity"`, `-1`, `-0.5`, `1.5`, `1e300`, `true`, `[2]`} {
		for _, typ := range []string{"event", "session"} {
			body := head + `{"type":"` + typ + `","length":` + l + `}` + "\n{}\n"
			rec := postEnvelope(h, strings.NewReader(body), goodAuth)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s length %s: %d %s", typ, l, rec.Code, rec.Body)
			}
		}
	}
	for _, l := range []string{`2`, `2.0`, `null`} {
		body := head + `{"type":"event","length":` + l + `}` + "\n{}\n"
		if rec := postEnvelope(h, strings.NewReader(body), goodAuth); rec.Code != http.StatusOK {
			t.Errorf("length %s: %d %s", l, rec.Code, rec.Body)
		}
	}
	if len(sink.items) != 3 || h.budget.used != 0 {
		t.Fatalf("%d items, budget %d", len(sink.items), h.budget.used)
	}
}

// failingSpool is a sink whose spool files fail like a full or broken disk.
type failingSpool struct {
	fakeSink
	create bool // SpoolFile fails, not Write
}

type failingWriter struct{ SpoolWriter }

func (failingWriter) Write([]byte) (int, error) {
	return 0, &os.PathError{Op: "write", Path: "/var/lib/faultline/spool/secret.tmp", Err: syscall.ENOSPC}
}

func (f *failingSpool) SpoolFile(project int64) (SpoolWriter, error) {
	if f.create {
		return nil, &os.PathError{Op: "open", Path: "/var/lib/faultline/spool/secret.tmp", Err: syscall.EIO}
	}
	w, err := f.q.SpoolFile(project)
	if err != nil {
		return nil, err
	}
	return failingWriter{w}, nil
}

func TestSpoolWriteErrorsAreNotShown(t *testing.T) {
	head := `{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc"}` + "\n"
	for _, create := range []bool{false, true} {
		for _, att := range []string{`{"type":"attachment","length":3}` + "\nabc\n", `{"type":"attachment"}` + "\nabc\n"} {
			h, base := testHandler(t, Limits{})
			sink := &failingSpool{fakeSink: *base, create: create}
			h.sink = sink
			rec := postEnvelope(h, strings.NewReader(head+att), goodAuth)
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
				t.Fatalf("create %v: %d %s", create, rec.Code, rec.Body)
			}
			if msg := rec.Body.String() + rec.Header().Get("X-Sentry-Error"); strings.Contains(msg, "spool") || strings.Contains(msg, "/var") {
				t.Fatalf("spool path in the answer: %s", msg)
			}
			if files := sink.files(t); len(files) != 0 || h.budget.used != 0 {
				t.Fatalf("leftovers: files %v, budget %d", files, h.budget.used)
			}
		}
	}
}
