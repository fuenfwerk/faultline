package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLiveHub(t *testing.T) {
	h := newLiveHub()
	a, cancelA := h.subscribe(1)
	b, cancelB := h.subscribe(2)
	defer cancelB()

	h.publish(1, liveEvent{Type: "event", ProjectID: 7})
	if got := <-a; got.ProjectID != 7 {
		t.Fatalf("got %+v", got)
	}
	select {
	case got := <-b:
		t.Fatalf("other organization received %+v", got)
	default:
	}

	// A full subscriber does not block publishers.
	for range 100 {
		h.publish(1, liveEvent{Type: "event"})
	}
	if len(a) != cap(a) {
		t.Fatalf("buffer %d/%d", len(a), cap(a))
	}

	cancelA()
	cancelA() // idempotent
	h.publish(1, liveEvent{Type: "event"})

	h.close()
	if _, ok := <-b; ok {
		t.Fatal("stream not closed on shutdown")
	}
	c, _ := h.subscribe(1)
	if _, ok := <-c; ok {
		t.Fatal("subscribe after close must return a closed stream")
	}
}

// liveStream opens the SSE endpoint as the given user and returns decoded events.
func (e *env) liveStream(u *User, role string) <-chan liveEvent {
	e.t.Helper()
	org := *e.org
	org.Role = role
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), userKey, u)
		e.s.uiLive(w, r.WithContext(context.WithValue(ctx, orgCtxKey{}, &org)))
	}))
	resp, err := http.Get(srv.URL)
	e.must(err)
	e.t.Cleanup(func() {
		resp.Body.Close()
		srv.Close()
	})
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		e.t.Fatalf("content type %q", ct)
	}
	out := make(chan liveEvent, 50)
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "retry:") {
				close(ready)
			}
			if data, ok := strings.CutPrefix(line, "data: "); ok {
				var ev liveEvent
				json.Unmarshal([]byte(data), &ev)
				out <- ev
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		e.t.Fatal("stream did not start")
	}
	return out
}

func TestLiveStream(t *testing.T) {
	e := newEnv(t)
	owner := e.liveStream(e.owner, "owner")
	member := e.liveStream(e.member, "member") // no team, so no access to the project

	id, _ := e.send(ev{fingerprint: "a", level: "error"})
	got := receive(t, owner)
	if got.Type != "event" || got.State != "new" || got.ProjectID != e.project || got.IssueIDs[0] != id {
		t.Fatalf("got %+v", got)
	}
	if got.Issue == nil || got.Issue.ShortID != "WEB-1" || got.Issue.Project != "Web" || got.Issue.Level != "error" {
		t.Fatalf("toast data %+v", got.Issue)
	}

	// Ongoing events carry no toast data.
	e.send(ev{fingerprint: "a"})
	if got := receive(t, owner); got.State != "ongoing" || got.Issue != nil {
		t.Fatalf("got %+v", got)
	}

	// Workflow changes are announced as issue updates.
	e.update([]int64{id}, issueUpdate{Status: "resolved"})
	if got := receive(t, owner); got.Type != "issue" || got.IssueIDs[0] != id {
		t.Fatalf("got %+v", got)
	}

	expectNone(t, member)
}

func TestLiveStreamEndsOnShutdown(t *testing.T) {
	e := newEnv(t)
	done := make(chan struct{})
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	ctx := context.WithValue(r.Context(), userKey, e.owner)
	r = r.WithContext(context.WithValue(ctx, orgCtxKey{}, e.org))
	go func() {
		e.s.uiLive(rec, r)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	e.s.CloseLive()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream kept running after CloseLive")
	}
}
