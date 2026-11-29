package ingest

import (
	"context"
	"fmt"
	"sort"
	"testing"
)

func TestProcessNullPayload(t *testing.T) {
	p := NewProcessor(nil)
	for _, kind := range []string{"event", "transaction", "feedback"} {
		if err := p.Process(context.Background(), Job{Kind: kind, ProjectID: 1, EventID: "abc", Payload: []byte("null")}); err == nil {
			t.Errorf("%s: null payload accepted", kind)
		}
	}
}

type panicSymbolicator struct{}

func (panicSymbolicator) Symbolicate(context.Context, int64, map[string]any) { panic("boom") }

func TestWorkerRecoversFromPanic(t *testing.T) {
	p := NewProcessor(nil)
	p.Symbolicator = panicSymbolicator{}
	j := Job{Kind: "event", ProjectID: 1, Payload: []byte(`{}`)}
	if err := p.safely(j, func() error { return p.Process(context.Background(), j) }); err == nil {
		t.Fatal("panic not reported as error")
	}
}

func TestBatchLockOrder(t *testing.T) {
	ev := func(project, issue int64, fp string) *prepared {
		return &prepared{job: Job{ProjectID: project}, n: &Normalized{Type: "error", Fingerprint: fp}, issueID: issue}
	}
	tx := &prepared{job: Job{ProjectID: 1}, n: &Normalized{Type: "transaction"}}
	items := []*prepared{tx, ev(1, 0, "a"), ev(2, 5, "a"), ev(1, 9, "b"), ev(1, 3, "z"), ev(1, 0, "0")}
	sort.SliceStable(items, func(a, b int) bool { return items[a].lockBefore(items[b]) })
	// Project 1: existing issues by id (not fingerprint), then new issues
	// (they lock the project row), then items without issue; then project 2.
	want := []string{"1/3/z", "1/9/b", "1/0/0", "1/0/a", "1/0/", "2/5/a"}
	for i, it := range items {
		fp := ""
		if it.updatesIssue() {
			fp = it.n.Fingerprint
		}
		if got := fmt.Sprintf("%d/%d/%s", it.job.ProjectID, it.issueID, fp); got != want[i] {
			t.Fatalf("position %d: %s, want %s", i, got, want[i])
		}
	}
}
