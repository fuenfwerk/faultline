package server

import (
	"context"
	"slices"
	"testing"
)

func TestIssueEventsSort(t *testing.T) {
	e := newEnv(t)
	var issueID int64
	for range 3 {
		issueID, _ = e.send(ev{fingerprint: "sorted"})
	}
	ctx := context.Background()
	newest, total, err := e.s.issueEvents(ctx, issueID, "", "time", "desc", 10, 0)
	e.must(err)
	oldest, _, err := e.s.issueEvents(ctx, issueID, "", "time", "asc", 10, 0)
	e.must(err)
	if total != 3 || len(newest) != 3 || len(oldest) != 3 {
		t.Fatalf("got %d/%d/%d events, want 3", total, len(newest), len(oldest))
	}
	for i := range newest {
		if newest[i].ID != oldest[len(oldest)-1-i].ID {
			t.Fatalf("oldest-first is not the reverse of newest-first")
		}
	}
	if newest[0].ID < newest[2].ID {
		t.Fatalf("newest-first starts with the oldest event")
	}
}

func TestIssueSeen(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.owner)
	issueID, _ := e.send(ev{fingerprint: "seen"})

	type counts struct{ Unseen int }
	unseen := func() int {
		return decode[counts](t, e.call("GET", "/ui-api/orgs/acme/counts", sess, nil)).Unseen
	}
	if n := unseen(); n != 1 {
		t.Fatalf("unseen before opening = %d, want 1", n)
	}
	// The preview in the issue list loads the latest event without opening the issue.
	if rec := e.call("GET", "/ui-api/issues/"+itoa(issueID)+"/events/latest", sess, nil); rec.Code != 200 {
		t.Fatalf("latest event = %d, want 200", rec.Code)
	}
	if n := unseen(); n != 1 {
		t.Fatalf("unseen after preview = %d, want 1", n)
	}
	type detail struct{ Issue Issue }
	if got := decode[detail](t, e.call("GET", "/ui-api/issues/"+itoa(issueID), sess, nil)).Issue; got.HasSeen {
		t.Fatalf("first visit already reports the issue as seen")
	}
	if n := unseen(); n != 0 {
		t.Fatalf("unseen after opening = %d, want 0", n)
	}
	if got := decode[detail](t, e.call("GET", "/ui-api/issues/"+itoa(issueID), sess, nil)).Issue; !got.HasSeen {
		t.Fatalf("second visit does not report the issue as seen")
	}

	// A regression puts it back on the list.
	e.update([]int64{issueID}, issueUpdate{Status: "resolved"})
	e.send(ev{fingerprint: "seen"})
	if n := unseen(); n != 1 {
		t.Fatalf("unseen after regression = %d, want 1", n)
	}
}

func TestIssueEventsSortColumns(t *testing.T) {
	e := newEnv(t)
	sess := e.session(e.owner)
	var issueID int64
	for _, in := range []ev{
		{fingerprint: "cols", release: "b@2", environment: "staging", user: "zoe"},
		{fingerprint: "cols", release: "a@1", environment: "production", user: "adam"},
		{fingerprint: "cols"}, // no release, environment or user
	} {
		issueID, _ = e.send(in)
	}
	type list struct {
		Events []Event
		Total  int
	}
	get := func(query string) []Event {
		rec := e.call("GET", "/ui-api/issues/"+itoa(issueID)+"/events?"+query, sess, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", query, rec.Code, rec.Body)
		}
		return decode[list](t, rec).Events
	}
	cases := []struct {
		query string
		field func(Event) string
		want  []string
	}{
		{"sort=release&order=asc", func(e Event) string { return e.Release }, []string{"a@1", "b@2", ""}},
		{"sort=release&order=desc", func(e Event) string { return e.Release }, []string{"b@2", "a@1", ""}},
		{"sort=environment", func(e Event) string { return e.Environment }, []string{"production", "staging", ""}},
		{"sort=user&order=desc", func(e Event) string { return e.UserKey }, []string{"id:zoe", "id:adam", ""}},
		{"sort=bogus&order=sideways", func(e Event) string { return e.UserKey }, []string{"", "id:adam", "id:zoe"}}, // newest first
		{"sort=oldest", func(e Event) string { return e.UserKey }, []string{"id:zoe", "id:adam", ""}},
	}
	for _, c := range cases {
		var got []string
		for _, ev := range get(c.query) {
			got = append(got, c.field(ev))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.query, got, c.want)
		}
	}
}
