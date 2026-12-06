package ingest

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestModuleVersion(t *testing.T) {
	cases := []struct{ eco, in, want string }{
		{"PyPI", "2.31.0", "2.31.0"},
		{"PyPI", "1.0.0rc1", "1.0.0rc1"},
		{"npm", "^4.17.20", ""},
		{"npm", "~1.2.3", ""},
		{"npm", ">=1 <2", ""},
		{"npm", "*", ""},
		{"npm", "latest", ""},
		{"npm", "file:../lib", ""},
		{"npm", "4.17.20", "4.17.20"},
		{"Go", "v0.29.0", "v0.29.0"},
		{"Go", "(devel)", ""},
		{"Packagist", "v5.4.0", "5.4.0"},
		{"Packagist", "dev-main", ""},
		{"Maven", "6.1.2.Final", "6.1.2.Final"},
		{"RubyGems", "", ""},
	}
	for _, c := range cases {
		if got := ModuleVersion(c.eco, c.in); got != c.want {
			t.Errorf("ModuleVersion(%s, %q) = %q, want %q", c.eco, c.in, got, c.want)
		}
	}
	for platform, want := range map[string]string{"python": "PyPI", "node": "npm", "javascript": "npm", "php": "Packagist",
		"java": "Maven", "ruby": "RubyGems", "go": "Go", "csharp": "", "cocoa": "", "other": ""} {
		if got := ModuleEcosystem(platform); got != want {
			t.Errorf("ModuleEcosystem(%s) = %q, want %q", platform, got, want)
		}
	}
}

func TestModuleTracker(t *testing.T) {
	e := newQueueEnv(t, QueueOptions{})
	ctx := context.Background()
	p := NewProcessor(e.pool)
	tr := NewModuleTracker(e.pool)
	now := time.Now()
	tr.now = func() time.Time { return now }
	p.Modules = tr
	n := 0
	send := func(platform, release, modules string) {
		t.Helper()
		n++
		id := fmt.Sprintf("%032x", n)
		ev := fmt.Sprintf(`{"event_id":%q,"platform":%q,"release":%q,"modules":%s,"exception":{"values":[{"type":"E","value":"x"}]}}`,
			id, platform, release, modules)
		if err := p.Process(ctx, Job{Kind: "event", ProjectID: e.project, EventID: id, Payload: []byte(ev), Received: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() int { return e.count(`SELECT count(*) FROM event_modules`) }

	send("python", "shop@1.0", `{"Django":"4.2.0","requests":"2.31.0","bad name":"1.0","weird":"^1.0"}`)
	send("python", "shop@1.0", `{"requests":"2.31.0","Django":"4.2.0","bad name":"1.0","weird":"^1.0"}`) // same set
	send("csharp", "shop@1.0", `{"System.Text.Json":"8.0.0.0"}`)                                         // not matched
	send("python", "shop@1.0", `[]`)                                                                     // malformed
	if rows() != 0 {
		t.Fatal("modules written on the ingest path")
	}
	if len(tr.pending) != 1 {
		t.Fatalf("pending sets: %d", len(tr.pending))
	}
	// Off by default: nothing is stored, and the set is kept for the next
	// flush, so switching the setting on takes effect right away.
	if err := tr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if rows() != 0 {
		t.Fatal("modules stored for a project without the passive SBOM")
	}
	send("python", "shop@1.0", `{"Django":"4.2.0","requests":"2.31.0","bad name":"1.0","weird":"^1.0"}`)
	if _, err := e.pool.Exec(ctx, `UPDATE projects SET passive_sbom = true`); err != nil {
		t.Fatal(err)
	}
	if err := tr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.count(`SELECT count(*) FROM event_modules WHERE ecosystem='PyPI' AND release='shop@1.0'
		AND ((name='Django' AND version='4.2.0') OR (name='requests' AND version='2.31.0'))`); got != 2 || rows() != 2 {
		t.Fatalf("rows after flush: %d of %d", got, rows())
	}

	// An unchanged set is not written again within moduleRewrite.
	if _, err := e.pool.Exec(ctx, `DELETE FROM event_modules`); err != nil {
		t.Fatal(err)
	}
	send("python", "shop@1.1", `{"requests":"2.31.0","Django":"4.2.0","bad name":"1.0","weird":"^1.0"}`)
	if err := tr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if rows() != 0 {
		t.Fatal("unchanged set rewritten")
	}
	// After it, last_seen and the release move on.
	now = now.Add(moduleRewrite + time.Minute)
	send("python", "shop@1.1", `{"requests":"2.31.0","Django":"4.2.0","bad name":"1.0","weird":"^1.0"}`)
	if err := tr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.count(`SELECT count(*) FROM event_modules WHERE release='shop@1.1'`); got != 2 {
		t.Fatalf("rewritten rows: %d", got)
	}

	// An upgrade is a new set: the new version is added next to the old one.
	send("python", "shop@1.2", `{"requests":"2.32.0","Django":"4.2.0"}`)
	if err := tr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.count(`SELECT count(*) FROM event_modules WHERE name='requests'`); got != 2 {
		t.Fatalf("requests versions: %d", got)
	}
	var first, last time.Time
	if err := e.pool.QueryRow(ctx, `SELECT first_seen, last_seen FROM event_modules WHERE name='Django'`).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if !last.After(first) {
		t.Fatalf("Django first %v last %v", first, last)
	}

	// Deleted projects are skipped instead of failing the flush.
	if _, err := e.pool.Exec(ctx, `DELETE FROM projects`); err != nil {
		t.Fatal(err)
	}
	tr.Observe(e.project, "node", "", now, map[string]any{"lodash": "4.17.20"})
	if err := tr.Flush(ctx); err != nil {
		t.Fatal(err)
	}
}

// Observing an already known set must stay cheap: no allocations.
func TestModuleTrackerObserveKnownSetAllocs(t *testing.T) {
	tr := NewModuleTracker(nil)
	mods := map[string]any{}
	for i := 0; i < 200; i++ {
		mods[fmt.Sprintf("pkg-%d", i)] = "1.0.0"
	}
	ts := time.Now()
	tr.Observe(1, "python", "r1", ts, mods)
	allocs := testing.AllocsPerRun(100, func() { tr.Observe(1, "python", "r1", ts, mods) })
	if allocs > 0 {
		t.Fatalf("%.1f allocations per known set", allocs)
	}
}
