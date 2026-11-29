package server

import (
	"context"
	"strings"
	"testing"

	"faultline/internal/config"
	"faultline/internal/ingest"
	"faultline/internal/testutil"
)

func TestSeedDemo(t *testing.T) {
	pool := testutil.DB(t)
	ctx := context.Background()
	proc := ingest.NewProcessor(pool)
	s := New(&config.Config{BaseURL: "http://faultline.test"}, pool, ingest.NewHandler(pool, newTestQueue(t, pool), ingest.Limits{}, false))
	proc.Hook = s
	if err := s.SeedDemo(ctx, proc); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, q := range []string{"projects", "issues", "events", "transactions", "user_reports", "issue_activity", "users", "alert_rules"} {
		var n int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		counts[q] = n
	}
	if counts["projects"] != 2 || counts["issues"] != len(demoIssues) || counts["events"] < 800 || counts["transactions"] < 1000 ||
		counts["user_reports"] != 3 || counts["users"] != 3 || counts["alert_rules"] != 1 {
		t.Fatalf("counts %v", counts)
	}
	var statuses string
	pool.QueryRow(ctx, `SELECT string_agg(DISTINCT status || '/' || substatus, ',' ORDER BY status || '/' || substatus) FROM issues`).Scan(&statuses)
	for _, want := range []string{"ignored/", "resolved/", "unresolved/regressed"} {
		if !strings.Contains(statuses, want) {
			t.Fatalf("statuses %q lack %q", statuses, want)
		}
	}
	// Seeding twice is a no-op.
	if err := s.SeedDemo(ctx, proc); err != nil {
		t.Fatal(err)
	}
	var projects int
	pool.QueryRow(ctx, `SELECT count(*) FROM projects`).Scan(&projects)
	if projects != 2 {
		t.Fatalf("seeded twice: %d projects", projects)
	}
}
