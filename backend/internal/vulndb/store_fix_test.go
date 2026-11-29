package vulndb

import (
	"context"
	"errors"
	"testing"

	"faultline/internal/vuln"
)

func TestStoreReplaceAndDeleteUnderLock(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	doc := sbomDoc("4.17.20")
	s, err := vuln.ParseSBOM(doc)
	e.must(err)
	first, err := e.svc.Store(ctx, e.project, "1.0", true, false, s, doc, 0)
	e.must(err)
	// Without replace an existing version is left alone.
	if _, err := e.svc.Store(ctx, e.project, "1.0", true, false, s, doc, 0); !errors.Is(err, ErrVersionExists) {
		t.Fatalf("store existing version: %v", err)
	}
	again, err := e.svc.Store(ctx, e.project, "1.0", true, true, s, doc, 0)
	e.must(err)
	if again != first {
		t.Fatalf("replace created a new row %d (was %d)", again, first)
	}
	second, err := e.svc.Store(ctx, e.project, "2.0", true, false, s, doc, 0)
	e.must(err)
	_, err = e.svc.Analyze(ctx, second)
	e.must(err)
	// Deleting the latest version hands over to the remaining one.
	e.must(e.svc.DeleteSBOM(ctx, e.project, second))
	var latest int64
	e.must(e.pool.QueryRow(ctx, `SELECT id FROM sboms WHERE project_id=$1 AND is_latest`, e.project).Scan(&latest))
	if latest != first {
		t.Fatalf("latest %d, want %d", latest, first)
	}
	e.must(e.svc.DeleteSBOM(ctx, e.project, first))
	if _, err := e.svc.Analyze(ctx, first); err == nil {
		t.Fatal("analyzing a deleted SBOM succeeded")
	}
}
