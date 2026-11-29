package sourcemap

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"faultline/internal/testutil"
)

func TestMapCacheBoundedBySize(t *testing.T) {
	old := mapCacheBytes
	mapCacheBytes = 2000
	t.Cleanup(func() { mapCacheBytes = old })

	s := NewService(nil)
	load := func(content int) func() ([]byte, error) {
		return func() ([]byte, error) {
			return []byte(fmt.Sprintf(`{"version":3,"sources":["a.js"],"sourcesContent":[%q],"names":[],"mappings":"AAAA"}`,
				strings.Repeat("x", content))), nil
		}
	}
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := s.loadMap(ctx, fmt.Sprintf("f:%d", i), load(600)); err != nil {
			t.Fatal(err)
		}
	}
	if s.lru.Len() > 3 || s.lruBytes > mapCacheBytes {
		t.Fatalf("cache holds %d maps, %d bytes", s.lru.Len(), s.lruBytes)
	}
	if _, ok := s.maps["f:4"]; !ok {
		t.Fatal("most recent map not cached")
	}
	// A map larger than the whole budget is not kept; only the failure is
	// cached, so it is not parsed again for every frame.
	if m, err := s.loadMap(ctx, "big", load(5000)); !errors.Is(err, errMapUnusable) || m != nil {
		t.Fatalf("oversized map: %v", err)
	}
	if e, ok := s.maps["big"]; !ok || e.Value.(*lruEntry).m != nil || s.lruBytes > mapCacheBytes {
		t.Fatalf("oversized map cached (%d bytes)", s.lruBytes)
	}
}

func zipBundle(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var man strings.Builder
	man.WriteString(`{"files":{`)
	i := 0
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
		if i > 0 {
			man.WriteString(",")
		}
		fmt.Fprintf(&man, `%q:{"url":"~/%s","type":"minified_source"}`, name, name)
		i++
	}
	man.WriteString(`}}`)
	w, _ := zw.Create("manifest.json")
	w.Write([]byte(man.String()))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestStoreBundleLimits(t *testing.T) {
	pool := testutil.DB(t)
	ctx := context.Background()
	var org int64
	if err := pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ('acme', 'Acme') RETURNING id`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	s := NewService(pool)

	// Decompression bomb: a few KB of zip expanding to 40 MB.
	bomb := zipBundle(t, map[string][]byte{"a.js": make([]byte, 20<<20), "b.js": make([]byte, 20<<20)})
	err := s.StoreBundle(ctx, org, "bomb", nil, "1.0", "", "bundle", bomb)
	if err == nil || !strings.Contains(err.Error(), "decompressed size") {
		t.Fatalf("bomb accepted: %v (zip %d bytes)", err, len(bomb))
	}

	many := map[string][]byte{}
	for i := 0; i <= maxBundleFiles; i++ {
		many[fmt.Sprintf("f%d.js", i)] = nil
	}
	if err := s.StoreBundle(ctx, org, "many", nil, "1.0", "", "bundle", zipBundle(t, many)); err == nil {
		t.Fatal("bundle with too many files accepted")
	}

	if err := s.StoreBundle(ctx, org, "ok", nil, "1.0", "", "bundle", zipBundle(t, map[string][]byte{"app.js": []byte("x()")})); err != nil {
		t.Fatal(err)
	}
	var n int
	pool.QueryRow(ctx, `SELECT count(*) FROM artifact_files`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d files stored, want 1", n)
	}
}
