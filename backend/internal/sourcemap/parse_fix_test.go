package sourcemap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// indexedMap builds an indexed map with n sections on generated line 0,
// section i starting at column 10*i.
func indexedMap(n int) []byte {
	secs := make([]string, n)
	for i := range secs {
		secs[i] = fmt.Sprintf(`{"offset":{"line":0,"column":%d},"map":{"version":3,"sources":["s%d.js"],"names":[],"mappings":"AAAA,EAAE"}}`, 10*i, i)
	}
	return []byte(`{"version":3,"sections":[` + strings.Join(secs, ",") + `]}`)
}

func TestManySectionsOnOneLine(t *testing.T) {
	// Sorted once per line: thousands of sections on one line stay fast
	// (the old per-section sort was quadratic).
	start := time.Now()
	m, err := Parse(indexedMap(maxSections))
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("parsing %d sections took %v", maxSections, d)
	}
	for _, c := range []struct {
		col  int
		want string
	}{{0, "s0.js"}, {12, "s1.js"}, {10*(maxSections-1) + 5, fmt.Sprintf("s%d.js", maxSections-1)}} {
		if tok, ok := m.Lookup(1, c.col); !ok || tok.Source != c.want {
			t.Errorf("col %d: %+v %v, want %s", c.col, tok, ok, c.want)
		}
	}

	if _, err := Parse(indexedMap(maxSections + 1)); err == nil {
		t.Error("too many sections accepted")
	}
	nested := `{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":` + string(indexedMap(2)) + `}]}`
	if _, err := Parse([]byte(nested)); err == nil {
		t.Error("nested sections accepted")
	}
}

func TestOverlappingSectionsSorted(t *testing.T) {
	// The first section's mappings reach past the second section's start
	// column; lookups still find the segment with the nearest column.
	m, err := Parse([]byte(`{"version":3,"sections":[
		{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["a.js"],"names":[],"mappings":"AAAA,oBAAE"}},
		{"offset":{"line":0,"column":10},"map":{"version":3,"sources":["b.js"],"names":[],"mappings":"AAAA"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		col  int
		want string
	}{{5, "a.js"}, {12, "b.js"}, {25, "a.js"}} {
		if tok, ok := m.Lookup(1, c.col); !ok || tok.Source != c.want {
			t.Errorf("col %d: %+v %v, want %s", c.col, tok, ok, c.want)
		}
	}
}

func TestLoadMapCachesFailures(t *testing.T) {
	s := NewService(nil)
	ctx := context.Background()
	var calls atomic.Int32
	counting := func(data []byte, err error) func() ([]byte, error) {
		return func() ([]byte, error) {
			calls.Add(1)
			return data, err
		}
	}

	// Unparsable maps and missing files are loaded once.
	for _, c := range []struct {
		key  string
		load func() ([]byte, error)
	}{
		{"f:1", counting([]byte("{broken"), nil)},
		{"f:2", counting(nil, pgx.ErrNoRows)},
		{"inline:3", counting(nil, fmt.Errorf("%w: not an inline source map", errMapUnusable))},
	} {
		calls.Store(0)
		for range 3 {
			if m, err := s.loadMap(ctx, c.key, c.load); err == nil || m != nil {
				t.Fatalf("%s: %v %v", c.key, m, err)
			}
		}
		if n := calls.Load(); n != 1 {
			t.Errorf("%s loaded %d times", c.key, n)
		}
	}
	// Transient errors are not cached.
	calls.Store(0)
	for range 2 {
		s.loadMap(ctx, "f:4", counting(nil, errors.New("connection reset")))
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("transient error loaded %d times", n)
	}
	// Failures are evicted like maps.
	for i := range mapCacheSize + 1 {
		s.loadMap(ctx, fmt.Sprintf("f:%d", 100+i), counting([]byte("{"), nil))
	}
	if _, ok := s.maps["f:1"]; ok || s.lru.Len() > mapCacheSize {
		t.Errorf("failures not evicted: %d entries", s.lru.Len())
	}
}

func TestLoadMapSingleFlight(t *testing.T) {
	s := NewService(nil)
	ctx := context.Background()
	var calls atomic.Int32
	release := make(chan struct{})
	load := func() ([]byte, error) {
		calls.Add(1)
		<-release
		return []byte(`{"version":3,"sources":["a.js"],"names":[],"mappings":"AAAA"}`), nil
	}
	var wg sync.WaitGroup
	maps := make([]*Map, 8)
	for i := range maps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := s.loadMap(ctx, "f:1", load)
			if err != nil {
				t.Error(err)
			}
			maps[i] = m
		}()
	}
	// Let the goroutines queue up on the in-flight load.
	for deadline := time.Now().Add(2 * time.Second); calls.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Errorf("map loaded %d times", n)
	}
	for _, m := range maps {
		if m == nil || m != maps[0] {
			t.Fatal("callers got different maps")
		}
	}
}
