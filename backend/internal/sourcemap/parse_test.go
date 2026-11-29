package sourcemap

import (
	"strings"
	"testing"
)

func TestDecodeVLQ(t *testing.T) {
	cases := map[string]int32{"A": 0, "C": 1, "D": -1, "gB": 16, "hB": -16, "2H": 123}
	for in, want := range cases {
		got, next, err := decodeVLQ(in, 0)
		if err != nil || got != want || next != len(in) {
			t.Errorf("decodeVLQ(%q) = %d, %d, %v; want %d", in, got, next, err, want)
		}
	}
}

func TestLookup(t *testing.T) {
	m, err := Parse([]byte(`{"version":3,"sources":["a.js"],"sourcesContent":["line1\nfoo();\nline3"],"names":["foo"],"mappings":"AAAA;AACAA,IAAI"}`))
	if err != nil {
		t.Fatal(err)
	}
	tok, ok := m.Lookup(2, 2)
	if !ok || tok.Source != "a.js" || tok.Line != 2 || tok.Column != 0 || tok.Name != "foo" {
		t.Fatalf("unexpected token %+v %v", tok, ok)
	}
	tok, ok = m.Lookup(2, 7)
	if !ok || tok.Column != 4 || tok.Name != "" {
		t.Fatalf("unexpected token %+v %v", tok, ok)
	}
	pre, line, post, ok := m.Context(tok, 5)
	if !ok || line != "foo();" || len(pre) != 1 || len(post) != 1 {
		t.Fatalf("unexpected context %v %q %v", pre, line, post)
	}
	if _, ok := m.Lookup(9, 0); ok {
		t.Fatal("lookup beyond end should fail")
	}
}

func TestSections(t *testing.T) {
	m, err := Parse([]byte(`{"version":3,"sections":[
		{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["a.js"],"names":[],"mappings":"AAAA"}},
		{"offset":{"line":1,"column":10},"map":{"version":3,"sources":["b.js"],"names":["bar"],"mappings":"AACAA"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if tok, ok := m.Lookup(1, 3); !ok || tok.Source != "a.js" {
		t.Fatalf("section 1: %+v %v", tok, ok)
	}
	if tok, ok := m.Lookup(2, 12); !ok || tok.Source != "b.js" || tok.Line != 2 || tok.Name != "bar" {
		t.Fatalf("section 2: %+v %v", tok, ok)
	}
	if _, ok := m.Lookup(2, 5); ok {
		t.Fatal("column before section offset should not map")
	}
}

func TestRejectsHostileMaps(t *testing.T) {
	sub := `{"version":3,"sources":["a.js"],"names":[],"mappings":"AAAA"}`
	section := func(line, col string) string {
		return `{"offset":{"line":` + line + `,"column":` + col + `},"map":` + sub + `}`
	}
	cases := map[string]string{
		"negative line":    `{"sections":[` + section("-1", "0") + `]}`,
		"negative column":  `{"sections":[` + section("0", "-5") + `]}`,
		"huge line":        `{"sections":[` + section("2000000000", "0") + `]}`,
		"decreasing lines": `{"sections":[` + section("5", "0") + `,` + section("2", "0") + `]}`,
		"decreasing cols":  `{"sections":[` + section("3", "10") + `,` + section("3", "4") + `]}`,
		"too many lines":   `{"version":3,"sources":[],"names":[],"mappings":"` + strings.Repeat(";", maxLines) + `"}`,
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestURLCandidatesAndCleanFilename(t *testing.T) {
	got := urlCandidates("https://x.com/static/js/app.min.js?v=1")
	want := map[string]bool{"~/static/js/app.min.js": true, "~/js/app.min.js": true, "~/app.min.js": true, "~/static/js/app.min.js?v=1": true}
	for _, c := range got {
		delete(want, c)
	}
	if len(want) > 0 {
		t.Fatalf("missing candidates %v in %v", want, got)
	}
	for in, out := range map[string]string{
		"webpack://my-app/./src/index.ts": "src/index.ts",
		"../src/app.js":                   "src/app.js",
		"https://cdn.x.com/src/a.js":      "src/a.js",
		"/abs/path/file.js":               "abs/path/file.js",
	} {
		if got := cleanFilename(in); got != out {
			t.Errorf("cleanFilename(%q) = %q, want %q", in, got, out)
		}
	}
	if got := resolveRelative("~/static/js/app.min.js", "../maps/app.js.map"); got != "~/static/maps/app.js.map" {
		t.Errorf("resolveRelative = %q", got)
	}
}
