// Package sourcemap parses source maps (v3) and de-minifies JavaScript stack
// traces at ingest time using artifacts uploaded with sentry-cli.
package sourcemap

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
)

// Limits for untrusted maps. Real bundles stay far below them (even large
// unminified builds have well under a million lines); they only stop crafted
// maps from allocating gigabytes.
const (
	maxLines    = 10_000_000 // generated lines, including section offsets
	maxSegments = 20_000_000 // mapping segments over all lines
	// Indexed maps from bundlers have one section per input chunk; each
	// section is a separate JSON document to decode, so their number is
	// bounded as well.
	maxSections = 10_000
)

// Map is a parsed source map with decoded mappings.
type Map struct {
	Sources        []string
	SourcesContent []*string
	Names          []string
	lines          [][]segment // indexed by generated line (0-based)

	mu           sync.Mutex // guards contentLines (maps are shared via the cache)
	contentLines map[int][]string
}

type segment struct {
	genCol  int32
	src     int32 // -1 if the segment has no source
	srcLine int32
	srcCol  int32
	name    int32 // -1 if no name
}

// Token is the original position for a generated position.
type Token struct {
	Source string
	Line   int // 1-based
	Column int // 0-based
	Name   string
	src    int
}

type rawMap struct {
	Version        int       `json:"version"`
	File           string    `json:"file"`
	SourceRoot     string    `json:"sourceRoot"`
	Sources        []string  `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
	Names          []string  `json:"names"`
	Mappings       string    `json:"mappings"`
	Sections       []struct {
		Offset struct {
			Line   int `json:"line"`
			Column int `json:"column"`
		} `json:"offset"`
		Map json.RawMessage `json:"map"`
	} `json:"sections"`
}

// Parse decodes a source map, including indexed maps with sections.
func Parse(data []byte) (*Map, error) { return parse(data, false) }

func parse(data []byte, inSection bool) (*Map, error) {
	// Strip the XSSI prefix some tools emit.
	if len(data) > 3 && string(data[:3]) == ")]}" {
		if i := strings.IndexByte(string(data), '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	var raw rawMap
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid source map: %w", err)
	}
	m := &Map{}
	if len(raw.Sections) > 0 {
		// The spec forbids nested indexed maps; allowing them would let a
		// small document multiply the work per level.
		if inSection {
			return nil, errors.New("invalid source map: nested sections")
		}
		if len(raw.Sections) > maxSections {
			return nil, fmt.Errorf("invalid source map: more than %d sections", maxSections)
		}
		prevLine, prevCol, segs := 0, 0, 0
		for _, sec := range raw.Sections {
			line, col := sec.Offset.Line, sec.Offset.Column
			if line < 0 || col < 0 || line >= maxLines || col > math.MaxInt32 {
				return nil, fmt.Errorf("invalid source map: section offset %d:%d out of range", line, col)
			}
			if line < prevLine || (line == prevLine && col < prevCol) {
				return nil, errors.New("invalid source map: section offsets must be ascending")
			}
			prevLine, prevCol = line, col
			sub, err := parse(sec.Map, true)
			if err != nil {
				return nil, err
			}
			if line+len(sub.lines) > maxLines {
				return nil, errors.New("invalid source map: too many lines")
			}
			for _, l := range sub.lines {
				segs += len(l)
			}
			if segs > maxSegments {
				return nil, errors.New("invalid source map: too many mappings")
			}
			m.merge(sub, line, col)
		}
		// Sections sharing a generated line may overlap, so lines are sorted
		// here, once, rather than after every merged section (which was
		// quadratic for many sections on one line).
		for _, l := range m.lines {
			if !sort.SliceIsSorted(l, func(i, j int) bool { return l[i].genCol < l[j].genCol }) {
				sort.SliceStable(l, func(i, j int) bool { return l[i].genCol < l[j].genCol })
			}
		}
		return m, nil
	}
	if raw.Version != 0 && raw.Version != 3 {
		return nil, fmt.Errorf("unsupported source map version %d", raw.Version)
	}
	m.Sources = make([]string, len(raw.Sources))
	for i, s := range raw.Sources {
		if raw.SourceRoot != "" && !strings.Contains(s, "://") && !strings.HasPrefix(s, "/") {
			s = strings.TrimSuffix(raw.SourceRoot, "/") + "/" + s
		}
		m.Sources[i] = s
	}
	m.SourcesContent = raw.SourcesContent
	m.Names = raw.Names
	lines, err := decodeMappings(raw.Mappings, len(m.Sources), len(m.Names))
	if err != nil {
		return nil, err
	}
	m.lines = lines
	return m, nil
}

// merge appends a section map at the given generated offset. Parse validates
// the offsets and sizes beforehand and sorts the lines afterwards.
func (m *Map) merge(sub *Map, lineOff, colOff int) {
	srcBase, nameBase := int32(len(m.Sources)), int32(len(m.Names))
	m.Sources = append(m.Sources, sub.Sources...)
	for len(m.SourcesContent) < int(srcBase) {
		m.SourcesContent = append(m.SourcesContent, nil)
	}
	for i := range sub.Sources {
		var c *string
		if i < len(sub.SourcesContent) {
			c = sub.SourcesContent[i]
		}
		m.SourcesContent = append(m.SourcesContent, c)
	}
	m.Names = append(m.Names, sub.Names...)
	for l, segs := range sub.lines {
		target := lineOff + l
		for len(m.lines) <= target {
			m.lines = append(m.lines, nil)
		}
		for _, s := range segs {
			if l == 0 {
				s.genCol += int32(colOff)
			}
			if s.src >= 0 {
				s.src += srcBase
			}
			if s.name >= 0 {
				s.name += nameBase
			}
			m.lines[target] = append(m.lines[target], s)
		}
	}
}

const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

var b64Index = func() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(b64); i++ {
		t[b64[i]] = int8(i)
	}
	return t
}()

func decodeMappings(s string, nSources, nNames int) ([][]segment, error) {
	if strings.Count(s, ";") >= maxLines {
		return nil, errors.New("invalid mappings: too many lines")
	}
	var lines [][]segment
	var cur []segment
	var genCol, src, srcLine, srcCol, name int32
	var fields [5]int32
	i, segs := 0, 0
	for i <= len(s) {
		if i == len(s) || s[i] == ';' {
			lines = append(lines, cur)
			cur = nil
			genCol = 0
			i++
			continue
		}
		if s[i] == ',' {
			i++
			continue
		}
		n := 0
		for i < len(s) && s[i] != ',' && s[i] != ';' {
			if n >= 5 {
				return nil, errors.New("invalid mappings: too many fields")
			}
			v, next, err := decodeVLQ(s, i)
			if err != nil {
				return nil, err
			}
			fields[n] = v
			n++
			i = next
		}
		genCol += fields[0]
		seg := segment{genCol: genCol, src: -1, name: -1}
		if n >= 4 {
			src += fields[1]
			srcLine += fields[2]
			srcCol += fields[3]
			if src >= 0 && int(src) < nSources {
				seg.src, seg.srcLine, seg.srcCol = src, srcLine, srcCol
			}
			if n >= 5 {
				name += fields[4]
				if name >= 0 && int(name) < nNames {
					seg.name = name
				}
			}
		}
		if segs++; segs > maxSegments {
			return nil, errors.New("invalid mappings: too many segments")
		}
		cur = append(cur, seg)
	}
	for _, l := range lines {
		sort.SliceStable(l, func(a, b int) bool { return l[a].genCol < l[b].genCol })
	}
	return lines, nil
}

func decodeVLQ(s string, i int) (int32, int, error) {
	var result, shift int32
	for {
		if i >= len(s) {
			return 0, i, errors.New("invalid mappings: truncated VLQ")
		}
		d := b64Index[s[i]]
		if d < 0 {
			return 0, i, fmt.Errorf("invalid mappings: bad character %q", s[i])
		}
		i++
		result += int32(d&31) << shift
		if d&32 == 0 {
			break
		}
		shift += 5
		if shift > 30 {
			return 0, i, errors.New("invalid mappings: VLQ overflow")
		}
	}
	if result&1 == 1 {
		return -(result >> 1), i, nil
	}
	return result >> 1, i, nil
}

// Lookup maps a generated position (1-based line, 0-based column) to the
// original position.
func (m *Map) Lookup(line, col int) (Token, bool) {
	l := line - 1
	if l < 0 || l >= len(m.lines) {
		return Token{}, false
	}
	segs := m.lines[l]
	i := sort.Search(len(segs), func(i int) bool { return int(segs[i].genCol) > col }) - 1
	if i < 0 {
		return Token{}, false
	}
	seg := segs[i]
	if seg.src < 0 {
		return Token{}, false
	}
	t := Token{Source: m.Sources[seg.src], Line: int(seg.srcLine) + 1, Column: int(seg.srcCol), src: int(seg.src)}
	if seg.name >= 0 {
		t.Name = m.Names[seg.name]
	}
	return t, true
}

// Context returns up to n lines before/after the given 1-based line of the
// token's source, when the map embeds sourcesContent.
func (m *Map) Context(t Token, n int) (pre []string, line string, post []string, ok bool) {
	if t.src >= len(m.SourcesContent) || m.SourcesContent[t.src] == nil {
		return nil, "", nil, false
	}
	m.mu.Lock()
	if m.contentLines == nil {
		m.contentLines = map[int][]string{}
	}
	lines, cached := m.contentLines[t.src]
	if !cached {
		lines = strings.Split(strings.ReplaceAll(*m.SourcesContent[t.src], "\r\n", "\n"), "\n")
		m.contentLines[t.src] = lines
	}
	m.mu.Unlock()
	idx := t.Line - 1
	if idx < 0 || idx >= len(lines) {
		return nil, "", nil, false
	}
	clip := func(s string) string {
		if len(s) > 300 {
			return s[:300] + " {snip}"
		}
		return s
	}
	for i := max(0, idx-n); i < idx; i++ {
		pre = append(pre, clip(lines[i]))
	}
	for i := idx + 1; i < min(len(lines), idx+1+n); i++ {
		post = append(post, clip(lines[i]))
	}
	return pre, clip(lines[idx]), post, true
}
