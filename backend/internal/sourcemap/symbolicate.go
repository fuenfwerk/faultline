package sourcemap

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func arr(v any) []any          { a, _ := v.([]any); return a }

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case nil:
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func intOf(v any) (int, bool) {
	switch t := v.(type) {
	case json.Number:
		n, err := t.Int64()
		return int(n), err == nil
	case float64:
		return int(t), true
	case int:
		return t, true
	case string:
		n, err := strconv.Atoi(t)
		return n, err == nil
	}
	return 0, false
}

// stacktraceHolders returns the objects carrying a "stacktrace" (exceptions,
// threads and the top-level event), accepting both raw SDK payload shapes.
func stacktraceHolders(ev map[string]any) []map[string]any {
	var out []map[string]any
	exc := ev["exception"]
	values := arr(exc)
	if values == nil {
		values = arr(obj(exc)["values"])
	}
	if values == nil && obj(exc)["stacktrace"] != nil {
		values = []any{exc}
	}
	for _, v := range values {
		if m := obj(v); m != nil && m["stacktrace"] != nil {
			out = append(out, m)
		}
	}
	for _, t := range arr(obj(ev["threads"])["values"]) {
		if m := obj(t); m != nil && m["stacktrace"] != nil {
			out = append(out, m)
		}
	}
	if ev["stacktrace"] != nil {
		out = append(out, ev)
	}
	return out
}

// debugIDsByFile maps code_file -> debug id from debug_meta images.
func debugIDsByFile(ev map[string]any) map[string]string {
	out := map[string]string{}
	for _, img := range arr(obj(ev["debug_meta"])["images"]) {
		m := obj(img)
		if m == nil || str(m["type"]) != "sourcemap" {
			continue
		}
		if id := NormalizeDebugID(str(m["debug_id"])); id != "" && str(m["code_file"]) != "" {
			out[str(m["code_file"])] = id
		}
	}
	return out
}

// cleanFilename turns a source map source into a readable relative path,
// e.g. "webpack://app/./src/index.ts" -> "src/index.ts".
func cleanFilename(src string) string {
	s := src
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
		if !strings.HasPrefix(src, "webpack") && !strings.HasPrefix(src, "app") && !strings.HasPrefix(src, "file") {
			// http(s)://host/path -> path
			if j := strings.Index(s, "/"); j >= 0 {
				s = s[j:]
			}
		}
	}
	if i := strings.LastIndex(s, "/./"); i >= 0 {
		s = s[i+3:]
	}
	for {
		switch {
		case strings.HasPrefix(s, "./"):
			s = s[2:]
		case strings.HasPrefix(s, "../"):
			s = s[3:]
		case strings.HasPrefix(s, "~/"):
			s = s[2:]
		case strings.HasPrefix(s, "/") && len(s) > 1:
			s = s[1:]
		default:
			return s
		}
	}
}

func deepCopy(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	dec.Decode(&out)
	return out
}

// Symbolicate rewrites minified JavaScript frames in place using uploaded
// source maps. The original stack trace is kept as "raw_stacktrace".
func (s *Service) Symbolicate(ctx context.Context, projectID int64, ev map[string]any) {
	holders := stacktraceHolders(ev)
	if len(holders) == 0 {
		return
	}
	orgID, err := s.orgOf(ctx, projectID)
	if err != nil {
		return
	}
	debugIDs := debugIDsByFile(ev)
	release, dist := str(ev["release"]), str(ev["dist"])
	if release == "" && len(debugIDs) == 0 {
		return
	}
	done := false
	for _, h := range holders {
		st := obj(h["stacktrace"])
		frames := arr(st["frames"])
		if len(frames) == 0 {
			continue
		}
		raw := deepCopy(frames)
		tokens := make([]*Token, len(frames))
		changed := false
		for i, fv := range frames {
			f := obj(fv)
			if f == nil {
				continue
			}
			loc := str(f["abs_path"])
			if loc == "" {
				loc = str(f["filename"])
			}
			line, ok1 := intOf(f["lineno"])
			col, ok2 := intOf(f["colno"])
			if loc == "" || !ok1 || !ok2 {
				continue
			}
			m, ref := s.resolve(ctx, orgID, projectID, release, dist, loc, debugIDs[loc])
			if m == nil {
				continue
			}
			tok, ok := m.Lookup(line, col-1) // colno is 1-based
			if !ok {
				continue
			}
			tokens[i] = &tok
			changed = true
			f["abs_path"] = tok.Source
			f["filename"] = cleanFilename(tok.Source)
			f["lineno"] = tok.Line
			f["colno"] = tok.Column + 1
			delete(f, "module") // derived from the minified path
			if pre, cl, post, ok := m.Context(tok, 5); ok {
				f["pre_context"], f["context_line"], f["post_context"] = pre, cl, post
			} else {
				delete(f, "pre_context")
				delete(f, "context_line")
				delete(f, "post_context")
			}
			f["in_app"] = !strings.Contains(tok.Source, "node_modules")
			data := obj(f["data"])
			if data == nil {
				data = map[string]any{}
				f["data"] = data
			}
			data["sourcemap"] = ref
			data["symbolicated"] = true
		}
		if !changed {
			continue
		}
		// Function names: the token at a call site names the callee, i.e. the
		// function of the next (more recent) frame.
		for i := 1; i < len(frames); i++ {
			if tokens[i] != nil && tokens[i-1] != nil && tokens[i-1].Name != "" {
				obj(frames[i])["function"] = tokens[i-1].Name
			}
		}
		h["raw_stacktrace"] = map[string]any{"frames": raw}
		done = true
	}
	if done {
		ev["symbolicated"] = true
	}
}
