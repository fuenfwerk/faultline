package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

var (
	hashSegmentRe = regexp.MustCompile(`[.\-_]?[0-9a-fA-F]{8,}`)
	numberRe      = regexp.MustCompile(`\b0x[0-9a-fA-F]+\b|\b\d+\b`)
	uuidRe        = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	addressRe     = regexp.MustCompile(`0x[0-9a-fA-F]+`)
)

// Fingerprint computes the grouping hash. It honours the SDK supplied
// fingerprint (including "{{ default }}") and falls back to a stack-based hash.
func Fingerprint(ev map[string]any, excs []map[string]any, n *Normalized) string {
	def := defaultGrouping(ev, excs, n)
	parts := []string{def}
	if fp := arr(ev["fingerprint"]); len(fp) > 0 {
		parts = parts[:0]
		for _, p := range fp {
			s := str(p)
			if strings.ReplaceAll(s, " ", "") == "{{default}}" {
				s = def
			}
			parts = append(parts, s)
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

func defaultGrouping(ev map[string]any, excs []map[string]any, n *Normalized) string {
	var b strings.Builder
	if len(excs) > 0 {
		for _, exc := range excs {
			b.WriteString("exc:")
			b.WriteString(str(exc["type"]))
			b.WriteByte('\n')
			if s := stackComponent(frames(exc)); s != "" {
				b.WriteString(s)
			} else {
				b.WriteString(sanitizeMessage(str(exc["value"])))
			}
			b.WriteByte('\n')
		}
		return b.String()
	}
	// Threads with a stacktrace (e.g. attach_stacktrace for messages).
	for _, t := range arr(path(ev, "threads", "values")) {
		if s := stackComponent(frames(obj(t))); s != "" {
			b.WriteString("thread:" + s)
		}
	}
	if top := obj(ev["stacktrace"]); top != nil {
		if s := stackComponent(frames(map[string]any{"stacktrace": top})); s != "" {
			b.WriteString("stack:" + s)
		}
	}
	if n.Message != "" {
		msg := str(path(ev, "logentry", "message"))
		if msg == "" {
			msg = sanitizeMessage(n.Message)
		}
		return "msg:" + msg + "\n" + b.String()
	}
	if b.Len() > 0 {
		return b.String()
	}
	return "title:" + n.Transaction + str(ev["culprit"])
}

func stackComponent(fs []map[string]any) string {
	if len(fs) == 0 {
		return ""
	}
	inApp := fs[:0:0]
	for _, f := range fs {
		if b, _ := f["in_app"].(bool); b {
			inApp = append(inApp, f)
		}
	}
	if len(inApp) > 0 {
		fs = inApp
	}
	var b strings.Builder
	for _, f := range fs {
		loc := str(f["module"])
		if loc == "" {
			loc = normalizeFilename(str(f["filename"]))
		}
		if loc == "" {
			loc = normalizeFilename(str(f["abs_path"]))
		}
		fn := addressRe.ReplaceAllString(str(f["function"]), "")
		if loc == "" && fn == "" {
			fn = strings.TrimSpace(str(f["context_line"]))
		}
		if loc == "" && fn == "" {
			continue
		}
		b.WriteString(loc)
		b.WriteByte('|')
		b.WriteString(fn)
		b.WriteByte('\n')
	}
	return b.String()
}

func normalizeFilename(f string) string {
	if f == "" {
		return ""
	}
	if u, err := url.Parse(f); err == nil && u.Scheme != "" && u.Host != "" {
		f = u.Path
	}
	if i := strings.IndexAny(f, "?#"); i >= 0 {
		f = f[:i]
	}
	return hashSegmentRe.ReplaceAllString(f, "")
}

func sanitizeMessage(s string) string {
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	return numberRe.ReplaceAllString(s, "<n>")
}
