package ingest

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Normalized is an event after normalization, ready to be stored.
type Normalized struct {
	Data        map[string]any
	EventID     string
	Type        string // error | default | transaction | feedback
	Timestamp   time.Time
	Level       string
	Platform    string
	Release     string
	Environment string
	Transaction string
	Title       string
	Culprit     string
	Message     string
	Metadata    map[string]any
	Tags        map[string]string
	UserKey     string
	Fingerprint string
}

var validLevels = map[string]bool{"fatal": true, "error": true, "warning": true, "info": true, "debug": true}

// Normalize brings an SDK payload into a canonical shape (similar to what Relay does)
// and derives title, culprit, tags and the grouping fingerprint.
func Normalize(ev map[string]any, clientIP string, received time.Time) *Normalized {
	n := &Normalized{Data: ev}

	n.EventID = NormalizeEventID(str(ev["event_id"]))
	if n.EventID == "" {
		n.EventID = newEventID()
	}
	ev["event_id"] = n.EventID

	ts, ok := parseTime(ev["timestamp"])
	if !ok || ts.After(received.Add(time.Hour)) {
		ts = received
	}
	n.Timestamp = ts
	ev["timestamp"] = float64(ts.UnixNano()) / 1e9
	ev["received"] = float64(received.UnixNano()) / 1e9

	n.Level = strings.ToLower(str(ev["level"]))
	if n.Level == "" && str(ev["type"]) == "transaction" {
		n.Level = "info"
	}
	switch n.Level {
	case "warn":
		n.Level = "warning"
	case "critical":
		n.Level = "fatal"
	case "log":
		n.Level = "info"
	}
	if !validLevels[n.Level] {
		n.Level = "error"
	}
	ev["level"] = n.Level

	n.Platform = str(ev["platform"])
	if n.Platform == "" {
		n.Platform = "other"
		ev["platform"] = n.Platform
	}
	n.Release = truncate(str(ev["release"]), 200)
	n.Environment = truncate(str(ev["environment"]), 64)
	n.Transaction = str(ev["transaction"])

	switch str(ev["type"]) {
	case "transaction":
		n.Type = "transaction"
	case "feedback":
		n.Type = "feedback"
	}

	n.Message = normalizeMessage(ev)
	excs := normalizeExceptions(ev)
	normalizeUser(ev, clientIP)
	normalizeRequest(ev)
	n.Tags = buildTags(ev, n, excs)
	n.UserKey = userKey(obj(ev["user"]))

	if n.Type == "" {
		if len(excs) > 0 {
			n.Type = "error"
		} else {
			n.Type = "default"
		}
	}
	n.Title, n.Metadata = eventTitle(ev, n, excs)
	n.Culprit = eventCulprit(ev, n, excs)
	ev["title"] = n.Title
	ev["culprit"] = n.Culprit
	if n.Type == "error" || n.Type == "default" {
		n.Fingerprint = Fingerprint(ev, excs, n)
	}
	return n
}

var paramRe = regexp.MustCompile(`%[sdrifo]|\{\}`)

func normalizeMessage(ev map[string]any) string {
	le := obj(ev["logentry"])
	if le == nil {
		switch m := ev["message"].(type) {
		case string:
			if m != "" {
				le = map[string]any{"formatted": m}
			}
		case map[string]any:
			le = m
		}
	}
	delete(ev, "message")
	if le == nil {
		return ""
	}
	formatted, tmpl := str(le["formatted"]), str(le["message"])
	if formatted == "" && tmpl != "" {
		formatted = tmpl
		if params := arr(le["params"]); len(params) > 0 {
			i := 0
			formatted = paramRe.ReplaceAllStringFunc(tmpl, func(m string) string {
				if i >= len(params) {
					return m
				}
				i++
				return str(params[i-1])
			})
		}
	}
	le["formatted"] = formatted
	ev["logentry"] = le
	return formatted
}

func normalizeExceptions(ev map[string]any) []map[string]any {
	var values []any
	switch e := ev["exception"].(type) {
	case []any:
		values = e
	case map[string]any:
		if v, ok := e["values"].([]any); ok {
			values = v
		} else if e["type"] != nil || e["value"] != nil {
			values = []any{e}
		}
	}
	var out []map[string]any
	var anyVals []any
	for _, v := range values {
		if m := obj(v); m != nil {
			if m["value"] != nil {
				m["value"] = str(m["value"])
			}
			out = append(out, m)
			anyVals = append(anyVals, m)
		}
	}
	if len(out) > 0 {
		ev["exception"] = map[string]any{"values": anyVals}
	} else {
		delete(ev, "exception")
	}
	return out
}

func normalizeUser(ev map[string]any, clientIP string) {
	u := obj(ev["user"])
	if u == nil {
		return
	}
	if str(u["ip_address"]) == "{{auto}}" {
		if clientIP != "" {
			u["ip_address"] = clientIP
		} else {
			delete(u, "ip_address")
		}
	}
}

// headers in Sentry payloads can be either an object or a list of [key, value] pairs.
func headerValue(h any, name string) string {
	switch t := h.(type) {
	case map[string]any:
		for k, v := range t {
			if strings.EqualFold(k, name) {
				return str(v)
			}
		}
	case []any:
		for _, p := range t {
			if pair := arr(p); len(pair) == 2 && strings.EqualFold(str(pair[0]), name) {
				return str(pair[1])
			}
		}
	}
	return ""
}

func normalizeRequest(ev map[string]any) {
	req := obj(ev["request"])
	if req == nil {
		return
	}
	ua := headerValue(req["headers"], "User-Agent")
	if ua == "" {
		return
	}
	ctx := obj(ev["contexts"])
	if ctx == nil {
		ctx = map[string]any{}
		ev["contexts"] = ctx
	}
	browser, bver, os := parseUA(ua)
	if ctx["browser"] == nil && browser != "" {
		ctx["browser"] = map[string]any{"name": browser, "version": bver, "type": "browser"}
	}
	if ctx["client_os"] == nil && ctx["os"] == nil && os != "" {
		ctx["client_os"] = map[string]any{"name": os, "type": "os"}
	}
}

var uaRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"Edge", regexp.MustCompile(`Edg(?:e|A|iOS)?/([\d.]+)`)},
	{"Opera", regexp.MustCompile(`OPR/([\d.]+)`)},
	{"Firefox", regexp.MustCompile(`Firefox/([\d.]+)`)},
	{"Chrome", regexp.MustCompile(`(?:Chrome|CriOS)/([\d.]+)`)},
	{"Safari", regexp.MustCompile(`Version/([\d.]+).*Safari/`)},
}

func parseUA(ua string) (browser, version, os string) {
	for _, r := range uaRules {
		if m := r.re.FindStringSubmatch(ua); m != nil {
			browser = r.name
			version = m[1]
			if i := strings.IndexByte(version, '.'); i > 0 {
				version = version[:i]
			}
			break
		}
	}
	switch {
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	case strings.Contains(ua, "Mac OS X"):
		os = "Mac OS X"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}
	return
}

func userKey(u map[string]any) string {
	if u == nil {
		return ""
	}
	for _, k := range []string{"id", "email", "username", "ip_address"} {
		if v := str(u[k]); v != "" {
			prefix := k
			if k == "ip_address" {
				prefix = "ip"
			}
			return prefix + ":" + v
		}
	}
	return ""
}

func buildTags(ev map[string]any, n *Normalized, excs []map[string]any) map[string]string {
	tags := map[string]string{}
	switch t := ev["tags"].(type) {
	case map[string]any:
		for k, v := range t {
			tags[k] = str(v)
		}
	case []any:
		for _, p := range t {
			if pair := arr(p); len(pair) == 2 {
				tags[str(pair[0])] = str(pair[1])
			}
		}
	}
	set := func(k, v string) {
		if v != "" {
			if _, exists := tags[k]; !exists {
				tags[k] = v
			}
		}
	}
	set("level", n.Level)
	set("environment", n.Environment)
	set("release", n.Release)
	set("transaction", n.Transaction)
	set("server_name", str(ev["server_name"]))
	if u := str(path(ev, "request", "url")); u != "" {
		if pu, err := url.Parse(u); err == nil {
			pu.RawQuery, pu.Fragment = "", ""
			set("url", pu.String())
		}
	}
	ctx := obj(ev["contexts"])
	nameVer := func(c map[string]any) string {
		if c == nil {
			return ""
		}
		return strings.TrimSpace(str(c["name"]) + " " + str(c["version"]))
	}
	if b := obj(ctx["browser"]); b != nil {
		set("browser.name", str(b["name"]))
		set("browser", nameVer(b))
	}
	set("os", nameVer(obj(ctx["os"])))
	set("client_os", nameVer(obj(ctx["client_os"])))
	set("runtime", nameVer(obj(ctx["runtime"])))
	if d := obj(ctx["device"]); d != nil {
		set("device", str(d["model"]))
	}
	set("user", userKey(obj(ev["user"])))
	if len(excs) > 0 {
		if mech := obj(excs[len(excs)-1]["mechanism"]); mech != nil {
			set("mechanism", str(mech["type"]))
			if h, ok := mech["handled"].(bool); ok {
				if h {
					set("handled", "yes")
				} else {
					set("handled", "no")
				}
			}
		}
	}

	clean := make(map[string]string, len(tags))
	keys := make([]string, 0, len(tags))
	for k, v := range tags {
		k = truncate(strings.TrimSpace(k), 32)
		if k == "" || v == "" {
			continue
		}
		clean[k] = truncate(v, 200)
		keys = append(keys, k)
	}
	sort.Strings(keys)
	list := make([]any, 0, len(keys))
	for _, k := range keys {
		list = append(list, []any{k, clean[k]})
	}
	ev["tags"] = list
	return clean
}

func frames(exc map[string]any) []map[string]any {
	var out []map[string]any
	for _, f := range arr(path(exc, "stacktrace", "frames")) {
		if m := obj(f); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// topFrame returns the most recent in-app frame (or the most recent frame).
func topFrame(fs []map[string]any) map[string]any {
	for i := len(fs) - 1; i >= 0; i-- {
		if b, _ := fs[i]["in_app"].(bool); b {
			return fs[i]
		}
	}
	if len(fs) > 0 {
		return fs[len(fs)-1]
	}
	return nil
}

func eventTitle(ev map[string]any, n *Normalized, excs []map[string]any) (string, map[string]any) {
	meta := map[string]any{}
	var title string
	switch {
	case n.Type == "transaction":
		title = n.Transaction
	case n.Type == "feedback":
		title = "User Feedback"
		if m := str(path(ev, "contexts", "feedback", "message")); m != "" {
			title = "Feedback: " + firstLine(m)
		}
	case len(excs) > 0:
		exc := excs[len(excs)-1]
		typ, val := str(exc["type"]), str(exc["value"])
		if typ == "" {
			typ = str(path(exc, "mechanism", "type"))
		}
		if typ == "" {
			typ = "Error"
		}
		title = typ
		if val != "" {
			title = typ + ": " + firstLine(val)
		}
		meta["type"] = typ
		meta["value"] = truncate(val, 500)
		if f := topFrame(frames(exc)); f != nil {
			if fn := str(f["filename"]); fn != "" {
				meta["filename"] = fn
			}
			if fn := str(f["function"]); fn != "" {
				meta["function"] = fn
			}
		}
	case n.Message != "":
		title = firstLine(n.Message)
		meta["title"] = truncate(title, 500)
	case n.Transaction != "":
		title = n.Transaction
		meta["title"] = title
	default:
		title = "<unlabeled event>"
		meta["title"] = title
	}
	if title == "" {
		title = "<unlabeled event>"
	}
	return truncate(title, 200), meta
}

func eventCulprit(ev map[string]any, n *Normalized, excs []map[string]any) string {
	if c := str(ev["culprit"]); c != "" {
		return truncate(c, 200)
	}
	if n.Transaction != "" {
		return truncate(n.Transaction, 200)
	}
	if len(excs) > 0 {
		if f := topFrame(frames(excs[len(excs)-1])); f != nil {
			loc := str(f["module"])
			if loc == "" {
				loc = str(f["filename"])
			}
			if fn := str(f["function"]); fn != "" {
				if loc != "" {
					return truncate(fmt.Sprintf("%s in %s", loc, fn), 200)
				}
				return truncate(fn, 200)
			}
			return truncate(loc, 200)
		}
	}
	return ""
}
