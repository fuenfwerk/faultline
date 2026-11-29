package server

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits of an issue search query. Every term can turn into a scan of the
// events table, so the API rejects longer queries instead of running them.
const (
	maxSearchTokens = 20
	maxSearchChars  = 1000
)

// Sentry-style issue search.
//
//	free text            "quoted phrase"        title, culprit, error value, event messages
//	is:unresolved|resolved|ignored
//	level:error          project:slug           error.type:TypeError   error.value:*timeout*
//	release:1.2.3        environment:prod       user:jane      user.email:jane@x.com
//	any.tag:value        tag:value*  (wildcard) has:browser   !has:user
//	firstSeen:-24h       lastSeen:+7d           age:-1h        times_seen:>10
//	!key:value           negates any filter
type searchToken struct {
	neg   bool
	key   string // empty for free text
	value string
}

// parseSearch tokenizes q and enforces the query limits.
func parseSearch(q string) ([]searchToken, error) {
	if !utf8.ValidString(q) {
		return nil, errors.New("search query is not valid UTF-8")
	}
	if strings.ContainsRune(q, 0) {
		return nil, errors.New("search query must not contain NUL characters")
	}
	if n := utf8.RuneCountInString(q); n > maxSearchChars {
		return nil, fmt.Errorf("search query too long (%d characters, at most %d allowed)", n, maxSearchChars)
	}
	tokens := tokenizeSearch(q)
	if len(tokens) > maxSearchTokens {
		return nil, fmt.Errorf("search query has too many terms (%d, at most %d allowed)", len(tokens), maxSearchTokens)
	}
	return tokens, nil
}

func tokenizeSearch(q string) []searchToken {
	var out []searchToken
	rs := []rune(q)
	i := 0
	readValue := func() string {
		if i < len(rs) && rs[i] == '"' {
			i++
			start := i
			for i < len(rs) && rs[i] != '"' {
				i++
			}
			v := string(rs[start:i])
			if i < len(rs) {
				i++
			}
			return v
		}
		start := i
		for i < len(rs) && !unicode.IsSpace(rs[i]) {
			i++
		}
		return string(rs[start:i])
	}
	for i < len(rs) {
		if unicode.IsSpace(rs[i]) {
			i++
			continue
		}
		t := searchToken{}
		if rs[i] == '!' {
			t.neg = true
			i++
		}
		if i < len(rs) && rs[i] == '"' {
			t.value = readValue()
			if t.value != "" {
				out = append(out, t)
			}
			continue
		}
		// key or bare word
		start := i
		for i < len(rs) && !unicode.IsSpace(rs[i]) && rs[i] != ':' {
			i++
		}
		word := string(rs[start:i])
		if i < len(rs) && rs[i] == ':' && word != "" {
			i++
			t.key = word
			t.value = readValue()
			if strings.HasPrefix(t.key, "tags[") {
				// tags[key]:value syntax
				t.key = strings.TrimSuffix(strings.TrimPrefix(t.key, "tags["), "]")
			}
		} else {
			// "word:" without value or plain word: rest of the word is text
			for i < len(rs) && !unicode.IsSpace(rs[i]) {
				i++
			}
			t.value = string(rs[start:i])
		}
		if t.value != "" || t.key != "" {
			out = append(out, t)
		}
	}
	return out
}

type sqlBuilder struct {
	args  []any
	where []string
	// events is set when a condition reads the events table: such a
	// search is expensive and takes a search slot (see queryIssues).
	events bool
}

func (b *sqlBuilder) arg(v any) string {
	b.args = append(b.args, v)
	return fmt.Sprintf("$%d", len(b.args))
}

func (b *sqlBuilder) add(neg bool, cond string) {
	if neg {
		cond = "NOT (" + cond + ")"
	}
	b.where = append(b.where, cond)
}

func likePattern(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return strings.ReplaceAll(r.Replace(v), "*", "%")
}

var (
	relTimeRe = regexp.MustCompile(`^([+-])(\d+)([mhdw])$`)
	cmpRe     = regexp.MustCompile(`^(>=|<=|>|<|=)?(.+)$`)
	shortIDRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]*)-([0-9A-Za-z]+)$`)
)

// timeCond turns "-24h" (within the last 24h), "+7d" (older than 7d) or
// ">2026-10-01" into a SQL condition on col.
func timeCond(b *sqlBuilder, col, v string) (string, error) {
	if m := relTimeRe.FindStringSubmatch(v); m != nil {
		n, _ := strconv.Atoi(m[2])
		unit := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[3]]
		t := time.Now().Add(-time.Duration(n) * unit)
		if m[1] == "-" {
			return col + " >= " + b.arg(t), nil
		}
		return col + " < " + b.arg(t), nil
	}
	m := cmpRe.FindStringSubmatch(v)
	op := m[1]
	if op == "" || op == "=" {
		op = ">="
	}
	for _, l := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(l, m[2], time.UTC); err == nil {
			return col + " " + op + " " + b.arg(t), nil
		}
	}
	return "", fmt.Errorf("invalid date %q (use -24h, +7d or >2026-01-31)", v)
}

func numCond(b *sqlBuilder, col, v string) (string, error) {
	m := cmpRe.FindStringSubmatch(v)
	n, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil {
		return "", fmt.Errorf("invalid number %q", v)
	}
	op := m[1]
	if op == "" {
		op = "="
	}
	return col + " " + op + " " + b.arg(n), nil
}

// buildIssueSearch translates the search query into SQL conditions. pidsArg is
// the placeholder holding the visible project ids (used by event subqueries).
func buildIssueSearch(b *sqlBuilder, f *issueFilter, pidsArg string) error {
	tokens, err := parseSearch(f.Query)
	if err != nil {
		return err
	}
	// Conditions on events are checked against the events of the issue
	// received in the search period (EventSince; zero means no bound). All
	// positive event conditions go into one EXISTS, so they must match the
	// same event (as in Sentry) and the events table is visited once instead
	// of once per term. Negated ones get their own NOT EXISTS.
	since := ""
	sinceCond := func() string {
		if f.EventSince.IsZero() {
			return ""
		}
		if since == "" {
			since = b.arg(f.EventSince)
		}
		return " AND e.received_at >= " + since
	}
	// eventsWhere is the start of every event subquery: visible projects
	// and the period.
	eventsWhere := func() string {
		b.events = true
		return " WHERE e.project_id = ANY(" + pidsArg + ")" + sinceCond()
	}
	existsEvents := func(conds ...string) string {
		return "EXISTS (SELECT 1 FROM events e" + eventsWhere() + " AND e.issue_id = i.id AND " + strings.Join(conds, " AND ") + ")"
	}
	// inEvents is the uncorrelated form for an event condition next to an
	// issue condition (OR): it can be hashed or use the trigram index.
	inEvents := func(cond string) string {
		return "i.id IN (SELECT e.issue_id FROM events e" + eventsWhere() + " AND " + cond + ")"
	}
	var eventConds []string
	eventCond := func(neg bool, cond string) {
		if neg {
			b.add(true, existsEvents(cond))
		} else {
			eventConds = append(eventConds, cond)
		}
	}
	// matchCond is a term that matches columns of the issue or an event
	// (free text, error.value): issue OR event. issue builds the condition
	// for the given aliases of issues and projects, so that it can also be
	// used inside an uncorrelated event subquery joined with issues.
	type issueOrEvent struct {
		issue       func(i, p string) string
		event       string
		usesProject bool
	}
	var mixed []issueOrEvent
	matchCond := func(neg bool, m issueOrEvent) {
		if neg {
			b.add(true, "("+m.issue("i", "p")+" OR "+inEvents(m.event)+")")
		} else {
			mixed = append(mixed, m)
		}
	}
	tagEquals := func(neg bool, key, value string) {
		if strings.Contains(value, "*") {
			eventCond(neg, "e.tags->>"+b.arg(key)+" ILIKE "+b.arg(likePattern(value)))
			return
		}
		eventCond(neg, "e.tags @> jsonb_build_object("+b.arg(key)+"::text, "+b.arg(value)+"::text)")
	}

	for _, t := range tokens {
		if t.key == "" {
			// Free text: short id, event id, title, culprit, error value and event messages.
			p := b.arg("%" + likePattern(t.value) + "%")
			var slug, num, eventID string
			if m := shortIDRe.FindStringSubmatch(t.value); m != nil {
				if n, err := strconv.ParseInt(m[2], 36, 64); err == nil {
					slug, num = b.arg(m[1]), b.arg(n)
				}
			}
			if id := strings.ReplaceAll(t.value, "-", ""); len(id) == 32 && isHex(id) {
				eventID = b.arg(uuidString(id))
				b.events = true
			}
			issue := func(i, pr string) string {
				c := i + ".title ILIKE " + p + " OR " + i + ".culprit ILIKE " + p + " OR " + i + ".metadata->>'value' ILIKE " + p
				if slug != "" {
					c = "(lower(" + pr + ".slug) = lower(" + slug + ") AND " + i + ".short_num = " + num + ") OR " + c
				}
				if eventID != "" {
					// An event id is a unique index lookup: found regardless of the period.
					c = i + ".id IN (SELECT ev.issue_id FROM events ev WHERE ev.project_id = ANY(" + pidsArg +
						") AND ev.event_id = " + eventID + "::uuid) OR " + c
				}
				return "(" + c + ")"
			}
			matchCond(t.neg, issueOrEvent{issue, "e.message ILIKE " + p, slug != ""})
			continue
		}
		v := t.value
		switch strings.ToLower(t.key) {
		case "is":
			switch v {
			case "unresolved", "resolved", "ignored":
				if t.neg {
					b.add(false, "i.status <> "+b.arg(v))
				} else {
					f.Status = v
				}
			case "new", "ongoing", "regressed", "escalating":
				b.add(t.neg, "i.substatus = "+b.arg(v))
			case "assigned":
				b.add(t.neg, "(i.assignee_user_id IS NOT NULL OR i.assignee_team_id IS NOT NULL)")
			case "unassigned":
				b.add(t.neg, "(i.assignee_user_id IS NULL AND i.assignee_team_id IS NULL)")
			case "bookmarked":
				b.add(t.neg, "i.id IN (SELECT issue_id FROM issue_bookmarks WHERE user_id = "+b.arg(f.UserID)+")")
			default:
				return fmt.Errorf("unknown is: value %q (use unresolved, resolved, ignored, new, regressed, escalating, assigned, unassigned, bookmarked)", v)
			}
		case "assigned", "assigned_to", "assignee":
			switch {
			case v == "me":
				uid := b.arg(f.UserID)
				b.add(t.neg, "(i.assignee_user_id = "+uid+" OR i.assignee_team_id IN (SELECT team_id FROM team_members WHERE user_id = "+uid+"))")
			case v == "none" || v == "[]":
				b.add(!t.neg, "(i.assignee_user_id IS NOT NULL OR i.assignee_team_id IS NOT NULL)")
			case strings.HasPrefix(v, "#"):
				b.add(t.neg, "i.assignee_team_id IN (SELECT id FROM teams WHERE slug = "+b.arg(strings.TrimPrefix(v, "#"))+")")
			default:
				b.add(t.neg, "i.assignee_user_id IN (SELECT id FROM users WHERE lower(email) = lower("+b.arg(v)+"))")
			}
		case "bookmarks", "bookmarked_by":
			who := "user_id = " + b.arg(f.UserID)
			if v != "me" {
				who = "user_id IN (SELECT id FROM users WHERE lower(email) = lower(" + b.arg(v) + "))"
			}
			b.add(t.neg, "i.id IN (SELECT issue_id FROM issue_bookmarks WHERE "+who+")")
		case "level":
			b.add(t.neg, "i.level = "+b.arg(strings.ToLower(v)))
		case "project":
			b.add(t.neg, "p.slug = "+b.arg(v))
		case "error.type", "type":
			b.add(t.neg, "i.metadata->>'type' ILIKE "+b.arg(likePattern(v)))
		case "error.value", "message", "title":
			p := b.arg("%" + likePattern(v) + "%")
			matchCond(t.neg, issueOrEvent{func(i, _ string) string {
				return "(" + i + ".title ILIKE " + p + " OR " + i + ".metadata->>'value' ILIKE " + p + ")"
			}, "e.message ILIKE " + p, false})
		case "culprit", "transaction.culprit":
			b.add(t.neg, "i.culprit ILIKE "+b.arg("%"+likePattern(v)+"%"))
		case "release":
			if v == "latest" {
				// e.project_id (= i.project_id): the condition may run in an uncorrelated subquery.
				eventCond(t.neg, "e.release = (SELECT r.version FROM releases r WHERE r.project_id = e.project_id ORDER BY r.created_at DESC LIMIT 1)")
			} else {
				tagEquals(t.neg, "release", v)
			}
		case "environment", "env":
			eventCond(t.neg, "e.environment = "+b.arg(v))
		case "user":
			// Matches any user identifier (id, email, username, ip).
			p := b.arg("%" + likePattern(v) + "%")
			eventCond(t.neg, "(e.user_key ILIKE "+p+" OR e.data->'user'->>'email' ILIKE "+p+" OR e.data->'user'->>'username' ILIKE "+p+")")
		case "user.id", "user.email", "user.username", "user.ip", "user.ip_address":
			field := strings.TrimPrefix(strings.ToLower(t.key), "user.")
			if field == "ip" {
				field = "ip_address"
			}
			eventCond(t.neg, "e.data->'user'->>"+b.arg(field)+" ILIKE "+b.arg(likePattern(v)))
		case "has":
			eventCond(t.neg, "e.tags ? "+b.arg(v))
		case "firstseen", "age":
			c, err := timeCond(b, "i.first_seen", v)
			if err != nil {
				return err
			}
			b.add(t.neg, c)
		case "lastseen":
			c, err := timeCond(b, "i.last_seen", v)
			if err != nil {
				return err
			}
			b.add(t.neg, c)
		case "times_seen", "timesseen", "count":
			c, err := numCond(b, "i.times_seen", v)
			if err != nil {
				return err
			}
			b.add(t.neg, c)
		case "issue", "issue.id":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				b.add(t.neg, "i.id = "+b.arg(n))
			}
		default:
			if v == "" {
				return fmt.Errorf("missing value for %q", t.key)
			}
			tagEquals(t.neg, t.key, v)
		}
	}
	if len(f.Environments) > 0 {
		// The environment selection constrains the events like an
		// environment: term (same event, within the period).
		eventCond(false, "e.environment = ANY("+b.arg(f.Environments)+")")
	}
	// Positive issue-or-event terms: each holds on the issue or on the same
	// event as the event conditions. Either all terms hold on the issue
	// (then only the event conditions are left), or the event matches the
	// event part of at least one term. The second branch is uncorrelated
	// and selects candidate events by the OR of the event parts (trigram
	// index) instead of visiting the events of every issue.
	switch {
	case len(mixed) == 0:
		if len(eventConds) > 0 {
			b.add(false, existsEvents(eventConds...))
		}
	case len(mixed) == 1 && len(eventConds) == 0:
		b.add(false, "("+mixed[0].issue("i", "p")+" OR "+inEvents(mixed[0].event)+")")
	default:
		var issue, events []string
		conds := slices.Clone(eventConds)
		join := ""
		for _, m := range mixed {
			issue = append(issue, m.issue("i", "p"))
			events = append(events, m.event)
		}
		conds = append(conds, "("+strings.Join(events, " OR ")+")")
		if len(mixed) > 1 {
			// The event has to match the other terms too, unless they
			// hold on its issue.
			join = " JOIN issues ii ON ii.id = e.issue_id"
			for _, m := range mixed {
				conds = append(conds, "("+m.issue("ii", "pp")+" OR "+m.event+")")
				if m.usesProject && !strings.Contains(join, "projects pp") {
					join += " JOIN projects pp ON pp.id = ii.project_id"
				}
			}
		}
		onIssue := strings.Join(issue, " AND ")
		if len(eventConds) > 0 {
			onIssue = "(" + onIssue + " AND " + existsEvents(eventConds...) + ")"
		}
		b.add(false, "("+onIssue+" OR i.id IN (SELECT e.issue_id FROM events e"+join+eventsWhere()+" AND "+strings.Join(conds, " AND ")+"))")
	}
	return nil
}

func isHex(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}
