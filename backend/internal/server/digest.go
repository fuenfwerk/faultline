package server

import (
	"context"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// E-mail summaries: users opt into a daily or weekly digest of errors and
// security findings of the projects they can see. Digests go out after
// FAULTLINE_DIGEST_HOUR (server time zone, TZ), weekly ones on Mondays.

func (s *Server) routesDigest(mux *http.ServeMux) {
	mux.HandleFunc("GET /ui-api/me/digest", s.requireUser(s.uiDigest))
	mux.HandleFunc("PUT /ui-api/me/digest", s.requireUser(s.uiSetDigest))
	mux.HandleFunc("POST /ui-api/me/digest/test", s.requireUser(s.uiTestDigest))
}

func (s *Server) uiDigest(w http.ResponseWriter, r *http.Request) {
	freq := "off"
	var sent *time.Time
	s.pool.QueryRow(r.Context(), `SELECT frequency, sent_at FROM user_digests WHERE user_id=$1`, currentUser(r).ID).Scan(&freq, &sent)
	writeJSON(w, 200, map[string]any{"frequency": freq, "sentAt": sent, "smtp": s.mailer != nil, "hour": s.cfg.DigestHour})
}

func (s *Server) uiSetDigest(w http.ResponseWriter, r *http.Request) {
	var in struct{ Frequency string }
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx := r.Context()
	uid := currentUser(r).ID
	var err error
	switch in.Frequency {
	case "off":
		_, err = s.pool.Exec(ctx, `DELETE FROM user_digests WHERE user_id=$1`, uid)
	case "daily", "weekly":
		// The first digest covers the period after this choice.
		_, err = s.pool.Exec(ctx, `INSERT INTO user_digests (user_id, frequency, sent_at) VALUES ($1, $2, now())
			ON CONFLICT (user_id) DO UPDATE SET frequency = EXCLUDED.frequency`, uid, in.Frequency)
	default:
		writeError(w, http.StatusBadRequest, "frequency must be off, daily or weekly")
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.uiDigest(w, r)
}

// uiTestDigest sends the digest of the last week right away.
func (s *Server) uiTestDigest(w http.ResponseWriter, r *http.Request) {
	if s.mailer == nil {
		writeError(w, http.StatusBadRequest, "SMTP is not configured (FAULTLINE_SMTP_HOST)")
		return
	}
	u := currentUser(r)
	d, err := s.buildDigest(r.Context(), u, time.Now().Add(-7*24*time.Hour), "weekly")
	if err != nil {
		s.serverError(w, err)
		return
	}
	if err := s.mailer.send([]string{u.Email}, d.subject, d.text, d.html); err != nil {
		writeError(w, http.StatusBadGateway, "sending failed: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// digestDue returns the start of the current period: the last send moment
// at or before now. A digest is due when it was last sent before that.
func digestDue(freq string, hour int, now time.Time) time.Time {
	moment := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, now.Location())
	if now.Before(moment) {
		moment = moment.AddDate(0, 0, -1)
	}
	if freq == "weekly" {
		for moment.Weekday() != time.Monday {
			moment = moment.AddDate(0, 0, -1)
		}
	}
	return moment
}

// RunDigests sends due digests every few minutes.
func (s *Server) RunDigests(ctx context.Context) {
	if s.mailer == nil {
		return
	}
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		s.sendDueDigests(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) sendDueDigests(ctx context.Context, now time.Time) {
	rows, err := s.pool.Query(ctx, `SELECT d.frequency, d.sent_at, `+prefixed("u", userColumns)+`
		FROM user_digests d JOIN users u ON u.id = d.user_id WHERE u.is_active`)
	if err != nil {
		slog.Error("loading digests failed", "err", err)
		return
	}
	type due struct {
		u     *User
		freq  string
		since time.Time
	}
	var list []due
	for rows.Next() {
		var freq string
		var sent *time.Time
		u, err := scanUser(prefixRow{rows, []any{&freq, &sent}})
		if err != nil {
			continue
		}
		period := digestDue(freq, s.cfg.DigestHour, now)
		if sent != nil && !sent.Before(period) {
			continue
		}
		since := now.Add(-24 * time.Hour)
		if freq == "weekly" {
			since = now.Add(-7 * 24 * time.Hour)
		}
		if sent != nil && sent.After(since) {
			since = *sent
		}
		list = append(list, due{u, freq, since})
	}
	rows.Close()
	for _, d := range list {
		// Mark first, so a failing mail server does not cause a flood of retries.
		s.pool.Exec(ctx, `UPDATE user_digests SET sent_at = $2 WHERE user_id = $1`, d.u.ID, now)
		dg, err := s.buildDigest(ctx, d.u, d.since, d.freq)
		if err != nil {
			slog.Error("building digest failed", "user", d.u.Email, "err", err)
			continue
		}
		if dg.empty {
			continue
		}
		if err := s.mailer.send([]string{d.u.Email}, dg.subject, dg.text, dg.html); err != nil {
			slog.Error("sending digest failed", "user", d.u.Email, "err", err)
		}
	}
}

// prefixed qualifies a column list with a table alias.
func prefixed(alias, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		c = strings.TrimSpace(c)
		if strings.Contains(c, " ") { // expressions like "password_hash IS NOT NULL"
			fields := strings.Fields(c)
			fields[0] = alias + "." + fields[0]
			parts[i] = strings.Join(fields, " ")
		} else {
			parts[i] = alias + "." + c
		}
	}
	return strings.Join(parts, ", ")
}

// prefixRow scans leading extra columns before the user columns.
type prefixRow struct {
	pgx.Row
	lead []any
}

func (r prefixRow) Scan(dest ...any) error { return r.Row.Scan(append(r.lead, dest...)...) }

// ---------- content ----------

type digest struct {
	subject, text, html string
	empty               bool
}

type digestIssue struct {
	id               int64
	shortID, title   string
	project, culprit string
	level            string
	events           int64
	isNew            bool
	series           []int64
}

type digestOrg struct {
	org                      Org
	newIssues, seen, open    int64
	prevNew                  int64   // new issues in the period before
	events, prevEvents       int64   // events in the period and the one before
	series                   []int64 // events per bucket of the period
	top                      []digestIssue
	vulnOpen                 [5]int64
	actNow, newVulns, fixed  int64
	licenseDeny, licenseWarn int64
	topVulns                 []*VulnItem
	hasSBOM                  bool
}

// digestForOrg collects the figures of one organization for the period since..now, split into buckets for charts.
func (s *Server) digestForOrg(ctx context.Context, u *User, o Org, since, now time.Time, buckets int) (*digestOrg, error) {
	pids, err := s.visibleProjectIDs(ctx, u, &o)
	if err != nil || len(pids) == 0 {
		return nil, err
	}
	d := &digestOrg{org: o, series: make([]int64, buckets)}
	prevSince := since.Add(-now.Sub(since))
	width := now.Sub(since).Seconds() / float64(buckets)
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE first_seen >= $2), count(*) FILTER (WHERE last_seen >= $2),
			count(*) FILTER (WHERE status = 'unresolved'), count(*) FILTER (WHERE first_seen >= $3 AND first_seen < $2)
		FROM issues WHERE project_id = ANY($1)`, pids, since, prevSince).Scan(&d.newIssues, &d.seen, &d.open, &d.prevNew); err != nil {
		return nil, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE project_id = ANY($1) AND received_at >= $2 AND received_at < $3`,
		pids, prevSince, since).Scan(&d.prevEvents); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT LEAST(floor(extract(epoch FROM received_at - $2) / $3)::int, $4 - 1), count(*)
		FROM events WHERE project_id = ANY($1) AND received_at >= $2 GROUP BY 1`, pids, since, width, buckets)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b int
		var n int64
		if err := rows.Scan(&b, &n); err != nil {
			rows.Close()
			return nil, err
		}
		d.series[b] += n
		d.events += n
	}
	rows.Close()
	rows, err = s.pool.Query(ctx, `WITH recent AS (
			SELECT i.* FROM issues i WHERE i.project_id = ANY($1) AND i.status = 'unresolved' AND i.last_seen >= $2
			ORDER BY i.last_seen DESC LIMIT 200)
		SELECT r.id, p.slug, r.short_num, r.title, r.culprit, r.level, p.name, r.first_seen >= $2,
			(SELECT count(*) FROM events e WHERE e.issue_id = r.id AND e.received_at >= $2) AS n
		FROM recent r JOIN projects p ON p.id = r.project_id ORDER BY n DESC, r.last_seen DESC LIMIT 5`, pids, since)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var it digestIssue
		var slug string
		var num int64
		if err := rows.Scan(&it.id, &slug, &num, &it.title, &it.culprit, &it.level, &it.project, &it.isNew, &it.events); err != nil {
			rows.Close()
			return nil, err
		}
		it.shortID = shortID(slug, num)
		it.series = make([]int64, buckets)
		d.top = append(d.top, it)
	}
	rows.Close()
	if len(d.top) > 0 {
		ids := make([]int64, len(d.top))
		for i, it := range d.top {
			ids[i] = it.id
		}
		rows, err := s.pool.Query(ctx, `SELECT issue_id, LEAST(floor(extract(epoch FROM received_at - $2) / $3)::int, $4 - 1), count(*)
			FROM events WHERE issue_id = ANY($1) AND received_at >= $2 GROUP BY 1, 2`, ids, since, width, buckets)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var b int
			var n int64
			if err := rows.Scan(&id, &b, &n); err != nil {
				rows.Close()
				return nil, err
			}
			for i := range d.top {
				if d.top[i].id == id {
					d.top[i].series[b] += n
				}
			}
		}
		rows.Close()
	}

	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sboms WHERE project_id = ANY($1))`, pids).Scan(&d.hasSBOM); err != nil {
		return nil, err
	}
	if d.hasSBOM {
		if err := s.pool.QueryRow(ctx, `SELECT
				count(*) FILTER (WHERE pv.active AND NOT supp AND v.severity = 4), count(*) FILTER (WHERE pv.active AND NOT supp AND v.severity = 3),
				count(*) FILTER (WHERE pv.active AND NOT supp AND v.severity = 2), count(*) FILTER (WHERE pv.active AND NOT supp AND v.severity = 1),
				count(*) FILTER (WHERE pv.active AND NOT supp AND v.severity = 0),
				count(*) FILTER (WHERE pv.active AND NOT supp AND (v.kev OR v.malicious)),
				count(*) FILTER (WHERE pv.active AND NOT supp AND pv.first_seen >= $2),
				count(*) FILTER (WHERE NOT pv.active AND pv.fixed_at >= $2)
			FROM (SELECT *, state IN `+suppressedStates+` AS supp FROM project_vulns WHERE project_id = ANY($1)) pv
			JOIN vulnerabilities v ON v.id = pv.vuln_id`, pids, since).
			Scan(&d.vulnOpen[4], &d.vulnOpen[3], &d.vulnOpen[2], &d.vulnOpen[1], &d.vulnOpen[0], &d.actNow, &d.newVulns, &d.fixed); err != nil {
			return nil, err
		}
		s.pool.QueryRow(ctx, `SELECT COALESCE(sum(license_deny), 0), COALESCE(sum(license_warn), 0) FROM (
				SELECT DISTINCT ON (project_id) license_deny, license_warn FROM vuln_metrics WHERE project_id = ANY($1) ORDER BY project_id, day DESC) m`,
			pids).Scan(&d.licenseDeny, &d.licenseWarn)
		// New in the period first, then what to fix first overall.
		items, _, err := s.queryVulns(ctx, vulnFilter{ProjectIDs: pids, Limit: 50})
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if it.FirstSeen != nil && !it.FirstSeen.Before(since) || it.Priority >= 2 {
				d.topVulns = append(d.topVulns, it)
			}
			if len(d.topVulns) == 5 {
				break
			}
		}
	}
	return d, nil
}

var severityTints = map[string]string{"critical": mailDanger, "high": mailDanger, "medium": mailWarn}

func (s *Server) buildDigest(ctx context.Context, u *User, since time.Time, freq string) (*digest, error) {
	orgs, err := s.userOrgs(ctx, u)
	if err != nil {
		return nil, err
	}
	period, title, than, buckets, unit := "the last 24 hours", "Daily summary", "the day before", 24, "hour"
	if freq == "weekly" {
		period, title, than, buckets, unit = "the last 7 days", "Weekly summary", "the week before", 7, "day"
	}
	now := time.Now()
	dateRange := since.Format("2 Jan") + " – " + now.Format("2 Jan 2006")
	if freq != "weekly" {
		dateRange = since.Format("2 Jan, 15:04") + " – " + now.Format("2 Jan 2006, 15:04")
	}
	var h, t strings.Builder
	var anyContent bool
	var totalNew, totalVulns, totalActNow int64
	for _, o := range orgs {
		d, err := s.digestForOrg(ctx, u, o, since, now, buckets)
		if err != nil {
			return nil, err
		}
		if d == nil {
			continue
		}
		base := fmt.Sprintf("%s/o/%s", s.cfg.BaseURL, o.Slug)
		prefix := ""
		if len(orgs) > 1 {
			prefix = o.Name + ": "
			fmt.Fprintf(&t, "\n== %s ==\n", o.Name)
		}
		if d.seen > 0 || d.open > 0 {
			anyContent = true
		}
		totalNew += d.newIssues

		h.WriteString(mailSection(prefix + "Errors"))
		newDelta, newTint := mailDelta(d.newIssues, d.prevNew, than, false)
		evDelta, evTint := mailDelta(d.events, d.prevEvents, than, false)
		h.WriteString(mailStats(
			mailStat{Value: d.newIssues, Label: "new issues", Tint: tintIf(d.newIssues > 0, mailPrimary), Delta: newDelta, DeltaTint: newTint},
			mailStat{Value: d.events, Label: "events in " + plural(d.seen, "issue", "issues"), Delta: evDelta, DeltaTint: evTint},
			mailStat{Value: d.open, Label: "unresolved in total"},
		))
		if d.events > 0 {
			var peak int64
			for _, v := range d.series {
				peak = maxInt64(peak, v)
			}
			start, end := since.Format("15:04"), "now"
			if freq == "weekly" {
				start = since.Format("Mon 2 Jan")
			}
			h.WriteString(mailBars(d.series, mailPrimary, start, end, fmt.Sprintf("events per %s, peak %s", unit, compactCount(peak))))
		}
		fmt.Fprintf(&t, "\nErrors: %s (%s), %d events in %s (%s), %d unresolved in total\n",
			plural(d.newIssues, "new issue", "new issues"), newDelta, d.events, plural(d.seen, "issue", "issues"), evDelta, d.open)
		if len(d.top) > 0 {
			items := make([]mailItem, 0, len(d.top))
			for _, it := range d.top {
				item := mailItem{
					Title: truncateRunes(it.title, 120), URL: fmt.Sprintf("%s/issues/%d", base, it.id),
					Meta: []string{it.shortID, it.project, truncateRunes(it.culprit, 80)}, Right: plural(it.events, "event", "events"),
					Spark: it.series,
				}
				if it.isNew {
					item.Flag, item.FlagTint = "NEW", mailPrimary
				}
				items = append(items, item)
				fmt.Fprintf(&t, "- %s %s (%s, %s) %s\n", it.shortID, it.title, it.project, plural(it.events, "event", "events"), item.URL)
			}
			h.WriteString(mailList(items))
		}

		if d.hasSBOM {
			open := d.vulnOpen[0] + d.vulnOpen[1] + d.vulnOpen[2] + d.vulnOpen[3] + d.vulnOpen[4]
			totalVulns += open
			totalActNow += d.actNow
			if open > 0 || d.fixed > 0 {
				anyContent = true
			}
			h.WriteString(mailSection(prefix + "Security"))
			h.WriteString(mailStats(
				mailStat{Value: open, Label: "open vulnerabilities"},
				mailStat{Value: d.vulnOpen[4] + d.vulnOpen[3], Label: "critical or high", Tint: tintIf(d.vulnOpen[4]+d.vulnOpen[3] > 0, mailDanger)},
				mailStat{Value: d.newVulns, Label: "new"},
				mailStat{Value: d.fixed, Label: "fixed"},
			))
			h.WriteString(mailShare([]mailSegment{
				{"critical", d.vulnOpen[4], "#be123c"}, {"high", d.vulnOpen[3], "#ea580c"}, {"medium", d.vulnOpen[2], "#d97706"},
				{"low", d.vulnOpen[1], "#65a30d"}, {"unknown", d.vulnOpen[0], "#a8a29e"},
			}))
			fmt.Fprintf(&t, "\nSecurity: %d open vulnerabilities (%d critical, %d high), %d new, %d fixed\n",
				open, d.vulnOpen[4], d.vulnOpen[3], d.newVulns, d.fixed)
			if d.actNow > 0 {
				h.WriteString(mailNote(plural(d.actNow, "vulnerability is", "vulnerabilities are")+" known to be exploited or malicious. Fix these first.", mailDanger))
				fmt.Fprintf(&t, "%s known to be exploited or malicious. Fix these first.\n", plural(d.actNow, "vulnerability is", "vulnerabilities are"))
			}
			if d.licenseDeny > 0 || d.licenseWarn > 0 {
				line := joinMeta(pluralIf(d.licenseDeny, "license violation", "license violations"), pluralIf(d.licenseWarn, "license warning", "license warnings"))
				h.WriteString(mailNote(line, mailWarn))
				fmt.Fprintf(&t, "%s\n", line)
			}
			if len(d.topVulns) > 0 {
				items := make([]mailItem, 0, len(d.topVulns))
				for _, v := range d.topVulns {
					fix := "no fix yet"
					var versions []string
					for _, c := range v.Components {
						versions = append(versions, c.Version)
						if c.FixedIn != "" {
							fix = "fixed in " + c.FixedIn
						}
					}
					summary := v.Summary
					if summary == "" {
						summary = v.VulnID
					}
					item := mailItem{
						Title: truncateRunes(summary, 110), URL: fmt.Sprintf("%s/security/vulnerabilities/%d", base, v.ID),
						Meta:  []string{v.VulnID, v.Package + " " + strings.Join(versions, ", "), fix, v.ProjectName},
						Right: v.Severity, RightTnt: severityTints[v.Severity],
					}
					switch {
					case v.Malicious:
						item.Flag, item.FlagTint = "MALICIOUS", mailDanger
					case v.KEV:
						item.Flag, item.FlagTint = "EXPLOITED", mailDanger
					case v.FirstSeen != nil && !v.FirstSeen.Before(since):
						item.Flag, item.FlagTint = "NEW", mailPrimary
					}
					items = append(items, item)
					fmt.Fprintf(&t, "- %s %s: %s %s, %s (%s) %s\n", v.VulnID, v.Severity, v.Package, strings.Join(versions, ", "), fix, v.ProjectName, item.URL)
				}
				h.WriteString(mailList(items))
			}
		}
	}
	if !anyContent {
		return &digest{empty: true}, nil
	}
	subject := fmt.Sprintf("Faultline %s: %s", strings.ToLower(title), plural(totalNew, "new issue", "new issues"))
	if totalVulns > 0 {
		subject += ", " + plural(totalVulns, "open vulnerability", "open vulnerabilities")
	}
	preheader := plural(totalNew, "new issue", "new issues") + " in " + period
	if totalActNow > 0 {
		preheader += ", " + plural(totalActNow, "vulnerability", "vulnerabilities") + " to fix now"
	}
	settings := s.cfg.BaseURL + "/settings/profile"
	doc := mailDoc{
		Preheader: preheader + ".",
		Heading:   title,
		IntroHTML: html.EscapeString(dateRange),
		BodyHTML:  h.String(),
		Button:    "Open Faultline",
		URL:       s.cfg.BaseURL,
		FooterHTML: fmt.Sprintf(`You get this %s summary because you turned it on in your profile. <a href="%s" style="color:%s">Change or turn off</a>.`,
			freq, html.EscapeString(settings), mailMuted),
	}
	text := fmt.Sprintf("%s, %s\n%s\n\nChange or turn off: %s\n", title, dateRange, t.String(), settings)
	return &digest{subject: subject, text: text, html: doc.render()}, nil
}

func tintIf(cond bool, tint string) string {
	if cond {
		return tint
	}
	return ""
}

// pluralIf is plural, or "" for zero.
func pluralIf(n int64, one, many string) string {
	if n == 0 {
		return ""
	}
	return plural(n, one, many)
}
