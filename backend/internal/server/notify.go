package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Notification channels for alert rules.

var channelTypes = map[string]bool{"email": true, "slack": true, "mattermost": true, "teams": true, "discord": true, "pushover": true, "telegram": true, "webhook": true}

// secretKeys are masked when channel configs are sent to the browser.
var secretKeys = []string{"webhookUrl", "botToken", "appToken", "userKey", "secret"}

const maskPrefix = "••••"

// memberSecretKeys are masked in addition for members who cannot edit
// channels: the URL of a generic webhook often carries a token in its path or
// query, but admins need to see it to edit it.
var memberSecretKeys = []string{"url"}

func maskConfig(cfg map[string]any) map[string]any { return maskConfigKeys(cfg, secretKeys) }

// maskConfigForRole masks what a member of the given org role may not read.
func maskConfigForRole(cfg map[string]any, role string) map[string]any {
	if roleAtLeast(role, "admin") {
		return maskConfig(cfg)
	}
	return maskConfigKeys(cfg, append(slices.Clone(secretKeys), memberSecretKeys...))
}

func maskConfigKeys(cfg map[string]any, keys []string) map[string]any {
	out := map[string]any{}
	for k, v := range cfg {
		out[k] = v
	}
	for _, k := range keys {
		if v, ok := out[k].(string); ok && v != "" {
			tail := v
			if len(tail) > 4 {
				tail = tail[len(tail)-4:]
			}
			out[k] = maskPrefix + tail
		}
	}
	return out
}

// unmaskConfig keeps stored secrets for fields the client sent back masked.
func unmaskConfig(in, stored map[string]any) map[string]any {
	for k, v := range in {
		if sv, ok := v.(string); ok && strings.HasPrefix(sv, maskPrefix) {
			in[k] = stored[k]
		}
	}
	return in
}

// alertMessage is the channel independent content of a notification.
type alertMessage struct {
	RuleName    string
	Reason      string
	Title       string
	Culprit     string
	ShortID     string
	Level       string
	Project     string
	Environment string
	Release     string
	Count       int64
	Users       int64
	URL         string
	OrgID       int64
	ProjectID   int64
	IssueID     int64
	EventID     string
	Test        bool
	// Security alerts: facts replace the event fields, Vulnerability goes
	// into webhook payloads instead of "issue".
	Facts         [][2]string
	Vulnerability map[string]any
}

var levelColors = map[string]string{"fatal": "#e5484d", "error": "#e5484d", "warning": "#e38b17", "info": "#3b82f6", "debug": "#9b9b95"}

func (m alertMessage) color() string {
	if c, ok := levelColors[m.Level]; ok {
		return c
	}
	return "#bf3412"
}

func (m alertMessage) facts() [][2]string {
	if m.Facts != nil {
		return m.Facts
	}
	f := [][2]string{{"Project", m.Project}, {"Level", m.Level}}
	if m.Environment != "" {
		f = append(f, [2]string{"Environment", m.Environment})
	}
	if m.Release != "" {
		f = append(f, [2]string{"Release", m.Release})
	}
	f = append(f, [2]string{"Events", strconv.FormatInt(m.Count, 10)}, [2]string{"Users", strconv.FormatInt(m.Users, 10)})
	return f
}

// ---------- outbound HTTP ----------

// Alert targets are chosen by org admins, so deliveries must not reach the
// instance's own network (SSRF). The check runs in the dialer on the resolved
// address, which also covers DNS rebinding; redirects are not followed.

var errBlockedAddress = errors.New("target address not allowed")

// blockedNets are special-purpose ranges not covered by the netip predicates.
var blockedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

func newAlertClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if !allowPrivate {
		// A proxy would be dialed instead of the target and defeat the check.
		tr.Proxy = nil
		dialer.Control = func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddr(ap.Addr()) {
				return errBlockedAddress
			}
			return nil
		}
	}
	tr.DialContext = dialer.DialContext
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// deliveryError carries a message safe to show to users (and to store in
// alert_history); the wrapped error with transport details is for the log.
type deliveryError struct {
	msg string
	err error
}

func (e *deliveryError) Error() string { return e.msg }
func (e *deliveryError) Unwrap() error { return e.err }

// errDetail returns the full error text for logging.
func errDetail(err error) string {
	var de *deliveryError
	if errors.As(err, &de) && de.err != nil {
		return de.msg + ": " + de.err.Error()
	}
	return err.Error()
}

func (s *Server) postJSON(ctx context.Context, u string, body any, headers map[string]string) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return &deliveryError{"invalid URL", err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Faultline")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return s.doRequest(req)
}

func (s *Server) doRequest(req *http.Request) error {
	resp, err := s.alertClient.Do(req)
	if err != nil {
		if errors.Is(err, errBlockedAddress) {
			return &deliveryError{"delivery failed: target address not allowed", err}
		}
		return &deliveryError{"delivery failed: could not reach the target", err}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return &deliveryError{fmt.Sprintf("delivery failed: HTTP %d", resp.StatusCode),
			fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))}
	}
	return nil
}

func cfgString(cfg map[string]any, k string) string {
	v, _ := cfg[k].(string)
	return strings.TrimSpace(v)
}

// sendChannel delivers a message to one channel.
func (s *Server) sendChannel(ctx context.Context, typ string, cfg map[string]any, m alertMessage) error {
	head := m.Reason + ": " + m.Title
	switch typ {
	case "slack":
		u := cfgString(cfg, "webhookUrl")
		if u == "" {
			return errors.New("webhook URL missing")
		}
		fields := []map[string]any{}
		for _, f := range m.facts() {
			fields = append(fields, map[string]any{"type": "mrkdwn", "text": "*" + f[0] + "*\n" + f[1]})
		}
		return s.postJSON(ctx, u, map[string]any{
			"text": head,
			"attachments": []map[string]any{{
				"color": m.color(),
				"blocks": []map[string]any{
					{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*%s*\n<%s|%s>\n`%s`", m.Reason, m.URL, slackEscape(m.Title), slackEscape(m.Culprit))}},
					{"type": "section", "fields": fields},
					{"type": "context", "elements": []map[string]any{{"type": "mrkdwn", "text": m.ShortID + " · rule: " + slackEscape(m.RuleName)}}},
				},
			}},
		}, nil)

	case "mattermost":
		u := cfgString(cfg, "webhookUrl")
		if u == "" {
			return errors.New("webhook URL missing")
		}
		fields := []map[string]any{}
		for _, f := range m.facts() {
			fields = append(fields, map[string]any{"short": true, "title": f[0], "value": f[1]})
		}
		payload := map[string]any{
			"text": "**" + m.Reason + "**",
			"attachments": []map[string]any{{
				"fallback": head, "color": m.color(),
				"title": truncateRunes(m.Title, 250), "title_link": m.URL,
				"text":   "`" + strings.ReplaceAll(truncateRunes(m.Culprit, 300), "`", "'") + "`",
				"fields": fields, "footer": m.ShortID + " · rule: " + m.RuleName,
			}},
		}
		if v := cfgString(cfg, "channel"); v != "" {
			payload["channel"] = v
		}
		if v := cfgString(cfg, "username"); v != "" {
			payload["username"] = v
		}
		return s.postJSON(ctx, u, payload, nil)

	case "teams":
		u := cfgString(cfg, "webhookUrl")
		if u == "" {
			return errors.New("webhook URL missing")
		}
		facts := []map[string]string{}
		for _, f := range m.facts() {
			facts = append(facts, map[string]string{"title": f[0], "value": f[1]})
		}
		card := map[string]any{
			"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
			"body": []map[string]any{
				{"type": "TextBlock", "text": m.Reason, "weight": "Bolder", "color": "Attention", "size": "Small"},
				{"type": "TextBlock", "text": m.Title, "weight": "Bolder", "size": "Medium", "wrap": true},
				{"type": "TextBlock", "text": m.Culprit, "isSubtle": true, "wrap": true, "fontType": "Monospace"},
				{"type": "FactSet", "facts": facts},
			},
			"actions": []map[string]any{{"type": "Action.OpenUrl", "title": "View in Faultline", "url": m.URL}},
		}
		return s.postJSON(ctx, u, map[string]any{
			"type":        "message",
			"attachments": []map[string]any{{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}},
		}, nil)

	case "discord":
		u := cfgString(cfg, "webhookUrl")
		if u == "" {
			return errors.New("webhook URL missing")
		}
		color, _ := strconv.ParseInt(strings.TrimPrefix(m.color(), "#"), 16, 64)
		fields := []map[string]any{}
		for _, f := range m.facts() {
			fields = append(fields, map[string]any{"name": f[0], "value": f[1], "inline": true})
		}
		return s.postJSON(ctx, u, map[string]any{
			"username": "Faultline",
			"embeds": []map[string]any{{
				"title": truncateRunes(m.Title, 250), "url": m.URL, "description": "**" + m.Reason + "**\n`" + truncateRunes(m.Culprit, 200) + "`",
				"color": color, "fields": fields, "footer": map[string]string{"text": m.ShortID + " · " + m.RuleName},
			}},
		}, nil)

	case "telegram":
		token, chat := cfgString(cfg, "botToken"), cfgString(cfg, "chatId")
		if token == "" || chat == "" {
			return errors.New("bot token and chat id are required")
		}
		var b strings.Builder
		fmt.Fprintf(&b, "<b>%s</b>\n<a href=\"%s\">%s</a>\n<code>%s</code>\n", html.EscapeString(m.Reason), html.EscapeString(m.URL),
			html.EscapeString(m.Title), html.EscapeString(m.Culprit))
		for _, f := range m.facts() {
			fmt.Fprintf(&b, "%s: %s\n", f[0], html.EscapeString(f[1]))
		}
		return s.postJSON(ctx, "https://api.telegram.org/bot"+url.PathEscape(token)+"/sendMessage",
			map[string]any{"chat_id": chat, "text": b.String(), "parse_mode": "HTML", "disable_web_page_preview": true}, nil)

	case "pushover":
		token, user := cfgString(cfg, "appToken"), cfgString(cfg, "userKey")
		if token == "" || user == "" {
			return errors.New("application token and user key are required")
		}
		prio := cfgString(cfg, "priority")
		if prio == "" || prio == "auto" {
			prio = map[string]string{"fatal": "1", "error": "0", "warning": "-1"}[m.Level]
			if prio == "" {
				prio = "-2"
			}
		}
		form := url.Values{
			"token": {token}, "user": {user}, "html": {"1"}, "priority": {prio},
			"title":     {truncateRunes(m.Reason+" · "+m.Project, 250)},
			"message":   {truncateRunes(fmt.Sprintf("<b>%s</b>\n%s\n%s", html.EscapeString(m.Title), html.EscapeString(m.Culprit), pushoverSummary(m)), 1000)},
			"url":       {m.URL},
			"url_title": {"Open " + m.ShortID},
		}
		if prio == "2" { // emergency priority requires retry/expire
			form.Set("retry", "60")
			form.Set("expire", "3600")
		}
		if v := cfgString(cfg, "sound"); v != "" {
			form.Set("sound", v)
		}
		if v := cfgString(cfg, "device"); v != "" {
			form.Set("device", v)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.pushover.net/1/messages.json", strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return s.doRequest(req)

	case "webhook":
		u := cfgString(cfg, "url")
		if u == "" {
			return errors.New("URL missing")
		}
		payload := map[string]any{
			"action": "triggered", "test": m.Test,
			"rule": map[string]any{"name": m.RuleName, "reason": m.Reason},
		}
		if m.Vulnerability != nil {
			payload["vulnerability"] = m.Vulnerability
		} else {
			payload["issue"] = map[string]any{"id": m.IssueID, "shortId": m.ShortID, "title": m.Title, "culprit": m.Culprit, "level": m.Level,
				"count": m.Count, "userCount": m.Users, "url": m.URL, "project": m.Project}
			payload["event"] = map[string]any{"id": m.EventID, "environment": m.Environment, "release": m.Release}
		}
		body, _ := json.Marshal(payload)
		headers := map[string]string{"X-Faultline-Event": "alert"}
		if secret := cfgString(cfg, "secret"); secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(body)
			headers["X-Faultline-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
		if err != nil {
			return &deliveryError{"invalid URL", err}
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return s.doRequest(req)

	case "email":
		if s.mailer == nil {
			return errors.New("SMTP is not configured (FAULTLINE_SMTP_HOST)")
		}
		to := emailList(cfg["to"])
		if b, _ := cfg["members"].(bool); b && m.ProjectID > 0 {
			to = append(to, s.projectMemberEmails(ctx, m.OrgID, m.ProjectID)...)
		}
		if len(to) == 0 {
			return errors.New("no recipients")
		}
		footer := ""
		switch {
		case m.Test:
			footer = "This is a test of the notification channel."
		case m.RuleName != "":
			footer = "You get this e-mail from the alert rule “" + html.EscapeString(m.RuleName) + "”."
		}
		doc := mailDoc{
			Preheader:  joinMeta(m.Reason, m.Project, m.Culprit),
			Accent:     m.color(),
			Kicker:     joinMeta(m.Reason, m.ShortID),
			KickerTint: m.color(),
			Heading:    truncateRunes(m.Title, 200),
			BodyHTML:   mailMonoLine(m.Culprit) + mailFacts(m.facts()),
			Button:     linkLabel(m),
			URL:        m.URL,
			FooterHTML: footer,
		}
		var text strings.Builder
		fmt.Fprintf(&text, "%s\n%s\n", joinMeta(m.Reason, m.ShortID), m.Title)
		if m.Culprit != "" {
			fmt.Fprintf(&text, "%s\n", m.Culprit)
		}
		text.WriteString("\n")
		for _, f := range m.facts() {
			fmt.Fprintf(&text, "%s: %s\n", f[0], f[1])
		}
		fmt.Fprintf(&text, "\n%s\n", m.URL)
		return s.mailer.send(dedupe(to), fmt.Sprintf("[%s] %s: %s", m.Project, m.Reason, truncateRunes(m.Title, 120)), text.String(), doc.render())
	}
	return fmt.Errorf("unknown channel type %q", typ)
}

func pushoverSummary(m alertMessage) string {
	if m.Vulnerability != nil {
		return m.Level
	}
	return fmt.Sprintf("%s · %d events", m.Level, m.Count)
}

func linkLabel(m alertMessage) string {
	if m.Vulnerability != nil {
		return "View vulnerability"
	}
	return "View issue"
}

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func emailList(v any) []string {
	var out []string
	for _, s := range emailEntries(v) {
		if strings.Contains(s, "@") {
			out = append(out, s)
		}
	}
	return out
}

// emailEntries splits a recipient list (string or list) into trimmed, non-empty entries.
func emailEntries(v any) []string {
	var raw []string
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				raw = append(raw, s)
			}
		}
	case []string:
		raw = t
	case string:
		raw = []string{t}
	}
	var out []string
	for _, r := range raw {
		out = append(out, strings.FieldsFunc(r, func(c rune) bool { return c == ',' || c == ';' || unicode.IsSpace(c) })...)
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		k := strings.ToLower(s)
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

// projectMemberEmails returns active users with access to a project.
func (s *Server) projectMemberEmails(ctx context.Context, orgID, projectID int64) []string {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT u.email FROM org_members m JOIN users u ON u.id = m.user_id
		WHERE m.org_id=$1 AND u.is_active AND (m.role IN ('admin','manager','owner') OR EXISTS (
			SELECT 1 FROM team_members tm JOIN project_teams pt ON pt.team_id = tm.team_id
			WHERE tm.user_id = u.id AND pt.project_id = $2))`, orgID, projectID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if rows.Scan(&e) == nil {
			out = append(out, e)
		}
	}
	return out
}
