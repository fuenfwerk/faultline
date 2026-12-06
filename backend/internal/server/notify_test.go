package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"faultline/internal/config"
)

var sampleAlert = alertMessage{
	RuleName: "prod errors", Reason: "New issue", Title: "TypeError: x is <undefined>", Culprit: "app.js in `submit`",
	ShortID: "WEB-1", Level: "error", Project: "Web", Environment: "production", Release: "1.0", Count: 3, Users: 2,
	URL: "http://faultline.test/o/acme/issues/1",
}

// sendTo delivers sampleAlert to a webhook style channel and returns the decoded JSON body.
func sendTo(t *testing.T, typ string, extra map[string]any) map[string]any {
	t.Helper()
	url, hooks := newReceiver(t)
	cfg := map[string]any{"webhookUrl": url, "url": url}
	for k, v := range extra {
		cfg[k] = v
	}
	s := &Server{alertClient: newAlertClient(true)}
	if err := s.sendChannel(context.Background(), typ, cfg, sampleAlert); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(receive(t, hooks).body, &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestSlackPayload(t *testing.T) {
	body := sendTo(t, "slack", nil)
	if body["text"] != "New issue: TypeError: x is <undefined>" {
		t.Fatalf("text %v", body["text"])
	}
	b, _ := json.Marshal(body["attachments"])
	if !strings.Contains(string(b), `x is \u0026lt;undefined\u0026gt;`) {
		t.Fatalf("title not escaped for mrkdwn: %s", b)
	}
}

func TestMattermostPayload(t *testing.T) {
	body := sendTo(t, "mattermost", map[string]any{"channel": "alerts", "username": "Bugbot"})
	if body["channel"] != "alerts" || body["username"] != "Bugbot" || body["text"] != "**New issue**" {
		t.Fatalf("body %v", body)
	}
	att := body["attachments"].([]any)[0].(map[string]any)
	if att["title"] != sampleAlert.Title || att["title_link"] != sampleAlert.URL || att["color"] != "#e5484d" {
		t.Fatalf("attachment %v", att)
	}
	if att["text"] != "`app.js in 'submit'`" {
		t.Fatalf("culprit %v", att["text"])
	}
	fields := att["fields"].([]any)
	if len(fields) != 6 || fields[0].(map[string]any)["title"] != "Project" {
		t.Fatalf("fields %v", fields)
	}
	// Optional settings are omitted when empty.
	if body := sendTo(t, "mattermost", nil); body["channel"] != nil || body["username"] != nil {
		t.Fatalf("body %v", body)
	}
}

func TestTeamsAndDiscordPayloads(t *testing.T) {
	teams := sendTo(t, "teams", nil)
	b, _ := json.Marshal(teams)
	if !strings.Contains(string(b), "AdaptiveCard") || !strings.Contains(string(b), sampleAlert.URL) {
		t.Fatalf("teams %s", b)
	}
	discord := sendTo(t, "discord", nil)
	embed := discord["embeds"].([]any)[0].(map[string]any)
	if embed["url"] != sampleAlert.URL || embed["color"] != float64(0xe5484d) {
		t.Fatalf("discord embed %v", embed)
	}
}

// With the event context an alert can have more facts than a Slack section
// takes (10); without a culprit no empty code span is sent.
func TestPayloadLimitsAndNoCulprit(t *testing.T) {
	m := sampleAlert
	m.Culprit = ""
	m.Context = eventContext(map[string]string{"url": "https://shop.example.com/a?b", "browser": "Chrome 131", "os": "Windows 11",
		"device": "Pixel 9", "runtime": "node 22", "server_name": "web-1", "handled": "no"})
	if n := len(m.facts()); n <= 10 {
		t.Fatalf("only %d facts, the test needs more than 10", n)
	}
	url, hooks := newReceiver(t)
	s := &Server{alertClient: newAlertClient(true)}
	for _, typ := range []string{"slack", "mattermost", "discord"} {
		if err := s.sendChannel(context.Background(), typ, map[string]any{"webhookUrl": url}, m); err != nil {
			t.Fatal(typ, err)
		}
		body := string(receive(t, hooks).body)
		if strings.Contains(body, "``") {
			t.Errorf("%s: empty code span: %s", typ, body)
		}
		if typ == "slack" {
			var p struct {
				Attachments []struct {
					Blocks []struct {
						Type   string
						Fields []any
					}
				}
			}
			json.Unmarshal([]byte(body), &p)
			total := 0
			for _, b := range p.Attachments[0].Blocks {
				if len(b.Fields) > 10 {
					t.Errorf("slack section with %d fields", len(b.Fields))
				}
				total += len(b.Fields)
			}
			if total != len(m.facts()) {
				t.Errorf("slack shows %d of %d facts", total, len(m.facts()))
			}
		}
	}
}

func TestEventContext(t *testing.T) {
	got := eventContext(map[string]string{"url": "https://shop.example.com/checkout", "browser": "Chrome 131", "client_os": "iOS 18",
		"server_name": "web-1", "handled": "no", "user": "id:42", "level": "error"})
	want := [][2]string{{"URL", "https://shop.example.com/checkout"}, {"Browser", "Chrome 131"}, {"OS", "iOS 18"}, {"Server", "web-1"}, {"Handled", "no"}}
	if !slices.Equal(got, want) {
		t.Fatalf("context %v", got)
	}
	// The transaction names the route better than the URL; a handled error is the normal case.
	got = eventContext(map[string]string{"transaction": "orders.create", "url": "https://api.example.com/orders", "handled": "yes"})
	if !slices.Equal(got, [][2]string{{"Transaction", "orders.create"}}) {
		t.Fatalf("context %v", got)
	}
}

func TestPushoverMessage(t *testing.T) {
	m := sampleAlert
	m.Context = [][2]string{{"Browser", "Chrome 131"}}
	got := pushoverMessage(m)
	want := "<b>TypeError: x is &lt;undefined&gt;</b>\napp.js in `submit`\n\nLevel: error\nEnvironment: production\nRelease: 1.0\n" +
		"Browser: Chrome 131\nEvents: 3\nUsers: 2"
	if got != want {
		t.Fatalf("message\n%s\nwant\n%s", got, want)
	}
	m.Title = strings.Repeat("x", 2000)
	if n := len([]rune(pushoverMessage(m))); n > 1024 {
		t.Fatalf("message has %d characters", n)
	}
}

func TestChannelErrors(t *testing.T) {
	s := &Server{alertClient: newAlertClient(true)}
	ctx := context.Background()
	for typ, cfg := range map[string]map[string]any{
		"slack":      {},
		"mattermost": {},
		"telegram":   {"botToken": "x"},
		"pushover":   {"userKey": "x"},
		"webhook":    {},
		"email":      {"to": "a@example.com"}, // no SMTP configured
		"carrier":    {},
	} {
		if err := s.sendChannel(ctx, typ, cfg, sampleAlert); err == nil {
			t.Errorf("%s: no error", typ)
		}
	}
	// Non-2xx responses are reported with the status only; the body is for the log.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid token", http.StatusForbidden)
	}))
	defer srv.Close()
	err := s.sendChannel(ctx, "mattermost", map[string]any{"webhookUrl": srv.URL}, sampleAlert)
	if err == nil || err.Error() != "delivery failed: HTTP 403" || !strings.Contains(errDetail(err), "invalid token") {
		t.Fatalf("err = %v (%s)", err, errDetail(err))
	}
}

func TestValidateChannel(t *testing.T) {
	for _, c := range []AlertChannel{
		{Name: "", Type: "slack"},
		{Name: "x", Type: "carrier"},
		{Name: "x", Type: "webhook", Config: map[string]any{"url": "ftp://example.com"}},
		{Name: "x", Type: "mattermost", Config: map[string]any{"webhookUrl": "javascript:alert(1)"}},
	} {
		if err := validateChannel(&c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	ok := AlertChannel{Name: " Ops ", Type: "mattermost", Config: map[string]any{"webhookUrl": maskPrefix + "abcd"}}
	if err := validateChannel(&ok); err != nil || ok.Name != "Ops" {
		t.Fatalf("masked value rejected: %v %+v", err, ok)
	}
}

func TestMaskConfig(t *testing.T) {
	stored := map[string]any{"webhookUrl": "https://hooks.example.com/secret-token", "channel": "alerts", "secret": "ab"}
	masked := maskConfig(stored)
	if masked["webhookUrl"] != maskPrefix+"oken" || masked["secret"] != maskPrefix+"ab" || masked["channel"] != "alerts" {
		t.Fatalf("masked %v", masked)
	}
	if stored["webhookUrl"] != "https://hooks.example.com/secret-token" {
		t.Fatal("maskConfig modified its input")
	}
	// The browser sends masked values back unchanged: the stored secret survives.
	in := map[string]any{"webhookUrl": masked["webhookUrl"], "channel": "ops", "secret": "new"}
	got := unmaskConfig(in, stored)
	if got["webhookUrl"] != stored["webhookUrl"] || got["channel"] != "ops" || got["secret"] != "new" {
		t.Fatalf("unmasked %v", got)
	}
}

func TestEmailList(t *testing.T) {
	if got := emailList("a@x.de, b@x.de;c@x.de\nnot-an-email  d@x.de"); !slices.Equal(got, []string{"a@x.de", "b@x.de", "c@x.de", "d@x.de"}) {
		t.Fatalf("string: %v", got)
	}
	if got := emailList([]any{" a@x.de ", "nope", 3}); !slices.Equal(got, []string{"a@x.de"}) {
		t.Fatalf("list: %v", got)
	}
	if got := dedupe([]string{"A@x.de", "a@X.de", "b@x.de"}); !slices.Equal(got, []string{"A@x.de", "b@x.de"}) {
		t.Fatalf("dedupe: %v", got)
	}
}

func TestMailerSend(t *testing.T) {
	f := newFakeSMTP(t)
	host, port, _ := strings.Cut(f.addr, ":")
	var p int
	json.Unmarshal([]byte(port), &p)
	m := newMailer(config.SMTP{Host: host, Port: p, From: "Faultline <noreply@example.com>"})
	if err := m.send([]string{"a@example.com", "b@example.com"}, "Prüfung: Fehler", "plain text", "<p>html</p>"); err != nil {
		t.Fatal(err)
	}
	// Every recipient gets a mail of their own and never sees the others.
	recipients := []string{"a@example.com", "b@example.com"}
	for i, rcpt := range recipients {
		msg := receive(t, f.msgs)
		if msg.from != "noreply@example.com" || !slices.Equal(msg.to, []string{rcpt}) {
			t.Fatalf("envelope from=%q to=%v, want %s", msg.from, msg.to, rcpt)
		}
		for _, want := range []string{
			"From: Faultline <noreply@example.com>",
			"To: " + rcpt + "\n",
			"Subject: =?utf-8?q?Pr=C3=BCfung:_Fehler?=",
			"Message-Id: <",
			"--- text/plain; charset=utf-8\nplain text",
			"--- text/html; charset=utf-8\n<p>html</p>",
		} {
			if !strings.Contains(msg.data, want) {
				t.Errorf("message lacks %q:\n%s", want, msg.data)
			}
		}
		withoutID := regexp.MustCompile(`Message-Id: <[^>]*>`).ReplaceAllString(msg.data, "")
		if other := recipients[1-i]; strings.Contains(withoutID, other) {
			t.Errorf("message to %s reveals %s:\n%s", rcpt, other, msg.data)
		}
	}
	expectNone(t, f.msgs)

	if newMailer(config.SMTP{}) != nil {
		t.Fatal("mailer without host must be nil")
	}
}

func TestEmailLayoutEscapes(t *testing.T) {
	html := mailDoc{Heading: `<script>`, Kicker: "<b>", BodyHTML: "<p>body</p>", Button: "Open", URL: `https://x.test/?a=1&b="2"`}.render()
	if strings.Contains(html, "<script>") || strings.Contains(html, "<b>") || !strings.Contains(html, "<p>body</p>") ||
		!strings.Contains(html, "a=1&amp;b=&#34;2&#34;") {
		t.Fatalf("layout:\n%s", html)
	}
	if l := mailList([]mailItem{{Title: "<i>x</i>", URL: "/", Meta: []string{"a", "", "b"}}}); strings.Contains(l, "<i>") || !strings.Contains(l, "a · b<") {
		t.Fatalf("list:\n%s", l)
	}
}

func TestMailEncoding(t *testing.T) {
	var b strings.Builder
	writePart(&b, "x", "text/html", strings.Repeat("<td style=\"padding:0\">ä</td>", 200)+"\nend")
	for _, line := range strings.Split(b.String(), "\r\n") {
		if len(line) > 76 {
			t.Fatalf("line longer than 76 bytes: %q", line)
		}
	}
	if strings.Contains(strings.ReplaceAll(b.String(), "\r\n", ""), "\n") {
		t.Fatal("bare LF in message")
	}
}
