package server

import (
	"fmt"
	"html"
	"strings"
)

// HTML e-mails use nested tables and inline styles only: Outlook (Word engine) and Gmail drop most CSS, so
// anything else (divs with max-width, margins on links) falls apart there.

const (
	mailFont    = `-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif`
	mailMono    = `ui-monospace,SFMono-Regular,Menlo,Consolas,monospace`
	mailText    = "#1c1917"
	mailMuted   = "#78716c"
	mailLine    = "#e7e5e4"
	mailBg      = "#f5f5f4"
	mailPrimary = "#bf3412"
	mailDanger  = "#be123c"
	mailWarn    = "#b45309"
	mailGood    = "#15803d"
	mailTrack   = "#e7e5e4" // empty bars
	mailSoft    = "#f2c3b5" // bars below the peak
)

// mailDarkCSS recolors the mail where the client supports dark mode styles (Apple Mail, iOS, Outlook for Mac/iOS,
// Outlook.com via data-ogsc/data-ogsb). Gmail and Outlook for Windows ignore it and invert colors on their own.
const mailDarkCSS = `:root{color-scheme:light dark;supported-color-schemes:light dark}
@media (prefers-color-scheme:dark){
.fl-bg{background:#0c0a09!important}
.fl-card{background:#1c1917!important;border-left-color:#292524!important;border-right-color:#292524!important;border-bottom-color:#292524!important}
.fl-text,.fl-text a{color:#f5f5f4!important}
.fl-muted,.fl-muted a{color:#a8a29e!important}
.fl-line{border-color:#292524!important}
.fl-primary{color:#fb7c5a!important}
.fl-danger{color:#fb7185!important}
.fl-warn{color:#fbbf24!important}
.fl-good{color:#4ade80!important}
.fl-track{background:#292524!important}
.fl-soft{background:#7c2d12!important}
}
[data-ogsb] .fl-bg{background:#0c0a09!important}
[data-ogsb] .fl-card{background:#1c1917!important}
[data-ogsc] .fl-text{color:#f5f5f4!important}
[data-ogsc] .fl-muted{color:#a8a29e!important}
[data-ogsc] .fl-primary{color:#fb7c5a!important}
[data-ogsc] .fl-danger{color:#fb7185!important}
[data-ogsc] .fl-warn{color:#fbbf24!important}`

// tintClass is the dark mode class for one of the mail colors.
func tintClass(color string) string {
	return map[string]string{mailText: "fl-text", mailMuted: "fl-muted", mailPrimary: "fl-primary", mailDanger: "fl-danger", mailWarn: "fl-warn", mailGood: "fl-good"}[color]
}

// mailDoc is one e-mail. Strings ending in HTML are trusted markup; all others are escaped.
type mailDoc struct {
	Preheader  string // preview text in the inbox
	Accent     string // color of the top edge of the card (level, severity); defaults to the brand color
	Kicker     string // short line above the heading, e.g. "New issue · WEB-2"
	KickerTint string
	Heading    string
	IntroHTML  string
	BodyHTML   string
	Button     string
	URL        string
	FooterHTML string // below the card: why the recipient gets this mail
}

func (d mailDoc) render() string {
	accent := d.Accent
	if accent == "" {
		accent = mailPrimary
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>%s</title>
<style>%s</style></head>
<body class="fl-bg" style="margin:0;padding:0;background:%s;-webkit-text-size-adjust:100%%">
`, html.EscapeString(d.Heading), mailDarkCSS, mailBg)
	if d.Preheader != "" {
		fmt.Fprintf(&b, `<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent">%s</div>
`, html.EscapeString(d.Preheader))
	}
	fmt.Fprintf(&b, `<table role="presentation" class="fl-bg" width="100%%" cellpadding="0" cellspacing="0" border="0" bgcolor="%s" style="background:%s">
<tr><td align="center" style="padding:32px 12px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:100%%;max-width:600px">
<tr><td class="fl-primary" style="padding:0 4px 14px;font-family:%s;font-size:16px;font-weight:700;color:%s">Faultline</td></tr>
<tr><td class="fl-card fl-text" bgcolor="#ffffff" style="background:#ffffff;border:1px solid %s;border-top:3px solid %s;border-radius:8px;padding:28px 28px 30px;font-family:%s;font-size:15px;line-height:1.5;color:%s">
`, mailBg, mailBg, mailFont, mailPrimary, mailLine, accent, mailFont, mailText)
	if d.Kicker != "" {
		tint := d.KickerTint
		if tint == "" {
			tint = mailMuted
		}
		fmt.Fprintf(&b, `<p class="%s" style="margin:0 0 6px;font-size:13px;font-weight:600;color:%s">%s</p>
`, tintClass(tint), tint, html.EscapeString(d.Kicker))
	}
	fmt.Fprintf(&b, `<h1 class="fl-text" style="margin:0;font-size:20px;line-height:1.3;font-weight:600;color:%s;word-break:break-word">%s</h1>
`, mailText, html.EscapeString(d.Heading))
	if d.IntroHTML != "" {
		fmt.Fprintf(&b, `<p class="fl-muted" style="margin:6px 0 0;font-size:14px;color:%s">%s</p>
`, mailMuted, d.IntroHTML)
	}
	b.WriteString(d.BodyHTML)
	if d.URL != "" {
		b.WriteString(mailButton(d.Button, d.URL))
	}
	b.WriteString("</td></tr>\n")
	if d.FooterHTML != "" {
		fmt.Fprintf(&b, `<tr><td class="fl-muted" style="padding:16px 4px 0;font-family:%s;font-size:12px;line-height:1.5;color:%s">%s</td></tr>
`, mailFont, mailMuted, d.FooterHTML)
	}
	b.WriteString("</table>\n</td></tr></table>\n</body></html>\n")
	return b.String()
}

// mailButton is a table-based button, which Outlook renders with padding and background.
func mailButton(label, url string) string {
	return fmt.Sprintf(`<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin-top:24px"><tr>
<td bgcolor="%s" style="background:%s;border-radius:6px"><a href="%s" style="display:inline-block;padding:11px 20px;font-family:%s;font-size:14px;font-weight:600;line-height:1;color:#ffffff;text-decoration:none;border-radius:6px">%s</a></td>
</tr></table>
`, mailPrimary, mailPrimary, html.EscapeString(url), mailFont, html.EscapeString(label))
}

// mailSection starts a titled block inside the card.
func mailSection(title string) string {
	return fmt.Sprintf(`<h2 class="fl-text" style="margin:28px 0 10px;font-size:16px;line-height:1.3;font-weight:600;color:%s">%s</h2>
`, mailText, html.EscapeString(title))
}

// mailStat is one figure of a mailStats row.
type mailStat struct {
	Value     int64
	Label     string
	Tint      string // optional number color
	Delta     string // optional change against the previous period, e.g. "+3 vs. yesterday"
	DeltaTint string
}

// mailStats renders figures side by side.
func mailStats(stats ...mailStat) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" class="fl-line" style="border:1px solid %s;border-radius:6px"><tr>
`, mailLine)
	for i, s := range stats {
		tint := s.Tint
		if tint == "" {
			tint = mailText
		}
		border := ""
		if i > 0 {
			border = "border-left:1px solid " + mailLine + ";"
		}
		delta := ""
		if s.Delta != "" {
			dt := s.DeltaTint
			if dt == "" {
				dt = mailMuted
			}
			delta = fmt.Sprintf(`<div class="%s" style="margin-top:2px;font-size:11px;font-weight:600;color:%s">%s</div>`, tintClass(dt), dt, html.EscapeString(s.Delta))
		}
		fmt.Fprintf(&b, `<td class="fl-line" width="%d%%" style="%spadding:12px 14px;vertical-align:top"><div class="%s" style="font-size:22px;font-weight:600;line-height:1.2;color:%s">%s</div><div class="fl-muted" style="font-size:12px;color:%s">%s</div>%s</td>
`, 100/len(stats), border, tintClass(tint), tint, compactCount(s.Value), mailMuted, html.EscapeString(s.Label), delta)
	}
	b.WriteString("</tr></table>\n")
	return b.String()
}

// mailItem is one row of a mailList: a linked title, a meta line and a value on the right.
type mailItem struct {
	Title    string
	URL      string
	Flag     string // short uppercase marker after the title, e.g. NEW
	FlagTint string
	Meta     []string // joined with " · ", empty parts dropped
	Mono     string   // optional monospace line (culprit)
	Right    string
	RightTnt string
	Spark    []int64 // optional mini chart above Right
}

func mailList(items []mailItem) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" class="fl-line" style="margin-top:12px;border-top:1px solid %s">
`, mailLine)
	for _, it := range items {
		flag := ""
		if it.Flag != "" {
			flag = fmt.Sprintf(` <span class="%s" style="font-size:11px;font-weight:700;letter-spacing:0.04em;color:%s">%s</span>`, tintClass(it.FlagTint), it.FlagTint, html.EscapeString(it.Flag))
		}
		mono := ""
		if it.Mono != "" {
			mono = fmt.Sprintf(`<div class="fl-muted" style="font-family:%s;font-size:12px;color:%s;word-break:break-all">%s</div>`, mailMono, mailMuted, html.EscapeString(it.Mono))
		}
		right := it.RightTnt
		if right == "" {
			right = mailMuted
		}
		fmt.Fprintf(&b, `<tr><td class="fl-line" style="padding:10px 12px 10px 0;border-bottom:1px solid %s;vertical-align:top">
<a class="fl-text" href="%s" style="font-size:14px;font-weight:600;color:%s;text-decoration:none;word-break:break-word">%s</a>%s
<div class="fl-muted" style="font-size:12px;color:%s">%s</div>%s</td>
<td class="fl-line %s" align="right" style="padding:10px 0;border-bottom:1px solid %s;vertical-align:top;white-space:nowrap;font-size:13px;color:%s">%s%s</td></tr>
`, mailLine, html.EscapeString(it.URL), mailText, html.EscapeString(it.Title), flag, mailMuted, html.EscapeString(joinMeta(it.Meta...)), mono,
			tintClass(right), mailLine, right, mailSpark(it.Spark), html.EscapeString(it.Right))
	}
	b.WriteString("</table>\n")
	return b.String()
}

// mailFacts renders label/value pairs.
func mailFacts(facts [][2]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" class="fl-line" style="margin-top:20px;border-top:1px solid %s;font-size:14px">
`, mailLine)
	for _, f := range facts {
		fmt.Fprintf(&b, `<tr><td class="fl-line fl-muted" width="130" style="padding:8px 12px 8px 0;border-bottom:1px solid %s;color:%s;vertical-align:top">%s</td><td class="fl-line" style="padding:8px 0;border-bottom:1px solid %s;word-break:break-word">%s</td></tr>
`, mailLine, mailMuted, html.EscapeString(f[0]), mailLine, html.EscapeString(f[1]))
	}
	b.WriteString("</table>\n")
	return b.String()
}

// mailMonoLine is a monospace line such as a culprit.
func mailMonoLine(s string) string {
	if s == "" {
		return ""
	}
	return fmt.Sprintf(`<p class="fl-muted" style="margin:8px 0 0;font-family:%s;font-size:13px;color:%s;word-break:break-all">%s</p>
`, mailMono, mailMuted, html.EscapeString(s))
}

// mailParagraph is a paragraph of escaped text.
func mailParagraph(s string) string {
	return fmt.Sprintf(`<p style="margin:16px 0 0">%s</p>
`, html.EscapeString(s))
}

// mailQuote renders user text such as a comment.
func mailQuote(s string) string {
	return fmt.Sprintf(`<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="margin-top:16px"><tr>
<td class="fl-line" style="border-left:3px solid %s;padding:2px 0 2px 14px;white-space:pre-wrap;word-break:break-word">%s</td></tr></table>
`, mailLine, html.EscapeString(s))
}

// mailNote is a highlighted line, e.g. a warning.
func mailNote(s, tint string) string {
	return fmt.Sprintf(`<p class="%s" style="margin:12px 0 0;font-size:14px;font-weight:600;color:%s">%s</p>
`, tintClass(tint), tint, html.EscapeString(s))
}

// joinMeta joins the non-empty parts with " · ".
func joinMeta(parts ...string) string {
	out := parts[:0:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " · ")
}

// plural formats a count with the singular or plural noun: "1 event", "3 events".
func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// barCell is one bar of a chart: a nested table cell with a fixed height, which Outlook also renders.
func barCell(height int, color string) string {
	class := map[string]string{mailTrack: ` class="fl-track"`, mailSoft: ` class="fl-soft"`}[color]
	return fmt.Sprintf(`<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0"><tr><td%s height="%d" bgcolor="%s" style="height:%dpx;background:%s;font-size:0;line-height:0;border-radius:2px 2px 0 0">&nbsp;</td></tr></table>`,
		class, height, color, height, color)
}

// barHeights scales values to at most max pixels; non-zero values get at least 3, zero values a 2px track.
func barHeights(values []int64, max int) []int {
	var peak int64
	for _, v := range values {
		peak = maxInt64(peak, v)
	}
	out := make([]int, len(values))
	for i, v := range values {
		switch {
		case v == 0 || peak == 0:
			out[i] = 2
		default:
			out[i] = int(int64(max) * v / peak)
			if out[i] < 3 {
				out[i] = 3
			}
		}
	}
	return out
}

// mailBars is a full-width column chart with a caption line below it.
func mailBars(values []int64, color, startLabel, endLabel, caption string) string {
	if len(values) == 0 {
		return ""
	}
	const height = 40
	var peak int64
	for _, v := range values {
		peak = maxInt64(peak, v)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="margin-top:16px"><tr>
`)
	for i, h := range barHeights(values, height) {
		c := mailSoft
		switch {
		case values[i] == 0:
			c = mailTrack
		case values[i] == peak:
			c = color
		}
		fmt.Fprintf(&b, `<td valign="bottom" height="%d" style="height:%dpx;padding:0 2px;vertical-align:bottom">%s</td>
`, height, height, barCell(h, c))
	}
	fmt.Fprintf(&b, `</tr></table>
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="margin-top:4px;font-size:11px"><tr>
<td class="fl-muted" style="color:%s">%s</td><td class="fl-muted" align="center" style="color:%s">%s</td><td class="fl-muted" align="right" style="color:%s">%s</td>
</tr></table>
`, mailMuted, html.EscapeString(startLabel), mailMuted, html.EscapeString(caption), mailMuted, html.EscapeString(endLabel))
	return b.String()
}

// mailSpark is a small column chart for list rows.
func mailSpark(values []int64) string {
	if len(values) == 0 {
		return ""
	}
	const height = 16
	var b strings.Builder
	fmt.Fprintf(&b, `<table role="presentation" align="right" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 4px"><tr>`)
	for i, h := range barHeights(values, height) {
		c := mailPrimary
		if values[i] == 0 {
			c = mailTrack
		}
		fmt.Fprintf(&b, `<td valign="bottom" width="3" height="%d" style="width:3px;height:%dpx;padding:0 0 0 1px;vertical-align:bottom">%s</td>`,
			height, height, barCell(h, c))
	}
	b.WriteString(`</tr></table><br style="clear:both">`)
	return b.String()
}

// mailSegment is one part of a mailShare bar.
type mailSegment struct {
	Label string
	Value int64
	Color string
}

// mailShare is a horizontal stacked bar with a legend, e.g. vulnerabilities by severity.
func mailShare(segs []mailSegment) string {
	var total int64
	for _, s := range segs {
		total += s.Value
	}
	if total == 0 {
		return ""
	}
	var bar, legend strings.Builder
	for _, s := range segs {
		if s.Value == 0 {
			continue
		}
		pct := max(int(s.Value*100/total), 2)
		fmt.Fprintf(&bar, `<td width="%d%%" height="8" bgcolor="%s" style="height:8px;background:%s;font-size:0;line-height:0">&nbsp;</td>`, pct, s.Color, s.Color)
		fmt.Fprintf(&legend, `<span style="white-space:nowrap;margin-right:14px"><span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:%s"></span> %d %s</span> `,
			s.Color, s.Value, html.EscapeString(s.Label))
	}
	return fmt.Sprintf(`<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="margin-top:14px;border-radius:4px;overflow:hidden"><tr>%s</tr></table>
<p class="fl-muted" style="margin:6px 0 0;font-size:12px;color:%s">%s</p>
`, bar.String(), mailMuted, legend.String())
}

// compactCount formats large figures: 1234 → 1.2k.
func compactCount(n int64) string {
	switch {
	case n >= 1_000_000:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/1e6), ".0") + "M"
	case n >= 10_000:
		return fmt.Sprintf("%dk", n/1000)
	case n >= 1000:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/1e3), ".0") + "k"
	}
	return fmt.Sprint(n)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// mailDelta describes the change against the previous period; more is bad (errors) unless moreIsGood.
func mailDelta(now, prev int64, than string, moreIsGood bool) (string, string) {
	d := now - prev
	switch {
	case d == 0:
		return "same as " + than, ""
	case (d > 0) == moreIsGood:
		return fmt.Sprintf("%+d vs. %s", d, than), mailGood
	default:
		return fmt.Sprintf("%+d vs. %s", d, than), mailDanger
	}
}
