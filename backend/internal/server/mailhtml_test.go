package server

import (
	"slices"
	"strings"
	"testing"
)

func TestBarHeights(t *testing.T) {
	got := barHeights([]int64{0, 1, 50, 100}, 40)
	if want := []int{2, 3, 20, 40}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := barHeights([]int64{0, 0}, 40); !slices.Equal(got, []int{2, 2}) {
		t.Fatalf("all zero: %v", got)
	}
}

func TestCompactCount(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1k", 1260: "1.3k", 12_345: "12k", 2_000_000: "2M", 2_500_000: "2.5M"} {
		if got := compactCount(n); got != want {
			t.Errorf("compactCount(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestMailDelta(t *testing.T) {
	cases := []struct {
		now, prev  int64
		moreIsGood bool
		text, tint string
	}{
		{5, 5, false, "same as yesterday", ""},
		{7, 5, false, "+2 vs. yesterday", mailDanger},
		{3, 5, false, "-2 vs. yesterday", mailGood},
		{7, 5, true, "+2 vs. yesterday", mailGood},
	}
	for _, c := range cases {
		text, tint := mailDelta(c.now, c.prev, "yesterday", c.moreIsGood)
		if text != c.text || tint != c.tint {
			t.Errorf("mailDelta(%d, %d, %v) = %q %q, want %q %q", c.now, c.prev, c.moreIsGood, text, tint, c.text, c.tint)
		}
	}
}

func TestMailShareAndBars(t *testing.T) {
	if mailShare([]mailSegment{{"low", 0, "#000"}}) != "" {
		t.Fatal("share without values must be empty")
	}
	share := mailShare([]mailSegment{{"critical", 1, "#be123c"}, {"high", 0, "#ea580c"}, {"medium", 3, "#d97706"}})
	if !strings.Contains(share, `width="25%"`) || !strings.Contains(share, `width="75%"`) || strings.Contains(share, "high") {
		t.Fatalf("share:\n%s", share)
	}
	bars := mailBars([]int64{0, 2, 4}, mailPrimary, "start", "now", "<peak>")
	if strings.Count(bars, `valign="bottom"`) != 3 || strings.Contains(bars, "<peak>") || !strings.Contains(bars, "fl-track") {
		t.Fatalf("bars:\n%s", bars)
	}
	if mailBars(nil, mailPrimary, "", "", "") != "" || mailSpark(nil) != "" {
		t.Fatal("charts without values must be empty")
	}
}

func TestPluralAndJoinMeta(t *testing.T) {
	if plural(1, "event", "events") != "1 event" || plural(0, "event", "events") != "0 events" || pluralIf(0, "a", "b") != "" {
		t.Fatal("plural")
	}
	if got := joinMeta("WEB-1", " ", "", "Web"); got != "WEB-1 · Web" {
		t.Fatalf("joinMeta = %q", got)
	}
}
