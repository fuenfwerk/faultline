package ingest

import (
	"testing"
	"time"
)

func exceptionEvent(typ, value string, frames ...map[string]any) map[string]any {
	fs := make([]any, len(frames))
	for i, f := range frames {
		fs[i] = f
	}
	exc := map[string]any{"type": typ, "value": value}
	if len(frames) > 0 {
		exc["stacktrace"] = map[string]any{"frames": fs}
	}
	return map[string]any{"exception": map[string]any{"values": []any{exc}}}
}

func frame(file, fn string, line int, inApp bool) map[string]any {
	return map[string]any{"filename": file, "function": fn, "lineno": float64(line), "in_app": inApp}
}

func fingerprint(ev map[string]any) string {
	return Normalize(ev, "", time.Now()).Fingerprint
}

func TestGrouping(t *testing.T) {
	base := fingerprint(exceptionEvent("TypeError", "x is undefined",
		frame("app/checkout.js", "submitOrder", 42, true), frame("node_modules/react.js", "render", 10, false)))

	same := map[string]map[string]any{
		"different message, line and event id": exceptionEvent("TypeError", "y is undefined",
			frame("app/checkout.js", "submitOrder", 57, true), frame("node_modules/react.js", "render", 10, false)),
		"hashed bundle name": exceptionEvent("TypeError", "x is undefined",
			frame("app/checkout.3f9a2c1b.js", "submitOrder", 42, true), frame("node_modules/react.js", "render", 10, false)),
		"library frames differ": exceptionEvent("TypeError", "x is undefined",
			frame("app/checkout.js", "submitOrder", 42, true), frame("node_modules/preact.js", "h", 3, false)),
	}
	for name, ev := range same {
		ev["event_id"] = "ffffffffffffffffffffffffffffffff"
		if got := fingerprint(ev); got != base {
			t.Errorf("%s: grouped separately", name)
		}
	}

	different := map[string]map[string]any{
		"other exception type": exceptionEvent("RangeError", "x is undefined", frame("app/checkout.js", "submitOrder", 42, true)),
		"other function": exceptionEvent("TypeError", "x is undefined",
			frame("app/checkout.js", "cancelOrder", 42, true), frame("node_modules/react.js", "render", 10, false)),
		"other file": exceptionEvent("TypeError", "x is undefined",
			frame("app/cart.js", "submitOrder", 42, true), frame("node_modules/react.js", "render", 10, false)),
	}
	for name, ev := range different {
		if fingerprint(ev) == base {
			t.Errorf("%s: grouped together", name)
		}
	}
}

func TestGroupingIgnoresHostAndQuery(t *testing.T) {
	prod := exceptionEvent("TypeError", "x", frame("https://shop.example.com/app/checkout.js?v=12", "submitOrder", 42, true))
	staging := exceptionEvent("TypeError", "x", frame("https://staging.example.com/app/checkout.js?v=13#x", "submitOrder", 40, true))
	if fingerprint(prod) != fingerprint(staging) {
		t.Error("same file on another host or with another cache buster grouped separately")
	}
}

func TestGroupingWithoutStacktrace(t *testing.T) {
	a := fingerprint(exceptionEvent("NotFound", "User 123 not found (request 0b7c1f2e-6f4a-4d3b-9c1e-2a5b8d7e9f01)"))
	b := fingerprint(exceptionEvent("NotFound", "User 456 not found (request 9a1b2c3d-1111-2222-3333-444455556666)"))
	if a != b {
		t.Error("numbers and UUIDs must not split issues")
	}
	if a == fingerprint(exceptionEvent("NotFound", "Order 123 not found")) {
		t.Error("different messages grouped together")
	}

	msg := func(s string) map[string]any { return map[string]any{"message": s} }
	if fingerprint(msg("Payment 42 failed")) != fingerprint(msg("Payment 4711 failed")) {
		t.Error("log messages with different numbers grouped separately")
	}
	// Structured log messages group by their template.
	tpl := func(params ...any) map[string]any {
		return map[string]any{"logentry": map[string]any{"message": "Payment %s failed", "params": params}}
	}
	if fingerprint(tpl("abc")) != fingerprint(tpl("xyz")) {
		t.Error("logentry templates grouped separately")
	}
}

func TestGroupingSDKFingerprint(t *testing.T) {
	ev := func(fp ...any) map[string]any {
		e := exceptionEvent("TypeError", "boom", frame("app/a.js", "f", 1, true))
		if fp != nil {
			e["fingerprint"] = fp
		}
		return e
	}
	def := fingerprint(ev())
	custom := fingerprint(ev("payments", "timeout"))
	if custom == def || custom != fingerprint(map[string]any{"message": "other", "fingerprint": []any{"payments", "timeout"}}) {
		t.Error("custom fingerprint must replace default grouping")
	}
	if fingerprint(ev("{{ default }}")) != def {
		t.Error("{{ default }} alone must equal default grouping")
	}
	if extended := fingerprint(ev("{{ default }}", "tenant-a")); extended == def || extended == fingerprint(ev("{{default}}", "tenant-b")) {
		t.Error("{{ default }} plus extra values must split by those values")
	}
}
