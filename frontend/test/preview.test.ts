import assert from "node:assert/strict";
import { test } from "node:test";
import { eventPreview } from "../src/lib/preview.ts";

const app = (n: number, extra = {}) => ({ filename: `src/a${n}.php`, function: `f${n}`, lineno: n, in_app: true, ...extra });
const lib = { filename: "vendor/x.php", function: "x", lineno: 1, in_app: false };
// Sentry sends the innermost frame last.
const exception = (...frames: unknown[]) => ({ exception: { values: [{ type: "Cause", value: "inner" }, { type: "E", value: "boom", stacktrace: { frames } }] } });

test("shows app frames innermost first and folds library frames", () => {
  const p = eventPreview(exception(lib, app(2), lib, lib, app(1, { context_line: "  $x->y();  " }), lib));
  assert.equal(p.type, "E");
  assert.equal(p.message, "boom");
  assert.deepEqual(p.rows, [
    { folded: 1, library: true },
    { file: "src/a1.php", line: "1", fn: "f1", code: "$x->y();" },
    { folded: 2, library: true },
    { file: "src/a2.php", line: "2", fn: "f2", code: "" },
    { folded: 1, library: true },
  ]);
});

test("limits the number of frames", () => {
  const p = eventPreview(exception(...[7, 6, 5, 4, 3, 2, 1].map((n) => app(n))));
  assert.deepEqual(p.rows.map((r) => ("file" in r ? r.file : r)), ["src/a1.php", "src/a2.php", "src/a3.php", "src/a4.php", { folded: 3, library: false }]);
});

test("falls back to the top frames when none is in app", () => {
  const p = eventPreview(exception(...Array.from({ length: 5 }, () => ({ ...lib })), { module: "top", context_line: "raise" }));
  assert.equal(p.rows.length, 5);
  assert.deepEqual(p.rows[0], { file: "top", line: "", fn: "", code: "raise" });
  assert.deepEqual(p.rows[4], { folded: 2, library: false });
});

test("uses the crashed thread, then the event's own stack trace, without an exception", () => {
  const threads = { values: [{ stacktrace: { frames: [app(1)] } }, { crashed: true, stacktrace: { frames: [app(2)] } }] };
  assert.equal((eventPreview({ threads }).rows[0] as { file: string }).file, "src/a2.php");
  assert.equal((eventPreview({ stacktrace: { frames: [app(3)] } }).rows[0] as { file: string }).file, "src/a3.php");
});

test("message without stack trace leaves everything else out", () => {
  assert.deepEqual(eventPreview({ logentry: { formatted: "Disk full" } }), { type: "", message: "Disk full", rows: [], facts: [] });
});

test("names request, route and command", () => {
  const web = { transaction: "app_checkout", request: { method: "POST", url: "https://shop.test/checkout?token=secret#x" }, environment: "prod", release: "1.2", server_name: "web-1" };
  assert.deepEqual(eventPreview(web).facts, [
    ["Request", "POST https://shop.test/checkout"],
    ["Route", "app_checkout"],
    ["Environment", "prod"],
    ["Release", "1.2"],
    ["Server", "web-1"],
  ]);
  assert.deepEqual(eventPreview({ transaction: "app:sync", tags: [["console.command", "app:sync"]] }).facts, [["Command", "app:sync"]]);
  assert.deepEqual(eventPreview({ tags: [["transaction", "orders.create"]] }).facts, [["Transaction", "orders.create"]]);
});

test("survives malformed events and only returns text", () => {
  const evil = { toString: "x" };
  const p = eventPreview({
    exception: { values: [null, { type: evil, value: [evil], stacktrace: { frames: [null, "x", { filename: evil, lineno: evil, function: {}, context_line: [], in_app: true }] } }] },
    tags: [["route", evil], null, "x"],
    request: { url: evil, method: evil },
    release: evil,
    logentry: "x",
  });
  assert.deepEqual(p, { type: "", message: "", rows: [{ file: "<unknown>", line: "", fn: "", code: "" }], facts: [] });
  assert.deepEqual(eventPreview({ exception: { values: {} }, threads: [], stacktrace: { frames: {} }, tags: { a: "b" } }), { type: "", message: "", rows: [], facts: [] });
});
