import type { Json } from "./api";

export type PreviewFrame = { file: string; line: string; fn: string; code: string };

/** A frame to show, or a number of frames folded into one line. */
export type PreviewRow = PreviewFrame | { folded: number; library: boolean };

export type EventPreview = {
  type: string;
  message: string;
  rows: PreviewRow[];
  facts: [label: string, value: string][];
};

const MAX_FRAMES = 4;

// SDKs send arbitrary JSON: an object where text is expected would crash the page when React renders it.
function text(v: unknown, max = 300): string {
  if (typeof v !== "string" && typeof v !== "number") return "";
  const s = String(v).trim();
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

function objects(v: unknown): Json[] {
  return Array.isArray(v) ? v.filter((x) => x && typeof x === "object") : [];
}

/** Frames of the stack trace the detail page shows first, innermost call first. */
function stack(data: Json, exc: Json): Json[] {
  if (exc) return objects(exc.stacktrace?.frames).reverse();
  const threads = objects(data.threads?.values).filter((t) => objects(t.stacktrace?.frames).length);
  const main = threads.find((t) => t.crashed) ?? threads.find((t) => t.current) ?? threads[0];
  return objects((main ?? data).stacktrace?.frames).reverse();
}

function toRow(f: Json): PreviewFrame {
  return {
    file: text(f.filename) || text(f.abs_path) || text(f.module) || text(f.package) || "<unknown>",
    line: text(f.lineno),
    fn: text(f.function),
    code: "",
  };
}

function rows(frames: Json[]): PreviewRow[] {
  const app = frames.filter((f) => f.in_app === true).slice(0, MAX_FRAMES);
  const shown = new Set(app.length ? app : frames.slice(0, MAX_FRAMES));
  const out: PreviewRow[] = [];
  let next = 0; // first frame not yet covered by out
  frames.forEach((f, i) => {
    if (!shown.has(f)) return;
    if (i > next) out.push({ folded: i - next, library: true });
    out.push({ ...toRow(f), code: out.some((r) => "file" in r) ? "" : text(f.context_line) });
    next = i + 1;
  });
  const rest = frames.slice(next);
  if (rest.length) out.push({ folded: rest.length, library: app.length > 0 && !rest.some((f) => f.in_app === true) });
  return out;
}

function facts(data: Json): [string, string][] {
  const tags = new Map(objects(data.tags).map((t) => [t[0], t[1]]));
  const command = text(tags.get("console.command"));
  const url = text(data.request?.url, 2000).replace(/[?#].*$/, "");
  const request = url && text(`${text(data.request.method)} ${url}`);
  const route = text(tags.get("route")) || text(data.transaction) || text(tags.get("transaction"));
  const all: [string, string][] = [
    ["Command", command],
    ["Request", request],
    [request || tags.has("route") ? "Route" : "Transaction", route === command || route === request ? "" : route],
    ["Environment", text(data.environment)],
    ["Release", text(data.release)],
    ["Server", text(data.server_name)],
  ];
  return all.filter(([, v]) => v);
}

/** Reduces an event to what tells similar issues apart in the issue list. */
export function eventPreview(data: Json): EventPreview {
  const exc = objects(data.exception?.values).at(-1);
  return {
    type: text(exc?.type),
    message: text(exc?.value, 10_000) || text(data.logentry?.formatted, 10_000),
    rows: rows(stack(data, exc)),
    facts: facts(data),
  };
}
