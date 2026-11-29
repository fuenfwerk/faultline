import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Bug } from "lucide-react";
import { useApi } from "../lib/hooks";
import type { Json } from "../lib/api";
import { cn, fmtDate, ms } from "../lib/format";
import { Badge, Card, CardHeader, ErrorBox, KV, Loading } from "../components/ui";
import { TagChips } from "../components/EventView";
import { useOrg } from "../lib/org";

type TraceError = { issueId: number; shortId: string; title: string; level: string; eventId: string; spanId: string; timestamp: string };

type Resp = { id: number; eventId: string; project: string; name: string; durationMs: number; start: string; data: Json; errors: TraceError[] };

type Span = {
  span_id: string;
  parent_span_id?: string;
  op?: string;
  description?: string;
  start_timestamp: number;
  timestamp: number;
  status?: string;
  data?: Json;
  depth: number;
  /** Time not covered by any span ("missing instrumentation"). */
  gap?: boolean;
};

function toSec(v: unknown): number {
  if (typeof v === "number") return v;
  if (typeof v === "string") return Date.parse(v) / 1000;
  return NaN;
}

const opColors = ["bg-primary", "bg-info", "bg-ok", "bg-warn", "bg-danger"];

function colorFor(op = "") {
  let h = 0;
  for (const c of op.split(".")[0]) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return opColors[h % opColors.length];
}

export default function TransactionEvent() {
  const { id } = useParams();
  const { to } = useOrg();
  const { data, error, loading } = useApi<Resp>(`/transactions/events/${id}`);
  const [selected, setSelected] = useState<Span | null>(null);

  const { spans, start, total } = useMemo(() => {
    if (!data) return { spans: [] as Span[], start: 0, total: 1 };
    const d = data.data;
    const trace = d.contexts?.trace ?? {};
    const root: Span = {
      span_id: trace.span_id ?? "root",
      op: trace.op ?? "transaction",
      description: d.transaction,
      start_timestamp: d.start_timestamp,
      timestamp: d.timestamp,
      status: trace.status,
      depth: 0,
    };
    const raw: Span[] = (d.spans ?? []).map((s: Json) => ({ ...s, start_timestamp: toSec(s.start_timestamp), timestamp: toSec(s.timestamp), depth: 0 }));
    const children = new Map<string, Span[]>();
    for (const s of raw) {
      const p = s.parent_span_id ?? root.span_id;
      if (!children.has(p)) children.set(p, []);
      children.get(p)!.push(s);
    }
    const out: Span[] = [root];
    const seen = new Set<string>([root.span_id]);
    const walk = (pid: string, depth: number) => {
      for (const c of (children.get(pid) ?? []).sort((a, b) => a.start_timestamp - b.start_timestamp)) {
        if (seen.has(c.span_id)) continue;
        seen.add(c.span_id);
        out.push({ ...c, depth });
        walk(c.span_id, depth + 1);
      }
    };
    walk(root.span_id, 1);
    for (const s of raw) if (!seen.has(s.span_id)) out.push({ ...s, depth: 1 }); // orphans
    const total = Math.max(d.timestamp - d.start_timestamp, 0.000001);

    // Stretches without any span show where the SDK measured nothing, so a
    // slow transaction made of 0ms spans does not look fully explained.
    const minGap = Math.max(0.01, total * 0.05);
    const gaps: Span[] = [];
    let covered = d.start_timestamp;
    for (const s of [...raw].sort((a, b) => a.start_timestamp - b.start_timestamp)) {
      if (s.start_timestamp - covered >= minGap) gaps.push(gapSpan(gaps.length, covered, s.start_timestamp));
      covered = Math.max(covered, s.timestamp);
    }
    if (raw.length > 0 && d.timestamp - covered >= minGap) gaps.push(gapSpan(gaps.length, covered, d.timestamp));
    for (const g of gaps) {
      const i = out.findIndex((s, i) => i > 0 && !s.gap && s.start_timestamp >= g.timestamp - 1e-6);
      out.splice(i < 0 ? out.length : i, 0, g);
    }
    return { spans: out, start: d.start_timestamp, total };
  }, [data]);

  if (loading && !data) return <Loading />;
  if (error || !data) return <ErrorBox error={error} />;
  const d = data.data;
  const status: string | undefined = d.contexts?.trace?.status;
  const errorsBySpan = new Map<string, TraceError[]>();
  for (const e of data.errors ?? []) {
    const sid = spans.some((s) => s.span_id === e.spanId) ? e.spanId : spans[0]?.span_id;
    errorsBySpan.set(sid, [...(errorsBySpan.get(sid) ?? []), e]);
  }

  return (
    <div>
      <Link to={to(`/performance/summary?project=${data.project}&name=${encodeURIComponent(data.name)}`)} className="mb-4 inline-flex items-center gap-1 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" /> {data.name}
      </Link>
      <div className="mb-6">
        <h1 className="flex flex-wrap items-center gap-2 break-all text-xl font-semibold tracking-tight">
          {data.name}
          {status && status !== "ok" && <Badge tone="danger">{status}</Badge>}
        </h1>
        <p className="mt-1 text-sm text-muted">
          {ms(data.durationMs)} · {fmtDate(data.start)} · <span className="font-mono text-xs">{data.eventId}</span>
          {d.contexts?.trace?.trace_id && (
            <>
              {" "}
              · trace <span className="font-mono text-xs">{d.contexts.trace.trace_id}</span>
            </>
          )}
        </p>
      </div>

      {data.errors?.length > 0 && (
        <Card className="mb-4">
          <CardHeader title={`Errors in this trace (${data.errors.length})`} />
          <ul className="divide-y divide-line">
            {data.errors.map((e) => (
              <li key={e.eventId}>
                <Link to={to(`/issues/${e.issueId}/events/${e.eventId}`)} className="flex items-center gap-3 px-4 py-2.5 text-sm hover:bg-surface-2/60">
                  <Bug className="size-4 shrink-0 text-danger" />
                  <span className="min-w-0 flex-1 truncate">
                    <span className="font-medium">{e.title}</span>
                    <span className="ml-2 font-mono text-xs text-muted">{e.shortId}</span>
                  </span>
                  <span className="shrink-0 text-xs text-muted tabular-nums">at {ms((Date.parse(e.timestamp) / 1000 - start) * 1000)}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Card className="mb-4 overflow-hidden">
        <CardHeader title={`Spans (${spans.filter((s) => !s.gap).length})`} />
        <div className="max-h-[640px] overflow-auto scrollbar-thin">
          {spans.map((s) => {
            const left = ((s.start_timestamp - start) / total) * 100;
            const width = Math.max(((s.timestamp - s.start_timestamp) / total) * 100, 0.3);
            if (s.gap) {
              return (
                <div
                  key={s.span_id}
                  className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] items-center gap-3 border-b border-line px-4 py-1.5 text-xs italic text-faint"
                  title="No spans were recorded in this time. Add custom spans or enable profiling to see what ran here."
                >
                  <div className="min-w-0 truncate" style={{ paddingLeft: s.depth * 14 }}>
                    Missing instrumentation
                  </div>
                  <div className="relative h-4">
                    <div
                      className="absolute top-0.5 h-3 rounded-sm border border-dashed border-faint/60 bg-[repeating-linear-gradient(135deg,transparent_0_4px,var(--line)_4px_6px)]"
                      style={{ left: `${left}%`, width: `${width}%` }}
                    />
                    <span
                      className="absolute top-0 whitespace-nowrap px-1 text-[10px] tabular-nums not-italic"
                      style={left + width > 88 ? { right: `${100 - left}%` } : { left: `${left + width}%` }}
                    >
                      {ms((s.timestamp - s.start_timestamp) * 1000)}
                    </span>
                  </div>
                </div>
              );
            }
            const errs = errorsBySpan.get(s.span_id) ?? [];
            return (
              <button
                key={s.span_id}
                onClick={() => setSelected(s)}
                className={cn(
                  "grid w-full grid-cols-[minmax(0,2fr)_minmax(0,3fr)] items-center gap-3 border-b border-line px-4 py-1.5 text-left text-xs transition hover:bg-surface-2/60 cursor-pointer",
                  selected?.span_id === s.span_id && "bg-primary/10",
                )}
              >
                <div className="min-w-0 truncate" style={{ paddingLeft: s.depth * 14 }}>
                  <span className="font-semibold">{s.op}</span>
                  {s.description && <span className="text-muted"> — {s.description}</span>}
                </div>
                <div className="relative h-4">
                  <div className={cn("absolute top-0.5 h-3 rounded-sm opacity-80", colorFor(s.op))} style={{ left: `${left}%`, width: `${width}%` }} />
                  <span
                    className="absolute top-0 whitespace-nowrap px-1 text-[10px] text-muted tabular-nums"
                    style={left + width > 88 ? { right: `${100 - left}%` } : { left: `${left + width}%` }}
                  >
                    {ms((s.timestamp - s.start_timestamp) * 1000)}
                  </span>
                  {errs.map((e) => (
                    <span
                      key={e.eventId}
                      title={`${e.shortId}: ${e.title}`}
                      className="absolute top-0 h-4 w-0.5 -translate-x-1/2 rounded-full bg-danger"
                      style={{ left: `${Math.min(Math.max(((Date.parse(e.timestamp) / 1000 - start) / total) * 100, 0), 100)}%` }}
                    />
                  ))}
                </div>
              </button>
            );
          })}
        </div>
      </Card>

      {selected && (
        <Card className="mb-4">
          <CardHeader title={`Span · ${selected.op}`} />
          <div className="p-4">
            <KV
              data={{
                "span id": selected.span_id,
                "parent span": selected.parent_span_id,
                description: selected.description,
                status: selected.status,
                duration: ms((selected.timestamp - selected.start_timestamp) * 1000),
                ...(selected.data ?? {}),
              }}
            />
          </div>
        </Card>
      )}

      {Array.isArray(d.tags) && d.tags.length > 0 && (
        <Card className="mb-4">
          <CardHeader title="Tags" />
          <div className="p-4">
            <TagChips tags={d.tags} />
          </div>
        </Card>
      )}
      {d.request && (
        <Card className="mb-4">
          <CardHeader title="Request" />
          <div className="p-4">
            <KV data={{ method: d.request.method, url: d.request.url, query: d.request.query_string }} />
          </div>
        </Card>
      )}
    </div>
  );
}

function gapSpan(i: number, from: number, to: number): Span {
  return { span_id: `gap-${i}`, op: "Missing instrumentation", start_timestamp: from, timestamp: to, depth: 1, gap: true };
}
