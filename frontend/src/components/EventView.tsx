import { useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight, Download, Paperclip } from "lucide-react";
import type { Attachment, Json } from "../lib/api";
import { bytes, cn, fmtDate } from "../lib/format";
import { Badge, Card, CardHeader, Input, KV, Segmented } from "./ui";

type Frame = {
  filename?: string;
  abs_path?: string;
  module?: string;
  function?: string;
  lineno?: number;
  colno?: number;
  in_app?: boolean;
  context_line?: string;
  pre_context?: string[];
  post_context?: string[];
  vars?: Record<string, unknown>;
  package?: string;
  instruction_addr?: string;
};

function Section({ title, actions, children }: { title: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <CardHeader title={title} actions={actions} />
      <div className="p-4">{children}</div>
    </Card>
  );
}

function FrameRow({ frame, defaultOpen }: { frame: Frame; defaultOpen: boolean }) {
  const hasContext = !!frame.context_line || (frame.vars && Object.keys(frame.vars).length > 0);
  const [open, setOpen] = useState(defaultOpen && hasContext);
  const file = frame.filename || frame.abs_path || frame.module || frame.package || "<unknown>";
  const start = (frame.lineno ?? 0) - (frame.pre_context?.length ?? 0);
  const lines = [...(frame.pre_context ?? []), frame.context_line ?? "", ...(frame.post_context ?? [])];

  return (
    <li className={cn("border-b border-line last:border-0", !frame.in_app && "opacity-75")}>
      <button
        onClick={() => hasContext && setOpen(!open)}
        className={cn("flex w-full items-start gap-2 px-3 py-2 text-left text-sm", hasContext && "cursor-pointer hover:bg-surface-2/60")}
      >
        <span className="mt-0.5 text-faint">{hasContext ? open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" /> : <span className="inline-block w-3.5" />}</span>
        <span className="min-w-0 flex-1 break-all font-mono text-xs leading-5">
          <span className="font-semibold text-fg">{file}</span>
          {frame.function && (
            <>
              <span className="text-faint"> in </span>
              <span className="text-primary">{frame.function}</span>
            </>
          )}
          {frame.lineno != null && (
            <>
              <span className="text-faint"> at line </span>
              <span>
                {frame.lineno}
                {frame.colno != null && `:${frame.colno}`}
              </span>
            </>
          )}
          {frame.instruction_addr && <span className="text-faint"> {frame.instruction_addr}</span>}
        </span>
        {frame.in_app && <Badge tone="primary">In App</Badge>}
      </button>
      {open && (
        <div className="space-y-2 px-3 pb-3">
          {frame.context_line != null && (
            <div className="overflow-x-auto rounded-lg border border-line bg-surface-2 font-mono text-xs scrollbar-thin">
              {lines.map((l, i) => {
                const n = start + i;
                const active = n === frame.lineno;
                return (
                  <div key={i} className={cn("flex", active && "bg-primary/15")}>
                    <span className={cn("w-12 shrink-0 select-none pr-3 text-right leading-5", active ? "text-primary" : "text-faint")}>{n}</span>
                    <pre className={cn("whitespace-pre pr-4 leading-5", active && "font-semibold")}>{l}</pre>
                  </div>
                );
              })}
            </div>
          )}
          {frame.vars && Object.keys(frame.vars).length > 0 && (
            <div className="rounded-lg border border-line px-3 py-1">
              <KV data={frame.vars} />
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function Stacktrace({ frames, appOnly }: { frames: Frame[]; appOnly: boolean }) {
  const ordered = [...frames].reverse();
  const hasApp = ordered.some((f) => f.in_app);
  const shown = appOnly && hasApp ? ordered.filter((f) => f.in_app) : ordered;
  const firstApp = shown.findIndex((f) => f.in_app);
  if (shown.length === 0) return <p className="text-sm text-muted">No stack trace available.</p>;
  return (
    <ul className="overflow-hidden rounded-lg border border-line">
      {shown.map((f, i) => (
        <FrameRow key={i} frame={f} defaultOpen={i === (firstApp >= 0 ? firstApp : 0)} />
      ))}
    </ul>
  );
}

function Exceptions({ values }: { values: Json[] }) {
  const [mode, setMode] = useState<"app" | "full">("app");
  const [view, setView] = useState<"original" | "minified">("original");
  const ordered = [...values].reverse();
  const hasRaw = values.some((v) => v.raw_stacktrace?.frames?.length);
  return (
    <Section
      title="Exception"
      actions={
        <div className="flex flex-wrap gap-2">
          {hasRaw && (
            <Segmented
              value={view}
              onChange={setView}
              options={[
                { id: "original", label: "Original" },
                { id: "minified", label: "Minified" },
              ]}
            />
          )}
          <Segmented
            value={mode}
            onChange={setMode}
            options={[
              { id: "app", label: "App frames" },
              { id: "full", label: "Full" },
            ]}
          />
        </div>
      }
    >
      <div className="space-y-6">
        {ordered.map((exc, i) => {
          const mech = exc.mechanism ?? {};
          return (
            <div key={i}>
              {i > 0 && <p className="mb-3 text-xs text-muted">The above exception was caused by:</p>}
              <div className="mb-3">
                <div className="flex flex-wrap items-center gap-2">
                  <h4 className="font-semibold">{exc.type || "Error"}</h4>
                  {mech.type && <Badge>{mech.type}</Badge>}
                  {mech.handled === false && <Badge tone="danger">unhandled</Badge>}
                  {mech.handled === true && <Badge tone="ok">handled</Badge>}
                </div>
                {exc.value && <p className="mt-1 whitespace-pre-wrap break-words font-mono text-sm text-muted">{exc.value}</p>}
              </div>
              <Stacktrace
                frames={(view === "minified" && exc.raw_stacktrace?.frames) || exc.stacktrace?.frames || []}
                appOnly={mode === "app" && view === "original"}
              />
            </div>
          );
        })}
      </div>
    </Section>
  );
}

function Threads({ threads }: { threads: Json[] }) {
  const withStack = threads.filter((t) => t.stacktrace?.frames?.length);
  const main = withStack.find((t) => t.crashed) ?? withStack.find((t) => t.current) ?? withStack[0];
  if (!main) return null;
  return (
    <Section title={`Stack trace${main.name ? ` · ${main.name}` : ""}`}>
      <Stacktrace frames={main.stacktrace.frames} appOnly={false} />
    </Section>
  );
}

const crumbColor: Record<string, string> = {
  error: "text-danger",
  fatal: "text-danger",
  warning: "text-warn",
  info: "text-info",
};

function Breadcrumbs({ crumbs }: { crumbs: Json[] }) {
  const [all, setAll] = useState(false);
  const ordered = [...crumbs].reverse();
  const shown = all ? ordered : ordered.slice(0, 15);
  return (
    <Section title={`Breadcrumbs (${crumbs.length})`}>
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-muted">
              <th className="py-1.5 pr-3 font-medium">Type</th>
              <th className="py-1.5 pr-3 font-medium">Category</th>
              <th className="py-1.5 pr-3 font-medium">Description</th>
              <th className="py-1.5 pr-3 font-medium">Level</th>
              <th className="py-1.5 text-right font-medium">Time</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {shown.map((c, i) => {
              const ts = typeof c.timestamp === "number" ? c.timestamp * 1000 : c.timestamp;
              return (
                <tr key={i} className="align-top">
                  <td className="py-1.5 pr-3 text-muted">{c.type || "default"}</td>
                  <td className="py-1.5 pr-3 font-medium">{c.category || "—"}</td>
                  <td className="py-1.5 pr-3 font-mono">
                    <div className="max-w-xl break-words">{c.message}</div>
                    {c.data && Object.keys(c.data).length > 0 && <div className="mt-0.5 max-w-xl break-words text-faint">{JSON.stringify(c.data)}</div>}
                  </td>
                  <td className={cn("py-1.5 pr-3 capitalize", crumbColor[c.level] ?? "text-muted")}>{c.level || "info"}</td>
                  <td className="whitespace-nowrap py-1.5 text-right text-muted tabular-nums">{ts ? new Date(ts).toLocaleTimeString() : ""}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {!all && ordered.length > 15 && (
        <button onClick={() => setAll(true)} className="mt-2 text-xs font-medium text-primary hover:underline cursor-pointer">
          Show all {ordered.length} breadcrumbs
        </button>
      )}
    </Section>
  );
}

function toObject(v: Json): Record<string, unknown> {
  if (Array.isArray(v)) return Object.fromEntries(v.filter((p) => Array.isArray(p) && p.length === 2));
  if (v && typeof v === "object") return v;
  return {};
}

function Request({ req }: { req: Json }) {
  return (
    <Section title="HTTP Request">
      <div className="mb-3 break-all font-mono text-sm">
        <span className="mr-2 font-semibold text-primary">{req.method || "GET"}</span>
        {req.url}
      </div>
      <KV
        data={{
          query: typeof req.query_string === "string" ? req.query_string : req.query_string ? JSON.stringify(req.query_string) : undefined,
          body: req.data,
          cookies: req.cookies,
          ...Object.fromEntries(Object.entries(toObject(req.headers)).map(([k, v]) => [`header: ${k}`, v])),
          ...toObject(req.env),
        }}
      />
    </Section>
  );
}

/** Installed packages the SDK reported in `modules` (name → version). */
function Packages({ modules }: { modules: Record<string, unknown> }) {
  const [filter, setFilter] = useState("");
  const [all, setAll] = useState(false);
  const entries = Object.entries(modules).sort(([a], [b]) => a.localeCompare(b));
  const q = filter.trim().toLowerCase();
  const matching = q ? entries.filter(([name]) => name.toLowerCase().includes(q)) : entries;
  const shown = all || q ? matching : matching.slice(0, 20);
  return (
    <Section title={`Packages (${entries.length})`}>
      {entries.length > 20 && <Input className="mb-3" placeholder="Filter packages" value={filter} onChange={(e) => setFilter(e.target.value)} />}
      <div className="grid gap-x-8 sm:grid-cols-2">
        {shown.map(([name, version]) => (
          <div key={name} className="flex min-w-0 items-baseline justify-between gap-3 border-b border-line py-1.5 text-sm">
            <span className="truncate font-mono" title={name}>
              {name}
            </span>
            <span className="shrink-0 font-mono text-muted">{String(version)}</span>
          </div>
        ))}
      </div>
      {matching.length === 0 && <div className="text-sm text-muted">No package matches.</div>}
      {!q && matching.length > shown.length && (
        <button onClick={() => setAll(true)} className="mt-3 text-xs font-medium text-primary hover:underline cursor-pointer">
          Show all {matching.length} packages
        </button>
      )}
    </Section>
  );
}

export function TagChips({ tags, onClick }: { tags: [string, string][]; onClick?: (k: string, v: string) => void }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      {tags.map(([k, v]) => (
        <button
          key={k}
          onClick={() => onClick?.(k, v)}
          className={cn("inline-flex max-w-full overflow-hidden rounded-md border border-line text-xs", onClick && "cursor-pointer hover:border-primary")}
        >
          <span className="bg-surface-2 px-2 py-1 text-muted">{k}</span>
          <span className="truncate px-2 py-1 font-medium">{v}</span>
        </button>
      ))}
    </div>
  );
}

export default function EventView({ data, attachments = [] }: { data: Json; attachments?: Attachment[] }) {
  const [raw, setRaw] = useState(false);
  const excValues: Json[] = data.exception?.values ?? [];
  const crumbs: Json[] = Array.isArray(data.breadcrumbs) ? data.breadcrumbs : data.breadcrumbs?.values ?? [];
  const threads: Json[] = data.threads?.values ?? [];
  const message: string | undefined = data.logentry?.formatted;
  const contexts: Record<string, Json> = data.contexts ?? {};
  const tags: [string, string][] = data.tags ?? [];
  const modules: Record<string, unknown> = data.modules && typeof data.modules === "object" && !Array.isArray(data.modules) ? data.modules : {};

  return (
    <div className="space-y-4">
      {message && (
        <Section title="Message">
          <pre className="whitespace-pre-wrap break-words font-mono text-sm">{message}</pre>
        </Section>
      )}
      {excValues.length > 0 && <Exceptions values={excValues} />}
      {excValues.length === 0 && threads.length > 0 && <Threads threads={threads} />}
      {excValues.length === 0 && data.stacktrace?.frames && (
        <Section title="Stack trace">
          <Stacktrace frames={data.stacktrace.frames} appOnly={false} />
        </Section>
      )}
      {tags.length > 0 && (
        <Section title="Tags">
          <TagChips tags={tags} />
        </Section>
      )}
      {crumbs.length > 0 && <Breadcrumbs crumbs={crumbs} />}
      {data.request && <Request req={data.request} />}
      {data.user && (
        <Section title="User">
          <KV data={data.user} />
        </Section>
      )}
      {Object.keys(contexts).length > 0 && (
        <Section title="Contexts">
          <div className="grid gap-4 md:grid-cols-2">
            {Object.entries(contexts).map(([name, ctx]) => (
              <div key={name} className="rounded-lg border border-line p-3">
                <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">{name}</h4>
                <KV data={typeof ctx === "object" && ctx ? Object.fromEntries(Object.entries(ctx).filter(([k]) => k !== "type")) : { value: ctx }} />
              </div>
            ))}
          </div>
        </Section>
      )}
      {Object.keys(modules).length > 0 && <Packages modules={modules} />}
      {data.extra && Object.keys(data.extra).length > 0 && (
        <Section title="Additional Data">
          <KV data={data.extra} />
        </Section>
      )}
      {attachments.length > 0 && (
        <Section title={`Attachments (${attachments.length})`}>
          <ul className="divide-y divide-line">
            {attachments.map((a) => (
              <li key={a.id} className="flex items-center gap-3 py-2 text-sm">
                <Paperclip className="size-4 text-muted" />
                <span className="flex-1 truncate font-medium">{a.filename}</span>
                <span className="text-xs text-muted">{bytes(a.size)}</span>
                <a href={`/ui-api/attachments/${a.id}`} className="rounded-md p-1.5 text-muted hover:bg-surface-2 hover:text-fg" title="Download">
                  <Download className="size-4" />
                </a>
              </li>
            ))}
          </ul>
        </Section>
      )}
      <Section
        title="Event details"
        actions={
          <button onClick={() => setRaw(!raw)} className="text-xs font-medium text-primary hover:underline cursor-pointer">
            {raw ? "Hide" : "Show"} raw JSON
          </button>
        }
      >
        <KV
          data={{
            "event id": data.event_id,
            timestamp: data.timestamp ? fmtDate(data.timestamp * 1000) : undefined,
            received: data.received ? fmtDate(data.received * 1000) : undefined,
            platform: data.platform,
            release: data.release,
            dist: data.dist,
            environment: data.environment,
            "server name": data.server_name,
            logger: data.logger,
            sdk: data.sdk ? `${data.sdk.name} ${data.sdk.version ?? ""}` : undefined,
            fingerprint: data.fingerprint ? JSON.stringify(data.fingerprint) : undefined,
          }}
        />
        {raw && (
          <pre className="mt-3 max-h-[600px] overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs scrollbar-thin">{JSON.stringify(data, null, 2)}</pre>
        )}
      </Section>
    </div>
  );
}
