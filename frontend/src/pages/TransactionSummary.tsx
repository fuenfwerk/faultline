import { Link, useNavigate } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { useApi, useQueryState } from "../lib/hooks";
import { cn, fmtDate, ms } from "../lib/format";
import type { Project } from "../lib/api";
import { Badge, Card, ErrorBox, Loading, Segmented } from "../components/ui";
import { periods } from "./Performance";
import { useOrg } from "../lib/org";

type Summary = {
  project: Project;
  name: string;
  stats: { count: number; p50: number; p75: number; p95: number; p99: number };
  events: { id: number; eventId: string; op: string; status: string; release: string; environment: string; traceId: string; start: string; durationMs: number }[];
};

export default function TransactionSummary() {
  const [project] = useQueryState("project");
  const [name] = useQueryState("name");
  const [period, setPeriod] = useQueryState("period", "24h");
  const navigate = useNavigate();
  const { to, api: orgApi } = useOrg();
  const { data, error, loading } = useApi<Summary>(orgApi(`/transactions/summary?${new URLSearchParams({ project, name, period })}`));

  if (loading && !data) return <Loading />;
  if (error || !data) return <ErrorBox error={error} />;
  const max = Math.max(1, ...data.events.map((e) => e.durationMs));

  return (
    <div>
      <Link to={to(`/performance?project=${project}&period=${period}`)} className="mb-4 inline-flex items-center gap-1 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" /> Performance
      </Link>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs text-muted">{data.project.name}</div>
          <h1 className="break-all text-xl font-semibold tracking-tight">{data.name}</h1>
        </div>
        <Segmented value={period} onChange={setPeriod} options={periods} />
      </div>
      <div className="mb-6 grid grid-cols-2 gap-4 sm:grid-cols-5">
        {(
          [
            ["Count", String(data.stats.count)],
            ["p50", ms(data.stats.p50)],
            ["p75", ms(data.stats.p75)],
            ["p95", ms(data.stats.p95)],
            ["p99", ms(data.stats.p99)],
          ] as const
        ).map(([k, v]) => (
          <Card key={k} className="px-4 py-3">
            <div className="text-xs text-muted">{k}</div>
            <div className="text-lg font-semibold tabular-nums">{v}</div>
          </Card>
        ))}
      </div>
      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-line bg-surface-2/50 text-left text-xs uppercase tracking-wide text-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">Event</th>
                <th className="px-4 py-2.5 font-medium">Duration</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Release</th>
                <th className="px-4 py-2.5 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {data.events.map((e) => (
                <tr key={e.id} onClick={() => navigate(to(`/performance/events/${e.id}`))} className="cursor-pointer hover:bg-surface-2/60">
                  <td className="px-4 py-2.5 font-mono text-xs text-primary">{e.eventId.slice(0, 12)}</td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-28 overflow-hidden rounded-full bg-surface-2">
                        <div className="h-full rounded-full bg-primary" style={{ width: `${(e.durationMs / max) * 100}%` }} />
                      </div>
                      <span className="tabular-nums">{ms(e.durationMs)}</span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge tone={!e.status || e.status === "ok" ? "ok" : "danger"}>{e.status || "ok"}</Badge>
                  </td>
                  <td className={cn("px-4 py-2.5 font-mono text-xs", !e.release && "text-faint")}>{e.release || "—"}</td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-muted">{fmtDate(e.start)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
