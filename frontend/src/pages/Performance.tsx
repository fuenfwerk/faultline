import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Activity, Search } from "lucide-react";
import { useApi, useQueryState } from "../lib/hooks";
import { cn, compact, ms, timeAgo } from "../lib/format";
import ProjectSelect from "../components/ProjectSelect";
import EnvironmentSelect from "../components/EnvironmentSelect";
import { Card, Empty, ErrorBox, Input, Loading, PageHeader, Segmented } from "../components/ui";
import { useOrg } from "../lib/org";

type Txn = { project: string; name: string; op: string; count: number; avg: number; p50: number; p95: number; failureRate: number; lastSeen: string };

export const periods = [
  { id: "1h", label: "1h" },
  { id: "24h", label: "24h" },
  { id: "7d", label: "7d" },
  { id: "30d", label: "30d" },
];

export default function Performance() {
  const { to, api: orgApi } = useOrg();
  const [project, setProject] = useQueryState("project");
  const [period, setPeriod] = useQueryState("period", "24h");
  const [query, setQuery] = useQueryState("query");
  const [environment, setEnvironment] = useQueryState("environment");
  const [draft, setDraft] = useState(query);
  const path = useMemo(() => {
    const p = new URLSearchParams({ period });
    if (project) p.set("project", project);
    if (query) p.set("query", query);
    if (environment) p.set("environment", environment);
    return orgApi(`/transactions?${p}`);
  }, [project, environment, period, query, orgApi]);
  const { data, error, loading } = useApi<Txn[]>(path);

  const maxP95 = Math.max(1, ...(data ?? []).map((t) => t.p95));

  return (
    <div>
      <PageHeader title="Performance" subtitle="Transaction throughput and latency from your SDK traces." />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <ProjectSelect value={project} onChange={setProject} />
        <EnvironmentSelect value={environment} onChange={setEnvironment} project={project} />
        <Segmented value={period} onChange={setPeriod} options={periods} />
        <form
          className="relative min-w-56 flex-1"
          onSubmit={(e) => {
            e.preventDefault();
            setQuery(draft.trim());
          }}
        >
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-faint" />
          <Input value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="Filter transactions…" className="pl-9" />
        </form>
      </div>
      <ErrorBox error={error} />
      <Card className="overflow-hidden">
        {loading && !data ? (
          <Loading />
        ) : !data || data.length === 0 ? (
          <Empty icon={<Activity className="size-5" />} title="No transactions">
            Enable tracing in your SDK (e.g. <code className="font-mono">traces_sample_rate</code>) to see performance data.
          </Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-line bg-surface-2/50 text-left text-xs uppercase tracking-wide text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Transaction</th>
                  <th className="px-4 py-2.5 text-right font-medium">TPM</th>
                  <th className="px-4 py-2.5 text-right font-medium">Count</th>
                  <th className="px-4 py-2.5 text-right font-medium">p50</th>
                  <th className="px-4 py-2.5 font-medium">p95</th>
                  <th className="px-4 py-2.5 text-right font-medium">Failure</th>
                  <th className="px-4 py-2.5 text-right font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody className={cn("divide-y divide-line", loading && "opacity-60")}>
                {data.map((t) => {
                  const minutes = { "1h": 60, "24h": 1440, "7d": 10080, "30d": 43200 }[period] ?? 1440;
                  return (
                    <tr key={t.project + t.name} className="hover:bg-surface-2/60">
                      <td className="max-w-md px-4 py-2.5">
                        <Link to={to(`/performance/summary?project=${t.project}&name=${encodeURIComponent(t.name)}&period=${period}`)} className="block truncate font-medium hover:text-primary">
                          {t.name}
                        </Link>
                        <div className="text-xs text-muted">
                          {t.project}
                          {t.op && ` · ${t.op}`}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-right tabular-nums">{(t.count / minutes).toFixed(2)}</td>
                      <td className="px-4 py-2.5 text-right tabular-nums">{compact(t.count)}</td>
                      <td className="px-4 py-2.5 text-right tabular-nums">{ms(t.p50)}</td>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-20 overflow-hidden rounded-full bg-surface-2">
                            <div className="h-full rounded-full bg-primary" style={{ width: `${(t.p95 / maxP95) * 100}%` }} />
                          </div>
                          <span className="tabular-nums">{ms(t.p95)}</span>
                        </div>
                      </td>
                      <td className={cn("px-4 py-2.5 text-right tabular-nums", t.failureRate > 0.05 ? "text-danger" : "text-muted")}>{(t.failureRate * 100).toFixed(1)}%</td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right text-muted">{timeAgo(t.lastSeen)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
