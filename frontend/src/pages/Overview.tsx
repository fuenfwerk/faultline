import { Link } from "react-router-dom";
import { ArrowRight, CircleCheck, FolderPlus, Siren, TriangleAlert } from "lucide-react";
import { useApi } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import type { Issue, Project } from "../lib/api";
import { compact, ms, timeAgo } from "../lib/format";
import type { SecurityOverview } from "../lib/security";
import { SeverityBadge, SeverityBar, SeverityLegend } from "../components/security";
import { Bars, Card, CardHeader, Empty, ErrorBox, LevelDot, Loading, PageHeader } from "../components/ui";
import { useSession } from "../App";
import { useOrg } from "../lib/org";
import ProjectAvatar from "../components/ProjectAvatar";

type ProjStat = Project & { unresolved: number; events24h: number; series: number[] };

export default function Overview() {
  const { user } = useSession();
  const { to, api: orgApi } = useOrg();
  const overview = useApi<{ projects: ProjStat[] }>(orgApi("/overview"));
  // Newest first: the order only changes when a new issue appears, not with every event (live refresh).
  const issues = useApi<{ issues: Issue[]; total: number }>(orgApi("/issues?status=unresolved&limit=8&period=24h&sort=new"));
  useLiveRefresh(
    () => true,
    () => {
      overview.refresh();
      issues.refresh();
    },
    3000,
  );

  if (overview.loading && !overview.data) return <Loading />;
  const projects = overview.data?.projects ?? [];
  const total24h = projects.reduce((a, p) => a + p.events24h, 0);
  const unresolved = projects.reduce((a, p) => a + p.unresolved, 0);
  const series = projects.reduce((acc, p) => acc.map((v, i) => v + p.series[i]), new Array(24).fill(0) as number[]);
  // One scale for all project rows, so 4 events do not look like 14.
  const projectMax = Math.max(1, ...projects.flatMap((p) => p.series));

  return (
    <div>
      <PageHeader title={`Hello${user.name ? `, ${user.name.split(" ")[0]}` : ""}`} subtitle="Here is what happened across your projects in the last 24 hours." />
      <ErrorBox error={overview.error} />
      {projects.length === 0 ? (
        <Card>
          <Empty icon={<FolderPlus className="size-5" />} title="No projects yet">
            Create a project to get a DSN and start sending events from any Sentry SDK.
            <div className="mt-4">
              <Link to={to("/projects?new=1")} className="inline-flex h-9 items-center rounded-lg bg-primary px-3.5 text-sm font-medium text-primary-fg">
                Create project
              </Link>
            </div>
          </Empty>
        </Card>
      ) : (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-3">
            <Stat label="Events (24h)" value={compact(total24h)} />
            <Stat label="Unresolved issues" value={compact(unresolved)} />
            <Stat label="Projects" value={String(projects.length)} />
          </div>
          <Card>
            <CardHeader title="Event volume" subtitle="All projects · hourly · last 24 hours" />
            <div className="p-4">
              <Bars data={series} height={96} labels={series.map((_, i) => `${23 - i}h ago`)} />
            </div>
          </Card>
          <div className="grid gap-6 lg:grid-cols-2">
            <SecurityCard />
            <PerformanceCard />
          </div>
          <div className="grid gap-6 lg:grid-cols-5">
            <Card className="lg:col-span-3">
              <CardHeader
                title="New issues"
                subtitle="Unresolved, newest first · active in the last 24 hours"
                actions={
                  <Link to={to("/issues")} className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">
                    View all <ArrowRight className="size-3" />
                  </Link>
                }
              />
              {issues.data && issues.data.issues.length === 0 && <Empty title="All quiet">No unresolved issues in the last 24 hours.</Empty>}
              <ul className="divide-y divide-line">
                {issues.data?.issues.map((i) => (
                  <li key={i.id}>
                    <Link to={to(`/issues/${i.id}`)} className="flex items-center gap-3 px-4 py-3 transition hover:bg-surface-2">
                      <LevelDot level={i.level} />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-sm font-medium">{i.title}</div>
                        <div className="truncate text-xs text-muted">
                          {i.shortId} · {i.culprit || i.projectName}
                        </div>
                      </div>
                      <div className="text-right text-xs text-muted">
                        <div className="font-medium text-fg">{compact(i.count)}</div>
                        <span title={`Last seen ${timeAgo(i.lastSeen)}`}>first {timeAgo(i.firstSeen)}</span>
                      </div>
                    </Link>
                  </li>
                ))}
              </ul>
            </Card>
            <Card className="lg:col-span-2">
              <CardHeader title="Projects" />
              <ul className="divide-y divide-line">
                {projects.map((p) => (
                  <li key={p.id}>
                    <Link to={to(`/issues?project=${p.slug}`)} className="block px-4 py-3 transition hover:bg-surface-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="flex min-w-0 items-center gap-2">
                          <ProjectAvatar project={p} className="size-5 text-[9px] rounded" />
                          <span className="truncate text-sm font-medium">{p.name}</span>
                        </span>
                        <span className="text-xs text-muted">{p.unresolved} open</span>
                      </div>
                      <Bars data={p.series} max={projectMax} height={22} className="mt-2" />
                    </Link>
                  </li>
                ))}
              </ul>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <Card className="px-5 py-4">
      <div className="text-xs font-medium uppercase tracking-wide text-muted">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums tracking-tight">{value}</div>
    </Card>
  );
}

const viewAll = "inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline";

function SecurityCard() {
  const { to, api: orgApi } = useOrg();
  const { data } = useApi<SecurityOverview>(orgApi("/security/overview"));
  if (!data) return <Card className="min-h-48"><Loading /></Card>;
  const c = data.current;
  const open = c.critical + c.high + c.medium + c.low + c.unknown;
  const state =
    c.kev > 0 || c.critical > 0
      ? { icon: <Siren className="size-5 text-danger" />, text: `${c.kev > 0 ? `${c.kev} exploited / malicious` : `${c.critical} critical`} — act now`, tone: "text-danger" }
      : c.high > 0 || c.licenseDeny > 0
        ? { icon: <TriangleAlert className="size-5 text-warn" />, text: "Needs attention", tone: "" }
        : { icon: <CircleCheck className="size-5 text-ok" />, text: "All clear", tone: "" };
  return (
    <Card>
      <CardHeader
        title="Security"
        subtitle="Open vulnerabilities in the latest SBOMs"
        actions={
          <Link to={to("/security")} className={viewAll}>
            Open <ArrowRight className="size-3" />
          </Link>
        }
      />
      {data.coverage.withSbom === 0 ? (
        <Empty title="No SBOM yet">Upload one under Projects → SBOM to track vulnerable dependencies and licenses.</Empty>
      ) : (
        <div className="space-y-4 p-4">
          <div className="flex items-center gap-3">
            {state.icon}
            <span className={`font-semibold ${state.tone}`}>{state.text}</span>
            <span className="ml-auto text-2xl font-semibold tabular-nums">{compact(open)}</span>
          </div>
          <SeverityBar counts={c} />
          <SeverityLegend counts={c} />
          <ul className="divide-y divide-line border-t border-line">
            {data.top.slice(0, 3).map((v) => (
              <li key={v.id}>
                <Link to={to(`/security/vulnerabilities/${v.id}`)} className="flex items-center gap-2 py-2 text-sm hover:text-primary">
                  <SeverityBadge severity={v.severity} />
                  <span className="min-w-0 flex-1 truncate">{v.summary || v.vulnId}</span>
                  <span className="shrink-0 text-xs text-muted">{v.projectName}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

type Txn = { project: string; name: string; count: number; p95: number; failureRate: number };

function PerformanceCard() {
  const { to, api: orgApi } = useOrg();
  const { data } = useApi<Txn[]>(orgApi("/transactions?period=24h"));
  if (!data) return <Card className="min-h-48"><Loading /></Card>;
  const top = [...data].sort((a, b) => b.count - a.count).slice(0, 5);
  const maxP95 = Math.max(1, ...top.map((t) => t.p95));
  return (
    <Card>
      <CardHeader
        title="Performance"
        subtitle="Busiest transactions · last 24 hours · p95"
        actions={
          <Link to={to("/performance")} className={viewAll}>
            Open <ArrowRight className="size-3" />
          </Link>
        }
      />
      {top.length === 0 ? (
        <Empty title="No transactions">Set a traces sample rate in your SDK to see response times here.</Empty>
      ) : (
        <ul className="divide-y divide-line">
          {top.map((t) => (
            <li key={t.project + t.name}>
              <Link to={to(`/performance/summary?project=${t.project}&name=${encodeURIComponent(t.name)}&period=24h`)} className="block px-4 py-2.5 hover:bg-surface-2">
                <div className="flex items-center justify-between gap-3 text-sm">
                  <span className="min-w-0 truncate font-medium">{t.name}</span>
                  <span className="shrink-0 tabular-nums">{ms(t.p95)}</span>
                </div>
                <div className="mt-1 flex items-center gap-3">
                  <div className="h-1.5 flex-1 rounded-full bg-line/60">
                    <div className="h-1.5 rounded-full bg-fg/45" style={{ width: `${(t.p95 / maxP95) * 100}%` }} />
                  </div>
                  <span className={`w-28 shrink-0 text-right text-xs tabular-nums ${t.failureRate > 0.05 ? "text-danger" : "text-muted"}`}>
                    {compact(t.count)} · {(t.failureRate * 100).toFixed(1)}% failed
                  </span>
                </div>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
