import { Link } from "react-router";
import { ArrowRight, CircleCheck, Clock, FileUp, Flame, RefreshCw, Scale, ShieldAlert, Siren, TriangleAlert } from "lucide-react";
import { api, atLeast } from "../../lib/api";
import { useApi, useQueryState } from "../../lib/hooks";
import { useOrg } from "../../lib/org";
import { compact, timeAgo } from "../../lib/format";
import { duration, type SecurityOverview as Overview } from "../../lib/security";
import { Button, Card, CardHeader, Empty, ErrorBox, Loading, PageHeader } from "../../components/ui";
import ProjectSelect from "../../components/ProjectSelect";
import { ExploitBadges, PriorityBadge, SBOMVersionName, SecurityTabs, SeverityBadge, SeverityBar, SeverityLegend, Sparkline, StatTile, TrendChart } from "../../components/security";
import FeedStatus from "./FeedStatus";

export default function SecurityOverview() {
  const { to, api: orgApi, org } = useOrg();
  const [project, setProject] = useQueryState("project");
  const { data, error, loading, refresh } = useApi<Overview>(orgApi(`/security/overview${project ? `?project=${project}` : ""}`));

  return (
    <div>
      <PageHeader
        title="Security"
        subtitle="Vulnerabilities and licenses of your projects' dependencies, from uploaded SBOMs."
        actions={<ProjectSelect value={project} onChange={setProject} />}
      />
      <SecurityTabs />
      <ErrorBox error={error} />
      {loading && !data ? (
        <Loading />
      ) : data && data.coverage.withSbom === 0 ? (
        <Card>
          <Empty icon={<FileUp className="size-5" />} title="No SBOM uploaded yet">
            Generate an SBOM in your build (e.g. with syft, cdxgen or the CycloneDX plugins) and upload it per project. The upload instructions are in each
            project's settings under <b>SBOM</b>.
            <div className="mt-4">
              <Link to={to("/projects")} className="inline-flex h-9 items-center rounded-lg bg-primary px-3.5 text-sm font-medium text-primary-fg">
                Go to projects
              </Link>
            </div>
          </Empty>
        </Card>
      ) : (
        data && (
          <div className="space-y-6">
            <StatusBanner data={data} project={project} />
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <StatTile
                label="Open vulnerabilities"
                icon={<ShieldAlert className="size-3.5" />}
                value={compact(data.current.critical + data.current.high + data.current.medium + data.current.low + data.current.unknown)}
                hint={
                  <>
                    {data.current.critical} critical · {data.current.high} high · {data.current.suppressed} suppressed
                  </>
                }
              />
              <StatTile
                label="Act now"
                icon={<Flame className="size-3.5" />}
                tone={data.current.kev > 0 ? "danger" : undefined}
                value={data.current.kev}
                hint="Known exploited or malicious"
              />
              <StatTile
                label="Time to fix"
                icon={<Clock className="size-3.5" />}
                value={duration(data.mttrHours)}
                hint={
                  <>
                    Average, last 90 days · {data.fixed30d} fixed / {data.new30d} new in 30 days
                  </>
                }
              />
              <StatTile
                label="License violations"
                icon={<Scale className="size-3.5" />}
                tone={data.current.licenseDeny > 0 ? "danger" : undefined}
                value={data.current.licenseDeny}
                hint={<>{data.current.licenseWarn} warnings</>}
              />
            </div>

            <Card>
              <CardHeader
                title="Open vulnerabilities over time"
                subtitle={`Latest SBOM of ${data.coverage.withSbom} of ${data.coverage.total} projects · daily · last 90 days · risk score ${data.current.riskScore}`}
                actions={<SeverityLegend />}
              />
              <div className="p-4">
                <TrendChart data={data.trend} />
              </div>
            </Card>

            <div className="grid gap-6 lg:grid-cols-5">
              <Card className="lg:col-span-3">
                <CardHeader
                  title="Fix first"
                  subtitle="Known exploited, likely exploited, then by severity"
                  actions={
                    <Link to={to(`/security/vulnerabilities${project ? `?project=${project}` : ""}`)} className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">
                      View all <ArrowRight className="size-3" />
                    </Link>
                  }
                />
                {data.top.length === 0 && <Empty title="Nothing open">No open vulnerabilities in the latest SBOMs.</Empty>}
                <ul className="divide-y divide-line">
                  {data.top.map((v) => {
                    const fix = v.components.find((c) => c.fixedIn)?.fixedIn;
                    return (
                      <li key={v.id}>
                        <Link to={to(`/security/vulnerabilities/${v.id}`)} className="block px-4 py-3 transition hover:bg-surface-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <PriorityBadge priority={v.priority} />
                            <SeverityBadge severity={v.severity} score={v.cvssScore} />
                            <ExploitBadges kev={v.kev} malicious={v.malicious} />
                            <span className="font-mono text-xs text-muted">{v.vulnId}</span>
                          </div>
                          <div className="mt-1 truncate text-sm font-medium">{v.summary || v.vulnId}</div>
                          <div className="truncate text-xs text-muted">
                            {v.package} {v.components.map((c) => c.version).join(", ")} {fix ? `→ ${fix}` : "· no fix yet"} · {v.projectName}
                          </div>
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </Card>

              <div className="space-y-6 lg:col-span-2">
                <Card>
                  <CardHeader title="Ecosystems" subtitle="Components in the latest SBOMs" />
                  <ul className="space-y-2 p-4">
                    {data.ecosystems.map((e) => {
                      const max = data.ecosystems[0]?.components || 1;
                      return (
                        <li key={e.ecosystem} className="grid grid-cols-[110px_1fr_48px] items-center gap-3 text-sm">
                          <span className="truncate">{e.ecosystem === "other" ? "Not covered" : e.ecosystem}</span>
                          <div className="h-2 rounded-full bg-line/50">
                            <div className="h-2 rounded-full bg-fg/45" style={{ width: `${(e.components / max) * 100}%` }} />
                          </div>
                          <span className="text-right text-xs tabular-nums text-muted">{compact(e.components)}</span>
                        </li>
                      );
                    })}
                  </ul>
                  {data.ecosystems.some((e) => e.ecosystem === "other") && (
                    <p className="border-t border-line px-4 py-2 text-xs text-muted">
                      "Not covered" are components no advisory database tracks (no package URL, or e.g. RPM packages).
                    </p>
                  )}
                </Card>
                <FeedCard sources={data.sources} admin={atLeast(org.role, "admin")} onSync={refresh} />
              </div>
            </div>

            <Card>
              <CardHeader title="Projects" subtitle="Ordered by risk score (10 × critical + 5 × high + 3 × medium + low + 5 × unknown)" />
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-line text-left text-xs text-muted">
                      <th className="px-4 py-2 font-medium">Project</th>
                      <th className="px-4 py-2 font-medium">Open by severity</th>
                      <th className="px-4 py-2 text-right font-medium">Risk</th>
                      <th className="hidden px-4 py-2 font-medium md:table-cell">Risk, 30 days</th>
                      <th className="px-4 py-2 text-right font-medium">Licenses</th>
                      <th className="hidden px-4 py-2 font-medium sm:table-cell">SBOM</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {data.projects.map((p) => {
                      const maxOpen = Math.max(...data.projects.map((x) => x.critical + x.high + x.medium + x.low + x.unknown), 1);
                      return (
                        <tr key={p.id} className="align-middle">
                          <td className="px-4 py-2.5">
                            <Link to={to(`/security/vulnerabilities?project=${p.slug}`)} className="font-medium hover:underline">
                              {p.name}
                            </Link>
                          </td>
                          {p.version ? (
                            <>
                              <td className="w-[30%] min-w-40 px-4 py-2.5">
                                <div className="flex items-center gap-2">
                                  <SeverityBar counts={p} max={maxOpen} className="flex-1" />
                                  <span className="w-8 text-right text-xs tabular-nums text-muted">{p.critical + p.high + p.medium + p.low + p.unknown}</span>
                                </div>
                              </td>
                              <td className="px-4 py-2.5 text-right font-medium tabular-nums">{p.riskScore}</td>
                              <td className="hidden w-36 px-4 py-2.5 md:table-cell">
                                <Sparkline data={p.series} label={`Risk score of ${p.name}, last 30 days`} />
                              </td>
                              <td className="px-4 py-2.5 text-right text-xs tabular-nums">
                                {p.licenseDeny > 0 ? <span className="font-medium text-danger">{p.licenseDeny} denied</span> : p.licenseWarn > 0 ? <span className="text-warn">{p.licenseWarn} warnings</span> : <span className="text-muted">ok</span>}
                              </td>
                              <td className="hidden px-4 py-2.5 text-xs text-muted sm:table-cell">
                                <SBOMVersionName version={p.version} source={p.source ?? "upload"} className="text-fg" /> · {p.uploadedAt && timeAgo(p.uploadedAt)}
                              </td>
                            </>
                          ) : (
                            <td colSpan={5} className="px-4 py-2.5 text-xs text-muted">
                              No SBOM —{" "}
                              <Link to={to(`/projects/${p.slug}?tab=sbom`)} className="text-primary hover:underline">
                                upload one
                              </Link>
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
        )
      )}
    </div>
  );
}

/** The verdict first: is there something to act on right now? */
function StatusBanner({ data, project }: { data: Overview; project: string }) {
  const { to } = useOrg();
  const c = data.current;
  const q = project ? `&project=${project}` : "";
  const urgent = data.projects.filter((p) => p.version && (p.kev > 0 || p.critical > 0));
  const watch = data.projects.filter((p) => p.version && (p.high > 0 || p.licenseDeny > 0));
  const names = (ps: typeof urgent) => ps.slice(0, 4).map((p) => p.name).join(", ") + (ps.length > 4 ? ` and ${ps.length - 4} more` : "");

  if (c.kev > 0 || c.critical > 0) {
    const parts = [
      c.kev > 0 && `${c.kev} known exploited or malicious`,
      c.critical > 0 && `${c.critical} critical`,
    ].filter(Boolean);
    return (
      <div role="alert" className="flex flex-wrap items-center gap-4 rounded-xl border border-danger/40 bg-danger/10 px-5 py-4">
        <Siren className="size-8 shrink-0 text-danger" />
        <div className="min-w-0 flex-1">
          <div className="text-lg font-semibold text-danger">You have a problem: {parts.join(" and ")} {c.kev + c.critical === 1 ? "vulnerability" : "vulnerabilities"}</div>
          <div className="text-sm text-fg">
            In {names(urgent)}. {c.kev > 0 ? "These are being exploited in the wild — fix them before anything else." : "Fix these first."}
          </div>
        </div>
        <Link
          to={to(`/security/vulnerabilities?${c.kev > 0 ? "kev=1" : "severity=critical"}${q}`)}
          className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-danger px-3.5 text-sm font-medium text-white hover:brightness-110"
        >
          Show them <ArrowRight className="size-4" />
        </Link>
      </div>
    );
  }
  if (c.high > 0 || c.licenseDeny > 0) {
    const parts = [c.high > 0 && `${c.high} high-severity ${c.high === 1 ? "vulnerability" : "vulnerabilities"}`, c.licenseDeny > 0 && `${c.licenseDeny} denied licenses`].filter(Boolean);
    return (
      <div className="flex flex-wrap items-center gap-4 rounded-xl border border-warn/40 bg-warn/10 px-5 py-4">
        <TriangleAlert className="size-8 shrink-0 text-warn" />
        <div className="min-w-0 flex-1">
          <div className="text-lg font-semibold">Needs attention: {parts.join(" and ")}</div>
          <div className="text-sm text-muted">Nothing is known to be exploited right now. Affected: {names(watch)}.</div>
        </div>
        <Link
          to={to(c.high > 0 ? `/security/vulnerabilities?severity=high${q}` : `/security/components?license=violations${q}`)}
          className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-line bg-surface px-3.5 text-sm font-medium hover:bg-surface-2"
        >
          Review <ArrowRight className="size-4" />
        </Link>
      </div>
    );
  }
  return (
    <div className="flex items-center gap-4 rounded-xl border border-ok/40 bg-ok/10 px-5 py-4">
      <CircleCheck className="size-8 shrink-0 text-ok" />
      <div>
        <div className="text-lg font-semibold">All clear</div>
        <div className="text-sm text-muted">No critical, high or exploited vulnerabilities and no denied licenses in the latest SBOMs.</div>
      </div>
    </div>
  );
}

function FeedCard({ sources, admin, onSync }: { sources: Overview["sources"]; admin: boolean; onSync: () => void }) {
  const { api: orgApi } = useOrg();
  async function sync() {
    await api(orgApi("/security/sources/sync"), { method: "POST" });
    setTimeout(onSync, 1500);
  }
  const failed = sources.feeds.some((f) => f.error);
  return (
    <Card>
      <CardHeader
        title="Vulnerability feeds"
        subtitle={sources.syncing ? "Syncing…" : sources.offline ? "Downloads disabled (FAULTLINE_VULN_SYNC=false)" : "OSV (incl. GitHub, PyPA, Go, RustSec, Debian, Alpine), NVD, EPSS, CISA KEV"}
        actions={
          admin &&
          !sources.offline && (
            <Button size="sm" variant="ghost" onClick={sync} disabled={sources.syncing}>
              <RefreshCw className={sources.syncing ? "size-3.5 animate-spin" : "size-3.5"} /> Sync
            </Button>
          )
        }
      />
      {failed && (
        <div className="flex items-center gap-2 border-b border-line px-4 py-2 text-xs text-warn">
          <TriangleAlert className="size-3.5" /> A feed failed to update; see below.
        </div>
      )}
      <FeedStatus sources={sources} />
    </Card>
  );
}
