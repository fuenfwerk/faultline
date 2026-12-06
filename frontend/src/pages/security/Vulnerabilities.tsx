import { useMemo } from "react";
import { Link } from "react-router";
import { ChevronLeft, ChevronRight, ShieldCheck } from "lucide-react";
import { useApi, useProjects, useQueryState } from "../../lib/hooks";
import { useOrg } from "../../lib/org";
import { timeAgo } from "../../lib/format";
import { percent, priorities, vulnStates, type VulnItem } from "../../lib/security";
import { Button, Card, Empty, ErrorBox, Input, Loading, PageHeader, Segmented } from "../../components/ui";
import Dropdown from "../../components/Dropdown";
import ProjectSelect from "../../components/ProjectSelect";
import ProjectAvatar from "../../components/ProjectAvatar";
import { ExploitBadges, PriorityBadge, SecurityTabs, SeverityBadge, StateBadge } from "../../components/security";

const PAGE = 50;

export default function Vulnerabilities() {
  const { to, api: orgApi } = useOrg();
  const projects = useProjects();
  const projectsById = useMemo(() => new Map(projects.map((p) => [p.id, p])), [projects]);
  const [project, setProject] = useQueryState("project");
  const [status, setStatus] = useQueryState("status", "open");
  const [severity, setSeverity] = useQueryState("severity");
  const [state, setState] = useQueryState("state");
  const [kev, setKev] = useQueryState("kev");
  const [sort, setSort] = useQueryState("sort", "priority");
  const [query, setQuery] = useQueryState("query");
  const [page, setPage] = useQueryState("page", "0");

  const path = useMemo(() => {
    const p = new URLSearchParams({ status, sort, limit: String(PAGE), offset: String(Number(page) * PAGE) });
    for (const [k, v] of Object.entries({ project, severity, state, kev, query })) if (v) p.set(k, v);
    return orgApi(`/security/vulns?${p}`);
  }, [project, status, severity, state, kev, sort, query, page, orgApi]);
  const { data, error, loading } = useApi<{ vulns: VulnItem[]; total: number }>(path);
  const pageNum = Number(page);
  const pages = Math.ceil((data?.total ?? 0) / PAGE);

  return (
    <div>
      <PageHeader title="Security" subtitle="Vulnerable dependencies in the latest SBOM of each project." />
      <SecurityTabs />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <ProjectSelect value={project} onChange={setProject} />
        <Dropdown
          value={severity}
          onChange={setSeverity}
          options={[
            { value: "", label: "Any severity" },
            { value: "critical", label: "Critical" },
            { value: "high", label: "High or worse" },
            { value: "medium", label: "Medium or worse" },
            { value: "low", label: "Low or worse" },
          ]}
        />
        <Dropdown value={state} onChange={setState} options={[{ value: "", label: "Any analysis" }, ...vulnStates.map((s) => ({ value: s.id, label: s.label, description: s.description }))]} />
        <Dropdown
          value={sort}
          onChange={setSort}
          options={[
            { value: "priority", label: "Sort: priority" },
            { value: "severity", label: "Sort: severity" },
            { value: "epss", label: "Sort: exploit probability" },
            { value: "newest", label: "Sort: newest" },
            { value: "package", label: "Sort: package" },
          ]}
        />
        <label className="flex items-center gap-2 text-sm text-muted">
          <input type="checkbox" className="size-4 accent-primary" checked={kev === "1"} onChange={(e) => setKev(e.target.checked ? "1" : "")} />
          Exploited / malicious only
        </label>
        <div className="ml-auto">
          <Segmented
            value={status}
            onChange={setStatus}
            options={[
              { id: "open", label: "Open" },
              { id: "suppressed", label: "Suppressed" },
              { id: "fixed", label: "Fixed" },
              { id: "all", label: "All" },
            ]}
          />
        </div>
      </div>
      <form
        className="mb-4"
        onSubmit={(e) => {
          e.preventDefault();
          setQuery(String(new FormData(e.currentTarget).get("q") ?? ""));
        }}
      >
        <Input name="q" defaultValue={query} key={query} placeholder="Search CVE, GHSA, package or summary…" />
      </form>
      <ErrorBox error={error} />
      <Card>
        {loading && !data ? (
          <Loading />
        ) : data && data.vulns.length === 0 ? (
          <Empty icon={<ShieldCheck className="size-5" />} title={status === "open" ? "No open vulnerabilities" : "Nothing found"}>
            {status === "open" ? "Every finding in the latest SBOMs is fixed or analyzed." : "Try other filters."}
          </Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs text-muted">
                  <th className="w-0 py-2 pl-4" aria-label="Project" />
                  <th className="px-4 py-2 font-medium">Vulnerability</th>
                  <th className="px-4 py-2 font-medium">Package</th>
                  <th className="hidden px-4 py-2 text-right font-medium md:table-cell" title="Probability of exploitation within 30 days (FIRST EPSS)">
                    EPSS
                  </th>
                  <th className="px-4 py-2 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data?.vulns.map((v) => {
                  const fix = v.components.find((c) => c.fixedIn)?.fixedIn;
                  return (
                    <tr key={v.id} className="align-top transition hover:bg-surface-2/60">
                      <td className="py-3 pl-4">
                        <span className="flex shrink-0" title={v.projectName}>
                          <ProjectAvatar
                            project={{ slug: v.projectSlug, name: v.projectName, logoVersion: projectsById.get(v.projectId)?.logoVersion ?? 0 }}
                            className="size-6 rounded-md text-[10px]"
                          />
                        </span>
                      </td>
                      <td className="max-w-md px-4 py-3">
                        <Link to={to(`/security/vulnerabilities/${v.id}`)} className="block">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <SeverityBadge severity={v.severity} score={v.cvssScore} />
                            {v.priority >= 2 && <PriorityBadge priority={v.priority} />}
                            <ExploitBadges kev={v.kev} malicious={v.malicious} />
                            <span className="font-mono text-xs text-muted">{v.vulnId}</span>
                          </div>
                          <div className="mt-1 line-clamp-2 font-medium hover:underline">{v.summary || v.vulnId}</div>
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-medium">{v.package}</div>
                        <div className="text-xs text-muted">
                          {v.components.map((c) => c.version).join(", ")}
                          {fix ? (
                            <>
                              {" "}
                              → <span className="font-medium text-ok">{fix}</span>
                            </>
                          ) : (
                            " · no fix yet"
                          )}
                        </div>
                        <div className="text-[11px] text-faint">
                          {v.ecosystem}
                          {v.components.some((c) => c.direct) ? " · direct" : " · transitive"}
                        </div>
                      </td>
                      <td className="hidden px-4 py-3 text-right tabular-nums md:table-cell" title={v.epssPercentile != null ? `higher than ${percent(v.epssPercentile, 0)} of all CVEs` : undefined}>
                        {percent(v.epss)}
                      </td>
                      <td className="px-4 py-3">
                        <StateBadge state={v.state} active={v.active} />
                        <div className="mt-1 text-xs text-muted" title={priorities[v.priority].description}>
                          {v.active ? `since ${v.firstSeen ? timeAgo(v.firstSeen) : "–"}` : v.fixedAt ? `fixed ${timeAgo(v.fixedAt)}` : ""}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {pages > 1 && (
        <div className="mt-4 flex items-center justify-between text-sm text-muted">
          <span>
            {pageNum * PAGE + 1}–{Math.min((pageNum + 1) * PAGE, data?.total ?? 0)} of {data?.total}
          </span>
          <div className="flex gap-2">
            <Button size="sm" disabled={pageNum === 0} onClick={() => setPage(String(pageNum - 1))}>
              <ChevronLeft className="size-4" />
            </Button>
            <Button size="sm" disabled={pageNum >= pages - 1} onClick={() => setPage(String(pageNum + 1))}>
              <ChevronRight className="size-4" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
