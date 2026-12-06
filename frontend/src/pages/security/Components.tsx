import { useMemo } from "react";
import { Link } from "react-router";
import { ChevronLeft, ChevronRight, Package } from "lucide-react";
import { useApi, useQueryState } from "../../lib/hooks";
import { useOrg } from "../../lib/org";
import type { Component } from "../../lib/security";
import { Badge, Button, Card, Empty, ErrorBox, Input, Loading, PageHeader } from "../../components/ui";
import Dropdown from "../../components/Dropdown";
import ProjectSelect from "../../components/ProjectSelect";
import { SBOMVersionName, SecurityTabs, SeverityBadge } from "../../components/security";

const PAGE = 100;

export function LicenseActionBadge({ action, offending }: { action: string; offending?: string[] }) {
  const title = offending?.length ? `Because of ${offending.join(", ")}` : undefined;
  if (action === "deny")
    return (
      <span title={title}>
        <Badge tone="danger">Denied</Badge>
      </span>
    );
  if (action === "warn")
    return (
      <span title={title}>
        <Badge tone="warn">Warning</Badge>
      </span>
    );
  return null;
}

export default function Components() {
  const { to, api: orgApi } = useOrg();
  const [project, setProject] = useQueryState("project");
  const [query, setQuery] = useQueryState("query");
  const [filter, setFilter] = useQueryState("filter");
  const [license, setLicense] = useQueryState("license");
  const [page, setPage] = useQueryState("page", "0");
  const path = useMemo(() => {
    const p = new URLSearchParams({ limit: String(PAGE), offset: String(Number(page) * PAGE) });
    if (project) p.set("project", project);
    if (query) p.set("query", query);
    if (filter) p.set(filter, "1");
    if (license) p.set("license", license);
    return orgApi(`/security/components?${p}`);
  }, [project, query, filter, license, page, orgApi]);
  const { data, error, loading } = useApi<{ components: Component[]; total: number }>(path);
  const pageNum = Number(page);
  const pages = Math.ceil((data?.total ?? 0) / PAGE);

  return (
    <div>
      <PageHeader title="Security" subtitle="All components of the latest SBOMs with their licenses and open vulnerabilities." />
      <SecurityTabs />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <ProjectSelect value={project} onChange={setProject} />
        <Dropdown
          value={filter}
          onChange={setFilter}
          options={[
            { value: "", label: "All components" },
            { value: "vulnerable", label: "Vulnerable" },
            { value: "direct", label: "Direct dependencies" },
          ]}
        />
        <Dropdown
          value={license}
          onChange={setLicense}
          options={[
            { value: "", label: "Any license" },
            { value: "violations", label: "Policy violations" },
            { value: "unknown", label: "No license information" },
            ...(license && !["violations", "unknown"].includes(license) ? [{ value: license, label: license }] : []),
          ]}
        />
      </div>
      <form
        className="mb-4"
        onSubmit={(e) => {
          e.preventDefault();
          setQuery(String(new FormData(e.currentTarget).get("q") ?? ""));
        }}
      >
        <Input name="q" defaultValue={query} key={query} placeholder="Search name, package URL or license…" />
      </form>
      <ErrorBox error={error} />
      <Card>
        {loading && !data ? (
          <Loading />
        ) : data && data.components.length === 0 ? (
          <Empty icon={<Package className="size-5" />} title="No components">
            Nothing matches, or no SBOM was uploaded yet.
          </Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs text-muted">
                  <th className="px-4 py-2 font-medium">Component</th>
                  <th className="px-4 py-2 font-medium">License</th>
                  <th className="px-4 py-2 font-medium">Vulnerabilities</th>
                  <th className="hidden px-4 py-2 font-medium lg:table-cell">Project</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data?.components.map((c) => (
                  <tr key={c.id} className="align-top">
                    <td className="max-w-md px-4 py-2.5">
                      <div className="font-medium">
                        {c.group && <span className="text-muted">{c.group}/</span>}
                        {c.name} <span className="font-mono text-xs text-muted">{c.version}</span>
                        {c.direct && (
                          <span className="ml-1.5 align-middle">
                            <Badge>direct</Badge>
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-[11px] text-faint" title={c.purl}>
                        {c.purl || c.type}
                      </div>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={c.licenses ? "" : "text-muted"}>{c.licenses || "unknown"}</span>
                        <LicenseActionBadge action={c.licenseAction} offending={c.licenseOffending} />
                      </div>
                    </td>
                    <td className="px-4 py-2.5">
                      {c.vulns > 0 && c.maxSeverity ? (
                        <Link to={to(`/security/vulnerabilities?project=${c.projectSlug}&query=${encodeURIComponent(c.name)}`)} className="inline-flex items-center gap-1.5 hover:underline">
                          <SeverityBadge severity={c.maxSeverity} />
                          <span className="text-xs text-muted">{c.vulns}</span>
                        </Link>
                      ) : c.ecosystem ? (
                        <span className="text-xs text-muted">none</span>
                      ) : (
                        <span className="text-xs text-faint" title="No advisory database covers this component">
                          not covered
                        </span>
                      )}
                    </td>
                    <td className="hidden px-4 py-2.5 text-muted lg:table-cell">
                      {c.projectName} <SBOMVersionName version={c.sbomVersion} source={c.source} className="text-xs" />
                    </td>
                  </tr>
                ))}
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
