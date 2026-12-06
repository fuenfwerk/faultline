import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Activity, Bug, FolderKanban, Package, Plus, Search, ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import { api, atLeast, type Project, type Team } from "../lib/api";
import { useOrg } from "../lib/org";
import { invalidateProjects, useApi, useQueryState } from "../lib/hooks";
import { cn, compact, timeAgo } from "../lib/format";
import type { SBOMSource, Severity } from "../lib/security";
import { SBOMVersionName, SeverityBar, severityLabel } from "../components/security";
import Dropdown from "../components/Dropdown";
import ProjectAvatar from "../components/ProjectAvatar";
import { Button, Card, Empty, ErrorBox, Field, Input, Loading, Modal, PageHeader } from "../components/ui";

export const platforms: [string, string][] = [
  ["javascript", "Browser JavaScript"],
  ["javascript-react", "React"],
  ["javascript-vue", "Vue"],
  ["javascript-angular", "Angular"],
  ["node", "Node.js"],
  ["python", "Python"],
  ["python-django", "Django"],
  ["python-flask", "Flask"],
  ["python-fastapi", "FastAPI"],
  ["php", "PHP"],
  ["php-symfony", "Symfony"],
  ["php-laravel", "Laravel"],
  ["go", "Go"],
  ["java", "Java"],
  ["ruby", "Ruby"],
  ["dotnet", ".NET"],
  ["rust", "Rust"],
  ["other", "Other"],
];

export function platformName(p: string) {
  return platforms.find(([id]) => id === p)?.[1] ?? (p || "—");
}

type ProjectStats = { id: number; unresolved: number; events24h: number };

type SBOMSummary = { version: string; source: SBOMSource; uploadedAt: string; components: number; kev: number } & Record<Severity, number>;

const severities: Severity[] = ["critical", "high", "medium", "low", "unknown"];
const severityText: Record<Severity, string> = {
  critical: "text-sev-critical",
  high: "text-sev-high",
  medium: "text-sev-medium",
  low: "text-sev-low",
  unknown: "text-sev-unknown",
};

/** One line on a project card: what the project's SBOM says, or that it has none. */
function SBOMLine({ sbom, passive }: { sbom?: SBOMSummary | null; passive: boolean }) {
  if (!sbom)
    return passive ? (
      <div className="flex items-center gap-1.5 text-xs text-muted" title="Packages from error events become an SBOM within a few minutes.">
        <Activity className="size-3.5 shrink-0" /> Collecting packages from events
      </div>
    ) : (
      <div className="flex items-center gap-1.5 text-xs text-faint">
        <ShieldOff className="size-3.5 shrink-0" /> No SBOM
      </div>
    );
  const open = severities.reduce((a, s) => a + sbom[s], 0);
  const worst = severities.find((s) => sbom[s] > 0);
  const counts = severities.filter((s) => sbom[s] > 0 && s !== "unknown").slice(0, 2);
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-3 text-xs">
        {open > 0 && worst ? (
          <span className="flex min-w-0 items-center gap-1.5" title={severities.map((s) => `${sbom[s]} ${severityLabel[s].toLowerCase()}`).join(", ")}>
            <ShieldAlert className={cn("size-3.5 shrink-0", severityText[worst])} />
            <span className="font-medium text-fg">
              {compact(open)} vulnerabilit{open === 1 ? "y" : "ies"}
            </span>
            <span className="truncate text-muted">
              {counts.map((s) => `${sbom[s]} ${s}`).join(" · ")}
              {sbom.kev > 0 && ` · ${sbom.kev} exploited`}
            </span>
          </span>
        ) : (
          <span className="flex items-center gap-1.5 text-ok">
            <ShieldCheck className="size-3.5 shrink-0" /> No known vulnerabilities
          </span>
        )}
        <span className="flex shrink-0 items-center gap-1 text-muted" title="Packages in the latest SBOM">
          <Package className="size-3.5" />
          {compact(sbom.components)} package{sbom.components === 1 ? "" : "s"}
        </span>
      </div>
      {open > 0 && <SeverityBar counts={sbom} className="h-1.5" />}
      <div className="text-[11px] text-faint">
        SBOM <SBOMVersionName version={sbom.version} source={sbom.source} /> · {timeAgo(sbom.uploadedAt)}
      </div>
    </div>
  );
}

export default function Projects() {
  const { org, to, api: orgApi } = useOrg();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const { data, error, loading } = useApi<Project[]>(orgApi("/projects"));
  const teams = useApi<Team[]>(orgApi("/teams"));
  const stats = useApi<{ projects: ProjectStats[] }>(orgApi("/overview"));
  const security = useApi<{ id: number; sbom: SBOMSummary | null }[]>(orgApi("/security/projects"));
  const statsById = new Map(stats.data?.projects.map((p) => [p.id, p]));
  const sbomById = new Map(security.data?.map((p) => [p.id, p.sbom]));
  const canAdmin = atLeast(org.role, "admin");
  const open = params.get("new") === "1" && canAdmin;
  const [query, setQuery] = useQueryState("q");
  const q = query.trim().toLowerCase();
  const shown = (data ?? []).filter((p) => !q || [p.name, p.slug, platformName(p.platform), ...p.teams.map((t) => t.slug)].some((v) => v.toLowerCase().includes(q)));
  // Opening and closing the dialog keeps the search.
  const setNew = (on: boolean) =>
    setParams((prev) => {
      const n = new URLSearchParams(prev);
      if (on) n.set("new", "1");
      else n.delete("new");
      return n;
    });
  const [form, setForm] = useState({ name: "", platform: "javascript", teamIds: [] as number[] });
  const [busy, setBusy] = useState(false);
  const [createError, setCreateError] = useState<unknown>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setCreateError(null);
    try {
      const p = await api<Project>(orgApi("/projects"), { method: "POST", body: form });
      invalidateProjects();
      navigate(to(`/projects/${p.slug}?tab=setup`));
    } catch (err) {
      setCreateError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Projects"
        subtitle="Each project has its own DSN. Point any Sentry SDK at it."
        actions={
          canAdmin && (
            <Button variant="primary" onClick={() => setNew(true)}>
              <Plus className="size-4" /> New project
            </Button>
          )
        }
      />
      <ErrorBox error={error} />
      {loading && !data ? (
        <Loading />
      ) : !data || data.length === 0 ? (
        <Card>
          <Empty icon={<FolderKanban className="size-5" />} title="No projects yet">
            {canAdmin ? "Create your first project to get a DSN." : "You don't have access to any project yet. Join a team or ask an admin."}
          </Empty>
        </Card>
      ) : (
        <>
          <div className="relative mb-4">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-faint" />
            <Input className="w-full pl-9" placeholder="Search projects by name, slug, platform or team…" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          {shown.length === 0 && (
            <Card>
              <Empty icon={<Search className="size-5" />} title="No project matches">
                Nothing found for “{query.trim()}”.
              </Empty>
            </Card>
          )}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {shown.map((p) => (
              <Link key={p.id} to={to(`/projects/${p.slug}`)} className="group rounded-xl border border-line bg-surface p-5 transition hover:border-primary/50 hover:shadow-lg hover:shadow-primary/5">
                <div className="flex items-center gap-3">
                  <ProjectAvatar project={p} className="size-10 text-sm" />
                  <div className="min-w-0">
                    <div className="truncate font-semibold group-hover:text-primary">{p.name}</div>
                    <div className="text-xs text-muted">{platformName(p.platform)}</div>
                  </div>
                </div>
                <div className="mt-4 flex flex-wrap gap-1">
                  {p.teams.map((t) => (
                    <span key={t.id} className="rounded-md bg-surface-2 px-1.5 py-0.5 text-[11px] text-muted">
                      #{t.slug}
                    </span>
                  ))}
                </div>
                <div className="mt-4 space-y-3 border-t border-line pt-3">
                  {statsById.has(p.id) && (
                    <div className="flex items-center gap-1.5 text-xs text-muted">
                      <Bug className="size-3.5 shrink-0" />
                      <span className={cn(statsById.get(p.id)!.unresolved > 0 && "font-medium text-fg")}>{compact(statsById.get(p.id)!.unresolved)} unresolved</span>
                      <span>· {compact(statsById.get(p.id)!.events24h)} events (24h)</span>
                    </div>
                  )}
                  {security.data && <SBOMLine sbom={sbomById.get(p.id)} passive={p.passiveSbom} />}
                </div>
                <div className="mt-3 flex justify-between text-xs text-muted">
                  <span className="font-mono">
                    id {p.id} · {p.slug}
                  </span>
                  <span>created {timeAgo(p.createdAt)}</span>
                </div>
              </Link>
            ))}
          </div>
        </>
      )}

      <Modal
        open={open}
        onClose={() => setNew(false)}
        title="Create project"
        footer={
          <>
            <Button variant="ghost" onClick={() => setNew(false)}>
              Cancel
            </Button>
            <Button variant="primary" type="submit" form="create-project" loading={busy}>
              Create project
            </Button>
          </>
        }
      >
        <form id="create-project" onSubmit={create} className="space-y-4">
          <ErrorBox error={createError} />
          <Field label="Name">
            <Input required autoFocus value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="my-web-app" />
          </Field>
          <Field label="Platform">
            <Dropdown
              full
              searchable
              value={form.platform}
              onChange={(v) => setForm({ ...form, platform: v })}
              options={platforms.map(([id, name]) => ({ value: id, label: name }))}
            />
          </Field>
          <Field label="Teams" hint="Members of these teams get access. Leave empty to use your own teams.">
            <div className="flex flex-wrap gap-2">
              {teams.data?.map((t) => {
                const on = form.teamIds.includes(t.id);
                return (
                  <button
                    type="button"
                    key={t.id}
                    onClick={() => setForm({ ...form, teamIds: on ? form.teamIds.filter((x) => x !== t.id) : [...form.teamIds, t.id] })}
                    className={`rounded-lg border px-2.5 py-1 text-sm transition cursor-pointer ${on ? "border-primary bg-primary/10 text-primary" : "border-line text-muted hover:text-fg"}`}
                  >
                    #{t.slug}
                  </button>
                );
              })}
            </div>
          </Field>
        </form>
      </Modal>
    </div>
  );
}
