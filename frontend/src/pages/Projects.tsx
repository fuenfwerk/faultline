import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { FolderKanban, Plus } from "lucide-react";
import { api, atLeast, type Project, type Team } from "../lib/api";
import { useOrg } from "../lib/org";
import { invalidateProjects, useApi } from "../lib/hooks";
import { timeAgo } from "../lib/format";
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

export default function Projects() {
  const { org, to, api: orgApi } = useOrg();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const { data, error, loading } = useApi<Project[]>(orgApi("/projects"));
  const teams = useApi<Team[]>(orgApi("/teams"));
  const canAdmin = atLeast(org.role, "admin");
  const open = params.get("new") === "1" && canAdmin;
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
            <Button variant="primary" onClick={() => setParams({ new: "1" })}>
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
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {data.map((p) => (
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
              <div className="mt-3 flex justify-between text-xs text-muted">
                <span className="font-mono">
                  id {p.id} · {p.slug}
                </span>
                <span>created {timeAgo(p.createdAt)}</span>
              </div>
            </Link>
          ))}
        </div>
      )}

      <Modal
        open={open}
        onClose={() => setParams({})}
        title="Create project"
        footer={
          <>
            <Button variant="ghost" onClick={() => setParams({})}>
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
