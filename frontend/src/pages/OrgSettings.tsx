import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Mail, Plus, Trash2, UserPlus, Users as UsersIcon } from "lucide-react";
import { api, atLeast, roles, type Invite, type Member, type Org, type Role, type Team } from "../lib/api";
import { useApi } from "../lib/hooks";
import { useOrg } from "../lib/org";
import { timeAgo } from "../lib/format";
import { useSession } from "../App";
import { OrgAvatar } from "../components/Layout";
import Dropdown from "../components/Dropdown";
import { Badge, Button, Card, CardHeader, CodeLine, Empty, ErrorBox, Field, Input, Loading, Modal, confirmDialog } from "../components/ui";

function TeamPicker({ teams, value, onChange }: { teams: Team[]; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="flex flex-wrap gap-2">
      {teams.map((t) => {
        const on = value.includes(t.slug);
        return (
          <button
            type="button"
            key={t.id}
            onClick={() => onChange(on ? value.filter((x) => x !== t.slug) : [...value, t.slug])}
            className={`rounded-lg border px-2.5 py-1 text-sm transition cursor-pointer ${on ? "border-primary bg-primary/10 text-primary" : "border-line text-muted hover:text-fg"}`}
          >
            #{t.slug}
          </button>
        );
      })}
      {teams.length === 0 && <span className="text-sm text-muted">No teams yet.</span>}
    </div>
  );
}

// ---------- General ----------

export function OrgGeneral() {
  const { org, reloadOrgs } = useOrg();
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: org.name, slug: org.slug, openMembership: org.openMembership });
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);

  if (!atLeast(org.role, "owner")) return <ErrorBox error="Only owners can change organization settings." />;

  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const o = await api<Org>(`/orgs/${org.slug}`, { method: "PUT", body: form });
      await reloadOrgs();
      setSaved(true);
      if (o.slug !== org.slug) navigate(`/o/${o.slug}/settings/general`, { replace: true });
    } catch (err) {
      setError(err);
    }
  }

  async function remove() {
    if (prompt(`Type "${org.slug}" to permanently delete this organization with all projects and data.`) !== org.slug) return;
    await api(`/orgs/${org.slug}`, { method: "DELETE" });
    await reloadOrgs();
    navigate("/");
  }

  return (
    <div className="max-w-2xl space-y-6">
      <Card>
        <CardHeader title="Organization" />
        <form onSubmit={save} className="space-y-4 p-4">
          <ErrorBox error={error} />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name">
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Slug" hint="Used in URLs and as SENTRY_ORG.">
              <Input value={form.slug} onChange={(e) => setForm({ ...form, slug: e.target.value })} />
            </Field>
          </div>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 size-4 accent-primary"
              checked={form.openMembership}
              onChange={(e) => setForm({ ...form, openMembership: e.target.checked })}
            />
            <span>
              <span className="font-medium">Open team membership</span>
              <span className="block text-muted">Members can join any team themselves (and thereby get access to its projects).</span>
            </span>
          </label>
          <div className="flex items-center gap-3">
            <Button type="submit" variant="primary">
              Save
            </Button>
            {saved && <span className="text-sm text-ok">Saved</span>}
          </div>
        </form>
      </Card>
      <Card className="border-danger/30">
        <CardHeader title="Danger zone" />
        <div className="flex flex-wrap items-center justify-between gap-4 p-4">
          <p className="text-sm text-muted">Deletes the organization including all projects, issues and events.</p>
          <Button variant="danger" onClick={remove}>
            <Trash2 className="size-4" /> Delete organization
          </Button>
        </div>
      </Card>
    </div>
  );
}

// ---------- Members & invites ----------

export function Members() {
  const { org, api: orgApi, reloadOrgs } = useOrg();
  const { user } = useSession();
  const navigate = useNavigate();
  const isManager = atLeast(org.role, "manager");
  const members = useApi<Member[]>(orgApi("/members"));
  const teams = useApi<Team[]>(orgApi("/teams"));
  const invites = useApi<Invite[]>(isManager ? orgApi("/invites") : null);
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ email: "", role: "member" as Role, teams: [] as string[] });
  const [result, setResult] = useState<{ invite: Invite } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [editing, setEditing] = useState<Member | null>(null);

  async function invite(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const r = await api<{ invite: Invite }>(orgApi("/invites"), { method: "POST", body: form });
      setResult(r);
      setForm({ email: "", role: "member", teams: [] });
      members.reload();
      invites.reload();
    } catch (err) {
      setError(err);
    }
  }

  async function remove(m: Member) {
    const self = m.userId === user.id;
    if (!(await confirmDialog({ title: self ? `Leave ${org.name}?` : `Remove ${m.email} from ${org.name}?`, confirmLabel: self ? "Leave" : "Remove", danger: true }))) return;
    try {
      await api(orgApi(`/members/${m.userId}`), { method: "DELETE" });
      if (self) {
        await reloadOrgs();
        navigate("/");
      } else members.reload();
    } catch (err) {
      alert(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm text-muted">
          {members.data?.length ?? "…"} members in {org.name}
        </p>
        {isManager && (
          <Button variant="primary" onClick={() => { setResult(null); setOpen(true); }}>
            <UserPlus className="size-4" /> Invite member
          </Button>
        )}
      </div>
      <ErrorBox error={members.error} />
      <Card className="overflow-hidden">
        {members.loading && !members.data ? (
          <Loading />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-line bg-surface-2/50 text-left text-xs uppercase tracking-wide text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Member</th>
                  <th className="px-4 py-2.5 font-medium">Role</th>
                  <th className="px-4 py-2.5 font-medium">Teams</th>
                  <th className="px-4 py-2.5 font-medium">Joined</th>
                  <th className="px-4 py-2.5" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {members.data?.map((m) => (
                  <tr key={m.userId} className={m.isActive ? "" : "opacity-50"}>
                    <td className="px-4 py-2.5">
                      <div className="font-medium">
                        {m.name || m.email} {m.userId === user.id && <span className="text-xs font-normal text-muted">(you)</span>}
                      </div>
                      <div className="text-xs text-muted">
                        {m.email} {m.sso && <Badge tone="primary">SSO</Badge>}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 capitalize">{m.role}</td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {m.teams.map((t) => (
                          <span key={t} className="rounded-md bg-surface-2 px-1.5 py-0.5 text-xs text-muted">
                            #{t}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-muted">{timeAgo(m.createdAt)}</td>
                    <td className="px-4 py-2.5">
                      <div className="flex justify-end gap-1">
                        {isManager && (
                          <Button size="sm" variant="ghost" onClick={() => setEditing(m)}>
                            Edit
                          </Button>
                        )}
                        {(isManager || m.userId === user.id) && (
                          <Button size="sm" variant="ghost" onClick={() => remove(m)}>
                            {m.userId === user.id ? "Leave" : <Trash2 className="size-3.5" />}
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {isManager && invites.data && invites.data.length > 0 && (
        <Card>
          <CardHeader title="Pending invitations" />
          <ul className="divide-y divide-line">
            {invites.data.map((iv) => (
              <li key={iv.id} className="flex items-center gap-3 px-4 py-2.5 text-sm">
                <Mail className="size-4 text-muted" />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium">{iv.email}</div>
                  <div className="text-xs text-muted">
                    <span className="capitalize">{iv.role}</span>
                    {iv.teams.length > 0 && ` · ${iv.teams.map((t) => `#${t}`).join(" ")}`} · expires {timeAgo(iv.expiresAt).replace(" ago", "")}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={async () => {
                    await api(orgApi(`/invites/${iv.id}`), { method: "DELETE" });
                    invites.reload();
                  }}
                >
                  Revoke
                </Button>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Modal open={open} onClose={() => setOpen(false)} title={`Invite to ${org.name}`}>
        {result ? (
          <div className="space-y-3">
            <p className="text-sm">
              Invitation created for <b>{result.invite.email}</b>.{" "}
              {result.invite.link ? "SMTP is not configured — share this link with them:" : "An e-mail with the invitation link has been sent."}
            </p>
            {result.invite.link && <CodeLine value={result.invite.link} />}
            <div className="flex justify-end gap-2">
              <Button onClick={() => setResult(null)}>Invite another</Button>
              <Button variant="primary" onClick={() => setOpen(false)}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={invite} className="space-y-4">
            <ErrorBox error={error} />
            <Field label="Email">
              <Input type="email" required autoFocus value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
            </Field>
            <RoleSelect value={form.role} onChange={(role) => setForm({ ...form, role })} canOwner={org.role === "owner"} />
            <Field label="Teams">
              <TeamPicker teams={teams.data ?? []} value={form.teams} onChange={(t) => setForm({ ...form, teams: t })} />
            </Field>
            <div className="flex justify-end">
              <Button type="submit" variant="primary">
                Send invitation
              </Button>
            </div>
          </form>
        )}
      </Modal>

      {editing && <EditMember member={editing} teams={teams.data ?? []} onClose={() => setEditing(null)} onSaved={members.reload} />}
    </div>
  );
}

function RoleSelect({ value, onChange, canOwner }: { value: Role; onChange: (r: Role) => void; canOwner: boolean }) {
  return (
    <Field label="Role">
      <Dropdown<Role>
        full
        value={value}
        onChange={onChange}
        options={roles.filter((r) => canOwner || r.id !== "owner").map((r) => ({ value: r.id, label: r.label, description: r.description }))}
      />
    </Field>
  );
}

function EditMember({ member, teams, onClose, onSaved }: { member: Member; teams: Team[]; onClose: () => void; onSaved: () => void }) {
  const { org, api: orgApi } = useOrg();
  const [role, setRole] = useState<Role>(member.role);
  const [memberTeams, setTeams] = useState<string[]>(member.teams);
  const [error, setError] = useState<unknown>(null);
  async function save() {
    try {
      await api(orgApi(`/members/${member.userId}`), { method: "PUT", body: { role, teams: memberTeams } });
      onSaved();
      onClose();
    } catch (e) {
      setError(e);
    }
  }
  return (
    <Modal
      open
      onClose={onClose}
      title={member.name || member.email}
      footer={
        <Button variant="primary" onClick={save}>
          Save
        </Button>
      }
    >
      <ErrorBox error={error} />
      <RoleSelect value={role} onChange={setRole} canOwner={org.role === "owner"} />
      <Field label="Teams">
        <TeamPicker teams={teams} value={memberTeams} onChange={setTeams} />
      </Field>
    </Modal>
  );
}

// ---------- Teams ----------

export function TeamsSettings() {
  const { org, api: orgApi } = useOrg();
  const { user } = useSession();
  const isAdmin = atLeast(org.role, "admin");
  const { data, error, loading, reload } = useApi<Team[]>(orgApi("/teams"));
  const [name, setName] = useState("");
  const [createError, setCreateError] = useState<unknown>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    setCreateError(null);
    try {
      await api(orgApi("/teams"), { method: "POST", body: { name } });
      setName("");
      reload();
    } catch (err) {
      setCreateError(err);
    }
  }

  async function membership(t: Team, join: boolean) {
    try {
      await api(orgApi(`/teams/${t.slug}/members/${user.id}`), { method: join ? "POST" : "DELETE" });
      reload();
    } catch (err) {
      alert(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="space-y-6">
      {isAdmin && (
        <Card>
          <CardHeader title="Create team" />
          <form onSubmit={create} className="space-y-3 p-4">
            <div className="flex gap-2">
              <Input required placeholder="e.g. Backend" value={name} onChange={(e) => setName(e.target.value)} />
              <Button type="submit" variant="primary">
                <Plus className="size-4" /> Create
              </Button>
            </div>
            <ErrorBox error={createError} />
          </form>
        </Card>
      )}
      <ErrorBox error={error} />
      <Card>
        {loading && !data ? (
          <Loading />
        ) : !data || data.length === 0 ? (
          <Empty icon={<UsersIcon className="size-5" />} title="No teams" />
        ) : (
          <ul className="divide-y divide-line">
            {data.map((t) => (
              <li key={t.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">
                    #{t.slug} <span className="font-normal text-muted">· {t.name}</span>
                  </div>
                  <div className="text-xs text-muted">
                    {t.memberCount} members · {t.projects.length ? t.projects.join(", ") : "no projects"}
                  </div>
                </div>
                {t.isMember ? (
                  <Button size="sm" onClick={() => membership(t, false)}>
                    Leave
                  </Button>
                ) : (
                  (org.openMembership || isAdmin) && (
                    <Button size="sm" variant="primary" onClick={() => membership(t, true)}>
                      Join
                    </Button>
                  )
                )}
                {isAdmin && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={async () => {
                      if (!(await confirmDialog({ title: `Delete team #${t.slug}?`, message: "Projects stay, but members lose access granted through this team.", confirmLabel: "Delete team", danger: true }))) return;
                      await api(orgApi(`/teams/${t.slug}`), { method: "DELETE" });
                      reload();
                    }}
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

// ---------- Organizations (superuser) ----------

export function Organizations() {
  const { orgs, reloadOrgs } = useOrg();
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: "", slug: "" });
  const [error, setError] = useState<unknown>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const o = await api<Org>("/orgs", { method: "POST", body: form });
      await reloadOrgs();
      navigate(`/o/${o.slug}/projects`);
    } catch (err) {
      setError(err);
    }
  }

  return (
    <div className="max-w-2xl space-y-6">
      <Card>
        <CardHeader title="Create organization" subtitle="You become its owner. A #default team is created automatically." />
        <form onSubmit={create} className="space-y-4 p-4">
          <ErrorBox error={error} />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name">
              <Input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Slug" hint="Optional, derived from the name.">
              <Input value={form.slug} onChange={(e) => setForm({ ...form, slug: e.target.value })} />
            </Field>
          </div>
          <Button type="submit" variant="primary">
            Create organization
          </Button>
        </form>
      </Card>
      <Card>
        <CardHeader title="All organizations" />
        <ul className="divide-y divide-line">
          {orgs.map((o) => (
            <li key={o.id} className="flex items-center gap-3 px-4 py-3">
              <OrgAvatar name={o.name} className="size-8 text-sm" />
              <div className="min-w-0 flex-1">
                <div className="font-medium">{o.name}</div>
                <div className="text-xs text-muted">{o.slug}</div>
              </div>
              <Button size="sm" onClick={() => navigate(`/o/${o.slug}`)}>
                Open
              </Button>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}
