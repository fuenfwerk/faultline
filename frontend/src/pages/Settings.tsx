import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { KeyRound, Plus, Trash2 } from "lucide-react";
import { api, atLeast, roles, type Org, type User } from "../lib/api";
import { useOrg } from "../lib/org";
import { Members, OrgGeneral, Organizations, TeamsSettings } from "./OrgSettings";
import McpSettings from "./McpSettings";
import { useApi } from "../lib/hooks";
import { fmtDate, timeAgo } from "../lib/format";
import { useConfig, useSession } from "../App";
import Dropdown from "../components/Dropdown";
import { Badge, Button, Card, CardHeader, CodeLine, Empty, ErrorBox, Field, Input, Loading, Modal, PageHeader, Select, confirmDialog } from "../components/ui";
import type { Theme } from "../lib/theme";

const sections = (isOrgAdmin: boolean, isManager: boolean, isSuper: boolean) => [
  {
    title: "Account",
    items: [
      { id: "profile", label: "Profile" },
      { id: "tokens", label: "API Tokens" },
      { id: "mcp", label: "MCP" },
    ],
  },
  {
    title: "Organization",
    items: [
      ...(isOrgAdmin ? [{ id: "general", label: "General" }] : []),
      { id: "members", label: isManager ? "Members & Invites" : "Members" },
      { id: "teams", label: "Teams" },
    ],
  },
  ...(isSuper
    ? [
        {
          title: "Instance",
          items: [
            { id: "users", label: "Users" },
            { id: "organizations", label: "Organizations" },
          ],
        },
      ]
    : []),
];

export default function Settings() {
  const { tab = "profile" } = useParams();
  const { user } = useSession();
  const { org, to } = useOrg();
  const groups = sections(atLeast(org.role, "owner"), atLeast(org.role, "manager"), user.isAdmin);
  const version = useApi<{ version: string }>("/version");
  return (
    <div>
      <PageHeader title="Settings" />
      <div className="grid gap-8 lg:grid-cols-[200px_1fr]">
        <nav className="flex gap-6 overflow-x-auto overflow-y-hidden pb-1 scrollbar-thin lg:block lg:space-y-6 lg:overflow-visible lg:pb-0">
          {groups.map((g) => (
            <div key={g.title} className="shrink-0">
              <div className="mb-1.5 px-3 text-[11px] font-semibold uppercase tracking-wide text-faint">{g.title}</div>
              <div className="flex gap-1 lg:block lg:space-y-0.5">
                {g.items.map((i) => (
                  <Link
                    key={i.id}
                    to={to(`/settings/${i.id}`)}
                    className={`block whitespace-nowrap rounded-lg px-3 py-1.5 text-sm transition ${tab === i.id ? "bg-primary/10 font-medium text-primary" : "text-muted hover:bg-surface-2 hover:text-fg"}`}
                  >
                    {i.label}
                  </Link>
                ))}
              </div>
            </div>
          ))}
          {version.data && <div className="hidden px-3 text-xs text-faint lg:block">Faultline {version.data.version}</div>}
        </nav>
        <div className="min-w-0">
          {tab === "profile" && <Profile />}
          {tab === "tokens" && <Tokens />}
          {tab === "mcp" && <McpSettings />}
          {tab === "general" && <OrgGeneral />}
          {tab === "members" && <Members />}
          {tab === "teams" && <TeamsSettings />}
          {tab === "users" && user.isAdmin && <Users />}
          {tab === "organizations" && user.isAdmin && <Organizations />}
        </div>
      </div>
    </div>
  );
}

function Profile() {
  const { user, setUser } = useSession();
  const [name, setName] = useState(user.name);
  const [pw, setPw] = useState({ current: "", new: "" });
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  async function saveName(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      setUser(await api<User>("/me", { method: "PUT", body: { name } }));
      setMsg("Profile saved");
    } catch (err) {
      setError(err);
    }
  }

  async function saveAppearance(body: { theme: Theme } | { fullWidth: boolean }) {
    setError(null);
    try {
      setUser(await api<User>("/me", { method: "PUT", body }));
    } catch (err) {
      setError(err);
    }
  }

  async function savePassword(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api("/me/password", { method: "POST", body: pw });
      setPw({ current: "", new: "" });
      setMsg("Password changed");
    } catch (err) {
      setError(err);
    }
  }

  return (
    <div className="max-w-2xl space-y-6">
      <ErrorBox error={error} />
      {msg && <div className="rounded-lg border border-ok/30 bg-ok/10 px-3 py-2 text-sm text-ok">{msg}</div>}
      <Card>
        <CardHeader title="Profile" subtitle={user.sso ? "Linked with single sign-on" : undefined} />
        <form onSubmit={saveName} className="space-y-4 p-4">
          <Field label="Email">
            <Input value={user.email} disabled />
          </Field>
          <Field label="Name">
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Button type="submit" variant="primary">
            Save
          </Button>
        </form>
      </Card>
      <Card>
        <CardHeader title="Appearance" />
        <div className="space-y-4 p-4">
          <Field label="Theme" hint="System follows your operating system's light/dark setting.">
            <Select value={user.theme} onChange={(e) => saveAppearance({ theme: e.target.value as Theme })}>
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </Select>
          </Field>
          <label className="flex items-start gap-2.5 cursor-pointer">
            <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={user.fullWidth} onChange={(e) => saveAppearance({ fullWidth: e.target.checked })} />
            <span>
              <span className="block text-sm font-medium text-fg">Full width</span>
              <span className="block text-xs text-muted">Use the whole window width for pages instead of a centered column.</span>
            </span>
          </label>
        </div>
      </Card>
      <DigestSettings />
      <Card>
        <CardHeader title={user.hasPassword ? "Change password" : "Set a local password"} />
        <form onSubmit={savePassword} className="space-y-4 p-4">
          {user.hasPassword && (
            <Field label="Current password">
              <Input type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} />
            </Field>
          )}
          <Field label="New password" hint="At least 8 characters.">
            <Input type="password" autoComplete="new-password" minLength={8} required value={pw.new} onChange={(e) => setPw({ ...pw, new: e.target.value })} />
          </Field>
          <Button type="submit">Update password</Button>
        </form>
      </Card>
    </div>
  );
}

type Token = { id: number; name: string; prefix: string; readOnly: boolean; createdAt: string; lastUsedAt: string | null };

function Tokens() {
  const config = useConfig();
  const { org } = useOrg();
  const { data, loading, reload } = useApi<Token[]>("/tokens");
  const [name, setName] = useState("");
  const [readOnly, setReadOnly] = useState(false);
  const [created, setCreated] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const r = await api<{ token: string }>("/tokens", { method: "POST", body: { name, readOnly } });
      setCreated(r.token);
      setName("");
      setReadOnly(false);
      reload();
    } catch (err) {
      setError(err);
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <Card>
        <CardHeader title="Create token" subtitle="Tokens authenticate against the Sentry-compatible API (/api/0/) — e.g. for sentry-cli." />
        <form onSubmit={create} className="space-y-3 p-4">
          <div className="flex gap-2">
            <Input placeholder="Token name, e.g. CI deploy" required value={name} onChange={(e) => setName(e.target.value)} />
            <Button type="submit" variant="primary">
              <Plus className="size-4" /> Create
            </Button>
          </div>
          <label className="flex items-center gap-2 text-sm text-muted">
            <input type="checkbox" className="size-4 accent-primary" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
            Read-only: can view data but not change anything
          </label>
        </form>
        <div className="px-4 pb-4">
          <ErrorBox error={error} />
        </div>
      </Card>
      {created && (
        <Card className="border-ok/40">
          <div className="space-y-3 p-4">
            <p className="text-sm font-medium">Copy your new token now — it won't be shown again.</p>
            <CodeLine value={created} />
            <p className="text-xs text-muted">Usage with sentry-cli:</p>
            <CodeLine value={`SENTRY_URL=${config.baseUrl} SENTRY_AUTH_TOKEN=${created} SENTRY_ORG=${org.slug} sentry-cli releases list`} />
          </div>
        </Card>
      )}
      <Card>
        <CardHeader title="Your tokens" />
        {loading && !data ? (
          <Loading />
        ) : !data || data.length === 0 ? (
          <Empty icon={<KeyRound className="size-5" />} title="No tokens yet" />
        ) : (
          <ul className="divide-y divide-line">
            {data.map((t) => (
              <li key={t.id} className="flex items-center gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-sm font-medium">
                    {t.name}
                    {t.readOnly && <Badge>read-only</Badge>}
                  </div>
                  <div className="text-xs text-muted">
                    <span className="font-mono">{t.prefix}…</span> · created {timeAgo(t.createdAt)} · {t.lastUsedAt ? `last used ${timeAgo(t.lastUsedAt)}` : "never used"}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="danger"
                  onClick={async () => {
                    if (!(await confirmDialog({ title: `Revoke token "${t.name}"?`, message: "Tools using it lose access immediately.", confirmLabel: "Revoke", danger: true }))) return;
                    await api(`/tokens/${t.id}`, { method: "DELETE" });
                    reload();
                  }}
                >
                  <Trash2 className="size-3.5" />
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

function Users() {
  const { user: me } = useSession();
  const { org, orgs } = useOrg();
  const { data, error, loading, reload } = useApi<User[]>("/users");
  const [open, setOpen] = useState(false);
  const [edit, setEdit] = useState<User | null>(null);
  const [form, setForm] = useState({ email: "", name: "", password: "", isAdmin: false, org: org.slug, role: "member" });
  const [formError, setFormError] = useState<unknown>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    try {
      await api("/users", { method: "POST", body: form });
      setOpen(false);
      setForm({ email: "", name: "", password: "", isAdmin: false, org: org.slug, role: "member" });
      reload();
    } catch (err) {
      setFormError(err);
    }
  }

  async function update(u: User, body: Record<string, unknown>) {
    try {
      await api(`/users/${u.id}`, { method: "PUT", body });
      reload();
    } catch (err) {
      alert(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex justify-end">
        <Button variant="primary" onClick={() => setOpen(true)}>
          <Plus className="size-4" /> Add user
        </Button>
      </div>
      <ErrorBox error={error} />
      <Card className="overflow-hidden">
        {loading && !data ? (
          <Loading />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-line bg-surface-2/50 text-left text-xs uppercase tracking-wide text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">User</th>
                  <th className="px-4 py-2.5 font-medium">Auth</th>
                  <th className="px-4 py-2.5 font-medium">Role</th>
                  <th className="px-4 py-2.5 font-medium">Last login</th>
                  <th className="px-4 py-2.5" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data?.map((u) => (
                  <tr key={u.id} className={u.isActive ? "" : "opacity-50"}>
                    <td className="px-4 py-2.5">
                      <div className="font-medium">{u.name || u.email}</div>
                      <div className="text-xs text-muted">{u.email}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex gap-1">
                        {u.sso && <Badge tone="primary">SSO</Badge>}
                        {u.hasPassword && <Badge>Password</Badge>}
                      </div>
                    </td>
                    <td className="px-4 py-2.5">{u.isAdmin ? <Badge tone="warn">Superuser</Badge> : <span className="text-muted">User</span>}</td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-muted" title={u.lastLoginAt ? fmtDate(u.lastLoginAt) : ""}>
                      {u.lastLoginAt ? timeAgo(u.lastLoginAt) : "never"}
                    </td>
                    <td className="px-4 py-2.5">
                      {u.id !== me.id && (
                        <div className="flex justify-end gap-1">
                          <Button size="sm" variant="ghost" onClick={() => update(u, { isAdmin: !u.isAdmin })}>
                            {u.isAdmin ? "Revoke superuser" : "Make superuser"}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => update(u, { isActive: !u.isActive })}>
                            {u.isActive ? "Disable" : "Enable"}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => setEdit(u)}>
                            Reset password
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={async () => {
                              if (!(await confirmDialog({ title: `Delete ${u.email}?`, message: "The user is removed from all organizations.", confirmLabel: "Delete user", danger: true }))) return;
                              await api(`/users/${u.id}`, { method: "DELETE" });
                              reload();
                            }}
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Add user"
        footer={
          <Button variant="primary" type="submit" form="create-user">
            Create user
          </Button>
        }
      >
        <form id="create-user" onSubmit={create} className="space-y-4">
          <ErrorBox error={formError} />
          <Field label="Email">
            <Input type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
          </Field>
          <Field label="Name">
            <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </Field>
          <Field label="Password" hint="Leave empty for SSO-only users (they are linked by verified email on first login).">
            <Input type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Add to organization">
              <Dropdown
                full
                value={form.org}
                onChange={(v) => setForm({ ...form, org: v })}
                options={[{ value: "", label: "— none —" }, ...orgs.map((o: Org) => ({ value: o.slug, label: o.name }))]}
              />
            </Field>
            <Field label="Role">
              <Dropdown
                full
                value={form.role}
                onChange={(v) => setForm({ ...form, role: v })}
                options={roles.map((r) => ({ value: r.id, label: r.label, description: r.description }))}
                menuWidth="w-72"
              />
            </Field>
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="size-4 accent-primary" checked={form.isAdmin} onChange={(e) => setForm({ ...form, isAdmin: e.target.checked })} />
            Instance administrator (superuser, full access to all organizations)
          </label>
        </form>
      </Modal>

      <ResetPassword user={edit} onClose={() => setEdit(null)} onDone={reload} />
    </div>
  );
}

function ResetPassword({ user, onClose, onDone }: { user: User | null; onClose: () => void; onDone: () => void }) {
  const [pw, setPw] = useState("");
  const [error, setError] = useState<unknown>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api(`/users/${user!.id}`, { method: "PUT", body: { password: pw } });
      setPw("");
      onClose();
      onDone();
    } catch (err) {
      setError(err);
    }
  }
  return (
    <Modal
      open={!!user}
      onClose={onClose}
      title={`Reset password · ${user?.email ?? ""}`}
      footer={
        <Button variant="primary" type="submit" form="reset-pw">
          Set password
        </Button>
      }
    >
      <form id="reset-pw" onSubmit={submit} className="space-y-4">
        <ErrorBox error={error} />
        <Field label="New password">
          <Input type="password" autoComplete="new-password" minLength={8} required value={pw} onChange={(e) => setPw(e.target.value)} />
        </Field>
      </form>
    </Modal>
  );
}

type DigestState = { frequency: "off" | "daily" | "weekly"; sentAt: string | null; smtp: boolean; hour: number };

/** Opt-in e-mail summary of errors and security findings. */
function DigestSettings() {
  const digest = useApi<DigestState>("/me/digest");
  const [error, setError] = useState<unknown>(null);
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const d = digest.data;

  async function save(frequency: DigestState["frequency"]) {
    setError(null);
    try {
      digest.setData(await api<DigestState>("/me/digest", { method: "PUT", body: { frequency } }));
    } catch (err) {
      setError(err);
    }
  }

  async function test() {
    setBusy(true);
    setError(null);
    setSent(false);
    try {
      await api("/me/digest/test", { method: "POST" });
      setSent(true);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  if (!d) return null;
  const hour = `${String(d.hour).padStart(2, "0")}:00`;
  return (
    <Card>
      <CardHeader title="E-mail summary" subtitle="New and frequent errors plus open, new and exploited vulnerabilities of your projects." />
      <div className="space-y-3 p-4">
        <ErrorBox error={error} />
        {!d.smtp && <p className="text-sm text-warn">E-mail is not configured on this instance (FAULTLINE_SMTP_HOST), so no summaries are sent.</p>}
        <Field label="Send" hint={d.frequency === "weekly" ? `Mondays after ${hour}.` : d.frequency === "daily" ? `Every day after ${hour}.` : undefined}>
          <Select value={d.frequency} disabled={!d.smtp} onChange={(e) => save(e.target.value as DigestState["frequency"])}>
            <option value="off">Never</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </Select>
        </Field>
        {d.smtp && (
          <div className="flex items-center gap-3">
            <Button size="sm" onClick={test} loading={busy}>
              Send a summary of the last 7 days now
            </Button>
            {sent && <span className="text-sm text-ok">Sent</span>}
          </div>
        )}
      </div>
    </Card>
  );
}
