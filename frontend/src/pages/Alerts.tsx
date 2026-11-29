import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { BellRing, CheckCircle2, Hash, Mail, MessageCircle, MessagesSquare, Plus, Send, Siren, Trash2, Users, Webhook, XCircle } from "lucide-react";
import { api, atLeast, type Project } from "../lib/api";
import { useApi, useProjects, useQueryState } from "../lib/hooks";
import { useOrg } from "../lib/org";
import { cn, fmtDate, timeAgo } from "../lib/format";
import Dropdown from "../components/Dropdown";
import { Badge, Button, Card, CardHeader, Empty, ErrorBox, Field, Input, Loading, Modal, PageHeader, Tabs, confirmDialog } from "../components/ui";

// ---------- types ----------

type ChannelType = "email" | "slack" | "mattermost" | "teams" | "discord" | "pushover" | "telegram" | "webhook";
type Channel = { id: number; name: string; type: ChannelType; config: Record<string, unknown>; createdAt: string };
type Freq = { count: number; minutes: number } | null;
type Rule = {
  id: number;
  name: string;
  enabled: boolean;
  projectIds: number[];
  environment: string;
  conditions: {
    firstSeen: boolean;
    regression: boolean;
    reappeared: boolean;
    everyEvent: boolean;
    frequency: Freq;
    userFrequency: Freq;
    /** Security: a vulnerability of at least this severity appears in the latest SBOM. */
    vulnerability?: { minSeverity: string } | null;
    /** Security: a known exploited vulnerability or malicious package. */
    knownExploited?: boolean;
  };
  filters: { levelMin: string; tags: { key: string; op: string; value: string }[] | null };
  channelIds: number[];
  throttleMinutes: number;
  createdAt: string;
  lastFiredAt: string | null;
};
type HistoryItem = {
  id: number;
  ruleId: number;
  ruleName: string;
  issueId: number | null;
  vulnId: number | null;
  title: string | null;
  project: string | null;
  reason: string;
  results: { channel: string; type: string; ok: boolean; error?: string }[];
  firedAt: string;
};

type FieldDef = { key: string; label: string; placeholder?: string; hint?: ReactNode; kind?: "text" | "textarea" | "checkbox" | "select" | "secret"; options?: [string, string][] };

const pushoverSounds = ["pushover", "bike", "bugle", "cashregister", "classical", "cosmic", "falling", "gamelan", "incoming", "intermission", "magic", "mechanical", "pianobar", "siren", "spacealarm", "tugboat", "alien", "climb", "persistent", "echo", "updown", "vibrate", "none"];

export const channelMeta: Record<ChannelType, { label: string; icon: ReactNode; fields: FieldDef[] }> = {
  email: {
    label: "E-Mail",
    icon: <Mail className="size-4" />,
    fields: [
      { key: "members", label: "Notify all members with access to the project", kind: "checkbox" },
      {
        key: "to",
        label: "Recipients",
        kind: "textarea",
        placeholder: "oncall@example.com, dev@example.com",
        hint: "Optional when the project members are notified. A test goes to you instead of the members.",
      },
    ],
  },
  slack: {
    label: "Slack",
    icon: <Hash className="size-4" />,
    fields: [{ key: "webhookUrl", label: "Incoming webhook URL", kind: "secret", placeholder: "https://hooks.slack.com/services/…" }],
  },
  mattermost: {
    label: "Mattermost",
    icon: <MessagesSquare className="size-4" />,
    fields: [
      {
        key: "webhookUrl",
        label: "Incoming webhook URL",
        kind: "secret",
        placeholder: "https://mattermost.example.com/hooks/…",
        hint: "In Mattermost: Integrations → Incoming Webhooks → Add.",
      },
      { key: "channel", label: "Channel (optional)", placeholder: "town-square", hint: "Overrides the webhook's default channel if the webhook allows it." },
      { key: "username", label: "Username (optional)", placeholder: "Faultline" },
    ],
  },
  teams: {
    label: "Microsoft Teams",
    icon: <Users className="size-4" />,
    fields: [
      {
        key: "webhookUrl",
        label: "Workflow webhook URL",
        kind: "secret",
        placeholder: "https://…logic.azure.com/workflows/…",
        hint: 'In Teams: Workflows → "Post to a channel when a webhook request is received".',
      },
    ],
  },
  discord: {
    label: "Discord",
    icon: <MessageCircle className="size-4" />,
    fields: [{ key: "webhookUrl", label: "Webhook URL", kind: "secret", placeholder: "https://discord.com/api/webhooks/…" }],
  },
  pushover: {
    label: "Pushover",
    icon: <BellRing className="size-4" />,
    fields: [
      { key: "appToken", label: "Application API token", kind: "secret", hint: "Create an application at pushover.net/apps." },
      { key: "userKey", label: "User or group key", kind: "secret" },
      {
        key: "priority",
        label: "Priority",
        kind: "select",
        options: [
          ["auto", "Automatic by level (fatal → high, error → normal, warning → low)"],
          ["-2", "Lowest (no notification)"],
          ["-1", "Low (quiet)"],
          ["0", "Normal"],
          ["1", "High (bypass quiet hours)"],
          ["2", "Emergency (repeat until acknowledged)"],
        ],
      },
      { key: "sound", label: "Sound", kind: "select", options: [["", "Default"], ...pushoverSounds.map((s) => [s, s] as [string, string])] },
      { key: "device", label: "Device (optional)", placeholder: "all devices" },
    ],
  },
  telegram: {
    label: "Telegram",
    icon: <Send className="size-4" />,
    fields: [
      { key: "botToken", label: "Bot token", kind: "secret", hint: "Create a bot with @BotFather." },
      { key: "chatId", label: "Chat ID", placeholder: "-1001234567890" },
    ],
  },
  webhook: {
    label: "Webhook",
    icon: <Webhook className="size-4" />,
    fields: [
      { key: "url", label: "URL", placeholder: "https://example.com/hooks/faultline" },
      { key: "secret", label: "Signing secret (optional)", kind: "secret", hint: "Requests carry X-Faultline-Signature: sha256=HMAC(secret, body)." },
    ],
  },
};

export default function Alerts() {
  const { org } = useOrg();
  const [tab, setTab] = useQueryState("tab", "rules");
  const canEdit = atLeast(org.role, "admin");
  return (
    <div>
      <PageHeader title="Alerts" subtitle="Get notified about new issues, regressions and spikes." />
      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "rules", label: "Alert Rules" },
          { id: "channels", label: "Notification Channels" },
          { id: "history", label: "History" },
        ]}
      />
      <div className="mt-6">
        {tab === "rules" && <RulesTab canEdit={canEdit} />}
        {tab === "channels" && <ChannelsTab canEdit={canEdit} />}
        {tab === "history" && <HistoryTab />}
      </div>
    </div>
  );
}

// ---------- channels ----------

function ChannelsTab({ canEdit }: { canEdit: boolean }) {
  const { api: orgApi } = useOrg();
  const { data, loading, error, reload } = useApi<Channel[]>(orgApi("/alerts/channels"));
  const [editing, setEditing] = useState<Channel | null>(null);

  return (
    <div className="space-y-4">
      {canEdit && (
        <div className="flex justify-end">
          <Button variant="primary" onClick={() => setEditing({ id: 0, name: "", type: "email", config: {}, createdAt: "" })}>
            <Plus className="size-4" /> New channel
          </Button>
        </div>
      )}
      <ErrorBox error={error} />
      <Card>
        {loading && !data ? (
          <Loading />
        ) : !data?.length ? (
          <Empty icon={<BellRing className="size-5" />} title="No notification channels">
            Add E-Mail, Slack, Mattermost, Microsoft Teams, Discord, Pushover, Telegram or a generic webhook.
          </Empty>
        ) : (
          <ul className="divide-y divide-line">
            {data.map((c) => (
              <li key={c.id} className="flex items-center gap-3 px-4 py-3">
                <span className="flex size-9 items-center justify-center rounded-lg bg-primary/10 text-primary">{channelMeta[c.type]?.icon}</span>
                <div className="min-w-0 flex-1">
                  <div className="font-medium">{c.name}</div>
                  <div className="truncate text-xs text-muted">{channelMeta[c.type]?.label}</div>
                </div>
                {canEdit && (
                  <>
                    <Button size="sm" onClick={() => setEditing(c)}>
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={async () => {
                        if (!(await confirmDialog({ title: `Delete channel "${c.name}"?`, message: "Rules using it will no longer notify it.", confirmLabel: "Delete", danger: true }))) return;
                        await api(orgApi(`/alerts/channels/${c.id}`), { method: "DELETE" });
                        reload();
                      }}
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  </>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {editing && (
        <ChannelEditor
          channel={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            reload();
          }}
        />
      )}
    </div>
  );
}

function ChannelEditor({ channel, onClose, onSaved }: { channel: Channel; onClose: () => void; onSaved: () => void }) {
  const { api: orgApi } = useOrg();
  const isNew = channel.id === 0;
  const [type, setType] = useState<ChannelType>(channel.type);
  const [name, setName] = useState(channel.name);
  const [config, setConfig] = useState<Record<string, unknown>>(() => {
    const c = { ...channel.config };
    if (Array.isArray(c.to)) c.to = (c.to as string[]).join(", ");
    return c;
  });
  const [error, setError] = useState<unknown>(null);
  const [testMsg, setTestMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const meta = channelMeta[type];

  function payload() {
    const cfg = { ...config };
    if (type === "email" && typeof cfg.to === "string") cfg.to = cfg.to.split(/[\s,;]+/).filter(Boolean);
    return { name: name || meta.label, type, config: cfg };
  }

  async function test() {
    setTestMsg(null);
    setBusy(true);
    try {
      await api(orgApi(isNew ? "/alerts/channels/test" : `/alerts/channels/${channel.id}/test`), { method: "POST", body: payload() });
      setTestMsg({ ok: true, text: "Test notification sent." });
    } catch (e) {
      setTestMsg({ ok: false, text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    setError(null);
    try {
      await api(orgApi(isNew ? "/alerts/channels" : `/alerts/channels/${channel.id}`), { method: isNew ? "POST" : "PUT", body: payload() });
      onSaved();
    } catch (e) {
      setError(e);
    }
  }

  return (
    <Modal
      open
      size="lg"
      onClose={onClose}
      title={isNew ? "New notification channel" : `Edit ${channel.name}`}
      footer={
        <>
          <Button onClick={test} loading={busy}>
            Send test
          </Button>
          <Button variant="primary" onClick={save}>
            {isNew ? "Create channel" : "Save"}
          </Button>
        </>
      }
    >
      <ErrorBox error={error} />
      {isNew && (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {(Object.keys(channelMeta) as ChannelType[]).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => {
                setType(t);
                setConfig({});
                setTestMsg(null);
              }}
              className={cn(
                "flex flex-col items-center gap-1.5 rounded-xl border px-2 py-3 text-xs font-medium transition cursor-pointer",
                type === t ? "border-primary bg-primary/10 text-primary" : "border-line text-muted hover:border-faint/60 hover:text-fg",
              )}
            >
              {channelMeta[t].icon}
              {channelMeta[t].label}
            </button>
          ))}
        </div>
      )}
      <Field label="Name">
        <Input value={name} onChange={(e) => setName(e.target.value)} placeholder={`e.g. ${meta.label} #alerts`} />
      </Field>
      {meta.fields.map((f) =>
        f.kind === "checkbox" ? (
          <label key={f.key} className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="size-4 accent-primary" checked={!!config[f.key]} onChange={(e) => setConfig({ ...config, [f.key]: e.target.checked })} />
            {f.label}
          </label>
        ) : (
          <Field key={f.key} label={f.label} hint={f.hint}>
            {f.kind === "textarea" ? (
              <textarea
                rows={2}
                value={String(config[f.key] ?? "")}
                placeholder={f.placeholder}
                onChange={(e) => setConfig({ ...config, [f.key]: e.target.value })}
                className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-sm outline-none placeholder:text-faint focus:border-primary focus:ring-3 focus:ring-primary/15"
              />
            ) : f.kind === "select" ? (
              <Dropdown full value={String(config[f.key] ?? f.options![0][0])} onChange={(v) => setConfig({ ...config, [f.key]: v })} options={f.options!.map(([v, l]) => ({ value: v, label: l }))} />
            ) : (
              <Input
                value={String(config[f.key] ?? "")}
                placeholder={f.placeholder}
                autoComplete="off"
                onFocus={(e) => f.kind === "secret" && String(e.target.value).startsWith("••••") && e.target.select()}
                onChange={(e) => setConfig({ ...config, [f.key]: e.target.value })}
                className="font-mono text-xs"
              />
            )}
          </Field>
        ),
      )}
      {testMsg && (
        <div className={cn("rounded-lg border px-3 py-2 text-sm", testMsg.ok ? "border-ok/30 bg-ok/10 text-ok" : "border-danger/30 bg-danger/10 text-danger")}>{testMsg.text}</div>
      )}
    </Modal>
  );
}

// ---------- rules ----------

function describeRule(r: Rule): string {
  const c = r.conditions;
  const parts: string[] = [];
  if (c.firstSeen) parts.push("new issue");
  if (c.regression) parts.push("regression");
  if (c.reappeared) parts.push("reappeared");
  if (c.frequency) parts.push(`>${c.frequency.count} events / ${c.frequency.minutes}m`);
  if (c.userFrequency) parts.push(`>${c.userFrequency.count} users / ${c.userFrequency.minutes}m`);
  if (c.everyEvent) parts.push("every event");
  if (c.vulnerability) parts.push(`new ${c.vulnerability.minSeverity === "low" ? "" : c.vulnerability.minSeverity + "+ "}vulnerability`);
  if (c.knownExploited) parts.push("exploited vulnerability or malicious package");
  return parts.join(" or ");
}

// Environment, event filters and throttling only apply to issue conditions; security
// alerts go out once per vulnerability.
function issueConditions(c: Rule["conditions"]) {
  return !!(c.firstSeen || c.regression || c.reappeared || c.frequency || c.userFrequency || c.everyEvent);
}

function securityOnly(c: Rule["conditions"]) {
  return !issueConditions(c) && !!(c.vulnerability || c.knownExploited);
}

function RulesTab({ canEdit }: { canEdit: boolean }) {
  const { api: orgApi } = useOrg();
  const projects = useProjects();
  const rules = useApi<Rule[]>(orgApi("/alerts/rules"));
  const channels = useApi<Channel[]>(orgApi("/alerts/channels"));
  const [editing, setEditing] = useState<Rule | null>(null);

  const blank: Rule = {
    id: 0,
    name: "",
    enabled: true,
    projectIds: [],
    environment: "",
    conditions: { firstSeen: true, regression: true, reappeared: false, everyEvent: false, frequency: null, userFrequency: null },
    filters: { levelMin: "", tags: [] },
    channelIds: [],
    throttleMinutes: 30,
    createdAt: "",
    lastFiredAt: null,
  };

  async function toggle(r: Rule) {
    await api(orgApi(`/alerts/rules/${r.id}`), { method: "PUT", body: { ...r, enabled: !r.enabled } });
    rules.reload();
  }

  return (
    <div className="space-y-4">
      {canEdit && (
        <div className="flex justify-end">
          <Button variant="primary" onClick={() => setEditing(blank)}>
            <Plus className="size-4" /> New alert rule
          </Button>
        </div>
      )}
      <ErrorBox error={rules.error} />
      <Card>
        {rules.loading && !rules.data ? (
          <Loading />
        ) : !rules.data?.length ? (
          <Empty icon={<Siren className="size-5" />} title="No alert rules yet">
            Create a rule to get notified about new issues and regressions.
          </Empty>
        ) : (
          <ul className="divide-y divide-line">
            {rules.data.map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                <button
                  title={r.enabled ? "Disable" : "Enable"}
                  disabled={!canEdit}
                  onClick={() => toggle(r)}
                  className={cn("relative h-5 w-9 shrink-0 rounded-full transition cursor-pointer disabled:cursor-default", r.enabled ? "bg-primary" : "bg-line")}
                >
                  <span className={cn("absolute top-0.5 size-4 rounded-full bg-white shadow transition-all", r.enabled ? "left-[18px]" : "left-0.5")} />
                </button>
                <div className="min-w-0 flex-1">
                  <div className="font-medium">{r.name}</div>
                  <div className="text-xs text-muted">
                    When {describeRule(r)}
                    {!securityOnly(r.conditions) && r.filters.levelMin && ` · level ≥ ${r.filters.levelMin}`}
                    {!securityOnly(r.conditions) && r.environment && ` · env ${r.environment}`} · {r.projectIds.length ? projects.filter((p) => r.projectIds.includes(p.id)).map((p) => p.slug).join(", ") : "all projects"}
                  </div>
                </div>
                <div className="flex flex-wrap gap-1">
                  {r.channelIds.map((id) => {
                    const c = channels.data?.find((x) => x.id === id);
                    return c ? (
                      <Badge key={id}>
                        {channelMeta[c.type]?.icon} {c.name}
                      </Badge>
                    ) : null;
                  })}
                </div>
                <span className="w-28 text-right text-xs text-muted">{r.lastFiredAt ? `fired ${timeAgo(r.lastFiredAt)}` : "never fired"}</span>
                {canEdit && (
                  <>
                    <Button size="sm" onClick={() => setEditing(r)}>
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={async () => {
                        if (!(await confirmDialog({ title: `Delete rule "${r.name}"?`, confirmLabel: "Delete", danger: true }))) return;
                        await api(orgApi(`/alerts/rules/${r.id}`), { method: "DELETE" });
                        rules.reload();
                      }}
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  </>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {editing && (
        <RuleEditor
          rule={editing}
          projects={projects}
          channels={channels.data ?? []}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            rules.reload();
          }}
        />
      )}
    </div>
  );
}

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-sm transition cursor-pointer",
        on ? "border-primary bg-primary/10 text-primary" : "border-line text-muted hover:text-fg",
      )}
    >
      {children}
    </button>
  );
}

function NumberInput({ value, onChange, min = 1 }: { value: number; onChange: (v: number) => void; min?: number }) {
  return (
    <input
      type="number"
      min={min}
      value={value}
      onChange={(e) => onChange(Math.max(min, Number(e.target.value) || min))}
      onClick={(e) => e.preventDefault()}
      className="h-8 w-20 rounded-lg border border-line bg-surface px-2 text-center text-sm tabular-nums outline-none focus:border-primary focus:ring-3 focus:ring-primary/15"
    />
  );
}

function RuleEditor({ rule, projects, channels, onClose, onSaved }: { rule: Rule; projects: Project[]; channels: Channel[]; onClose: () => void; onSaved: () => void }) {
  const { api: orgApi, to } = useOrg();
  const [r, setR] = useState<Rule>({ ...rule, filters: { ...rule.filters, tags: rule.filters.tags ?? [] } });
  const [error, setError] = useState<unknown>(null);
  const envs = useApi<string[]>(orgApi("/environments"));
  const c = r.conditions;
  const setC = (patch: Partial<Rule["conditions"]>) => setR({ ...r, conditions: { ...c, ...patch } });
  const toggleId = (list: number[], id: number) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  const tags = r.filters.tags ?? [];
  const onlySecurity = securityOnly(c);

  async function save() {
    setError(null);
    try {
      const { id, createdAt, lastFiredAt, ...body } = r; // read-only fields stay out of the request
      void createdAt;
      void lastFiredAt;
      await api(orgApi(id ? `/alerts/rules/${id}` : "/alerts/rules"), { method: id ? "PUT" : "POST", body });
      onSaved();
    } catch (e) {
      setError(e);
    }
  }

  const section = "space-y-2.5 rounded-xl border border-line p-4";
  const check = (checked: boolean, onChange: (v: boolean) => void, label: ReactNode) => (
    <label className="flex flex-wrap items-center gap-2 text-sm">
      <input type="checkbox" className="size-4 accent-primary" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      {label}
    </label>
  );

  return (
    <Modal
      open
      size="lg"
      onClose={onClose}
      title={r.id ? `Edit ${rule.name}` : "New alert rule"}
      footer={
        <Button variant="primary" onClick={save}>
          {r.id ? "Save rule" : "Create rule"}
        </Button>
      }
    >
      <ErrorBox error={error} />
      <Field label="Rule name">
        <Input value={r.name} onChange={(e) => setR({ ...r, name: e.target.value })} placeholder="e.g. Production errors → on-call" autoFocus />
      </Field>

      <div className={section}>
        <div className="text-xs font-semibold uppercase tracking-wide text-faint">Scope</div>
        <div className="flex flex-wrap gap-2">
          <Chip on={r.projectIds.length === 0} onClick={() => setR({ ...r, projectIds: [] })}>
            All projects
          </Chip>
          {projects.map((p) => (
            <Chip key={p.id} on={r.projectIds.includes(p.id)} onClick={() => setR({ ...r, projectIds: toggleId(r.projectIds, p.id) })}>
              {p.name}
            </Chip>
          ))}
        </div>
        {!onlySecurity && (
          <div className="flex items-center gap-2 text-sm">
            <span className="text-muted">Environment</span>
            <Dropdown value={r.environment} onChange={(v) => setR({ ...r, environment: v })} options={[{ value: "", label: "Any environment" }, ...(envs.data ?? []).map((e) => ({ value: e, label: e }))]} />
          </div>
        )}
      </div>

      <div className={section}>
        <div className="text-xs font-semibold uppercase tracking-wide text-faint">When any of these happen</div>
        {check(c.firstSeen, (v) => setC({ firstSeen: v }), "A new issue is created")}
        {check(c.regression, (v) => setC({ regression: v }), "A resolved issue regresses")}
        {check(c.reappeared, (v) => setC({ reappeared: v }), "An ignored issue reappears")}
        {check(
          !!c.frequency,
          (v) => setC({ frequency: v ? { count: 100, minutes: 60 } : null }),
          <>
            An issue is seen more than
            {c.frequency ? <NumberInput value={c.frequency.count} onChange={(n) => setC({ frequency: { ...c.frequency!, count: n } })} /> : " N "}
            times in
            {c.frequency ? <NumberInput value={c.frequency.minutes} onChange={(n) => setC({ frequency: { ...c.frequency!, minutes: n } })} /> : " M "}
            minutes
          </>,
        )}
        {check(
          !!c.userFrequency,
          (v) => setC({ userFrequency: v ? { count: 10, minutes: 60 } : null }),
          <>
            An issue affects more than
            {c.userFrequency ? <NumberInput value={c.userFrequency.count} onChange={(n) => setC({ userFrequency: { ...c.userFrequency!, count: n } })} /> : " N "}
            users in
            {c.userFrequency ? <NumberInput value={c.userFrequency.minutes} onChange={(n) => setC({ userFrequency: { ...c.userFrequency!, minutes: n } })} /> : " M "}
            minutes
          </>,
        )}
        {check(c.everyEvent, (v) => setC({ everyEvent: v }), <span>Every event <span className="text-muted">(noisy — combine with filters and throttling)</span></span>)}
        <div className="pt-1 text-xs font-semibold uppercase tracking-wide text-faint">Security (from uploaded SBOMs)</div>
        {check(
          !!c.vulnerability,
          (v) => setC({ vulnerability: v ? { minSeverity: "high" } : null }),
          <>
            A vulnerability of at least
            {c.vulnerability ? (
              <Dropdown
                value={c.vulnerability.minSeverity}
                onChange={(v) => setC({ vulnerability: { minSeverity: v } })}
                options={[
                  { value: "critical", label: "critical" },
                  { value: "high", label: "high" },
                  { value: "medium", label: "medium" },
                  { value: "low", label: "low" },
                ]}
              />
            ) : (
              " high "
            )}
            severity is found or comes back
          </>,
        )}
        {check(
          !!c.knownExploited,
          (v) => setC({ knownExploited: v }),
          <span className="min-w-0 flex-1">
            A vulnerability is known to be exploited (CISA KEV) or a package is malicious <span className="text-muted">(once per vulnerability)</span>
          </span>,
        )}
      </div>

      {!onlySecurity && (
        <div className={section}>
          <div className="text-xs font-semibold uppercase tracking-wide text-faint">If the event matches</div>
          <div className="flex items-center gap-2 text-sm">
            <span className="text-muted">Level at least</span>
            <Dropdown
              value={r.filters.levelMin}
              onChange={(v) => setR({ ...r, filters: { ...r.filters, levelMin: v } })}
              options={[
                { value: "", label: "any level" },
                { value: "info", label: "info" },
                { value: "warning", label: "warning" },
                { value: "error", label: "error" },
                { value: "fatal", label: "fatal" },
              ]}
            />
          </div>
          {tags.map((t, i) => (
            <div key={i} className="flex flex-wrap items-center gap-2">
              <Input className="h-8 w-36" placeholder="tag key" value={t.key} onChange={(e) => setR({ ...r, filters: { ...r.filters, tags: tags.map((x, j) => (j === i ? { ...x, key: e.target.value } : x)) } })} />
              <Dropdown
                value={t.op || "eq"}
                onChange={(v) => setR({ ...r, filters: { ...r.filters, tags: tags.map((x, j) => (j === i ? { ...x, op: v } : x)) } })}
                options={[
                  { value: "eq", label: "equals" },
                  { value: "ne", label: "does not equal" },
                  { value: "contains", label: "contains" },
                  { value: "not_contains", label: "does not contain" },
                  { value: "starts_with", label: "starts with" },
                ]}
              />
              <Input className="h-8 w-40" placeholder="value" value={t.value} onChange={(e) => setR({ ...r, filters: { ...r.filters, tags: tags.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)) } })} />
              <button type="button" className="text-faint hover:text-danger cursor-pointer" onClick={() => setR({ ...r, filters: { ...r.filters, tags: tags.filter((_, j) => j !== i) } })}>
                <Trash2 className="size-4" />
              </button>
            </div>
          ))}
          <button type="button" className="text-sm font-medium text-primary hover:underline cursor-pointer" onClick={() => setR({ ...r, filters: { ...r.filters, tags: [...tags, { key: "", op: "eq", value: "" }] } })}>
            + Add tag filter
          </button>
        </div>
      )}

      <div className={section}>
        <div className="text-xs font-semibold uppercase tracking-wide text-faint">Then notify</div>
        {channels.length === 0 ? (
          <p className="text-sm text-muted">
            No channels yet —{" "}
            <Link to={to("/alerts?tab=channels")} onClick={onClose} className="text-primary hover:underline">
              create one first
            </Link>
            .
          </p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {channels.map((ch) => (
              <Chip key={ch.id} on={r.channelIds.includes(ch.id)} onClick={() => setR({ ...r, channelIds: toggleId(r.channelIds, ch.id) })}>
                {channelMeta[ch.type]?.icon} {ch.name}
              </Chip>
            ))}
          </div>
        )}
        {onlySecurity ? (
          <p className="pt-1 text-sm text-muted">Each vulnerability is reported once, as soon as it is found.</p>
        ) : (
          <div className="flex items-center gap-2 pt-1 text-sm">
            <span className="text-muted">At most once per issue every</span>
            <Dropdown
              value={String(r.throttleMinutes)}
              onChange={(v) => setR({ ...r, throttleMinutes: Number(v) })}
              options={[
                { value: "0", label: "— (no throttling)" },
                { value: "5", label: "5 minutes" },
                { value: "30", label: "30 minutes" },
                { value: "60", label: "1 hour" },
                { value: "180", label: "3 hours" },
                { value: "1440", label: "24 hours" },
                { value: "10080", label: "1 week" },
              ]}
            />
          </div>
        )}
      </div>
    </Modal>
  );
}

// ---------- history ----------

function HistoryTab() {
  const { api: orgApi, to } = useOrg();
  const { data, loading, error } = useApi<HistoryItem[]>(orgApi("/alerts/history"));
  return (
    <Card>
      <CardHeader title="Recently fired alerts" subtitle="Last 100 notifications with delivery status per channel" />
      <ErrorBox error={error} />
      {loading && !data ? (
        <Loading />
      ) : !data?.length ? (
        <Empty icon={<Siren className="size-5" />} title="Nothing fired yet" />
      ) : (
        <ul className="divide-y divide-line">
          {data.map((h) => (
            <li key={h.id} className="flex flex-wrap items-start gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="text-sm">
                  <span className="font-medium">{h.reason}</span>
                  <span className="text-muted"> · {h.ruleName}</span>
                </div>
                {h.issueId && (
                  <Link to={to(`/issues/${h.issueId}`)} className="block truncate text-sm text-primary hover:underline">
                    {h.title}
                  </Link>
                )}
                {h.vulnId && (
                  <Link to={to(`/security/vulnerabilities/${h.vulnId}`)} className="block truncate text-sm text-primary hover:underline">
                    {h.title}
                  </Link>
                )}
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {h.results.length === 0 && <span className="text-xs text-faint">delivering…</span>}
                  {h.results.map((res, i) => (
                    <span key={i} title={res.error} className={cn("inline-flex items-center gap-1 text-xs", res.ok ? "text-ok" : "text-danger")}>
                      {res.ok ? <CheckCircle2 className="size-3.5" /> : <XCircle className="size-3.5" />}
                      {res.channel}
                      {res.error && <span className="max-w-72 truncate text-muted">— {res.error}</span>}
                    </span>
                  ))}
                </div>
              </div>
              <span className="text-xs text-muted" title={fmtDate(h.firedAt)}>
                {timeAgo(h.firedAt)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
