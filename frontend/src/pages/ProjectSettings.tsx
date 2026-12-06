import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { ArrowLeft, ChevronDown, ChevronRight, FileCode2, ImageUp, Plus, Trash2 } from "lucide-react";
import { ApiError, api, atLeast, type Project, type ProjectKey, type Team } from "../lib/api";
import { useOrg } from "../lib/org";
import { invalidateProjects, useApi, useQueryState } from "../lib/hooks";
import { bytes, timeAgo } from "../lib/format";
import { Badge, Button, Card, CardHeader, CodeLine, CopyButton, Empty, ErrorBox, Field, Input, Loading, Modal, Tabs, confirmDialog } from "../components/ui";
import Dropdown from "../components/Dropdown";
import ProjectAvatar from "../components/ProjectAvatar";
import { platformName, platforms } from "./Projects";
import ProjectSBOM from "./security/ProjectSBOM";

export default function ProjectSettings() {
  const { slug } = useParams();
  const { org, to, api: orgApi } = useOrg();
  const isAdmin = atLeast(org.role, "admin");
  const [tab, setTab] = useQueryState("tab", isAdmin ? "general" : "keys");
  const project = useApi<Project>(orgApi(`/projects/${slug}`));
  const keys = useApi<ProjectKey[]>(orgApi(`/projects/${slug}/keys`));

  if (project.loading && !project.data) return <Loading />;
  if (project.error || !project.data) return <ErrorBox error={project.error} />;
  const p = project.data;
  const dsn = keys.data?.find((k) => k.isActive)?.dsn ?? "";

  return (
    <div>
      <Link to={to("/projects")} className="mb-4 inline-flex items-center gap-1 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" /> Projects
      </Link>
      <div className="mb-6 flex items-center gap-3">
        <ProjectAvatar project={p} className="size-11 text-sm" />
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{p.name}</h1>
          <p className="text-sm text-muted">
            {platformName(p.platform)} · project id <span className="font-mono">{p.id}</span>
          </p>
        </div>
      </div>
      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          ...(isAdmin ? [{ id: "general", label: "General" }] : []),
          { id: "keys", label: "Client Keys (DSN)" },
          { id: "setup", label: "SDK Setup" },
          { id: "teams", label: "Teams" },
          { id: "sourcemaps", label: "Source Maps" },
          { id: "sbom", label: "SBOM" },
        ]}
      />
      <div className="mt-6">
        {tab === "keys" && <Keys slug={p.slug} keys={keys.data ?? []} reload={keys.reload} admin={isAdmin} />}
        {tab === "setup" && <Setup platform={p.platform} dsn={dsn} />}
        {tab === "teams" && <ProjectTeams project={p} admin={isAdmin} onChange={(np) => project.setData(np)} />}
        {tab === "sourcemaps" && <SourceMaps project={p} admin={isAdmin} />}
        {tab === "sbom" && <ProjectSBOM project={p} admin={isAdmin} onChange={(np) => project.setData(np)} />}
        {tab === "general" && isAdmin && <General project={p} onChange={(np) => project.setData(np)} />}
      </div>
    </div>
  );
}

type SourceMapBundle = {
  id: number;
  bundleId: string;
  kind: "bundle" | "release_files";
  release: string;
  dist: string;
  orgWide: boolean;
  createdAt: string;
  size: number;
  files: { id: number; url: string; type: string; debugId: string; size: number }[];
};

function SourceMaps({ project, admin }: { project: Project; admin: boolean }) {
  const { org, api: orgApi } = useOrg();
  const { data, error, loading, reload } = useApi<SourceMapBundle[]>(orgApi(`/projects/${project.slug}/sourcemaps`));
  const [open, setOpen] = useState<number | null>(null);
  const upload = `SENTRY_URL=${window.location.origin} SENTRY_ORG=${org.slug} SENTRY_PROJECT=${project.slug} SENTRY_AUTH_TOKEN=… \
  sentry-cli sourcemaps inject ./dist && sentry-cli sourcemaps upload ./dist`;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="Upload source maps" subtitle="Minified JavaScript stack traces are de-minified at ingest using debug IDs or release + URL." />
        <div className="space-y-2 p-4">
          <pre className="overflow-x-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs scrollbar-thin">{upload}</pre>
          <p className="text-xs text-muted">
            Create a token under Settings → API Tokens. Legacy release-based uploads (<code>--release</code>, <code>releases files … upload-sourcemaps</code>) work too.
          </p>
        </div>
      </Card>
      <ErrorBox error={error} />
      <Card>
        <CardHeader title={`Artifact bundles${data ? ` (${data.length})` : ""}`} />
        {loading && !data ? (
          <Loading />
        ) : !data || data.length === 0 ? (
          <Empty icon={<FileCode2 className="size-5" />} title="No source maps uploaded yet" />
        ) : (
          <ul className="divide-y divide-line">
            {data.map((b) => (
              <li key={b.id}>
                <div className="flex items-center gap-3 px-4 py-3">
                  <button onClick={() => setOpen(open === b.id ? null : b.id)} className="text-faint hover:text-fg cursor-pointer">
                    {open === b.id ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                  </button>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                      <span className="font-mono text-xs">{b.bundleId || (b.kind === "release_files" ? "Release files" : `Bundle #${b.id}`)}</span>
                      {b.release && <Badge>{b.release}</Badge>}
                      {b.dist && <Badge>dist {b.dist}</Badge>}
                      {b.orgWide && <Badge tone="primary">org-wide</Badge>}
                    </div>
                    <div className="text-xs text-muted">
                      {b.files.length} files · {bytes(b.size)} · uploaded {timeAgo(b.createdAt)}
                    </div>
                  </div>
                  {admin && (
                    <Button
                      size="sm"
                      variant="ghost"
                      title="Delete"
                      onClick={async () => {
                        if (!(await confirmDialog({ title: "Remove source map bundle?", message: "Stack traces of new events can no longer be symbolicated with it.", confirmLabel: "Remove", danger: true }))) return;
                        await api(orgApi(`/projects/${project.slug}/sourcemaps/${b.id}`), { method: "DELETE" });
                        reload();
                      }}
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  )}
                </div>
                {open === b.id && (
                  <div className="overflow-x-auto px-4 pb-3">
                    <table className="w-full text-xs">
                      <thead className="text-left text-muted">
                        <tr>
                          <th className="py-1 pr-3 font-medium">File</th>
                          <th className="py-1 pr-3 font-medium">Type</th>
                          <th className="py-1 pr-3 font-medium">Debug ID</th>
                          <th className="py-1 text-right font-medium">Size</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-line">
                        {b.files.map((f) => (
                          <tr key={f.id}>
                            <td className="py-1 pr-3 font-mono">{f.url}</td>
                            <td className="py-1 pr-3 text-muted">{f.type}</td>
                            <td className="py-1 pr-3 font-mono text-muted">{f.debugId || "—"}</td>
                            <td className="py-1 text-right tabular-nums text-muted">{bytes(f.size)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

function ProjectTeams({ project, admin, onChange }: { project: Project; admin: boolean; onChange: (p: Project) => void }) {
  const { api: orgApi } = useOrg();
  const teams = useApi<Team[]>(orgApi("/teams"));
  const [error, setError] = useState<unknown>(null);
  const assigned = new Set(project.teams.map((t) => t.id));

  async function toggle(id: number) {
    const next = assigned.has(id) ? [...assigned].filter((x) => x !== id) : [...assigned, id];
    try {
      onChange(await api<Project>(orgApi(`/projects/${project.slug}/teams`), { method: "PUT", body: { teamIds: next } }));
      invalidateProjects();
    } catch (e) {
      setError(e);
    }
  }

  return (
    <Card>
      <CardHeader title="Team access" subtitle="Members of these teams can see and work on this project. Admins always have access." />
      <div className="p-4">
        <ErrorBox error={error} />
        <ul className="divide-y divide-line">
          {teams.data?.map((t) => (
            <li key={t.id} className="flex items-center justify-between gap-3 py-2.5">
              <div>
                <div className="text-sm font-medium">#{t.slug}</div>
                <div className="text-xs text-muted">
                  {t.name} · {t.memberCount} members
                </div>
              </div>
              {admin ? (
                <Button size="sm" variant={assigned.has(t.id) ? "danger" : "secondary"} onClick={() => toggle(t.id)}>
                  {assigned.has(t.id) ? "Remove" : "Grant access"}
                </Button>
              ) : (
                assigned.has(t.id) && <Badge tone="ok">has access</Badge>
              )}
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

function Keys({ slug, keys, reload, admin }: { slug: string; keys: ProjectKey[]; reload: () => void; admin: boolean }) {
  const { api: orgApi } = useOrg();
  const [busy, setBusy] = useState(false);
  async function add() {
    setBusy(true);
    try {
      await api(orgApi(`/projects/${slug}/keys`), { method: "POST", body: { label: `Key ${keys.length + 1}` } });
      reload();
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-4">
      {keys.map((k) => (
        <Card key={k.id}>
          <CardHeader
            title={
              <span className="flex items-center gap-2">
                {k.label} {k.isActive ? <Badge tone="ok">active</Badge> : <Badge>disabled</Badge>}
              </span>
            }
            subtitle={`created ${timeAgo(k.createdAt)}`}
            actions={
              admin && (
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    onClick={async () => {
                      await api(orgApi(`/projects/${slug}/keys/${k.id}`), { method: "PUT", body: { isActive: !k.isActive } });
                      reload();
                    }}
                  >
                    {k.isActive ? "Disable" : "Enable"}
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={async () => {
                      if (!(await confirmDialog({ title: "Revoke client key?", message: "SDKs using this DSN will stop sending events.", confirmLabel: "Revoke", danger: true }))) return;
                      await api(orgApi(`/projects/${slug}/keys/${k.id}`), { method: "DELETE" });
                      reload();
                    }}
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              )
            }
          />
          <div className="space-y-3 p-4">
            <Field label="DSN">
              <CodeLine value={k.dsn} />
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Public key">
                <CodeLine value={k.public} />
              </Field>
              <Field label="Envelope endpoint">
                <CodeLine value={`${new URL(k.dsn).origin}/api/${k.projectId}/envelope/`} />
              </Field>
            </div>
          </div>
        </Card>
      ))}
      {admin && (
        <Button onClick={add} loading={busy}>
          <Plus className="size-4" /> Add key
        </Button>
      )}
    </div>
  );
}

export type SdkOptions = {
  /** Share of error events sent, in percent. */
  sampleRate: number;
  /** Share of transactions sent, in percent; 0 disables tracing. */
  tracesSampleRate: number;
  sendDefaultPii: boolean;
  /** Browser SDKs: ask the user before an error report is sent. */
  confirmBeforeSend: boolean;
};

const defaultSdkOptions: SdkOptions = { sampleRate: 100, tracesSampleRate: 100, sendDefaultPii: false, confirmBeforeSend: false };

const confirmText = "An error occurred. Send an error report to help us fix it?";

/** 25 -> "0.25", 100 -> "1.0": a float literal in every SDK language. */
function rate(percent: number): string {
  const v = percent / 100;
  return Number.isInteger(v) ? v.toFixed(1) : String(v);
}

function snippet(platform: string, dsn: string, o: SdkOptions = defaultSdkOptions): { install: string; code: string } {
  const fam = platform.split("-")[0];
  const sample = o.sampleRate < 100;
  const traces = o.tracesSampleRate > 0;
  const lines = (...l: (string | false)[]) => l.filter((x): x is string => x !== false).join("\n");
  switch (fam) {
    case "javascript": {
      const pkg = platform === "javascript-react" ? "@sentry/react" : "@sentry/browser";
      return {
        install: `npm install ${pkg}`,
        code: lines(
          `import * as Sentry from "${pkg}";`,
          "",
          "Sentry.init({",
          `  dsn: "${dsn}",`,
          traces && "  integrations: [Sentry.browserTracingIntegration()],",
          sample && `  sampleRate: ${rate(o.sampleRate)},`,
          traces && `  tracesSampleRate: ${rate(o.tracesSampleRate)},`,
          o.sendDefaultPii && "  sendDefaultPii: true,",
          o.confirmBeforeSend && "  // Ask the user before an error report leaves the browser.",
          o.confirmBeforeSend && "  // beforeSend may also return a Promise, e.g. from your own dialog.",
          o.confirmBeforeSend && "  beforeSend(event) {",
          o.confirmBeforeSend && `    return window.confirm("${confirmText}") ? event : null;`,
          o.confirmBeforeSend && "  },",
          "});",
        ),
      };
    }
    case "node":
      return {
        install: "npm install @sentry/node",
        code: lines(
          'const Sentry = require("@sentry/node");',
          "",
          "Sentry.init({",
          `  dsn: "${dsn}",`,
          sample && `  sampleRate: ${rate(o.sampleRate)},`,
          traces && `  tracesSampleRate: ${rate(o.tracesSampleRate)},`,
          o.sendDefaultPii && "  sendDefaultPii: true,",
          "});",
        ),
      };
    case "python":
      return {
        install: 'pip install --upgrade "sentry-sdk"',
        code: lines(
          "import sentry_sdk",
          "",
          "sentry_sdk.init(",
          `    dsn="${dsn}",`,
          sample && `    sample_rate=${rate(o.sampleRate)},`,
          traces && `    traces_sample_rate=${rate(o.tracesSampleRate)},`,
          o.sendDefaultPii && "    send_default_pii=True,",
          ")",
        ),
      };
    case "php":
      if (platform === "php-symfony")
        return {
          install: "composer require sentry/sentry-symfony",
          code: lines(
            "# .env",
            `SENTRY_DSN="${dsn}"`,
            "",
            "# config/packages/sentry.yaml",
            "sentry:",
            "    dsn: '%env(SENTRY_DSN)%'",
            "    options:",
            sample && `        sample_rate: ${rate(o.sampleRate)}`,
            `        traces_sample_rate: ${rate(o.tracesSampleRate)}`,
            o.sendDefaultPii && "        send_default_pii: true",
          ),
        };
      if (platform === "php-laravel")
        return {
          install: "composer require sentry/sentry-laravel",
          code: lines(
            "# .env",
            `SENTRY_LARAVEL_DSN=${dsn}`,
            sample && `SENTRY_SAMPLE_RATE=${rate(o.sampleRate)}`,
            `SENTRY_TRACES_SAMPLE_RATE=${rate(o.tracesSampleRate)}`,
            o.sendDefaultPii && "SENTRY_SEND_DEFAULT_PII=true",
          ),
        };
      return {
        install: "composer require sentry/sentry",
        code: lines(
          "\\Sentry\\init([",
          `    'dsn' => '${dsn}',`,
          sample && `    'sample_rate' => ${rate(o.sampleRate)},`,
          traces && `    'traces_sample_rate' => ${rate(o.tracesSampleRate)},`,
          o.sendDefaultPii && "    'send_default_pii' => true,",
          "]);",
        ),
      };
    case "go":
      return {
        install: "go get github.com/getsentry/sentry-go",
        code: lines(
          "err := sentry.Init(sentry.ClientOptions{",
          `    Dsn:              "${dsn}",`,
          sample && `    SampleRate:       ${rate(o.sampleRate)},`,
          traces && "    EnableTracing:    true,",
          traces && `    TracesSampleRate: ${rate(o.tracesSampleRate)},`,
          o.sendDefaultPii && "    SendDefaultPII:   true,",
          "})",
          "if err != nil {",
          '    log.Fatalf("sentry.Init: %s", err)',
          "}",
          "defer sentry.Flush(2 * time.Second)",
        ),
      };
    case "java":
      return {
        install: "implementation 'io.sentry:sentry:8.+'",
        code: lines(
          "Sentry.init(options -> {",
          `    options.setDsn("${dsn}");`,
          sample && `    options.setSampleRate(${rate(o.sampleRate)});`,
          traces && `    options.setTracesSampleRate(${rate(o.tracesSampleRate)});`,
          o.sendDefaultPii && "    options.setSendDefaultPii(true);",
          "});",
        ),
      };
    case "ruby":
      return {
        install: 'gem "sentry-ruby"',
        code: lines(
          "Sentry.init do |config|",
          `  config.dsn = '${dsn}'`,
          sample && `  config.sample_rate = ${rate(o.sampleRate)}`,
          traces && `  config.traces_sample_rate = ${rate(o.tracesSampleRate)}`,
          o.sendDefaultPii && "  config.send_default_pii = true",
          "end",
        ),
      };
    case "dotnet":
      return {
        install: "dotnet add package Sentry",
        code: lines(
          "SentrySdk.Init(options =>",
          "{",
          `    options.Dsn = "${dsn}";`,
          sample && `    options.SampleRate = ${rate(o.sampleRate)}f;`,
          traces && `    options.TracesSampleRate = ${rate(o.tracesSampleRate)};`,
          o.sendDefaultPii && "    options.SendDefaultPii = true;",
          "});",
        ),
      };
    case "rust":
      return {
        install: 'sentry = "0.49"',
        code: lines(
          `let _guard = sentry::init(("${dsn}", sentry::ClientOptions {`,
          "    release: sentry::release_name!(),",
          sample && `    sample_rate: ${rate(o.sampleRate)},`,
          traces && `    traces_sample_rate: ${rate(o.tracesSampleRate)},`,
          o.sendDefaultPii && "    send_default_pii: true,",
          "    ..Default::default()",
          "}));",
        ),
      };
  }
  return { install: "Use any official Sentry SDK", code: `SENTRY_DSN=${dsn}` };
}

function SampleSlider({ label, hint, value, min = 0, onChange }: { label: string; hint: string; value: number; min?: number; onChange: (v: number) => void }) {
  return (
    <label className="block space-y-1.5">
      <span className="flex items-center justify-between text-sm font-medium">
        {label}
        <span className="font-mono text-xs tabular-nums text-muted">{value === 0 ? "off" : `${value}%`}</span>
      </span>
      <input type="range" min={min} max={100} step={5} value={value} onChange={(e) => onChange(Number(e.target.value))} className="w-full accent-primary cursor-pointer" />
      <span className="block text-xs text-muted">{hint}</span>
    </label>
  );
}

function Setup({ platform, dsn }: { platform: string; dsn: string }) {
  const { to } = useOrg();
  const [p, setP] = useState(platform || "javascript");
  const [o, setO] = useState<SdkOptions>(defaultSdkOptions);
  const browser = p.startsWith("javascript");
  const s = snippet(p, dsn || "<create a key first>", { ...o, confirmBeforeSend: browser && o.confirmBeforeSend });
  const check = (key: "sendDefaultPii" | "confirmBeforeSend", label: string, hint: string) => (
    <label className="flex items-start gap-2.5 text-sm">
      <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={o[key]} onChange={(e) => setO({ ...o, [key]: e.target.checked })} />
      <span>
        <span className="font-medium">{label}</span>
        <span className="block text-xs text-muted">{hint}</span>
      </span>
    </label>
  );
  return (
    <div className="space-y-4">
      <Card className="p-5">
        <p className="text-sm text-muted">
          Faultline speaks the Sentry protocol. Use the official Sentry SDK for your platform and point it at the DSN below — no code changes beyond the DSN are
          required.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Dropdown searchable value={p} onChange={setP} options={platforms.map(([id, name]) => ({ value: id, label: name }))} />
        </div>
      </Card>
      <Card>
        <CardHeader title="Options" subtitle="The configuration below updates as you change them." />
        <div className="grid gap-5 p-4 sm:grid-cols-2">
          <SampleSlider
            label="Error sample rate"
            hint="Share of error events that are sent. Lower it for very noisy applications."
            value={o.sampleRate}
            min={5}
            onChange={(v) => setO({ ...o, sampleRate: v })}
          />
          <SampleSlider
            label="Traces sample rate"
            hint="Share of transactions sent for performance monitoring. 0 turns tracing off."
            value={o.tracesSampleRate}
            onChange={(v) => setO({ ...o, tracesSampleRate: v })}
          />
          {check("sendDefaultPii", "Send personal data", "IP addresses, cookies and user details are attached to events.")}
          {browser && check("confirmBeforeSend", "Ask before sending", "The browser shows a confirmation dialog; a report is only sent when the user agrees.")}
        </div>
      </Card>
      <Card>
        <CardHeader title="1. Install" />
        <div className="p-4">
          <CodeLine value={s.install} />
        </div>
      </Card>
      <Card>
        <CardHeader title="2. Configure" actions={<CopyButton value={s.code} />} />
        <pre className="overflow-x-auto p-4 font-mono text-xs leading-5 scrollbar-thin">{s.code}</pre>
      </Card>
      <Card>
        <CardHeader title="3. Verify" />
        <p className="p-4 text-sm text-muted">
          Trigger an error (e.g. call an undefined function) and it will appear under <Link to={to("/issues")} className="text-primary hover:underline">Issues</Link> within seconds.
        </p>
      </Card>
    </div>
  );
}

function ProjectLogo({ project, onChange }: { project: Project; onChange: (p: Project) => void }) {
  const { api: orgApi } = useOrg();
  const file = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function upload(f: File) {
    setBusy(true);
    setError(null);
    try {
      // Raw body upload; api() only sends JSON.
      const res = await fetch(`/ui-api${orgApi(`/projects/${project.slug}/logo`)}`, {
        method: "PUT",
        credentials: "same-origin",
        headers: { "X-Faultline-CSRF": "1", "Content-Type": f.type || "application/octet-stream" },
        body: f,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new ApiError(res.status, data.detail ?? res.statusText);
      onChange(data as Project);
      invalidateProjects();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
      if (file.current) file.current.value = "";
    }
  }

  async function remove() {
    onChange(await api<Project>(orgApi(`/projects/${project.slug}/logo`), { method: "DELETE" }));
    invalidateProjects();
  }

  return (
    <Card>
      <CardHeader title="Logo" />
      <div className="space-y-3 p-4">
        <ErrorBox error={error} />
        <div className="flex items-center gap-4">
          <ProjectAvatar project={project} className="size-16 text-lg" />
          <div className="space-y-2">
            <div className="flex gap-2">
              <Button onClick={() => file.current?.click()} loading={busy}>
                <ImageUp className="size-4" /> {project.logoVersion ? "Replace logo" : "Upload logo"}
              </Button>
              {project.logoVersion && (
                <Button variant="ghost" onClick={remove}>
                  Remove
                </Button>
              )}
            </div>
            <p className="text-xs text-muted">PNG, JPEG, GIF or WebP, up to 512 KB. Square images work best.</p>
          </div>
          <input ref={file} type="file" accept="image/png,image/jpeg,image/gif,image/webp" className="hidden" onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
        </div>
      </div>
    </Card>
  );
}

function General({ project, onChange }: { project: Project; onChange: (p: Project) => void }) {
  const navigate = useNavigate();
  const { to, api: orgApi } = useOrg();
  const [form, setForm] = useState({ name: project.name, slug: project.slug, platform: project.platform });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);
  useEffect(() => setSaved(false), [form]);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const p = await api<Project>(orgApi(`/projects/${project.slug}`), { method: "PUT", body: form });
      invalidateProjects();
      setSaved(true);
      if (p.slug !== project.slug) navigate(to(`/projects/${p.slug}?tab=general`), { replace: true });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  const [deleting, setDeleting] = useState(false);
  const [confirmSlug, setConfirmSlug] = useState("");

  async function remove() {
    await api(orgApi(`/projects/${project.slug}`), { method: "DELETE" });
    invalidateProjects();
    navigate(to("/projects"));
  }

  return (
    <div className="space-y-6">
      <ProjectLogo project={project} onChange={onChange} />
      <Card>
        <CardHeader title="Project details" />
        <div className="space-y-4 p-4">
          <ErrorBox error={error} />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name">
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Slug" hint="Used in URLs and the Sentry API.">
              <Input value={form.slug} onChange={(e) => setForm({ ...form, slug: e.target.value })} />
            </Field>
          </div>
          <Field label="Platform">
            <Dropdown
              full
              searchable
              value={form.platform}
              onChange={(v) => setForm({ ...form, platform: v })}
              options={platforms.map(([id, name]) => ({ value: id, label: name }))}
            />
          </Field>
          <div className="flex items-center gap-3">
            <Button variant="primary" onClick={save} loading={busy}>
              Save changes
            </Button>
            {saved && <span className="text-sm text-ok">Saved</span>}
          </div>
        </div>
      </Card>
      <Card className="border-danger/30">
        <CardHeader title="Danger zone" />
        <div className="flex flex-wrap items-center justify-between gap-4 p-4">
          <p className="text-sm text-muted">Deleting a project removes all issues, events, keys and transactions. This cannot be undone.</p>
          <Button variant="danger" onClick={() => { setConfirmSlug(""); setDeleting(true); }}>
            <Trash2 className="size-4" /> Delete project
          </Button>
        </div>
      </Card>
      <Modal
        open={deleting}
        onClose={() => setDeleting(false)}
        title={`Delete ${project.name}?`}
        footer={
          <>
            <Button onClick={() => setDeleting(false)}>Cancel</Button>
            <Button variant="danger" disabled={confirmSlug !== project.slug} onClick={remove}>
              Delete project
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted">All issues, events, transactions, keys and source maps of this project are deleted permanently.</p>
        <Field label={`Type "${project.slug}" to confirm`}>
          <Input autoFocus value={confirmSlug} onChange={(e) => setConfirmSlug(e.target.value)} />
        </Field>
      </Modal>
    </div>
  );
}
