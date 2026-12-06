import { useRef, useState } from "react";
import { Link } from "react-router";
import { Download, FileUp, Star, Trash2 } from "lucide-react";
import { useConfig } from "../../App";
import { ApiError, api, type Project } from "../../lib/api";
import { useApi } from "../../lib/hooks";
import { useOrg } from "../../lib/org";
import { timeAgo } from "../../lib/format";
import type { SBOMVersion } from "../../lib/security";
import { Badge, Button, Card, CardHeader, CopyButton, Empty, ErrorBox, Field, Input, Loading, Segmented, confirmDialog } from "../../components/ui";
import { SBOMVersionName, SeverityBar, eventsSourceHint } from "../../components/security";

type UploadResult = { sbom: SBOMVersion; vulnerabilities: number; new: number; pendingEcosystems: string[] };

export default function ProjectSBOM({ project, admin, onChange }: { project: Project; admin: boolean; onChange: (p: Project) => void }) {
  const { org, to, api: orgApi } = useOrg();
  const { baseUrl } = useConfig();
  const versions = useApi<SBOMVersion[]>(orgApi(`/projects/${project.slug}/sboms`));
  const file = useRef<HTMLInputElement>(null);
  const [version, setVersion] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<UploadResult | null>(null);
  const [ci, setCi] = useState<"gitlab" | "github" | "curl">("gitlab");

  async function upload(f: File) {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const form = new FormData();
      form.set("bom", f);
      if (version.trim()) form.set("version", version.trim());
      const res = await fetch(`/ui-api${orgApi(`/projects/${project.slug}/sboms`)}`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-Faultline-CSRF": "1" },
        body: form,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new ApiError(res.status, data.detail ?? res.statusText);
      setResult(data as UploadResult);
      versions.reload();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
      if (file.current) file.current.value = "";
    }
  }

  const [toggling, setToggling] = useState(false);
  async function setPassive(on: boolean) {
    if (
      !on &&
      versions.data?.some((v) => v.source === "events") &&
      !(await confirmDialog({
        title: "Stop deriving packages from events?",
        message: "The SBOM derived from events and its findings are removed; analyses of vulnerabilities are kept.",
        confirmLabel: "Turn off",
        danger: true,
      }))
    )
      return;
    setToggling(true);
    setError(null);
    try {
      onChange(
        await api<Project>(orgApi(`/projects/${project.slug}`), {
          method: "PUT",
          body: { name: project.name, slug: project.slug, platform: project.platform, passiveSbom: on },
        }),
      );
      versions.reload();
    } catch (e) {
      setError(e);
    } finally {
      setToggling(false);
    }
  }

  async function makeLatest(v: SBOMVersion) {
    versions.setData(await api<SBOMVersion[]>(orgApi(`/projects/${project.slug}/sboms/${v.id}/latest`), { method: "PUT" }));
  }

  async function remove(v: SBOMVersion) {
    const passive = v.source === "events";
    const message = passive
      ? "Its findings and the packages collected from events are removed; analyses of vulnerabilities are kept. It is built again from new events."
      : "Its findings are removed; analyses of vulnerabilities are kept.";
    if (!(await confirmDialog({ title: passive ? "Delete the SBOM derived from events?" : `Delete SBOM ${v.version}?`, message, confirmLabel: "Delete", danger: true })))
      return;
    await api(orgApi(`/projects/${project.slug}/sboms/${v.id}`), { method: "DELETE" });
    versions.reload();
  }

  const endpoint = `${baseUrl}/api/0/projects/${org.slug}/${project.slug}/sbom/`;
  const snippets = {
    gitlab: `sbom:
  stage: test
  image: ghcr.io/fuenfwerk/faultline-sbom:latest
  services: []   # no docker:dind or other pipeline-wide services for this job
  variables:
    FAULTLINE_URL: ${baseUrl}
    FAULTLINE_PROJECT: ${org.slug}/${project.slug}
  script:
    - faultline-sbom   # or: faultline-sbom registry:$CI_REGISTRY_IMAGE/$CI_COMMIT_REF_SLUG:$CI_COMMIT_SHA
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH || $CI_COMMIT_TAG`,
    github: `sbom:
  runs-on: ubuntu-latest
  container: ghcr.io/fuenfwerk/faultline-sbom:latest
  steps:
    - uses: actions/checkout@v4
    - run: faultline-sbom
      env:
        FAULTLINE_URL: ${baseUrl}
        FAULTLINE_PROJECT: ${org.slug}/${project.slug}
        FAULTLINE_TOKEN: \${{ secrets.FAULTLINE_TOKEN }}`,
    curl: `# CycloneDX (JSON/XML) or SPDX JSON, optionally gzipped
curl -X POST "${endpoint}?version=1.4.2" \\
  -H "Authorization: Bearer $FAULTLINE_TOKEN" \\
  --data-binary @sbom.json

# Fail a build on critical or known exploited vulnerabilities
curl -s "${endpoint}latest/" -H "Authorization: Bearer $FAULTLINE_TOKEN" \\
  | jq -e '[.vulnerabilities[] | select(.severity == "critical" or .kev)] | length == 0'`,
  };

  return (
    <div className="space-y-4">
      <Card>
        <label className={`flex items-start gap-3 p-4 ${admin ? "cursor-pointer" : ""}`} title={eventsSourceHint}>
          <input
            type="checkbox"
            className="mt-0.5 size-4 accent-primary"
            checked={project.passiveSbom}
            disabled={!admin || toggling}
            onChange={(e) => setPassive(e.target.checked)}
          />
          <span className="text-sm">
            <span className="font-medium">Derive an SBOM from events</span>
            <span className="block text-xs text-muted">
              Uses the packages and versions Sentry SDKs report with each error (Python, Node.js, Ruby, PHP, Java, Go) to find vulnerabilities without an upload.
              Uploaded SBOMs take precedence. Updated every few minutes.
            </span>
          </span>
        </label>
      </Card>

      <Card>
        <CardHeader
          title="Versions"
          subtitle="Dashboards and alerts use the latest version. Uploading a version again replaces it."
          actions={
            <Link to={to(`/security/vulnerabilities?project=${project.slug}`)} className="text-xs font-medium text-primary hover:underline">
              Vulnerabilities →
            </Link>
          }
        />
        {versions.loading && !versions.data ? (
          <Loading />
        ) : versions.data?.length === 0 ? (
          <Empty icon={<FileUp className="size-5" />} title="No SBOM yet">
            Upload one below or from your CI pipeline{project.passiveSbom ? "; until then one is derived from events" : ", or derive one from events above"}.
          </Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs text-muted">
                  <th className="px-4 py-2 font-medium">Version</th>
                  <th className="px-4 py-2 font-medium">Open vulnerabilities</th>
                  <th className="hidden px-4 py-2 font-medium md:table-cell">Components</th>
                  <th className="hidden px-4 py-2 font-medium sm:table-cell">Uploaded</th>
                  <th />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {versions.data?.map((v) => (
                  <tr key={v.id}>
                    <td className="px-4 py-2.5">
                      <SBOMVersionName version={v.version} source={v.source} className="font-medium" /> {v.latest && <Badge tone="primary">latest</Badge>}
                      <div className="text-xs text-muted">
                        {v.source === "events" ? (
                          <span title={eventsSourceHint}>{v.latest ? "Used until an SBOM is uploaded" : "Not used: an uploaded SBOM is the latest version"}</span>
                        ) : (
                          <>
                            {v.format}
                            {v.tool && ` · ${v.tool}`}
                          </>
                        )}
                      </div>
                    </td>
                    <td className="w-48 px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <SeverityBar counts={v} className="flex-1" />
                        <span className="w-6 text-right text-xs tabular-nums">{v.findings}</span>
                      </div>
                    </td>
                    <td className="hidden px-4 py-2.5 text-xs text-muted md:table-cell">
                      {v.components} · {v.covered} covered
                    </td>
                    <td className="hidden px-4 py-2.5 text-xs text-muted sm:table-cell">
                      {v.source === "events" ? `updated ${timeAgo(v.uploadedAt)}` : timeAgo(v.uploadedAt)}
                      {v.uploadedBy && ` by ${v.uploadedBy}`}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex justify-end gap-1">
                        <a
                          href={`/ui-api${orgApi(`/projects/${project.slug}/sboms/${v.id}/download`)}`}
                          className="rounded-md p-1.5 text-muted hover:bg-surface-2 hover:text-fg"
                          title="Download SBOM"
                        >
                          <Download className="size-4" />
                        </a>
                        <a
                          href={`/ui-api${orgApi(`/projects/${project.slug}/vex?version=${encodeURIComponent(v.version)}`)}`}
                          className="rounded-md px-1.5 py-1 text-xs font-medium text-muted hover:bg-surface-2 hover:text-fg"
                          title="Download the analysis as CycloneDX VEX"
                        >
                          VEX
                        </a>
                        {admin && !v.latest && (
                          <button onClick={() => makeLatest(v)} className="rounded-md p-1.5 text-muted hover:bg-surface-2 hover:text-fg cursor-pointer" title="Make latest">
                            <Star className="size-4" />
                          </button>
                        )}
                        {admin && (
                          <button onClick={() => remove(v)} className="rounded-md p-1.5 text-muted hover:bg-surface-2 hover:text-danger cursor-pointer" title="Delete">
                            <Trash2 className="size-4" />
                          </button>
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

      <Card>
        <CardHeader title="Upload from CI" subtitle="Create a personal API token under Settings → API Tokens and store it as FAULTLINE_TOKEN." />
        <div className="space-y-3 p-4">
          <Segmented
            value={ci}
            onChange={setCi}
            options={[
              { id: "gitlab", label: "GitLab CI" },
              { id: "github", label: "GitHub Actions" },
              { id: "curl", label: "curl" },
            ]}
          />
          <div className="relative">
            <pre className="overflow-x-auto rounded-lg border border-line bg-surface-2 p-3 pr-10 font-mono text-xs leading-5 scrollbar-thin">{snippets[ci]}</pre>
            <CopyButton value={snippets[ci]} className="absolute right-1.5 top-1.5" />
          </div>
          <p className="text-xs text-muted">
            The project must exist; uploads to unknown projects fail. <code>faultline-sbom</code> uses the tag as version, otherwise <code>&lt;branch&gt;-&lt;short commit&gt;</code>;
            set <code>FAULTLINE_LATEST=false</code> (or <code>&latest=false</code> with curl) for builds that should not replace the latest version (e.g. feature branches).
          </p>
        </div>
      </Card>

      <Card>
        <CardHeader title="Upload manually" />
        <div className="space-y-3 p-4">
          <ErrorBox error={error} />
          {result && (
            <div className="rounded-lg border border-ok/30 bg-ok/10 px-3 py-2 text-sm">
              Version <b>{result.sbom.version}</b>: {result.sbom.components} components, {result.vulnerabilities} vulnerabilities ({result.new} new).
              {result.pendingEcosystems.length > 0 && (
                <span className="block text-muted">Downloading advisories for {result.pendingEcosystems.join(", ")} — findings appear within a few minutes.</span>
              )}
            </div>
          )}
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-48">
              <Field label="Version">
                <Input value={version} onChange={(e) => setVersion(e.target.value)} placeholder="from the SBOM" />
              </Field>
            </div>
            <Button variant="primary" onClick={() => file.current?.click()} loading={busy}>
              <FileUp className="size-4" /> Choose SBOM file
            </Button>
            <input ref={file} type="file" accept=".json,.xml,.gz,application/json,application/xml" className="hidden" onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
          </div>
        </div>
      </Card>
    </div>
  );
}
