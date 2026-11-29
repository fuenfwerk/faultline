import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Plus, Scale, Trash2 } from "lucide-react";
import { api, atLeast } from "../../lib/api";
import { useApi, useQueryState } from "../../lib/hooks";
import { useOrg } from "../../lib/org";
import { cn } from "../../lib/format";
import type { LicenseAction, LicenseCategory, LicenseRow } from "../../lib/security";
import { Badge, Button, Card, CardHeader, Empty, ErrorBox, Input, Loading, PageHeader, Select } from "../../components/ui";
import ProjectSelect from "../../components/ProjectSelect";
import { SecurityTabs } from "../../components/security";
import { LicenseActionBadge } from "./Components";

type Rule = { rule: string; action: LicenseAction };
type Policy = { rules: Rule[]; categories: LicenseCategory[]; recommended: Rule[] };

export default function Licenses() {
  const { org, to, api: orgApi } = useOrg();
  const [project, setProject] = useQueryState("project");
  const lic = useApi<{ licenses: LicenseRow[]; categories: Record<string, number>; actions: Record<string, number> }>(
    orgApi(`/security/licenses${project ? `?project=${project}` : ""}`),
  );
  const policy = useApi<Policy>(orgApi("/security/policy"));
  const admin = atLeast(org.role, "admin");
  const cats = policy.data?.categories ?? [];
  const total = Object.values(lic.data?.categories ?? {}).reduce((a, b) => a + b, 0);

  return (
    <div>
      <PageHeader title="Security" subtitle="Licenses of all components and the organization's license policy." actions={<ProjectSelect value={project} onChange={setProject} />} />
      <SecurityTabs />
      <ErrorBox error={lic.error || policy.error} />
      {lic.loading && !lic.data ? (
        <Loading />
      ) : (
        <div className="grid gap-6 lg:grid-cols-5">
          <div className="space-y-6 lg:col-span-3">
            <Card>
              <CardHeader
                title="Licenses in use"
                subtitle={
                  <>
                    {lic.data?.actions.deny ?? 0} {lic.data?.actions.deny === 1 ? "component" : "components"} denied · {lic.data?.actions.warn ?? 0} with warnings · {lic.data?.actions.allow ?? 0} allowed
                  </>
                }
              />
              {lic.data?.licenses.length === 0 ? (
                <Empty icon={<Scale className="size-5" />} title="No components yet" />
              ) : (
                <ul className="divide-y divide-line">
                  {lic.data?.licenses.map((l) => (
                    <li key={l.id || "none"} className="flex items-center gap-3 px-4 py-2.5 text-sm">
                      <div className="min-w-0 flex-1">
                        <Link
                          to={to(`/security/components?license=${encodeURIComponent(l.id || "unknown")}${project ? `&project=${project}` : ""}`)}
                          className="font-medium hover:underline"
                        >
                          {l.id || "Unknown"}
                        </Link>
                        <span className="ml-2 text-xs text-muted">
                          {l.id ? l.name : "no license information in the SBOM"}
                          {l.osi && " · OSI approved"}
                        </span>
                        <div className="text-xs text-faint">
                          {cats.find((c) => c.ID === l.category)?.Label ?? l.category} · {l.projects.join(", ")}
                        </div>
                      </div>
                      <LicenseActionBadge action={l.action} />
                      <span className="w-12 text-right tabular-nums text-muted">{l.components}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>
          <div className="space-y-6 lg:col-span-2">
            <Card>
              <CardHeader title="By category" subtitle="Components; for several licenses the first one counts" />
              <ul className="space-y-2 p-4">
                {cats
                  .filter((c) => (lic.data?.categories[c.ID] ?? 0) > 0)
                  .map((c) => {
                    const n = lic.data?.categories[c.ID] ?? 0;
                    return (
                      <li key={c.ID} className="grid grid-cols-[120px_1fr_44px] items-center gap-3 text-sm" title={c.Description}>
                        <span className="truncate">{c.Label}</span>
                        <div className="h-2 rounded-full bg-line/50">
                          <div className="h-2 rounded-full bg-fg/45" style={{ width: `${(n / Math.max(total, 1)) * 100}%` }} />
                        </div>
                        <span className="text-right text-xs tabular-nums text-muted">{n}</span>
                      </li>
                    );
                  })}
              </ul>
            </Card>
            {policy.data && <PolicyEditor policy={policy.data} admin={admin} onSaved={(p) => (policy.setData(p), lic.refresh())} />}
          </div>
        </div>
      )}
    </div>
  );
}

const actionStyles: Record<LicenseAction, string> = { allow: "text-ok", warn: "text-warn", deny: "text-danger" };

function PolicyEditor({ policy, admin, onSaved }: { policy: Policy; admin: boolean; onSaved: (p: Policy) => void }) {
  const { api: orgApi } = useOrg();
  const [rules, setRules] = useState<Rule[]>(policy.rules);
  const [newLicense, setNewLicense] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => setRules(policy.rules), [policy]);
  const dirty = JSON.stringify(rules) !== JSON.stringify(policy.rules);
  const get = (rule: string) => rules.find((r) => r.rule === rule)?.action ?? "allow";
  // Category rules that allow are the default and need no row; license
  // exceptions stay, since "allow" overrides their category.
  const isException = (rule: string) => !rule.startsWith("category:") && rule !== "unknown";
  const set = (rule: string, action: LicenseAction) =>
    setRules((rs) => {
      const rest = rs.filter((r) => r.rule !== rule);
      const next = action === "allow" && !isException(rule) ? rest : [...rest, { rule, action }];
      return next.sort((a, b) => a.rule.localeCompare(b.rule));
    });
  const licenseRules = rules.filter((r) => !r.rule.startsWith("category:") && r.rule !== "unknown");

  async function save(next = rules) {
    setBusy(true);
    setError(null);
    try {
      onSaved(await api<Policy>(orgApi("/security/policy"), { method: "PUT", body: { rules: next } }));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  const select = (rule: string) => (
    <Select disabled={!admin} value={get(rule)} onChange={(e) => set(rule, e.target.value as LicenseAction)} className={cn("h-8 text-xs", actionStyles[get(rule)])}>
      <option value="allow">Allow</option>
      <option value="warn">Warn</option>
      <option value="deny">Deny</option>
    </Select>
  );

  return (
    <Card>
      <CardHeader
        title="License policy"
        subtitle="Rules for single licenses win over categories. With several licenses, OR picks the best option, AND the strictest."
        actions={
          admin && (
            <Button size="sm" variant="ghost" onClick={() => setRules(policy.recommended)}>
              Recommended
            </Button>
          )
        }
      />
      <div className="space-y-4 p-4">
        <ErrorBox error={error} />
        <ul className="space-y-2">
          {policy.categories.map((c) => (
            <li key={c.ID} className="flex items-center gap-3 text-sm">
              <div className="min-w-0 flex-1">
                <div className="font-medium">{c.Label}</div>
                <div className="text-xs text-muted">{c.Description}</div>
              </div>
              {select(c.ID === "unknown" ? "unknown" : `category:${c.ID}`)}
            </li>
          ))}
        </ul>
        <div className="space-y-2 border-t border-line pt-3">
          <div className="text-sm font-medium">Exceptions for single licenses</div>
          {licenseRules.length === 0 && <p className="text-xs text-muted">None. E.g. allow LGPL-2.1-only although weak copyleft warns.</p>}
          {licenseRules.map((r) => (
            <div key={r.rule} className="flex items-center gap-2 text-sm">
              <span className="flex-1 font-mono">{r.rule}</span>
              {select(r.rule)}
              {admin && (
                <button onClick={() => setRules(rules.filter((x) => x.rule !== r.rule))} className="rounded p-1 text-muted hover:text-danger cursor-pointer" title="Remove">
                  <Trash2 className="size-4" />
                </button>
              )}
            </div>
          ))}
          {admin && (
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (newLicense.trim() && !rules.some((r) => r.rule === newLicense.trim())) setRules([...rules, { rule: newLicense.trim(), action: "allow" }]);
                setNewLicense("");
              }}
            >
              <Input value={newLicense} onChange={(e) => setNewLicense(e.target.value)} placeholder="SPDX id, e.g. MPL-2.0" className="h-8 text-xs" />
              <Button size="sm" type="submit">
                <Plus className="size-3.5" /> Add
              </Button>
            </form>
          )}
        </div>
        {admin ? (
          <Button variant="primary" className="w-full" disabled={!dirty} loading={busy} onClick={() => save()}>
            Save policy
          </Button>
        ) : (
          <p className="text-xs text-muted">Only admins can change the policy.</p>
        )}
        {policy.rules.length === 0 && (
          <p className="text-xs text-muted">
            <Badge>No policy</Badge> Every license is allowed until rules are saved.
          </p>
        )}
      </div>
    </Card>
  );
}
