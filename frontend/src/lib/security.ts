export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

export const severities: Severity[] = ["critical", "high", "medium", "low", "unknown"];

export type VulnState = "new" | "in_triage" | "exploitable" | "not_affected" | "false_positive";

export const vulnStates: { id: VulnState; label: string; description: string }[] = [
  { id: "new", label: "New", description: "Not analyzed yet." },
  { id: "in_triage", label: "In triage", description: "Someone is looking into it." },
  { id: "exploitable", label: "Exploitable", description: "Confirmed: the application is affected." },
  { id: "not_affected", label: "Not affected", description: "The vulnerable code cannot be reached. Suppresses the finding." },
  { id: "false_positive", label: "False positive", description: "Wrongly matched. Suppresses the finding." },
];

export const justifications: { id: string; label: string }[] = [
  { id: "code_not_present", label: "Vulnerable code not present" },
  { id: "code_not_reachable", label: "Vulnerable code not reachable" },
  { id: "requires_configuration", label: "Requires a configuration we do not use" },
  { id: "requires_dependency", label: "Requires a dependency we do not have" },
  { id: "requires_environment", label: "Requires an environment we do not run" },
  { id: "protected_by_compiler", label: "Protected by the compiler" },
  { id: "protected_at_runtime", label: "Protected at runtime" },
  { id: "protected_at_perimeter", label: "Protected at the perimeter" },
  { id: "protected_by_mitigating_control", label: "Protected by a mitigating control" },
];

export const responses: { id: string; label: string }[] = [
  { id: "update", label: "Will update" },
  { id: "rollback", label: "Will roll back" },
  { id: "workaround_available", label: "Workaround available" },
  { id: "will_not_fix", label: "Will not fix" },
  { id: "can_not_fix", label: "Cannot fix" },
];

export const stateLabel = (s: string) => vulnStates.find((x) => x.id === s)?.label ?? s;

export type VulnComponent = { name: string; version: string; purl: string; fixedIn: string; direct: boolean };

export type VulnItem = {
  id: number;
  vulnId: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  cvssScore: number | null;
  epss: number | null;
  epssPercentile: number | null;
  kev: boolean;
  malicious: boolean;
  priority: 0 | 1 | 2 | 3;
  state: VulnState;
  justification: string;
  response: string;
  details: string;
  active: boolean;
  firstSeen: string | null;
  fixedAt: string | null;
  projectId: number;
  projectSlug: string;
  projectName: string;
  ecosystem: string;
  package: string;
  components: VulnComponent[];
};

export const priorities: Record<number, { label: string; description: string }> = {
  3: { label: "Act now", description: "Known to be exploited (CISA KEV) or a malicious package." },
  2: { label: "Prioritize", description: "Likely to be exploited soon (EPSS ≥ 10%, or critical with EPSS ≥ 1%)." },
  1: { label: "Plan", description: "High or critical severity." },
  0: { label: "Monitor", description: "Medium, low or unknown severity." },
};

export type Advisory = {
  id: string;
  source: string;
  summary: string;
  details: string;
  severity: Severity;
  cvssScore: number | null;
  cvssVector: string;
  cwes: string[] | null;
  references: { type: string; url: string }[] | null;
  published: string | null;
  modified: string;
};

/** Where an SBOM comes from: uploaded, or derived from the modules SDKs report in events. */
export type SBOMSource = "upload" | "events";

export type Finding = {
  sbomId: number;
  version: string;
  latest: boolean;
  source: SBOMSource;
  name: string;
  package: string;
  purl: string;
  installed: string;
  fixedIn: string;
  direct: boolean;
  paths: string[][];
  fix: string;
};

export type VulnActivity = {
  id: number;
  type: "detected" | "fixed" | "reopened" | "analysis" | "comment";
  data: Record<string, unknown>;
  user: { id: number; name: string; email: string } | null;
  createdAt: string;
};

export type VulnDetail = {
  vuln: VulnItem;
  cve: string | null;
  cvssVector: string;
  advisories: Advisory[];
  nvd: { id: string; description: string; cvssScore: number | null; cvssVector: string; cwes: string[] | null; published: string | null; url: string } | null;
  kev: { name: string; dateAdded: string | null; dueDate: string | null; ransomware: boolean; action: string } | null;
  findings: Finding[];
  related: { id: number; projectSlug: string; projectName: string; package: string; state: VulnState; active: boolean }[];
  activity: VulnActivity[];
};

export type Metrics = {
  day: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  suppressed: number;
  kev: number;
  riskScore: number;
  components: number;
  vulnerable: number;
  licenseDeny: number;
  licenseWarn: number;
};

export type FeedStatus = { name: string; cursor: string | null; records: number; syncedAt: string | null; error: string };

export type Sources = { feeds: FeedStatus[]; syncing: boolean; nvdApiKey: boolean; offline: boolean };

export type SecurityOverview = {
  current: Metrics;
  trend: Metrics[];
  projects: (Metrics & { id: number; slug: string; name: string; version: string | null; source: SBOMSource | null; uploadedAt: string | null; series: number[] })[];
  top: VulnItem[];
  mttrHours: number | null;
  fixed30d: number;
  new30d: number;
  ecosystems: { ecosystem: string; components: number }[];
  sources: Sources;
  coverage: { withSbom: number; total: number };
};

export type SBOMVersion = {
  id: number;
  version: string;
  latest: boolean;
  source: SBOMSource;
  format: string;
  tool: string;
  subject: string;
  components: number;
  covered: number;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  uploadedBy: string | null;
  uploadedAt: string;
  analyzedAt: string | null;
};

export type LicenseAction = "allow" | "warn" | "deny";

export type Component = {
  id: number;
  type: string;
  group: string;
  name: string;
  version: string;
  purl: string;
  licenses: string;
  licenseAction: LicenseAction;
  licenseOffending: string[];
  direct: boolean;
  ecosystem: string | null;
  projectSlug: string;
  projectName: string;
  sbomVersion: string;
  source: SBOMSource;
  vulns: number;
  maxSeverity: Severity | null;
};

export type LicenseCategory = { ID: string; Label: string; Description: string };

export type LicenseRow = { id: string; name: string; category: string; osi: boolean; deprecated: boolean; action: LicenseAction; components: number; projects: string[] };

export function percent(v: number | null | undefined, digits = 1): string {
  if (v == null) return "–";
  const p = v * 100;
  if (p > 0 && p < 0.1) return "<0.1%";
  return `${p.toFixed(digits)}%`;
}

export function duration(hours: number | null): string {
  if (hours == null) return "–";
  if (hours < 48) return `${Math.round(hours)} h`;
  return `${Math.round(hours / 24)} days`;
}

/** Link to the canonical page of an advisory id. */
export function advisoryUrl(id: string): string {
  if (id.startsWith("CVE-")) return `https://nvd.nist.gov/vuln/detail/${id}`;
  if (id.startsWith("GHSA-")) return `https://github.com/advisories/${id}`;
  return `https://osv.dev/vulnerability/${id}`;
}
