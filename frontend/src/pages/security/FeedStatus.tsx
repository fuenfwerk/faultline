import { CircleAlert, CircleCheck } from "lucide-react";
import { compact, timeAgo } from "../../lib/format";
import type { Sources } from "../../lib/security";

const names: Record<string, string> = { nvd: "NVD (CVSS, descriptions)", epss: "EPSS (exploit probability)", kev: "CISA KEV (exploited)" };

export default function FeedStatus({ sources }: { sources: Sources }) {
  const feeds = [...sources.feeds].sort((a, b) => (a.name.startsWith("osv:") === b.name.startsWith("osv:") ? a.name.localeCompare(b.name) : a.name.startsWith("osv:") ? -1 : 1));
  if (feeds.length === 0) return <p className="px-4 py-3 text-sm text-muted">Not synced yet. The first sync starts shortly after an SBOM is uploaded.</p>;
  return (
    <ul className="divide-y divide-line text-sm">
      {feeds.map((f) => (
        <li key={f.name} className="flex items-start gap-2.5 px-4 py-2">
          {f.error ? <CircleAlert className="mt-0.5 size-4 shrink-0 text-warn" /> : <CircleCheck className="mt-0.5 size-4 shrink-0 text-ok" />}
          <div className="min-w-0 flex-1">
            <div className="flex justify-between gap-2">
              <span className="truncate">{f.name.startsWith("osv:") ? `OSV ${f.name.slice(4)}` : names[f.name] ?? f.name}</span>
              <span className="shrink-0 text-xs text-muted">{f.syncedAt ? timeAgo(f.syncedAt) : "never"}</span>
            </div>
            <div className="text-xs text-muted">
              {compact(f.records)} records
              {f.name === "nvd" && !sources.nvdApiKey && " · no API key (slow; set FAULTLINE_NVD_API_KEY)"}
            </div>
            {f.error && <div className="mt-0.5 break-words text-xs text-warn">{f.error}</div>}
          </div>
        </li>
      ))}
    </ul>
  );
}
