import { CheckCircle2, ChevronDown, EyeOff, RotateCcw } from "lucide-react";
import type { IssueUpdate } from "../lib/api";
import { Button, badgeBase } from "./ui";
import { cn } from "../lib/format";
import Menu from "./Menu";

/** Resolve split button with "next release" / "current release" options. */
export function ResolveButton({ onUpdate, size, busy, latestRelease, primary = true }: { onUpdate: (u: IssueUpdate) => void; size?: "sm" | "md"; busy?: boolean; latestRelease?: string | null; primary?: boolean }) {
  return (
    <div className="inline-flex">
      <Button size={size} variant={primary ? "primary" : "secondary"} loading={busy} className="rounded-r-none" onClick={() => onUpdate({ status: "resolved" })}>
        <CheckCircle2 className="size-4" /> Resolve
      </Button>
      <Menu
        trigger={() => (
          <Button size={size} variant={primary ? "primary" : "secondary"} className="rounded-l-none border-l border-black/10 px-2" disabled={busy}>
            <ChevronDown className="size-4" />
          </Button>
        )}
        items={[
          { header: "Resolve" },
          { label: "In the next release", description: "Only regress for events from newer releases", onClick: () => onUpdate({ status: "resolved", resolveMode: "in_next_release" }) },
          {
            label: "In the current release",
            description: latestRelease ? `Events from ${latestRelease} or older won't regress` : "Uses the latest release of the project",
            onClick: () => onUpdate({ status: "resolved", resolveMode: "in_release", release: latestRelease ?? "" }),
          },
        ]}
      />
    </div>
  );
}

const durations: [number, string][] = [
  [30, "30 minutes"],
  [120, "2 hours"],
  [60 * 6, "6 hours"],
  [60 * 24, "24 hours"],
  [60 * 24 * 7, "1 week"],
];
const counts = [10, 100, 1000];

export function IgnoreButton({ onUpdate, size, busy }: { onUpdate: (u: IssueUpdate) => void; size?: "sm" | "md"; busy?: boolean }) {
  return (
    <Menu
      trigger={() => (
        <Button size={size} disabled={busy}>
          <EyeOff className="size-4" /> Ignore <ChevronDown className="size-3.5 text-faint" />
        </Button>
      )}
      items={[
        { label: "Forever", description: "Until you unignore it", onClick: () => onUpdate({ status: "ignored" }) },
        "divider",
        { header: "For" },
        ...durations.map(([m, l]) => ({ label: l, onClick: () => onUpdate({ status: "ignored", ignoreMinutes: m }) })),
        "divider",
        { header: "Until it occurs" },
        ...counts.map((c) => ({ label: `${c} more times`, onClick: () => onUpdate({ status: "ignored", ignoreCount: c }) })),
      ]}
    />
  );
}

export function UnresolveButton({ onUpdate, size, busy, label = "Unresolve" }: { onUpdate: (u: IssueUpdate) => void; size?: "sm" | "md"; busy?: boolean; label?: string }) {
  return (
    <Button size={size} loading={busy} onClick={() => onUpdate({ status: "unresolved" })}>
      <RotateCcw className="size-4" /> {label}
    </Button>
  );
}

export function SubstatusBadge({ substatus }: { substatus: string }) {
  const map: Record<string, [string, string]> = {
    new: ["New", "bg-info/10 text-info border-info/25"],
    regressed: ["Regressed", "bg-danger/10 text-danger border-danger/25"],
    escalating: ["Escalating", "bg-warn/10 text-warn border-warn/25"],
  };
  const m = map[substatus];
  if (!m) return null;
  return <span className={cn(badgeBase, m[1])}>{m[0]}</span>;
}
