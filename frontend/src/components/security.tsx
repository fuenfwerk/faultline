import { useEffect, useRef, useState, type ReactNode } from "react";
import { NavLink } from "react-router";
import { Activity, Flame, ShieldAlert, ShieldCheck, Skull } from "lucide-react";
import { cn } from "../lib/format";
import { useOrg } from "../lib/org";
import { badgeBase } from "./ui";
import { priorities, stateLabel, type Metrics, type SBOMSource, type Severity, type VulnState } from "../lib/security";

export const severityFill: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  unknown: "bg-sev-unknown",
};

const severityVar: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  unknown: "var(--sev-unknown)",
};

export const severityLabel: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unknown" };

/** Severity with its color swatch; text stays in text ink. */
export function SeverityBadge({ severity, score }: { severity: Severity; score?: number | null }) {
  return (
    <span className={cn(badgeBase, "border-line bg-surface text-fg")}>
      <span className={cn("size-2 rounded-full", severityFill[severity])} aria-hidden />
      {severityLabel[severity]}
      {score != null && <span className="font-mono text-muted tabular-nums">{score.toFixed(1)}</span>}
    </span>
  );
}

export function PriorityBadge({ priority }: { priority: number }) {
  const p = priorities[priority];
  const tone = priority === 3 ? "text-danger bg-danger/10 border-danger/25" : priority === 2 ? "text-warn bg-warn/10 border-warn/25" : "text-muted bg-surface-2 border-line";
  const Icon = priority === 3 ? Flame : priority === 2 ? ShieldAlert : null;
  return (
    <span title={p.description} className={cn(badgeBase, tone)}>
      {Icon && <Icon className="size-3" />}
      {p.label}
    </span>
  );
}

export function ExploitBadges({ kev, malicious }: { kev: boolean; malicious: boolean }) {
  return (
    <>
      {malicious && (
        <span title="This package version contains malware." className={cn(badgeBase, "border-danger/25 bg-danger/10 text-danger")}>
          <Skull className="size-3" /> Malicious
        </span>
      )}
      {kev && (
        <span title="Listed in the CISA catalog of known exploited vulnerabilities." className={cn(badgeBase, "border-danger/25 bg-danger/10 text-danger")}>
          <Flame className="size-3" /> Exploited
        </span>
      )}
    </>
  );
}

export function StateBadge({ state, active = true }: { state: VulnState; active?: boolean }) {
  if (!active)
    return (
      <span className={cn(badgeBase, "border-ok/25 bg-ok/10 text-ok")}>
        <ShieldCheck className="size-3" /> Fixed
      </span>
    );
  const tone: Record<VulnState, string> = {
    new: "border-line bg-surface-2 text-muted",
    in_triage: "border-info/25 bg-info/10 text-info",
    exploitable: "border-danger/25 bg-danger/10 text-danger",
    not_affected: "border-line bg-surface-2 text-muted",
    false_positive: "border-line bg-surface-2 text-muted",
  };
  return <span className={cn(badgeBase, tone[state])}>{stateLabel(state)}</span>;
}

export const eventsSourceHint =
  "Derived from the packages your Sentry SDKs report in error events (\"modules\"). Kept apart from uploaded SBOMs, which take precedence.";

/** Names an SBOM version; the one derived from events is labelled as such. */
export function SBOMVersionName({ version, source, className }: { version: string; source: SBOMSource; className?: string }) {
  if (source === "events")
    return (
      <span className={cn("inline-flex items-center gap-1", className)} title={eventsSourceHint}>
        <Activity className="size-3.5 shrink-0" />
        from events
      </span>
    );
  return <span className={cn("font-mono", className)}>{version}</span>;
}

export function SecurityTabs() {
  const { to } = useOrg();
  const tabs = [
    { to: to("/security"), label: "Overview", end: true },
    { to: to("/security/vulnerabilities"), label: "Vulnerabilities" },
    { to: to("/security/components"), label: "Components" },
    { to: to("/security/licenses"), label: "Licenses" },
  ];
  return (
    <div className="mb-6 flex gap-1 overflow-x-auto shadow-[inset_0_-1px_0_var(--line)] scrollbar-thin">
      {tabs.map((t) => (
        <NavLink
          key={t.label}
          to={t.to}
          end={t.end}
          className={({ isActive }) =>
            cn("shrink-0 whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition", isActive ? "border-primary text-fg" : "border-transparent text-muted hover:text-fg")
          }
        >
          {t.label}
        </NavLink>
      ))}
    </div>
  );
}

export type SeverityCounts = Pick<Metrics, "critical" | "high" | "medium" | "low" | "unknown">;

const stackOrder: Severity[] = ["critical", "high", "medium", "low", "unknown"];

/** Horizontal stacked bar of open vulnerabilities by severity, scaled to max. */
export function SeverityBar({ counts, max, className }: { counts: SeverityCounts; max?: number; className?: string }) {
  const total = stackOrder.reduce((a, s) => a + counts[s], 0);
  const scale = Math.max(max ?? total, 1);
  if (total === 0) return <div className={cn("h-2 rounded-full bg-line/60", className)} />;
  return (
    <div className={cn("flex h-2 gap-[2px]", className)} role="img" aria-label={stackOrder.map((s) => `${counts[s]} ${s}`).join(", ")}>
      {stackOrder
        .filter((s) => counts[s] > 0)
        .map((s, i, arr) => (
          <div
            key={s}
            title={`${counts[s]} ${severityLabel[s].toLowerCase()}`}
            className={cn(severityFill[s], i === 0 && "rounded-l-full", i === arr.length - 1 && "rounded-r-full")}
            style={{ width: `${(counts[s] / scale) * 100}%`, minWidth: 3 }}
          />
        ))}
    </div>
  );
}

export function SeverityLegend({ counts, className }: { counts?: SeverityCounts; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted", className)}>
      {stackOrder.map((s) => (
        <span key={s} className="inline-flex items-center gap-1.5">
          <span className={cn("size-2.5 rounded-sm", severityFill[s])} aria-hidden />
          {severityLabel[s]}
          {counts && <span className="font-medium tabular-nums text-fg">{counts[s]}</span>}
        </span>
      ))}
    </div>
  );
}

/** Container width for responsive SVG charts. */
function useWidth<T extends HTMLElement>(): [React.RefObject<T>, number] {
  const ref = useRef<T>(null);
  const [w, setW] = useState(0);
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver(([e]) => setW(e.contentRect.width));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

function niceMax(v: number): number {
  if (v <= 4) return 4;
  const pow = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * pow >= v) return m * pow;
  return 10 * pow;
}

const fmtDay = (d: string) => new Date(d + "T00:00:00").toLocaleDateString(undefined, { month: "short", day: "numeric" });

/** Stacked area of open vulnerabilities per day by severity, with a hover crosshair. */
export function TrendChart({ data, height = 200 }: { data: Metrics[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const padL = 32,
    padR = 8,
    padT = 8,
    padB = 22;
  const w = Math.max(width - padL - padR, 10);
  const h = height - padT - padB;
  const totals = data.map((d) => stackOrder.reduce((a, s) => a + d[s], 0));
  const yMax = niceMax(Math.max(...totals, 0));
  const x = (i: number) => padL + (data.length <= 1 ? 0 : (i / (data.length - 1)) * w);
  const y = (v: number) => padT + h - (v / yMax) * h;

  // Cumulative bands from the baseline: critical at the bottom.
  const bands = stackOrder.map((s, si) => {
    const lower = data.map((d) => stackOrder.slice(0, si).reduce((a, k) => a + d[k], 0));
    const upper = data.map((d, i) => lower[i] + d[s]);
    const top = upper.map((v, i) => `${x(i)},${y(v)}`).join(" L");
    const bottom = lower
      .map((v, i) => `${x(i)},${y(v)}`)
      .reverse()
      .join(" L");
    return { s, path: `M${top} L${bottom} Z`, visible: upper.some((v, i) => v > lower[i]) };
  });
  const ticks = [0, yMax / 2, yMax];
  const hi = hover ?? null;

  function onMove(e: React.MouseEvent<SVGRectElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    const rel = (e.clientX - rect.left) / rect.width;
    setHover(Math.max(0, Math.min(data.length - 1, Math.round(rel * (data.length - 1)))));
  }

  return (
    <div ref={ref} className="relative" style={{ height }}>
      {width > 0 && (
        <svg width={width} height={height} className="block" role="img" aria-label="Open vulnerabilities per day by severity">
          {ticks.map((t) => (
            <g key={t}>
              <line x1={padL} x2={padL + w} y1={y(t)} y2={y(t)} stroke="var(--line)" strokeWidth={1} />
              <text x={padL - 6} y={y(t)} dy="0.32em" textAnchor="end" className="fill-muted text-[10px] tabular-nums">
                {Math.round(t)}
              </text>
            </g>
          ))}
          {bands
            .filter((b) => b.visible)
            .map((b) => (
              <path key={b.s} d={b.path} fill={severityVar[b.s]} stroke="var(--surface)" strokeWidth={1.5} strokeLinejoin="round" />
            ))}
          {data.length > 1 &&
            [0, Math.floor((data.length - 1) / 2), data.length - 1].map((i, k) => (
              <text key={i} x={x(i)} y={height - 6} textAnchor={k === 0 ? "start" : k === 2 ? "end" : "middle"} className="fill-muted text-[10px]">
                {fmtDay(data[i].day)}
              </text>
            ))}
          {hi != null && (
            <g pointerEvents="none">
              <line x1={x(hi)} x2={x(hi)} y1={padT} y2={padT + h} stroke="var(--fg)" strokeOpacity={0.35} strokeWidth={1} />
              <circle cx={x(hi)} cy={y(totals[hi])} r={4} fill="var(--fg)" stroke="var(--surface)" strokeWidth={2} />
            </g>
          )}
          <rect x={padL} y={padT} width={w} height={h} fill="transparent" onMouseMove={onMove} onMouseLeave={() => setHover(null)} />
        </svg>
      )}
      {hi != null && (
        <div
          className="pointer-events-none absolute top-0 z-10 w-44 rounded-lg border border-line bg-surface p-2.5 text-xs shadow-xl"
          style={{ left: Math.min(Math.max(x(hi) + 12, 0), Math.max(width - 184, 0)) }}
        >
          <div className="mb-1.5 font-medium">{fmtDay(data[hi].day)}</div>
          {stackOrder.map((s) => (
            <div key={s} className="flex items-center justify-between gap-3 py-0.5">
              <span className="inline-flex items-center gap-1.5 text-muted">
                <span className={cn("size-2 rounded-sm", severityFill[s])} />
                {severityLabel[s]}
              </span>
              <span className="tabular-nums">{data[hi][s]}</span>
            </div>
          ))}
          <div className="mt-1 flex justify-between border-t border-line pt-1.5 font-medium">
            <span>Open</span>
            <span className="tabular-nums">{totals[hi]}</span>
          </div>
          <div className="flex justify-between text-muted">
            <span>Risk score</span>
            <span className="tabular-nums">{data[hi].riskScore}</span>
          </div>
        </div>
      )}
    </div>
  );
}

/** A thin single-series line (risk score) with hover value. */
export function Sparkline({ data, label, className }: { data: number[]; label: string; className?: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 120,
    H = 28;
  const max = Math.max(...data, 1);
  const pts = data.map((v, i) => [(i / Math.max(data.length - 1, 1)) * (W - 4) + 2, H - 3 - (v / max) * (H - 6)] as const);
  return (
    <div className={cn("relative", className)}>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="block h-7 w-full overflow-visible"
        preserveAspectRatio="none"
        role="img"
        aria-label={label}
        onMouseMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          setHover(Math.round(((e.clientX - r.left) / r.width) * (data.length - 1)));
        }}
        onMouseLeave={() => setHover(null)}
      >
        <polyline points={pts.map((p) => p.join(",")).join(" ")} fill="none" stroke="var(--fg)" strokeOpacity={0.55} strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
      </svg>
      {hover != null && data[hover] != null && (
        <div className="pointer-events-none absolute -top-7 right-0 rounded border border-line bg-surface px-1.5 py-0.5 text-[11px] tabular-nums shadow">
          {data.length - 1 - hover === 0 ? "today" : `${data.length - 1 - hover}d ago`}: {data[hover]}
        </div>
      )}
    </div>
  );
}

export function StatTile({ label, value, hint, icon, tone }: { label: string; value: ReactNode; hint?: ReactNode; icon?: ReactNode; tone?: "danger" }) {
  return (
    <div className="rounded-xl border border-line bg-surface px-5 py-4">
      <div className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wide text-muted">
        {icon}
        {label}
      </div>
      <div className={cn("mt-1 text-2xl font-semibold tracking-tight", tone === "danger" && "text-danger")}>{value}</div>
      {hint && <div className="mt-0.5 text-xs text-muted">{hint}</div>}
    </div>
  );
}

