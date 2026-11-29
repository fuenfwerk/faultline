import { useEffect, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from "react";
import { Check, Copy, Loader2, X } from "lucide-react";
import { cn } from "../lib/format";
import type { Level } from "../lib/api";

type Variant = "primary" | "secondary" | "ghost" | "danger";

const variants: Record<Variant, string> = {
  primary: "bg-primary text-primary-fg hover:brightness-110 shadow-sm shadow-primary/20",
  secondary: "bg-surface border border-line text-fg hover:bg-surface-2",
  ghost: "text-muted hover:text-fg hover:bg-surface-2",
  danger: "bg-danger/10 text-danger border border-danger/30 hover:bg-danger/15",
};

export function Button({
  variant = "secondary",
  size = "md",
  loading,
  className,
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md"; loading?: boolean }) {
  return (
    <button
      {...props}
      disabled={props.disabled || loading}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-lg font-medium transition disabled:opacity-50 disabled:pointer-events-none cursor-pointer whitespace-nowrap",
        size === "sm" ? "h-8 px-2.5 text-xs" : "h-9 px-3.5 text-sm",
        variants[variant],
        className,
      )}
    >
      {loading && <Loader2 className="size-4 animate-spin" />}
      {children}
    </button>
  );
}

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className={cn(
        "h-9 w-full rounded-lg border border-line bg-surface px-3 text-sm text-fg placeholder:text-faint outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/15",
        className,
      )}
    />
  );
}

export function Select({ className, children, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...props}
      className={cn(
        "h-9 rounded-lg border border-line bg-surface px-2.5 text-sm text-fg outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/15 cursor-pointer",
        className,
      )}
    >
      {children}
    </select>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block space-y-1.5">
      <span className="text-sm font-medium text-fg">{label}</span>
      {children}
      {hint && <span className="block text-xs text-muted">{hint}</span>}
    </label>
  );
}

export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("rounded-xl border border-line bg-surface", className)}>{children}</div>;
}

export function CardHeader({ title, actions, subtitle }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
      <div className="min-w-0">
        <h3 className="text-sm font-semibold">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
      </div>
      {actions}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-medium tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("size-5 animate-spin text-muted", className)} />;
}

export function Loading() {
  return (
    <div className="flex h-48 items-center justify-center">
      <Spinner />
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <div className="rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-sm text-danger">
      {error instanceof Error ? error.message : String(error)}
    </div>
  );
}

export function Empty({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
      {icon && <div className="mb-3 rounded-full bg-surface-2 p-3 text-muted">{icon}</div>}
      <p className="font-medium">{title}</p>
      {children && <div className="mt-1 max-w-md text-sm text-muted">{children}</div>}
    </div>
  );
}

const levelColors: Record<string, string> = {
  fatal: "bg-danger",
  error: "bg-danger",
  warning: "bg-warn",
  info: "bg-info",
  debug: "bg-faint",
};

export function LevelDot({ level }: { level: Level | string }) {
  return <span title={level} className={cn("inline-block size-2 shrink-0 rounded-full", levelColors[level] ?? "bg-faint")} />;
}

/** Shared shape of all badges, so neighbours line up at the same height. */
export const badgeBase = "inline-flex h-5 shrink-0 items-center gap-1 whitespace-nowrap rounded-md border px-1.5 text-[11px] font-medium leading-none";

export function LevelBadge({ level }: { level: Level | string }) {
  const color: Record<string, string> = {
    fatal: "text-danger bg-danger/10 border-danger/25",
    error: "text-danger bg-danger/10 border-danger/25",
    warning: "text-warn bg-warn/10 border-warn/25",
    info: "text-info bg-info/10 border-info/25",
    debug: "text-muted bg-surface-2 border-line",
  };
  return (
    <span className={cn(badgeBase, "font-semibold uppercase tracking-wide", color[level] ?? color.debug)}>
      {level}
    </span>
  );
}

export function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "primary" | "ok" | "warn" | "danger" }) {
  const tones = {
    neutral: "bg-surface-2 text-muted border-line",
    primary: "bg-primary/10 text-primary border-primary/25",
    ok: "bg-ok/10 text-ok border-ok/25",
    warn: "bg-warn/10 text-warn border-warn/25",
    danger: "bg-danger/10 text-danger border-danger/25",
  };
  return <span className={cn(badgeBase, tones[tone])}>{children}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  if (status === "resolved") return <Badge tone="ok">Resolved</Badge>;
  if (status === "ignored") return <Badge>Ignored</Badge>;
  return <Badge tone="warn">Unresolved</Badge>;
}

/** Compact bar chart used for issue frequency. Pass `max` to share one scale across several charts. */
export function Bars({ data, height = 32, className, labels, max: scale }: { data: number[]; height?: number; className?: string; labels?: string[]; max?: number }) {
  const max = Math.max(1, scale ?? 0, ...data);
  return (
    <div className={cn("flex items-end gap-px", className)} style={{ height }}>
      {data.map((v, i) => (
        <div
          key={i}
          title={`${labels?.[i] ?? ""}${labels ? ": " : ""}${v} events`}
          className={cn("flex-1 rounded-[2px] transition-colors", v > 0 ? "bg-primary/70 hover:bg-primary" : "bg-line/60")}
          style={{ height: v > 0 ? `${Math.max(8, (v / max) * 100)}%` : "2px" }}
        />
      ))}
    </div>
  );
}

export function CopyButton({ value, className }: { value: string; className?: string }) {
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!done) return;
    const t = setTimeout(() => setDone(false), 1500);
    return () => clearTimeout(t);
  }, [done]);
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard?.writeText(value).then(() => setDone(true));
      }}
      className={cn("rounded-md p-1.5 text-muted transition hover:bg-surface-2 hover:text-fg cursor-pointer", className)}
      title="Copy"
    >
      {done ? <Check className="size-4 text-ok" /> : <Copy className="size-4" />}
    </button>
  );
}

export function CodeLine({ value }: { value: string }) {
  return (
    <div className="flex items-center gap-2 rounded-lg border border-line bg-surface-2 py-1 pl-3 pr-1">
      <code className="min-w-0 flex-1 truncate font-mono text-xs">{value}</code>
      <CopyButton value={value} />
    </div>
  );
}

export function Modal({ open, onClose, title, children, footer, size = "md" }: { open: boolean; onClose: () => void; title: string; children: ReactNode; footer?: ReactNode; size?: "md" | "lg" }) {
  // Once something was edited, a stray click on the backdrop must not discard it.
  const dirty = useRef(false);
  const [nudge, setNudge] = useState(false);
  useEffect(() => {
    dirty.current = false;
    if (!open) return;
    const onKey = async (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (!dirty.current || (await confirmDialog({ title: "Discard changes?", message: "Your edits in this dialog will be lost.", confirmLabel: "Discard", danger: true }))) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  const onBackdrop = () => {
    if (!dirty.current) return onClose();
    setNudge(true);
    setTimeout(() => setNudge(false), 300);
  };
  return (
    <div className={cn("fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/40 p-4 backdrop-blur-sm", size === "lg" ? "pt-[6vh]" : "pt-[12vh]")} onMouseDown={onBackdrop}>
      <div
        className={cn("w-full rounded-2xl border border-line bg-surface shadow-2xl transition-transform", size === "lg" ? "max-w-2xl" : "max-w-lg", nudge && "scale-[1.02]")}
        onMouseDown={(e) => e.stopPropagation()}
        onInputCapture={() => (dirty.current = true)}
        onChangeCapture={() => (dirty.current = true)}
      >
        <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
          <h2 className="font-semibold">{title}</h2>
          <button onClick={onClose} className="rounded-md p-1 text-muted hover:bg-surface-2 hover:text-fg cursor-pointer">
            <X className="size-4" />
          </button>
        </div>
        {/* Clicks count too: custom dropdowns and toggles do not fire input events. */}
        <div className="space-y-4 px-5 py-4" onClickCapture={() => (dirty.current = true)}>
          {children}
        </div>
        {footer && <div className="flex justify-end gap-2 border-t border-line px-5 py-3">{footer}</div>}
      </div>
    </div>
  );
}

// ---------- confirm dialog ----------

export type ConfirmOptions = { title: string; message?: ReactNode; confirmLabel?: string; danger?: boolean };

let showConfirm: ((o: ConfirmOptions) => Promise<boolean>) | null = null;

/** Asks for confirmation in a modal; resolves to true when confirmed. Needs <ConfirmHost /> mounted once. */
export function confirmDialog(o: ConfirmOptions): Promise<boolean> {
  return showConfirm ? showConfirm(o) : Promise.resolve(window.confirm(o.title));
}

export function ConfirmHost() {
  const [state, setState] = useState<(ConfirmOptions & { resolve: (ok: boolean) => void }) | null>(null);
  useEffect(() => {
    showConfirm = (o) => new Promise((resolve) => setState({ ...o, resolve }));
    return () => {
      showConfirm = null;
    };
  }, []);
  useEffect(() => {
    if (!state) return;
    // Capture phase: Escape answers this dialog only, not a modal underneath.
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopImmediatePropagation();
      state.resolve(false);
      setState(null);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [state]);
  if (!state) return null;
  const answer = (ok: boolean) => {
    state.resolve(ok);
    setState(null);
  };
  return (
    <Modal
      open
      onClose={() => answer(false)}
      title={state.title}
      footer={
        <>
          <Button onClick={() => answer(false)}>Cancel</Button>
          <Button variant={state.danger ? "danger" : "primary"} autoFocus onClick={() => answer(true)}>
            {state.confirmLabel ?? "Confirm"}
          </Button>
        </>
      }
    >
      {state.message && <div className="text-sm text-muted">{state.message}</div>}
    </Modal>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs }: { value: T; onChange: (v: T) => void; tabs: { id: T; label: ReactNode }[] }) {
  return (
    <div className="flex gap-1 overflow-x-auto overflow-y-hidden shadow-[inset_0_-1px_0_var(--line)] scrollbar-thin">
      {tabs.map((t) => (
        <button
          key={t.id}
          onClick={() => onChange(t.id)}
          className={cn(
            "shrink-0 whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition cursor-pointer",
            value === t.id ? "border-primary text-fg" : "border-transparent text-muted hover:text-fg",
          )}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function Segmented<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { id: T; label: ReactNode }[] }) {
  return (
    <div className="inline-flex rounded-lg border border-line bg-surface p-0.5">
      {options.map((o) => (
        <button
          key={o.id}
          onClick={() => onChange(o.id)}
          className={cn(
            "rounded-md px-2.5 py-1 text-xs font-medium transition cursor-pointer",
            value === o.id ? "bg-surface-2 text-fg shadow-sm" : "text-muted hover:text-fg",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function KV({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data).filter(([, v]) => v !== undefined && v !== null && v !== "");
  if (entries.length === 0) return <p className="text-sm text-muted">No data</p>;
  return (
    <dl className="divide-y divide-line text-sm">
      {entries.map(([k, v]) => (
        <div key={k} className="grid grid-cols-[minmax(0,180px)_1fr] gap-4 py-1.5">
          <dt className="truncate text-muted" title={k}>
            {k}
          </dt>
          <dd className="min-w-0 break-words font-mono text-xs leading-5">
            {typeof v === "object" ? <pre className="whitespace-pre-wrap">{JSON.stringify(v, null, 2)}</pre> : String(v)}
          </dd>
        </div>
      ))}
    </dl>
  );
}
