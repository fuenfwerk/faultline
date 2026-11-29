import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { X } from "lucide-react";
import { useLive, type LiveEvent } from "../lib/live";
import { useOrg } from "../lib/org";
import { LevelDot } from "./ui";

type Toast = { key: number; issueId: number; state: string; issue: NonNullable<LiveEvent["issue"]> };

const MAX = 3;
const TTL = 8000;
const labels: Record<string, string> = { new: "New issue", regression: "Regression", reappeared: "Issue reappeared" };

/** Shows a toast for new, regressed and reappearing issues; bursts collapse into a counter. */
export default function LiveToasts() {
  const { to } = useOrg();
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [more, setMore] = useState(0);
  const seq = useRef(0);
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());
  const shown = useRef(0);
  shown.current = toasts.length;

  const dismiss = (key: number) => {
    clearTimeout(timers.current.get(key));
    timers.current.delete(key);
    setToasts((ts) => ts.filter((t) => t.key !== key));
  };

  useEffect(() => {
    const all = timers.current;
    return () => all.forEach(clearTimeout);
  }, []);

  useLive((e) => {
    if (e.type !== "event" || !e.issue || !e.state || !labels[e.state]) return;
    if (shown.current >= MAX) {
      setMore((n) => n + 1);
      return;
    }
    const toast: Toast = { key: ++seq.current, issueId: e.issueIds[0], state: e.state, issue: e.issue };
    shown.current++;
    timers.current.set(toast.key, setTimeout(() => dismiss(toast.key), TTL));
    setToasts((ts) => [...ts, toast]);
  });

  // The overflow counter disappears together with the last toast.
  useEffect(() => {
    if (toasts.length === 0) setMore(0);
  }, [toasts.length]);

  if (toasts.length === 0) return null;
  return (
    <div className="pointer-events-none fixed inset-x-4 bottom-4 z-40 flex flex-col items-end gap-2 sm:left-auto sm:w-96" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.key} className="pointer-events-auto flex w-full items-start gap-3 rounded-xl border border-line bg-surface p-3 shadow-xl">
          <span className="mt-1.5">
            <LevelDot level={t.issue.level} />
          </span>
          <Link to={to(`/issues/${t.issueId}`)} onClick={() => dismiss(t.key)} className="min-w-0 flex-1">
            <div className="text-xs text-muted">
              <span className={t.state === "new" ? "font-medium text-primary" : "font-medium text-danger"}>{labels[t.state]}</span> · {t.issue.project} ·{" "}
              <span className="font-mono">{t.issue.shortId}</span>
            </div>
            <div className="truncate text-sm font-medium">{t.issue.title}</div>
          </Link>
          <button onClick={() => dismiss(t.key)} className="rounded-md p-1 text-faint hover:bg-surface-2 hover:text-fg cursor-pointer" aria-label="Dismiss">
            <X className="size-3.5" />
          </button>
        </div>
      ))}
      {more > 0 && (
        <Link to={to("/issues?sort=new")} className="pointer-events-auto rounded-lg border border-line bg-surface px-3 py-1.5 text-xs text-muted shadow hover:text-fg">
          +{more} more
        </Link>
      )}
    </div>
  );
}
