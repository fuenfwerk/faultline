import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { CornerDownLeft, Search, Tag, X } from "lucide-react";
import { api } from "../lib/api";
import { useOrg } from "../lib/org";
import { cn } from "../lib/format";

type Suggestion = { kind: "key" | "value" | "example"; text: string; insert: string; hint?: string; count?: number };

const builtinKeys: { key: string; hint: string }[] = [
  { key: "is", hint: "unresolved, resolved, ignored" },
  { key: "level", hint: "fatal, error, warning, info, debug" },
  { key: "environment", hint: "events from an environment" },
  { key: "release", hint: "events from a release (or latest)" },
  { key: "user", hint: "any user identifier" },
  { key: "user.email", hint: "user e-mail" },
  { key: "user.id", hint: "user id" },
  { key: "project", hint: "project slug" },
  { key: "has", hint: "events that have a tag" },
  { key: "error.type", hint: "exception type, wildcards allowed" },
  { key: "error.value", hint: "exception message" },
  { key: "message", hint: "event message text" },
  { key: "culprit", hint: "culprit / transaction" },
  { key: "firstSeen", hint: "-24h, +7d, >2026-01-31" },
  { key: "lastSeen", hint: "-1h, -7d" },
  { key: "times_seen", hint: ">10" },
];

const examples: { q: string; hint: string }[] = [
  { q: "is:unresolved level:error", hint: "open errors" },
  { q: "environment:production firstSeen:-24h", hint: "new in prod today" },
  { q: "browser.name:Chrome !handled:yes", hint: "unhandled in Chrome" },
  { q: 'error.type:TypeError "undefined"', hint: "type + phrase" },
  { q: "user.email:*@example.com", hint: "wildcards" },
  { q: "has:release !has:user", hint: "presence checks" },
];

/** Splits into tokens while keeping quoted parts together; returns [start, end) offsets. */
function tokenRanges(s: string): [number, number][] {
  const out: [number, number][] = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && s[i] === " ") i++;
    if (i >= s.length) break;
    const start = i;
    let quoted = false;
    while (i < s.length && (quoted || s[i] !== " ")) {
      if (s[i] === '"') quoted = !quoted;
      i++;
    }
    out.push([start, i]);
  }
  return out;
}

function Highlighted({ text }: { text: string }) {
  const parts: ReactNode[] = [];
  let last = 0;
  tokenRanges(text).forEach(([a, b], idx) => {
    if (a > last) parts.push(<span key={`s${idx}`}>{text.slice(last, a)}</span>);
    const tok = text.slice(a, b);
    const neg = tok.startsWith("!");
    const body = neg ? tok.slice(1) : tok;
    const colon = body.startsWith('"') ? -1 : body.indexOf(":");
    if (colon > 0) {
      parts.push(
        <span key={idx} className={cn("-mx-px rounded px-px", neg ? "bg-danger/15" : "bg-primary/12")}>
          {neg && <span className="text-danger">!</span>}
          <span className={neg ? "text-danger" : "text-primary"}>{body.slice(0, colon + 1)}</span>
          <span>{body.slice(colon + 1)}</span>
        </span>,
      );
    } else {
      parts.push(<span key={idx}>{tok}</span>);
    }
    last = b;
  });
  if (last < text.length) parts.push(<span key="tail">{text.slice(last)}</span>);
  return <>{parts}</>;
}

export default function SearchBar({
  value,
  onSearch,
  project,
  placeholder = "Search issues… e.g. is:unresolved level:error browser.name:Chrome",
}: {
  value: string;
  onSearch: (q: string) => void;
  project?: string;
  placeholder?: string;
}) {
  const { api: orgApi } = useOrg();
  const [draft, setDraft] = useState(value);
  const [cursor, setCursor] = useState(0);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [tagKeys, setTagKeys] = useState<{ key: string; count: number }[]>([]);
  const [values, setValues] = useState<Suggestion[]>([]);
  const inputRef = useRef<HTMLInputElement>(null);
  const backdropRef = useRef<HTMLSpanElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);

  // Trailing space so typing after an existing query starts a new token instead of extending the last one.
  const withSpace = (q: string) => (q ? `${q} ` : "");
  useEffect(() => setDraft(withSpace(value)), [value]);

  const projectQS = project ? `?project=${encodeURIComponent(project)}` : "";
  useEffect(() => {
    api<{ key: string; count: number }[]>(orgApi(`/tags${projectQS}`))
      .then(setTagKeys)
      .catch(() => setTagKeys([]));
  }, [orgApi, projectQS]);

  useEffect(() => {
    const close = (e: MouseEvent) => boxRef.current && !boxRef.current.contains(e.target as Node) && setOpen(false);
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, []);

  // Token under the cursor.
  const current = useMemo(() => {
    const ranges = tokenRanges(draft);
    const r = ranges.find(([a, b]) => cursor >= a && cursor <= b) ?? [cursor, cursor];
    const tok = draft.slice(r[0], r[1]);
    const neg = tok.startsWith("!");
    const body = neg ? tok.slice(1) : tok;
    const colon = body.startsWith('"') ? -1 : body.indexOf(":");
    return { range: r as [number, number], neg, key: colon > 0 ? body.slice(0, colon) : null, text: colon > 0 ? body.slice(colon + 1).replace(/^"|"$/g, "") : body };
  }, [draft, cursor]);

  // Fetch value suggestions for "key:" tokens.
  useEffect(() => {
    if (!open || !current.key) {
      setValues([]);
      return;
    }
    const key = current.key;
    const t = setTimeout(() => {
      const qs = new URLSearchParams({ query: current.text });
      if (project) qs.set("project", project);
      api<{ value: string; count: number }[]>(orgApi(`/tags/${encodeURIComponent(key)}/values?${qs}`))
        .then((vs) =>
          setValues(
            vs.map((v) => ({
              kind: "value",
              text: v.value,
              insert: `${current.neg ? "!" : ""}${key}:${/\s/.test(v.value) ? `"${v.value}"` : v.value}`,
              count: v.count || undefined,
            })),
          ),
        )
        .catch(() => setValues([]));
    }, 120);
    return () => clearTimeout(t);
  }, [open, current.key, current.text, current.neg, orgApi, project]);

  const suggestions: Suggestion[] = useMemo(() => {
    if (current.key) return values;
    const prefix = current.text.toLowerCase();
    if (!draft.trim() && !prefix) {
      return examples.map((e) => ({ kind: "example", text: e.q, insert: e.q, hint: e.hint }));
    }
    if (!prefix) return [];
    const neg = current.neg ? "!" : "";
    const seen = new Set<string>();
    const out: Suggestion[] = [];
    for (const k of builtinKeys) {
      if (k.key.toLowerCase().startsWith(prefix)) {
        seen.add(k.key.toLowerCase());
        out.push({ kind: "key", text: `${k.key}:`, insert: `${neg}${k.key}:`, hint: k.hint });
      }
    }
    for (const k of tagKeys) {
      if (!seen.has(k.key.toLowerCase()) && k.key.toLowerCase().includes(prefix)) {
        out.push({ kind: "key", text: `${k.key}:`, insert: `${neg}${k.key}:`, hint: "tag", count: k.count });
      }
    }
    return out.slice(0, 12);
  }, [current, values, tagKeys, draft]);

  useEffect(() => setActive(0), [suggestions.length, current.key]);

  function apply(s: Suggestion) {
    if (s.kind === "example") {
      setDraft(withSpace(s.insert));
      onSearch(s.insert);
      setOpen(false);
      return;
    }
    const [a, b] = current.range;
    const after = draft.slice(b);
    const sep = s.kind === "value" && !after.startsWith(" ") ? " " : "";
    const next = draft.slice(0, a) + s.insert + sep + after;
    const pos = a + s.insert.length + sep.length;
    setDraft(next);
    requestAnimationFrame(() => {
      inputRef.current?.focus();
      inputRef.current?.setSelectionRange(pos, pos);
      setCursor(pos);
    });
    if (s.kind === "value") {
      onSearch(next.trim());
      setOpen(false);
    }
  }

  function onKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "ArrowDown" && suggestions.length) {
      e.preventDefault();
      setOpen(true);
      setActive((a) => (a + 1) % suggestions.length);
    } else if (e.key === "ArrowUp" && suggestions.length) {
      e.preventDefault();
      setActive((a) => (a - 1 + suggestions.length) % suggestions.length);
    } else if ((e.key === "Tab" || e.key === "Enter") && open && suggestions[active] && suggestions[active].kind !== "example") {
      e.preventDefault();
      apply(suggestions[active]);
    } else if (e.key === "Enter") {
      e.preventDefault();
      setOpen(false);
      onSearch(draft.trim());
    } else if (e.key === "Escape") {
      setOpen(false);
    }
  }

  // Shift the highlight layer by the input's scroll offset. A transform (instead of scrollLeft on the
  // backdrop) can't be clamped differently than the input's own scroll range.
  const syncScroll = () => {
    if (backdropRef.current && inputRef.current) backdropRef.current.style.transform = `translateX(${-inputRef.current.scrollLeft}px)`;
  };
  useLayoutEffect(syncScroll, [draft, cursor]);

  return (
    <div ref={boxRef} className="relative min-w-64 flex-1">
      <Search className="pointer-events-none absolute left-3 top-1/2 z-10 size-4 -translate-y-1/2 text-faint" />
      <div className="relative h-9 rounded-lg border border-line bg-surface transition focus-within:border-primary focus-within:ring-3 focus-within:ring-primary/15">
        <div aria-hidden className="pointer-events-none absolute inset-0 overflow-hidden whitespace-pre py-2 pl-9 pr-16 text-sm leading-5 text-fg">
          <span ref={backdropRef} className="inline-block">
            <Highlighted text={draft} />
          </span>
        </div>
        <input
          ref={inputRef}
          value={draft}
          spellCheck={false}
          autoComplete="off"
          placeholder={placeholder}
          onChange={(e) => {
            setDraft(e.target.value);
            setCursor(e.target.selectionStart ?? e.target.value.length);
            setOpen(true);
          }}
          onSelect={(e) => setCursor(e.currentTarget.selectionStart ?? 0)}
          onFocus={() => setOpen(true)}
          onKeyDown={onKeyDown}
          onScroll={syncScroll}
          className="relative h-full w-full bg-transparent py-2 pl-9 pr-16 text-sm leading-5 text-transparent caret-[var(--fg)] outline-none placeholder:text-faint selection:bg-primary/30 selection:text-transparent"
        />
        <div className="absolute right-1.5 top-1/2 flex -translate-y-1/2 items-center gap-1">
          {draft && (
            <button
              type="button"
              title="Clear"
              onClick={() => {
                setDraft("");
                onSearch("");
                inputRef.current?.focus();
              }}
              className="rounded p-1 text-faint hover:text-fg cursor-pointer"
            >
              <X className="size-3.5" />
            </button>
          )}
          <kbd className="hidden rounded border border-line px-1 text-[10px] text-faint sm:block">
            <CornerDownLeft className="inline size-2.5" />
          </kbd>
        </div>
      </div>
      {open && suggestions.length > 0 && (
        <div className="absolute inset-x-0 top-full z-40 mt-1 max-h-80 overflow-y-auto rounded-xl border border-line bg-surface p-1 shadow-xl scrollbar-thin">
          {suggestions[0]?.kind === "example" && <div className="px-2.5 py-1.5 text-[11px] font-medium uppercase tracking-wide text-faint">Try a search</div>}
          {current.key && <div className="px-2.5 py-1.5 text-[11px] font-medium uppercase tracking-wide text-faint">Values for {current.key}</div>}
          {suggestions.map((s, i) => (
            <button
              key={s.kind + s.insert}
              type="button"
              onMouseEnter={() => setActive(i)}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => apply(s)}
              className={cn("flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-sm cursor-pointer", i === active && "bg-surface-2")}
            >
              {s.kind === "key" ? <Tag className="size-3.5 text-primary" /> : <span className="size-3.5" />}
              <span className={cn("min-w-0 flex-1 truncate font-mono text-xs", s.kind === "key" && "text-primary")}>{s.text}</span>
              {s.hint && <span className="truncate text-xs text-muted">{s.hint}</span>}
              {s.count != null && <span className="text-xs tabular-nums text-faint">{s.count}</span>}
            </button>
          ))}
          <div className="mt-1 border-t border-line px-2.5 pt-1.5 pb-1 text-[11px] text-faint">
            <kbd>↑↓</kbd> navigate · <kbd>Tab</kbd> complete · <kbd>Enter</kbd> search · prefix <code className="text-danger">!</code> to negate · <code>*</code> wildcard
          </div>
        </div>
      )}
    </div>
  );
}
