import { useEffect, useId, useRef, useState, type FocusEvent, type PointerEvent } from "react";
import { createPortal } from "react-dom";
import { api, ApiError, type FullEvent, type Issue } from "../lib/api";
import { usePopoverPosition } from "../lib/popover";
import { eventPreview, type EventPreview, type PreviewRow } from "../lib/preview";

const OPEN_DELAY = 400;
// Also applies when switching rows, so the pointer can cross the next row on its way into the card.
const LEAVE_DELAY = 250;
// The card opens beside the pointer: moving straight on to the next row does not run into it.
const POINTER_GAP = 16;

type Cache = Map<number, { version: string; preview: Promise<EventPreview> }>;

function load(cache: Cache, issue: Issue): Promise<EventPreview> {
  const version = `${issue.lastSeen}:${issue.count}`;
  const hit = cache.get(issue.id);
  if (hit?.version === version) return hit.preview;
  // The list itself does not use this font; loading it late would resize the open card.
  const font = document.fonts.load('600 12px "IBM Plex Mono"').catch(() => []);
  const preview = api<{ event: FullEvent }>(`/issues/${issue.id}/events/latest`).then(async (r) => {
    await font;
    return eventPreview(r.event.data);
  });
  cache.set(issue.id, { version, preview });
  preview.catch(() => cache.get(issue.id)?.preview === preview && cache.delete(issue.id));
  return preview;
}

/** Hovercard for the rows of an issue list: spread trigger() on each issue link and render card once. */
export function useIssuePreview(issues: Issue[]) {
  const [open, setOpen] = useState<{ id: number; link: HTMLElement; x: number } | null>(null);
  const opening = useRef<number | undefined>(undefined);
  const closing = useRef<number | undefined>(undefined);
  const pointerX = useRef(0);
  const cache = useRef<Cache>(new Map());
  const cardId = useId();
  const issue = open && issues.find((i) => i.id === open.id);

  const stay = () => {
    clearTimeout(opening.current);
    clearTimeout(closing.current);
    closing.current = undefined;
  };
  const close = () => {
    stay();
    setOpen(null);
  };
  const leave = () => {
    clearTimeout(opening.current);
    // Not restarted by further rows, or a sweep would drag the open card along.
    closing.current ??= window.setTimeout(() => {
      closing.current = undefined;
      setOpen(null);
    }, LEAVE_DELAY);
  };
  const show = (id: number, link: HTMLElement) => {
    if (open?.id === id) return stay();
    clearTimeout(opening.current);
    opening.current = window.setTimeout(
      () => {
        stay();
        setOpen({ id, link, x: pointerX.current + POINTER_GAP });
      },
      open ? LEAVE_DELAY : OPEN_DELAY,
    );
  };
  useEffect(() => stay, []);
  useEffect(() => {
    if (!open) return;
    const esc = (e: KeyboardEvent) => e.key === "Escape" && close();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [open]);

  const trigger = (id: number) => ({
    "aria-describedby": issue?.id === id ? cardId : undefined,
    onPointerEnter: (e: PointerEvent<HTMLElement>) => {
      if (e.pointerType === "touch") return;
      pointerX.current = e.clientX;
      show(id, e.currentTarget);
    },
    onPointerMove: (e: PointerEvent<HTMLElement>) => {
      pointerX.current = e.clientX;
    },
    onPointerLeave: leave,
    onFocus: (e: FocusEvent<HTMLElement>) => {
      if (!e.currentTarget.matches(":focus-visible")) return;
      pointerX.current = e.currentTarget.getBoundingClientRect().left;
      show(id, e.currentTarget);
    },
    onBlur: close,
    onClick: close,
  });

  const card = issue && (
    <PreviewCard key={issue.id} id={cardId} issue={issue} link={open.link} x={open.x} cache={cache.current} onEnter={stay} onLeave={leave} />
  );
  return { trigger, card };
}

type CardProps = { id: string; issue: Issue; link: HTMLElement; x: number; cache: Cache; onEnter: () => void; onLeave: () => void };

function PreviewCard({ id, issue, link, x, cache, onEnter, onLeave }: CardProps) {
  const [preview, setPreview] = useState<EventPreview | null>(null);
  const [error, setError] = useState<unknown>(null);
  const cardRef = useRef<HTMLDivElement>(null);
  const linkRef = useRef(link);
  const pos = usePopoverPosition(true, linkRef, cardRef, { x, deps: [preview, error] });

  useEffect(() => {
    let cancelled = false;
    load(cache, issue)
      .then((p) => !cancelled && setPreview(p))
      .catch((e) => !cancelled && setError(e));
    return () => {
      cancelled = true;
    };
    // Only on opening: new events must not change the card while it is being read.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Nothing until the content is there: a card that grows would jump to the other side of the row.
  if (!preview && !error) return null;
  const type = preview ? preview.type : issue.metadata?.type;
  const message = preview ? preview.message : issue.metadata?.value;
  return createPortal(
    <div
      ref={cardRef}
      id={id}
      role="tooltip"
      style={{ ...pos, minWidth: undefined }}
      onPointerEnter={onEnter}
      onPointerLeave={onLeave}
      className="z-40 max-h-[calc(50vh-3.5rem)] w-[30rem] max-w-[calc(100vw-1rem)] space-y-2.5 overflow-y-auto rounded-xl border border-faint/50 bg-surface p-3 text-xs shadow-xl shadow-black/10 scrollbar-thin"
    >
      <div>
        <div className="flex items-baseline justify-between gap-3">
          <span className="min-w-0 break-words text-sm font-semibold">{type || (message ? "Message" : issue.title)}</span>
          <span className="shrink-0 text-[11px] text-faint">
            <span className="font-mono">{issue.shortId}</span> · latest event
          </span>
        </div>
        {message && <p className="mt-1 max-h-25 overflow-y-auto whitespace-pre-wrap break-words font-mono leading-5 text-muted scrollbar-thin">{message}</p>}
      </div>
      {!preview ? (
        <p className="text-muted">{error instanceof ApiError && error.status === 404 ? "No stored event." : "Could not load the latest event."}</p>
      ) : (
        <>
          {preview.rows.length > 0 && (
            <ol className="space-y-1 border-t border-line pt-2.5 font-mono leading-5">
              {preview.rows.map((r, i) => (
                <Row key={i} row={r} />
              ))}
            </ol>
          )}
          {preview.facts.length > 0 && (
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 border-t border-line pt-2.5">
              {preview.facts.map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-muted">{label}</dt>
                  <dd className="min-w-0 wrap-anywhere font-medium">{value}</dd>
                </div>
              ))}
            </dl>
          )}
        </>
      )}
    </div>,
    document.body,
  );
}

function Row({ row }: { row: PreviewRow }) {
  if ("folded" in row) {
    return (
      <li className="text-faint">
        {row.folded} {row.library ? "library" : "more"} {row.folded === 1 ? "frame" : "frames"}
      </li>
    );
  }
  return (
    <li>
      <div className="wrap-anywhere">
        <span className="font-semibold">
          {row.file}
          {row.line && `:${row.line}`}
        </span>
        {row.fn && (
          <>
            <span className="text-faint"> in </span>
            <span className="text-primary">{row.fn}</span>
          </>
        )}
      </div>
      {row.code && <div className="mt-1 truncate rounded-md bg-primary/15 px-2 py-0.5">{row.code}</div>}
    </li>
  );
}
