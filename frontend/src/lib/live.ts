import { useEffect, useRef } from "react";
import { useOrg } from "./org";

/** A hint from the server that something changed; the UI refetches what it shows. */
export type LiveEvent = {
  /** event: new event stored · issue: issue changed or deleted · resync: stream reconnected, events may be missed */
  type: "event" | "issue" | "resync";
  projectId: number;
  issueIds: number[];
  state?: "new" | "regression" | "reappeared" | "ongoing";
  /** Present when the event changed the issue's state (new, regression, reappeared). */
  issue?: { shortId: string; title: string; level: string; project: string };
};

type Listener = (e: LiveEvent) => void;

// One EventSource per organization, shared by all components.
let source: EventSource | null = null;
let sourceOrg = "";
const listeners = new Set<Listener>();

function connect(org: string) {
  if (source && sourceOrg === org) return;
  source?.close();
  sourceOrg = org;
  let failed = false;
  const es = new EventSource(`/ui-api/orgs/${org}/live`);
  es.onmessage = (m) => {
    let ev: LiveEvent;
    try {
      ev = JSON.parse(m.data);
    } catch {
      return;
    }
    listeners.forEach((l) => l(ev));
  };
  es.onerror = () => {
    failed = true; // EventSource reconnects by itself
  };
  es.onopen = () => {
    if (failed) listeners.forEach((l) => l({ type: "resync", projectId: 0, issueIds: [] }));
    failed = false;
  };
  source = es;
}

function subscribe(org: string, l: Listener) {
  listeners.add(l);
  connect(org);
  return () => {
    listeners.delete(l);
    if (listeners.size === 0) {
      source?.close();
      source = null;
    }
  };
}

/** Calls onEvent for every live event of the current organization. */
export function useLive(onEvent: Listener) {
  const { org } = useOrg();
  const ref = useRef(onEvent);
  ref.current = onEvent;
  useEffect(() => subscribe(org.slug, (e) => ref.current(e)), [org.slug]);
}

/**
 * Calls refresh when a matching live event arrives. Bursts are coalesced into
 * at most one refresh per `wait` ms, and hidden tabs refresh when shown again.
 */
export function useLiveRefresh(match: (e: LiveEvent) => boolean, refresh: () => void, wait = 1500) {
  const { org } = useOrg();
  const matchRef = useRef(match);
  const refreshRef = useRef(refresh);
  matchRef.current = match;
  refreshRef.current = refresh;

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let dirty = false;
    const run = () => {
      timer = undefined;
      if (document.hidden) {
        dirty = true;
        return;
      }
      refreshRef.current();
    };
    const onVisible = () => {
      if (!document.hidden && dirty) {
        dirty = false;
        refreshRef.current();
      }
    };
    document.addEventListener("visibilitychange", onVisible);
    const unsubscribe = subscribe(org.slug, (e) => {
      if (e.type !== "resync" && !matchRef.current(e)) return;
      timer ??= setTimeout(run, wait);
    });
    return () => {
      unsubscribe();
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [org.slug, wait]);
}
