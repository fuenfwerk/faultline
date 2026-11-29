import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type Project } from "./api";
import { useOrg } from "./org";

export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState({ n: 0, silent: false });

  useEffect(() => {
    if (!path) return;
    let cancelled = false;
    if (!tick.silent) setLoading(true);
    api<T>(path)
      .then((d) => {
        if (!cancelled) {
          setData(d);
          setError(null);
        }
      })
      .catch((e) => !cancelled && setError(e))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [path, tick]);

  const reload = useCallback(() => setTick((t) => ({ n: t.n + 1, silent: false })), []);
  /** Refetches in the background without showing a loading state (live updates). */
  const refresh = useCallback(() => setTick((t) => ({ n: t.n + 1, silent: true })), []);
  return { data, error, loading, reload, refresh, setData };
}

const projectCache = new Map<string, Promise<Project[]>>();

export function invalidateProjects() {
  projectCache.clear();
}

export function useProjects() {
  const { org } = useOrg();
  const [projects, setProjects] = useState<Project[]>([]);
  useEffect(() => {
    let p = projectCache.get(org.slug);
    if (!p) {
      p = api<Project[]>(`/orgs/${org.slug}/projects`);
      projectCache.set(org.slug, p);
    }
    p.then(setProjects).catch(() => projectCache.delete(org.slug));
  }, [org.slug]);
  return projects;
}

/** A query-string backed piece of state (keeps filters shareable via URL). */
export function useQueryState(key: string, def = ""): [string, (v: string) => void] {
  const [params, setParams] = useSearchParams();
  const value = params.get(key) ?? def;
  const set = useCallback(
    (v: string) => {
      setParams(
        (p) => {
          const n = new URLSearchParams(p);
          if (v === def || v === "") n.delete(key);
          else n.set(key, v);
          if (key !== "page") n.delete("page");
          return n;
        },
        { replace: true },
      );
    },
    [key, def, setParams],
  );
  return [value, set];
}
