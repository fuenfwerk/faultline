import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { Bug, ChevronLeft, ChevronRight, Clock, Merge, Star, UserRound, Users } from "lucide-react";
import { api, type Issue, type IssueUpdate } from "../lib/api";
import { IgnoreButton, ResolveButton, SubstatusBadge, UnresolveButton } from "../components/IssueActions";
import { useIssuePreview } from "../components/IssuePreview";
import AssigneePicker, { assigneeValue, useAssignees } from "../components/Assignee";
import Menu from "../components/Menu";
import { useApi, useProjects, useQueryState } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import { cn, compact, timeAgo } from "../lib/format";
import ProjectSelect from "../components/ProjectSelect";
import ProjectAvatar from "../components/ProjectAvatar";
import { Bars, Button, Card, Empty, ErrorBox, LevelDot, Loading, PageHeader, Segmented, confirmDialog } from "../components/ui";
import SearchBar from "../components/SearchBar";
import EnvironmentSelect from "../components/EnvironmentSelect";
import Dropdown from "../components/Dropdown";
import { useOrg } from "../lib/org";

const PAGE = 25;

export default function Issues() {
  const { to, api: orgApi } = useOrg();
  const navigate = useNavigate();
  const location = useLocation();
  const assignees = useAssignees();
  const projects = useProjects();
  // The issue list carries slug and name but not the logo version.
  const projectsById = useMemo(() => new Map(projects.map((p) => [p.id, p])), [projects]);
  const [project, setProject] = useQueryState("project");
  const [status, setStatus] = useQueryState("status", "unresolved");
  const [sort, setSort] = useQueryState("sort", "last_seen");
  const [period, setPeriod] = useQueryState("period", "");
  const [query, setQuery] = useQueryState("query");
  const [page, setPage] = useQueryState("page", "0");
  const [environment, setEnvironment] = useQueryState("environment");
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);

  const path = useMemo(() => {
    const p = new URLSearchParams({ status, sort, limit: String(PAGE), offset: String(Number(page) * PAGE) });
    if (project) p.set("project", project);
    if (period) p.set("period", period);
    if (query) p.set("query", query);
    if (environment) p.set("environment", environment);
    return orgApi(`/issues?${p}`);
  }, [project, environment, status, sort, period, query, page, orgApi]);

  const { data, error, loading, reload, refresh } = useApi<{ issues: Issue[]; total: number }>(path);
  useLiveRefresh(() => true, refresh, 2000);
  useEffect(() => setSelected(new Set()), [path]);

  const issues = data?.issues ?? [];
  const preview = useIssuePreview(issues);
  // Issues that left the list (resolved, merged, deleted, live updates) are no longer selected.
  useEffect(() => {
    if (!data) return;
    const visible = new Set(data.issues.map((i) => i.id));
    setSelected((s) => {
      const kept = [...s].filter((id) => visible.has(id));
      return kept.length === s.size ? s : new Set(kept);
    });
  }, [data]);
  // One scale for all rows: 1.2K events must not look like 2K.
  const seriesMax = Math.max(1, ...issues.flatMap((i) => i.series ?? []));
  const allSelected = issues.length > 0 && issues.every((i) => selected.has(i.id));

  async function bulk(update: IssueUpdate) {
    setBusy(true);
    try {
      await api(orgApi("/issues"), { method: "PUT", body: { ids: [...selected], ...update } });
      reload();
    } catch (e) {
      alert(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function assign(id: number, assignee: string) {
    try {
      await api(orgApi("/issues"), { method: "PUT", body: { ids: [id], assignee } });
      refresh();
    } catch (e) {
      alert(e instanceof Error ? e.message : String(e));
    }
  }

  async function merge() {
    if (!(await confirmDialog({ title: `Merge ${selected.size} issues?`, message: "Events are moved into the issue with the most events; future events of all merged issues land there too.", confirmLabel: "Merge" }))) return;
    setBusy(true);
    try {
      const r = await api<{ id: number }>(orgApi("/issues/merge"), { method: "POST", body: { ids: [...selected] } });
      navigate(to(`/issues/${r.id}`));
    } catch (e) {
      alert(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const pageNum = Number(page);
  const totalPages = Math.ceil((data?.total ?? 0) / PAGE);

  return (
    <div>
      <PageHeader title="Issues" subtitle="Errors grouped by fingerprint across your projects." />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <ProjectSelect value={project} onChange={setProject} />
        <EnvironmentSelect value={environment} onChange={setEnvironment} project={project} />
        <Dropdown
          value={period}
          onChange={setPeriod}
          icon={<Clock className="size-4" />}
          options={[
            { value: "", label: "Any time" },
            { value: "1h", label: "Last hour" },
            { value: "24h", label: "Last 24 hours" },
            { value: "7d", label: "Last 7 days" },
            { value: "30d", label: "Last 30 days" },
          ]}
        />
        <div className="ml-auto">
          <Segmented
            value={status}
            onChange={setStatus}
            options={[
              { id: "unresolved", label: "Unresolved" },
              { id: "resolved", label: "Resolved" },
              { id: "ignored", label: "Ignored" },
              { id: "all", label: "All" },
            ]}
          />
        </div>
      </div>
      <div className="mb-4 flex flex-wrap items-start gap-2">
        <SearchBar value={query} onSearch={setQuery} project={project} />
        <Dropdown
          value={sort}
          onChange={setSort}
          prefix="Sort:"
          align="right"
          options={[
            { value: "last_seen", label: "Last seen" },
            { value: "first_seen", label: "First seen" },
            { value: "freq", label: "Events" },
            { value: "users", label: "Users" },
          ]}
        />
      </div>

      <ErrorBox error={error} />

      <Card className="overflow-hidden">
        <div className="flex h-12 items-center gap-3 border-b border-line bg-surface-2/50 px-4">
          <input
            type="checkbox"
            className="size-4 accent-primary"
            checked={allSelected}
            onChange={() => setSelected(allSelected ? new Set() : new Set(issues.map((i) => i.id)))}
          />
          {selected.size > 0 ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted">{selected.size} selected</span>
              <ResolveButton size="sm" primary={false} onUpdate={bulk} busy={busy} />
              <IgnoreButton size="sm" onUpdate={bulk} busy={busy} />
              <UnresolveButton size="sm" onUpdate={bulk} busy={busy} />
              <Menu
                trigger={() => (
                  <Button size="sm" disabled={busy}>
                    <UserRound className="size-3.5" /> Assign
                  </Button>
                )}
                width="w-64"
                items={[
                  { label: "Unassign", onClick: () => bulk({ assignee: "" }) },
                  "divider",
                  { header: "Members" },
                  ...assignees.users.map((u) => ({ label: u.name || u.email, description: u.name ? u.email : undefined, onClick: () => bulk({ assignee: `user:${u.id}` }) })),
                  { header: "Teams" },
                  ...assignees.teams.map((t) => ({ label: `#${t.slug}`, onClick: () => bulk({ assignee: `team:${t.id}` }) })),
                ]}
              />
              <Button size="sm" onClick={() => bulk({ bookmarked: true })} disabled={busy}>
                <Star className="size-3.5" /> Bookmark
              </Button>
              <Button size="sm" onClick={merge} disabled={busy || selected.size < 2} title="Merge into one issue">
                <Merge className="size-3.5" /> Merge
              </Button>
            </div>
          ) : (
            <>
              {/* Keeps the header aligned with the project avatar in each row. */}
              <span className="w-6 shrink-0" />
              <div className="grid flex-1 grid-cols-[1fr_auto] items-center gap-4 text-xs font-medium uppercase tracking-wide text-muted md:grid-cols-[1fr_140px_80px_70px_32px]">
              <span>Issue</span>
              <span className="hidden md:block">Last 24h</span>
              <span className="text-right">Events</span>
              <span className="hidden text-right md:block">Users</span>
              <span className="hidden md:block" />
              </div>
            </>
          )}
        </div>

        {loading && !data ? (
          <Loading />
        ) : issues.length === 0 ? (
          <Empty icon={<Bug className="size-5" />} title="No issues found">
            {status === "unresolved" ? "Nothing unresolved matches your filters. Nice!" : "Try adjusting your filters."}
          </Empty>
        ) : (
          <ul className={cn("divide-y divide-line transition-opacity", loading && "opacity-60")}>
            {issues.map((i) => (
              <li key={i.id} className="flex items-center gap-3 px-4 py-3 transition hover:bg-surface-2/60 has-[a[aria-describedby]]:bg-surface-2/60">
                <input
                  type="checkbox"
                  className="size-4 accent-primary"
                  checked={selected.has(i.id)}
                  onChange={() => {
                    const n = new Set(selected);
                    if (n.has(i.id)) n.delete(i.id);
                    else n.add(i.id);
                    setSelected(n);
                  }}
                />
                <span className="flex shrink-0" title={i.projectName}>
                  <ProjectAvatar
                    project={{ slug: i.projectSlug, name: i.projectName, logoVersion: projectsById.get(i.projectId)?.logoVersion ?? 0 }}
                    className="size-6 rounded-md text-[10px]"
                  />
                </span>
                <div className="grid min-w-0 flex-1 grid-cols-[1fr_auto] items-center gap-4 md:grid-cols-[1fr_140px_80px_70px_32px]">
                  <Link to={to(`/issues/${i.id}`)} state={{ list: location.pathname + location.search }} className="group min-w-0" {...preview.trigger(i.id)}>
                    <div className="flex items-center gap-2">
                      <LevelDot level={i.level} />
                      <span className="truncate font-medium group-hover:text-primary">{i.title}</span>
                      {i.isBookmarked && <Star className="size-3.5 shrink-0 fill-warn text-warn" />}
                      {!(i.substatus === "new" && i.hasSeen) && <SubstatusBadge substatus={i.substatus} />}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 pl-4 text-xs text-muted">
                      <span className="font-mono text-[11px] text-faint">{i.shortId}</span>
                      {i.culprit && <span className="max-w-md truncate">{i.culprit}</span>}
                      <span>·</span>
                      <span title={i.lastSeen}>{timeAgo(i.lastSeen)}</span>
                      <span>–</span>
                      <span title={i.firstSeen}>{timeAgo(i.firstSeen).replace(" ago", " old")}</span>
                      {i.status !== "unresolved" && <span className="rounded bg-surface-2 px-1.5 capitalize">{i.status}</span>}
                    </div>
                  </Link>
                  <Bars data={i.series ?? []} max={seriesMax} height={28} className="hidden md:flex" />
                  <span className="text-right text-sm font-medium tabular-nums">{compact(i.count)}</span>
                  <span className="hidden items-center justify-end gap-1 text-sm tabular-nums text-muted md:flex">
                    <Users className="size-3.5" />
                    {compact(i.userCount)}
                  </span>
                  <span className="hidden justify-end md:flex">
                    <AssigneePicker
                      value={assigneeValue(i.assignedUser, i.assignedTeam)}
                      compact={{ user: i.assignedUser, team: i.assignedTeam }}
                      projectId={i.projectId}
                      onChange={(v) => assign(i.id, v)}
                    />
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
        {totalPages > 1 && (
          <div className="flex items-center justify-between border-t border-line px-4 py-2.5 text-xs text-muted">
            <span>
              {pageNum * PAGE + 1}–{Math.min((pageNum + 1) * PAGE, data!.total)} of {data!.total}
            </span>
            <div className="flex gap-1">
              <Button size="sm" variant="ghost" disabled={pageNum === 0} onClick={() => setPage(String(pageNum - 1))}>
                <ChevronLeft className="size-4" />
              </Button>
              <Button size="sm" variant="ghost" disabled={pageNum + 1 >= totalPages} onClick={() => setPage(String(pageNum + 1))}>
                <ChevronRight className="size-4" />
              </Button>
            </div>
          </div>
        )}
      </Card>
      {preview.card}
    </div>
  );
}
