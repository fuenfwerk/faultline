import { useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { ArrowDown, ArrowLeft, ArrowUp, Bell, BellOff, ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, MessageSquare, MessageSquareText, MoreHorizontal, Star, Trash2 } from "lucide-react";
import { api, type Attachment, type EventSummary, type FullEvent, type Issue, type IssueUpdate, type TagSummary } from "../lib/api";
import { IgnoreButton, ResolveButton, SubstatusBadge, UnresolveButton } from "../components/IssueActions";
import AssigneePicker, { assigneeValue } from "../components/Assignee";
import ActivityFeed from "../components/ActivityFeed";
import { useApi } from "../lib/hooks";
import Menu from "../components/Menu";
import { useLiveRefresh } from "../lib/live";
import { compact, fmtDate, timeAgo } from "../lib/format";
import EventView from "../components/EventView";
import { Bars, Button, Card, CardHeader, Empty, ErrorBox, LevelBadge, Loading, Segmented, StatusBadge, Tabs, confirmDialog } from "../components/ui";
import { useOrg } from "../lib/org";

type IssueResponse = {
  issue: Issue;
  hourly: number[];
  weekly: number[];
  daily: number[];
  commentCount: number;
  tags: TagSummary[];
  userReports: { id: number; eventId: string | null; name: string; email: string; comments: string; createdAt: string }[];
};

type EventResponse = { event: FullEvent; prev: string | null; next: string | null; attachments: Attachment[] };

export default function IssueDetail() {
  const { id, eventId } = useParams();
  const navigate = useNavigate();
  const { to } = useOrg();
  const location = useLocation();
  const listState = location.state as { list?: string } | null;
  const back = listState?.list ?? to("/issues");
  const [tab, setTab] = useState<"details" | "events" | "activity" | "feedback">("details");
  const [activityKey, setActivityKey] = useState(0);
  const [commentFocus, setCommentFocus] = useState(0);
  const [range, setRange] = useState<"24h" | "7d" | "30d">("24h");
  const { data, error, loading, setData, refresh } = useApi<IssueResponse>(`/issues/${id}`);
  const ev = useApi<EventResponse>(`/issues/${id}/events/${eventId ?? "latest"}`);
  const [busy, setBusy] = useState(false);
  // Counts, chart and status follow new events and changes by others; the shown event stays put.
  useLiveRefresh(
    (e) => e.issueIds.includes(Number(id)),
    () => {
      refresh();
      setActivityKey((k) => k + 1);
    },
  );

  if (loading && !data) return <Loading />;
  if (error || !data) return <ErrorBox error={error ?? "Issue not found"} />;
  const { issue } = data;

  async function update(body: IssueUpdate) {
    setBusy(true);
    try {
      const updated = await api<Issue>(`/issues/${issue.id}`, { method: "PUT", body });
      setData({ ...data!, issue: updated });
      setActivityKey((k) => k + 1);
    } catch (e) {
      alert(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (
      !(await confirmDialog({
        title: `Delete ${issue.shortId}?`,
        message: "The issue and all of its events are deleted permanently. New events with the same fingerprint will open a new issue.",
        confirmLabel: "Delete issue",
        danger: true,
      }))
    )
      return;
    await api(`/issues/${issue.id}`, { method: "DELETE" });
    navigate(back);
  }

  const go = (eid: string | null | undefined) => eid && navigate(to(`/issues/${issue.id}/events/${eid}`), { state: listState });
  const series = { "24h": data.hourly, "7d": data.weekly, "30d": data.daily }[range];

  return (
    <div>
      <Link to={back} className="mb-4 inline-flex items-center gap-1 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" /> Issues
      </Link>

      <header className="mb-6">
        <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-muted">
          <LevelBadge level={issue.level} />
          <StatusBadge status={issue.status} />
          <SubstatusBadge substatus={issue.substatus} />
          <span className="font-mono">{issue.shortId}</span>
          <span>·</span>
          <Link to={to(`/issues?project=${issue.projectSlug}`)} className="hover:text-fg">
            {issue.projectName}
          </Link>
        </div>
        <h1 className="break-words text-2xl font-medium tracking-tight">{issue.title}</h1>
        {issue.culprit && <p className="mt-1 break-all font-mono text-sm text-muted">{issue.culprit}</p>}
        {issue.status !== "unresolved" && <StatusDetail issue={issue} />}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-y border-line py-3">
          <div className="flex flex-wrap items-center gap-2">
            {issue.status === "unresolved" ? (
              <>
                <ResolveButton onUpdate={update} busy={busy} latestRelease={issue.lastRelease} />
                <IgnoreButton onUpdate={update} busy={busy} />
              </>
            ) : (
              <UnresolveButton onUpdate={update} busy={busy} label={issue.status === "ignored" ? "Unignore" : "Unresolve"} />
            )}
            <AssigneePicker value={assigneeValue(issue.assignedUser, issue.assignedTeam)} projectId={issue.projectId} onChange={(v) => update({ assignee: v })} />
          </div>
          <div className="flex items-center gap-0.5">
            <Button variant="ghost" title={issue.isBookmarked ? "Remove bookmark" : "Bookmark"} onClick={() => update({ bookmarked: !issue.isBookmarked })}>
              <Star className={issue.isBookmarked ? "size-4 fill-warn text-warn" : "size-4"} />
            </Button>
            <Button variant="ghost" title={issue.isSubscribed ? "Unsubscribe from notifications" : "Subscribe to notifications"} onClick={() => update({ subscribed: !issue.isSubscribed })}>
              {issue.isSubscribed ? <Bell className="size-4 text-primary" /> : <BellOff className="size-4" />}
            </Button>
            <Button
              variant="ghost"
              title="Comment"
              onClick={() => {
                setTab("activity");
                setCommentFocus((n) => n + 1);
              }}
            >
              <MessageSquare className="size-4" />
            </Button>
            <Menu
              align="right"
              width="w-48"
              trigger={() => (
                <Button variant="ghost" title="More">
                  <MoreHorizontal className="size-4" />
                </Button>
              )}
              items={[{ label: "Delete issue", icon: <Trash2 className="size-4" />, danger: true, onClick: remove }]}
            />
          </div>
        </div>
      </header>

      <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
        <div className="min-w-0 space-y-4">
          <Tabs
            value={tab}
            onChange={setTab}
            tabs={[
              { id: "details", label: "Details" },
              { id: "events", label: `Events (${compact(issue.count)})` },
              { id: "activity", label: data.commentCount ? `Comments & activity (${data.commentCount})` : "Comments & activity" },
              { id: "feedback", label: `User Feedback (${data.userReports.length})` },
            ]}
          />

          {tab === "details" && (
            <>
              {ev.data && (
                <Card className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                  <div className="min-w-0 text-sm">
                    <span className="text-muted">Event </span>
                    <span className="font-mono text-xs">{ev.data.event.eventId.slice(0, 12)}</span>
                    <span className="text-muted"> · {fmtDate(ev.data.event.timestamp)}</span>
                    {ev.data.event.release && <span className="text-muted"> · {ev.data.event.release}</span>}
                    {ev.data.event.environment && <span className="text-muted"> · {ev.data.event.environment}</span>}
                  </div>
                  <div className="flex gap-1">
                    <Button size="sm" variant="ghost" title="Oldest" onClick={() => go("oldest")} disabled={!ev.data.prev}>
                      <ChevronsLeft className="size-4" />
                    </Button>
                    <Button size="sm" variant="ghost" title="Older" onClick={() => go(ev.data!.prev)} disabled={!ev.data.prev}>
                      <ChevronLeft className="size-4" />
                    </Button>
                    <Button size="sm" variant="ghost" title="Newer" onClick={() => go(ev.data!.next)} disabled={!ev.data.next}>
                      <ChevronRight className="size-4" />
                    </Button>
                    <Button size="sm" variant="ghost" title="Latest" onClick={() => go("latest")} disabled={!ev.data.next}>
                      <ChevronsRight className="size-4" />
                    </Button>
                  </div>
                </Card>
              )}
              {ev.loading && !ev.data ? <Loading /> : ev.error ? <ErrorBox error={ev.error} /> : ev.data && <EventView data={ev.data.event.data} attachments={ev.data.attachments} />}
            </>
          )}

          {tab === "events" && <EventList issueId={issue.id} onSelect={(eid) => { setTab("details"); go(eid); }} />}

          {tab === "activity" && <ActivityFeed issueId={issue.id} refreshKey={activityKey} focusKey={commentFocus} onCommented={refresh} />}

          {tab === "feedback" && (
            <Card>
              {data.userReports.length === 0 ? (
                <Empty icon={<MessageSquareText className="size-5" />} title="No user feedback">
                  Feedback submitted via the SDK's feedback widget or user report API shows up here.
                </Empty>
              ) : (
                <ul className="divide-y divide-line">
                  {data.userReports.map((r) => (
                    <li key={r.id} className="px-4 py-3">
                      <div className="flex items-center justify-between gap-2 text-sm">
                        <span className="font-medium">
                          {r.name || "Anonymous"} {r.email && <span className="font-normal text-muted">&lt;{r.email}&gt;</span>}
                        </span>
                        <span className="text-xs text-muted">{timeAgo(r.createdAt)}</span>
                      </div>
                      <p className="mt-1 whitespace-pre-wrap text-sm">{r.comments}</p>
                      {r.eventId && (
                        <button onClick={() => { setTab("details"); go(r.eventId); }} className="mt-1 font-mono text-xs text-primary hover:underline cursor-pointer">
                          event {r.eventId.slice(0, 12)}
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          )}
        </div>

        <aside className="space-y-4">
          <Card>
            <div className="grid grid-cols-2 divide-x divide-line border-b border-line">
              <div className="px-4 py-3">
                <div className="text-xs text-muted">Events</div>
                <div className="text-xl font-semibold tabular-nums">{compact(issue.count)}</div>
              </div>
              <div className="px-4 py-3">
                <div className="text-xs text-muted">Users</div>
                <div className="text-xl font-semibold tabular-nums">{compact(issue.userCount)}</div>
              </div>
            </div>
            <div className="p-4">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-xs font-medium text-muted">Frequency</span>
                <Segmented value={range} onChange={setRange} options={[{ id: "24h", label: "24h" }, { id: "7d", label: "7d" }, { id: "30d", label: "30d" }]} />
              </div>
              <Bars data={series} height={56} />
            </div>
            <dl className="space-y-2 border-t border-line px-4 py-3 text-sm">
              <Row label="First seen" value={<span title={fmtDate(issue.firstSeen)}>{timeAgo(issue.firstSeen)}</span>} />
              <Row label="Last seen" value={<span title={fmtDate(issue.lastSeen)}>{timeAgo(issue.lastSeen)}</span>} />
              {issue.firstRelease && <Row label="First release" value={<span className="font-mono text-xs">{issue.firstRelease}</span>} />}
              {issue.lastRelease && <Row label="Last release" value={<span className="font-mono text-xs">{issue.lastRelease}</span>} />}
            </dl>
          </Card>

          <Card>
            <CardHeader title="Tags" />
            <div className="space-y-4 p-4">
              {data.tags.length === 0 && <p className="text-sm text-muted">No tags.</p>}
              {data.tags
                .filter((t) => t.key !== "level")
                .map((t) => (
                  <div key={t.key}>
                    <div className="mb-1 text-xs font-medium text-muted">{t.key}</div>
                    <div className="space-y-1">
                      {t.topValues.slice(0, 4).map((v) => {
                        const pct = Math.round((v.count / t.totalValues) * 100);
                        return (
                          <div key={v.value} className="relative overflow-hidden rounded-md bg-surface-2 text-xs" title={`${v.value}: ${v.count}`}>
                            <div className="absolute inset-y-0 left-0 bg-primary/15" style={{ width: `${pct}%` }} />
                            <div className="relative flex justify-between gap-2 px-2 py-1">
                              <span className="truncate">{v.value}</span>
                              <span className="text-muted tabular-nums">{pct}%</span>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
            </div>
          </Card>
        </aside>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <dt className="text-muted">{label}</dt>
      <dd className="truncate">{value}</dd>
    </div>
  );
}

type EventSort = "time" | "release" | "environment" | "user";

function EventList({ issueId, onSelect }: { issueId: number; onSelect: (eid: string) => void }) {
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState<{ key: EventSort; order: "asc" | "desc" }>({ key: "time", order: "desc" });
  const { data, loading, error } = useApi<{ events: EventSummary[]; total: number }>(
    `/issues/${issueId}/events?limit=50&offset=${offset}&sort=${sort.key}&order=${sort.order}`,
  );
  // Same column: flip the direction. New column: newest first for time, A to Z otherwise.
  const sortBy = (key: EventSort) => {
    setSort(sort.key === key ? { key, order: sort.order === "asc" ? "desc" : "asc" } : { key, order: key === "time" ? "desc" : "asc" });
    setOffset(0);
  };
  const header = (key: EventSort, label: string) => (
    <th className="px-4 py-2.5 font-medium" aria-sort={sort.key === key ? (sort.order === "asc" ? "ascending" : "descending") : undefined}>
      <button type="button" className={`inline-flex items-center gap-1 uppercase tracking-wide hover:text-fg ${sort.key === key ? "text-fg" : ""}`} onClick={() => sortBy(key)}>
        {label}
        {sort.key === key && (sort.order === "asc" ? <ArrowUp className="size-3.5" /> : <ArrowDown className="size-3.5" />)}
      </button>
    </th>
  );
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  return (
    <Card className="overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b border-line bg-surface-2/50 text-left text-xs uppercase tracking-wide text-muted">
            <tr>
              <th className="px-4 py-2.5 font-medium">Event</th>
              {header("time", "Time")}
              {header("release", "Release")}
              {header("environment", "Env")}
              {header("user", "User")}
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {data?.events.map((e) => (
              <tr key={e.id} onClick={() => onSelect(e.eventId)} className="cursor-pointer hover:bg-surface-2/60">
                <td className="px-4 py-2.5 font-mono text-xs text-primary">{e.eventId.slice(0, 12)}</td>
                <td className="whitespace-nowrap px-4 py-2.5 text-muted">{fmtDate(e.timestamp)}</td>
                <td className="px-4 py-2.5 font-mono text-xs">{e.release || "—"}</td>
                <td className="px-4 py-2.5">{e.environment || "—"}</td>
                <td className="max-w-48 truncate px-4 py-2.5 text-muted">{e.user || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data && data.total > 50 && (
        <div className="flex items-center justify-between border-t border-line px-4 py-2.5 text-xs text-muted">
          <span>
            {offset + 1}–{Math.min(offset + 50, data.total)} of {data.total}
          </span>
          <div className="flex gap-1">
            <Button size="sm" variant="ghost" disabled={offset === 0} onClick={() => setOffset(offset - 50)}>
              <ChevronLeft className="size-4" />
            </Button>
            <Button size="sm" variant="ghost" disabled={offset + 50 >= data.total} onClick={() => setOffset(offset + 50)}>
              <ChevronRight className="size-4" />
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}

function StatusDetail({ issue }: { issue: Issue }) {
  let text = "";
  if (issue.status === "resolved") {
    if (issue.resolvedMode === "in_next_release") text = `Resolved in the next release${issue.resolvedRelease ? ` (after ${issue.resolvedRelease})` : ""}`;
    else if (issue.resolvedMode === "in_release") text = `Resolved in release ${issue.resolvedRelease ?? ""}`;
    else text = "Resolved — new events will mark it as regressed";
  } else if (issue.status === "ignored") {
    if (issue.ignoreUntil) text = `Ignored until ${fmtDate(issue.ignoreUntil)}`;
    else if (issue.ignoreCount) text = `Ignored until it occurs ${issue.ignoreCount} more times`;
    else text = "Ignored forever";
  }
  return <p className="mt-1.5 text-xs text-muted">{text}</p>;
}
