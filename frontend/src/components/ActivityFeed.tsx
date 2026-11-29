import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { AlertTriangle, CheckCircle2, EyeOff, GitMerge, MessageSquare, RotateCcw, Sparkles, Trash2, UserRound } from "lucide-react";
import { api, type UserRef } from "../lib/api";
import { useApi } from "../lib/hooks";
import { cn, fmtDate, timeAgo } from "../lib/format";
import { useSession } from "../App";
import { Avatar, useAssignees } from "./Assignee";
import { Button, Card, ErrorBox, Loading, confirmDialog } from "./ui";

type Activity = { id: number; type: string; data: Record<string, unknown>; user: UserRef | null; createdAt: string };

function describe(a: Activity): { icon: ReactNode; text: string } {
  const d = a.data;
  switch (a.type) {
    case "first_seen":
      return { icon: <Sparkles className="size-3.5 text-info" />, text: "First seen" };
    case "regression":
      return { icon: <AlertTriangle className="size-3.5 text-danger" />, text: `Regressed${d.release ? ` in ${d.release}` : ""}` };
    case "set_resolved":
      return {
        icon: <CheckCircle2 className="size-3.5 text-ok" />,
        text: d.mode === "in_next_release" ? "resolved this in the next release" : d.mode === "in_release" ? `resolved this in ${d.release || "the current release"}` : "resolved this",
      };
    case "set_unresolved":
      return { icon: <RotateCcw className="size-3.5 text-warn" />, text: d.reason ? `Unresolved: ${d.reason}` : "marked this unresolved" };
    case "set_ignored": {
      const m = Number(d.minutes || 0);
      const c = Number(d.count || 0);
      return { icon: <EyeOff className="size-3.5 text-muted" />, text: m ? `ignored this for ${m >= 60 ? `${m / 60}h` : `${m} min`}` : c ? `ignored this until ${c} more events` : "ignored this" };
    }
    case "assigned":
      return { icon: <UserRound className="size-3.5 text-primary" />, text: `assigned this to ${d.assignee}` };
    case "unassigned":
      return { icon: <UserRound className="size-3.5 text-muted" />, text: "unassigned this" };
    case "merge":
      return { icon: <GitMerge className="size-3.5 text-primary" />, text: `merged ${d.merged} issue(s) into this` };
  }
  return { icon: <MessageSquare className="size-3.5" />, text: a.type };
}

const mentionLabel = (u: UserRef) => u.name || u.email.split("@")[0];

/** Renders comment text with mentions highlighted. */
function CommentText({ text, mentions }: { text: string; mentions: UserRef[] }) {
  const labels = mentions.map((m) => "@" + mentionLabel(m)).sort((a, b) => b.length - a.length);
  if (labels.length === 0) return <>{text}</>;
  const re = new RegExp(`(${labels.map((l) => l.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`, "g");
  return (
    <>
      {text.split(re).map((part, i) =>
        labels.includes(part) ? (
          <span key={i} className="rounded bg-primary/10 px-0.5 font-medium text-primary">
            {part}
          </span>
        ) : (
          part
        ),
      )}
    </>
  );
}

export default function ActivityFeed({ issueId, refreshKey, focusKey = 0, onCommented }: { issueId: number; refreshKey: number; focusKey?: number; onCommented?: () => void }) {
  const { user } = useSession();
  const { data, loading, error, reload } = useApi<Activity[]>(`/issues/${issueId}/activity`);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [postError, setPostError] = useState<unknown>(null);

  const input = useRef<HTMLTextAreaElement>(null);
  const { users } = useAssignees();
  const [mentioned, setMentioned] = useState<UserRef[]>([]);
  // Open @-autocomplete: the query typed after "@" and where it starts.
  const [query, setQuery] = useState<{ text: string; start: number } | null>(null);
  const [active, setActive] = useState(0);
  const suggestions = query
    ? users.filter((u) => `${u.name} ${u.email}`.toLowerCase().includes(query.text.toLowerCase())).slice(0, 6)
    : [];

  function onInput(value: string, caret: number) {
    setText(value);
    const m = /(^|\s)@([^\s@]*)$/.exec(value.slice(0, caret));
    setQuery(m ? { text: m[2], start: caret - m[2].length - 1 } : null);
    setActive(0);
  }

  function insertMention(u: UserRef) {
    if (!query) return;
    const label = "@" + mentionLabel(u) + " ";
    const end = query.start + 1 + query.text.length;
    const next = text.slice(0, query.start) + label + text.slice(end);
    setText(next);
    setMentioned((m) => (m.some((x) => x.id === u.id) ? m : [...m, u]));
    setQuery(null);
    requestAnimationFrame(() => {
      input.current?.focus();
      input.current?.setSelectionRange(query.start + label.length, query.start + label.length);
    });
  }

  useEffect(() => {
    if (refreshKey) reload();
  }, [refreshKey, reload]);

  useEffect(() => {
    if (focusKey) input.current?.focus();
  }, [focusKey]);

  async function post(e: FormEvent) {
    e.preventDefault();
    if (!text.trim()) return;
    setBusy(true);
    setPostError(null);
    try {
      // Only mentions still present in the text count.
      const mentions = mentioned.filter((u) => text.includes("@" + mentionLabel(u))).map((u) => u.id);
      await api(`/issues/${issueId}/comments`, { method: "POST", body: { text, mentions } });
      setText("");
      setMentioned([]);
      reload();
      onCommented?.();
    } catch (err) {
      setPostError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <Card className="p-4">
        <form onSubmit={post} className="space-y-3">
          <div className="flex gap-3">
            <Avatar name={user.name || user.email} className="size-8 text-xs" />
            <div className="relative w-full">
              <textarea
                ref={input}
                value={text}
                onChange={(e) => onInput(e.target.value, e.target.selectionStart)}
                onKeyDown={(e) => {
                  if (suggestions.length > 0) {
                    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                      e.preventDefault();
                      setActive((a) => (a + (e.key === "ArrowDown" ? 1 : suggestions.length - 1)) % suggestions.length);
                      return;
                    }
                    if (e.key === "Enter" || e.key === "Tab") {
                      e.preventDefault();
                      insertMention(suggestions[active]);
                      return;
                    }
                    if (e.key === "Escape") {
                      e.stopPropagation();
                      setQuery(null);
                      return;
                    }
                  }
                  if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) post(e);
                }}
                onBlur={() => setTimeout(() => setQuery(null), 150)}
                rows={3}
                placeholder="Add a comment… Type @ to mention someone (Ctrl+Enter to post)"
                className="min-h-20 w-full resize-y rounded-lg border border-line bg-surface px-3 py-2 text-sm outline-none transition placeholder:text-faint focus:border-primary focus:ring-3 focus:ring-primary/15"
              />
              {suggestions.length > 0 && (
                <ul className="absolute left-0 top-full z-20 mt-1 w-72 overflow-hidden rounded-xl border border-line bg-surface p-1 shadow-xl">
                  {suggestions.map((u, i) => (
                    <li key={u.id}>
                      <button
                        type="button"
                        onMouseDown={(e) => {
                          e.preventDefault();
                          insertMention(u);
                        }}
                        onMouseEnter={() => setActive(i)}
                        className={cn("flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm cursor-pointer", i === active && "bg-surface-2")}
                      >
                        <Avatar name={u.name || u.email} className="size-5 text-[9px]" />
                        <span className="min-w-0 flex-1 truncate">{u.name || u.email}</span>
                        {u.name && <span className="truncate text-xs text-muted">{u.email}</span>}
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
          <ErrorBox error={postError} />
          <div className="flex justify-end">
            <Button type="submit" variant="primary" size="sm" loading={busy} disabled={!text.trim()}>
              Comment
            </Button>
          </div>
        </form>
      </Card>
      {loading && !data ? (
        <Loading />
      ) : (
        <>
          <ErrorBox error={error} />
          <ol className="relative space-y-3 before:absolute before:inset-y-2 before:left-[15px] before:w-px before:bg-line">
            {data?.map((a) =>
              a.type === "note" ? (
                <li key={a.id} className="relative flex gap-3">
                  <Avatar name={a.user?.name || a.user?.email || "?"} className="relative z-10 size-8 text-xs ring-4 ring-canvas" />
                  <Card className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2 border-b border-line px-3 py-1.5 text-xs">
                      <span>
                        <b className="font-medium">{a.user?.name || a.user?.email || "Deleted user"}</b>
                        <span className="text-muted" title={fmtDate(a.createdAt)}>
                          {" "}
                          · {timeAgo(a.createdAt)}
                        </span>
                      </span>
                      {a.user?.id === user.id && (
                        <button
                          title="Delete comment"
                          className="text-faint hover:text-danger cursor-pointer"
                          onClick={async () => {
                            if (!(await confirmDialog({ title: "Delete comment?", confirmLabel: "Delete", danger: true }))) return;
                            await api(`/issues/${issueId}/comments/${a.id}`, { method: "DELETE" });
                            reload();
                          }}
                        >
                          <Trash2 className="size-3.5" />
                        </button>
                      )}
                    </div>
                    <p className="whitespace-pre-wrap break-words px-3 py-2 text-sm">
                      <CommentText text={String(a.data.text ?? "")} mentions={(a.data.mentions as UserRef[] | undefined) ?? []} />
                    </p>
                  </Card>
                </li>
              ) : (
                <li key={a.id} className="relative flex items-center gap-3 text-sm">
                  <span className="relative z-10 flex size-8 shrink-0 items-center justify-center rounded-full border border-line bg-surface ring-4 ring-canvas">
                    {describe(a).icon}
                  </span>
                  <span className="min-w-0 text-muted">
                    {a.user && <b className="font-medium text-fg">{a.user.name || a.user.email} </b>}
                    {describe(a).text}
                    <span className="text-faint" title={fmtDate(a.createdAt)}>
                      {" "}
                      · {timeAgo(a.createdAt)}
                    </span>
                  </span>
                </li>
              ),
            )}
          </ol>
        </>
      )}
    </div>
  );
}
