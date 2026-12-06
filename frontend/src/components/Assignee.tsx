import { useEffect, useState } from "react";
import { UserRound, Users } from "lucide-react";
import { api, type TeamRef, type UserRef } from "../lib/api";
import { useOrg } from "../lib/org";
import { useSession } from "../App";
import { cn } from "../lib/format";
import Dropdown from "./Dropdown";

export function Avatar({ name, className, team }: { name: string; className?: string; team?: boolean }) {
  const initials = name.replace(/^#/, "").split(/[\s@._-]+/).filter(Boolean).slice(0, 2).map((p) => p[0]!.toUpperCase()).join("");
  return (
    <span
      title={name}
      className={cn(
        "inline-flex shrink-0 items-center justify-center font-semibold",
        team ? "rounded-md bg-info/15 text-info" : "rounded-full bg-primary/15 text-primary",
        className ?? "size-6 text-[10px]",
      )}
    >
      {initials || "?"}
    </span>
  );
}

export function AssigneeBadge({ user, team, className }: { user: UserRef | null; team: TeamRef | null; className?: string }) {
  if (user) return <Avatar name={user.name || user.email} className={className} />;
  if (team) return <Avatar name={`#${team.slug}`} team className={className} />;
  return (
    <span title="Unassigned" className={cn("inline-flex items-center justify-center rounded-full border border-dashed border-line text-faint", className ?? "size-6")}>
      <UserRound className="size-3" />
    </span>
  );
}

type Assignees = { users: UserRef[]; teams: TeamRef[] };
let cache: { org: string; data: Map<string, Promise<Assignees>> } | null = null;

export function useAssignees(projectId?: number) {
  const { org, api: orgApi } = useOrg();
  const [data, setData] = useState<Assignees>({ users: [], teams: [] });
  useEffect(() => {
    if (!cache || cache.org !== org.slug) cache = { org: org.slug, data: new Map() };
    const key = projectId ? String(projectId) : "";
    let entry = cache.data.get(key);
    if (!entry) {
      entry = api<Assignees>(orgApi(projectId ? `/assignees?project=${projectId}` : "/assignees"));
      cache.data.set(key, entry);
    }
    entry.then(setData).catch(() => cache?.data.delete(key));
  }, [org.slug, orgApi, projectId]);
  return data;
}

export function assigneeValue(user: UserRef | null, team: TeamRef | null) {
  return user ? `user:${user.id}` : team ? `team:${team.id}` : "";
}

export default function AssigneePicker({
  value,
  onChange,
  full,
  compact,
  projectId,
}: {
  value: string;
  onChange: (v: string) => void;
  full?: boolean;
  /** Avatar-only trigger for tables; the menu opens to the left. */
  compact?: { user: UserRef | null; team: TeamRef | null };
  projectId?: number;
}) {
  const { users, teams } = useAssignees(projectId);
  const { user: me } = useSession();
  // The current user first, so "assign to me" is one click.
  const sorted = [...users].sort((a, b) => (a.id === me.id ? -1 : b.id === me.id ? 1 : 0));
  return (
    <Dropdown
      value={value}
      onChange={onChange}
      full={full}
      searchable
      placeholder="Unassigned"
      menuWidth="w-72"
      align={compact ? "right" : "left"}
      trigger={compact && <AssigneeBadge user={compact.user} team={compact.team} />}
      triggerShape={compact?.team ? "rounded-md" : "rounded-full"}
      icon={<UserRound className="size-4" />}
      options={[
        { value: "", label: "Unassigned", text: "unassigned" },
        ...sorted.map((u) => ({
          value: `user:${u.id}`,
          label: u.id === me.id ? `${u.name || u.email} (me)` : u.name || u.email,
          text: `${u.name} ${u.email}${u.id === me.id ? " me" : ""}`,
          description: u.name ? u.email : undefined,
          icon: <Avatar name={u.name || u.email} className="size-5 text-[9px]" />,
        })),
        ...teams.map((t) => ({
          value: `team:${t.id}`,
          label: `#${t.slug}`,
          text: `#${t.slug} ${t.name}`,
          description: t.name,
          icon: <Users className="size-4 text-info" />,
        })),
      ]}
    />
  );
}
