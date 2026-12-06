import type { Theme } from "./theme";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function api<T = unknown>(path: string, opts: { method?: string; body?: unknown } = {}): Promise<T> {
  const res = await fetch(`/ui-api${path}`, {
    method: opts.method ?? "GET",
    credentials: "same-origin",
    headers: {
      "X-Faultline-CSRF": "1",
      ...(opts.body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.detail ?? res.statusText);
  return data as T;
}

export type AppConfig = {
  localLogin: boolean;
  oidc: boolean;
  oidcName: string;
  baseUrl: string;
  needsSetup: boolean;
  smtp: boolean;
};

export type Role = "member" | "admin" | "manager" | "owner";

export const roles: { id: Role; label: string; description: string }[] = [
  { id: "member", label: "Member", description: "Works on issues of the projects their teams have access to." },
  { id: "admin", label: "Admin", description: "Manages all projects and teams of the organization." },
  { id: "manager", label: "Manager", description: "Admin + manages members and invitations." },
  { id: "owner", label: "Owner", description: "Full control including organization settings." },
];

const rank: Record<Role, number> = { member: 1, admin: 2, manager: 3, owner: 4 };
export function atLeast(have: Role, want: Role) {
  return rank[have] >= rank[want];
}

export type Org = { id: number; slug: string; name: string; openMembership: boolean; createdAt: string; role: Role };

export type TeamRef = { id: number; slug: string; name: string };

export type UserRef = { id: number; name: string; email: string };

/** Body for issue updates (single and bulk). */
export type IssueUpdate = {
  status?: "resolved" | "unresolved" | "ignored";
  resolveMode?: "" | "in_next_release" | "in_release";
  release?: string;
  ignoreMinutes?: number;
  ignoreCount?: number;
  assignee?: string;
  bookmarked?: boolean;
  subscribed?: boolean;
};

export type Team = TeamRef & { createdAt: string; memberCount: number; isMember: boolean; projects: string[] };

export type Member = {
  userId: number;
  email: string;
  name: string;
  role: Role;
  sso: boolean;
  isActive: boolean;
  teams: string[];
  createdAt: string;
};

export type Invite = { id: number; email: string; role: Role; teams: string[]; createdAt: string; expiresAt: string; link?: string };

export type User = {
  id: number;
  email: string;
  name: string;
  isAdmin: boolean;
  isActive: boolean;
  hasPassword: boolean;
  sso: boolean;
  theme: Theme;
  fullWidth: boolean;
  createdAt: string;
  lastLoginAt: string | null;
};

export type Project = { id: number; orgId: number; slug: string; name: string; platform: string; createdAt: string; teams: TeamRef[]; logoVersion?: number | null; passiveSbom: boolean };

export type ProjectKey = {
  id: number;
  projectId: number;
  label: string;
  public: string;
  secret: string;
  isActive: boolean;
  createdAt: string;
  dsn: string;
};

export type Level = "fatal" | "error" | "warning" | "info" | "debug";

export type Issue = {
  id: number;
  shortId: string;
  projectId: number;
  projectSlug: string;
  projectName: string;
  type: string;
  title: string;
  culprit: string;
  level: Level;
  platform: string;
  status: "unresolved" | "resolved" | "ignored";
  substatus: "new" | "ongoing" | "regressed" | "escalating";
  resolvedMode: "" | "in_release" | "in_next_release";
  resolvedRelease: string | null;
  ignoreUntil: string | null;
  ignoreCount: number | null;
  assignedUser: UserRef | null;
  assignedTeam: TeamRef | null;
  isBookmarked: boolean;
  isSubscribed: boolean;
  /** The current user opened the issue (since its last regression). */
  hasSeen: boolean;
  metadata: Record<string, string>;
  firstSeen: string;
  lastSeen: string;
  count: number;
  userCount: number;
  firstRelease: string | null;
  lastRelease: string | null;
  series?: number[];
};

export type TagSummary = { key: string; totalValues: number; topValues: { value: string; count: number }[] };

export type EventSummary = {
  id: number;
  eventId: string;
  issueId: number;
  timestamp: string;
  receivedAt: string;
  level: Level;
  platform: string;
  release: string;
  environment: string;
  title: string;
  message: string;
  user: string;
  tags: Record<string, string>;
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;

export type FullEvent = EventSummary & { data: Json };

export type Attachment = { id: number; filename: string; contentType: string; type: string; size: number };
