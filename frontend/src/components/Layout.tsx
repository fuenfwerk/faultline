import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { Activity, Bug, Check, ChevronsUpDown, FolderKanban, LayoutDashboard, LogOut, Menu, MessageSquareText, Plus, Settings, ShieldHalf, Siren, X } from "lucide-react";
import { useSession } from "../App";
import { api } from "../lib/api";
import { useOrg } from "../lib/org";
import { cn, compact } from "../lib/format";
import { useApi } from "../lib/hooks";
import { useLiveRefresh } from "../lib/live";
import LiveToasts from "./LiveToasts";

export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <rect width="32" height="32" rx="6" className="fill-primary" />
      <path d="M6.5 11.5l7 7 4.5-4.5 7.5 7.5" fill="none" className="stroke-primary-fg" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function OrgAvatar({ name, className }: { name: string; className?: string }) {
  return (
    <div className={cn("flex shrink-0 items-center justify-center rounded-md border border-line bg-surface font-semibold text-fg", className)}>
      {name.slice(0, 1).toUpperCase()}
    </div>
  );
}

function OrgSwitcher() {
  const { org, orgs } = useOrg();
  const { user } = useSession();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [open]);

  return (
    <div ref={ref} className="relative px-3 pt-4 pb-3">
      <button
        onClick={() => setOpen(!open)}
        className="flex w-full items-center gap-2.5 rounded-lg px-2 py-2 text-left transition hover:bg-surface-2 cursor-pointer"
      >
        <OrgAvatar name={org.name} className="size-8 text-sm" />
        <div className="min-w-0 flex-1 leading-tight">
          <div className="truncate font-semibold tracking-tight">{org.name}</div>
          <div className="truncate text-[11px] text-muted capitalize">{org.role}</div>
        </div>
        <ChevronsUpDown className="size-4 text-faint" />
      </button>
      {open && (
        <div className="absolute inset-x-3 top-full z-50 mt-1 rounded-xl border border-line bg-surface p-1 shadow-xl">
          <div className="px-2 py-1.5 text-[11px] font-medium uppercase tracking-wide text-faint">Organizations</div>
          {orgs.map((o) => (
            <Link
              key={o.id}
              to={`/o/${o.slug}`}
              onClick={() => setOpen(false)}
              className="flex items-center gap-2 rounded-lg px-2 py-1.5 text-sm hover:bg-surface-2"
            >
              <OrgAvatar name={o.name} className="size-6 text-xs" />
              <span className="flex-1 truncate">{o.name}</span>
              {o.id === org.id && <Check className="size-4 text-primary" />}
            </Link>
          ))}
          {user.isAdmin && (
            <Link
              to={`/o/${org.slug}/settings/organizations`}
              onClick={() => setOpen(false)}
              className="mt-1 flex items-center gap-2 rounded-lg border-t border-line px-2 py-2 text-sm text-muted hover:bg-surface-2 hover:text-fg"
            >
              <Plus className="size-4" /> Manage organizations
            </Link>
          )}
        </div>
      )}
    </div>
  );
}

/** unseen: new, regressed or escalating issues the user has not opened yet (shown in the tab title). */
type Counts = { issues: number; unseen: number; vulns: number; actNow: number };

/** Unresolved issues and open vulnerabilities for the navigation badges, unseen issues for the tab title. */
function useCounts(): Counts | null {
  const { api: orgApi } = useOrg();
  const { data, refresh } = useApi<Counts>(orgApi("/counts"));
  const { pathname } = useLocation();
  useLiveRefresh(() => true, refresh, 5000);
  useEffect(() => {
    // Opening an issue marks it seen; wait until the issue request has gone through.
    const t = setTimeout(refresh, 1000);
    return () => clearTimeout(t);
  }, [pathname, refresh]);
  useEffect(() => {
    document.title = data?.unseen ? `(${data.unseen > 99 ? "99+" : data.unseen}) Faultline` : "Faultline";
  }, [data?.unseen]);
  useEffect(() => {
    const t = setInterval(refresh, 60_000); // vulnerabilities change without live events
    return () => clearInterval(t);
  }, [refresh]);
  return data;
}

function NavCount({ n, alert, title }: { n: number; alert?: boolean; title: string }) {
  if (!n) return null;
  return (
    <span
      title={title}
      className={cn(
        "ml-auto rounded-full px-1.5 text-[11px] font-medium leading-[18px] tabular-nums",
        alert ? "bg-danger text-white" : "bg-surface-2 text-muted ring-1 ring-line ring-inset",
      )}
    >
      {compact(n)}
    </span>
  );
}

export default function Layout() {
  const { user, setUser } = useSession();
  const { to } = useOrg();
  const counts = useCounts();
  const [open, setOpen] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => setOpen(false), [location.pathname]);

  const nav = [
    { to: to(""), label: "Overview", icon: LayoutDashboard, end: true },
    { to: to("/issues"), label: "Issues", icon: Bug, count: counts && <NavCount n={counts.issues} title={`${counts.issues} unresolved issues`} /> },
    { to: to("/performance"), label: "Performance", icon: Activity },
    {
      to: to("/security"),
      label: "Security",
      icon: ShieldHalf,
      count: counts && (
        <NavCount
          n={counts.vulns}
          alert={counts.actNow > 0}
          title={`${counts.vulns} open vulnerabilities${counts.actNow ? `, ${counts.actNow} known exploited or malicious` : ""}`}
        />
      ),
    },
    { to: to("/alerts"), label: "Alerts", icon: Siren },
    { to: to("/feedback"), label: "User Feedback", icon: MessageSquareText },
    { to: to("/projects"), label: "Projects", icon: FolderKanban },
    { to: to("/settings"), label: "Settings", icon: Settings },
  ];

  async function logout() {
    await api("/auth/logout", { method: "POST" });
    setUser(null);
    navigate("/login");
  }

  const sidebar = (
    <div className="flex h-full flex-col">
      <Link to={to("")} className="flex items-center gap-2 px-5 pt-5 text-[15px] font-semibold tracking-tight">
        <Logo className="size-5" />
        Faultline
      </Link>
      <OrgSwitcher />
      <nav className="flex-1 space-y-0.5 px-3">
        {nav.map((n) => (
          <NavLink
            key={n.label}
            to={n.to}
            end={n.end}
            className={({ isActive }) =>
              cn(
                "relative flex items-center gap-2.5 rounded-md px-3 py-1.5 text-sm transition",
                isActive
                  ? "bg-surface-2 font-medium text-fg before:absolute before:inset-y-1.5 before:-left-3 before:w-0.5 before:rounded-full before:bg-primary"
                  : "text-muted hover:bg-surface-2/60 hover:text-fg",
              )
            }
          >
            <n.icon className="size-4" />
            {n.label}
            {"count" in n && n.count}
          </NavLink>
        ))}
      </nav>
      <div className="border-t border-line p-3">
        <div className="flex items-center gap-2.5 rounded-lg px-2 py-2">
          <Link to={to("/settings/profile")} className="flex min-w-0 flex-1 items-center gap-2.5">
            <div className="flex size-8 shrink-0 items-center justify-center rounded-full border border-line bg-surface text-sm font-medium text-muted">
              {(user.name || user.email).slice(0, 1).toUpperCase()}
            </div>
            <div className="min-w-0 flex-1 leading-tight">
              <div className="truncate text-sm font-medium">{user.name || user.email}</div>
              <div className="truncate text-xs text-muted">{user.email}</div>
            </div>
          </Link>
          <button onClick={logout} title="Sign out" className="rounded-md p-1.5 text-muted transition hover:bg-surface-2 hover:text-fg cursor-pointer">
            <LogOut className="size-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r border-line bg-canvas lg:block">{sidebar}</aside>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/40" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-64 border-r border-line bg-canvas shadow-xl">
            <button onClick={() => setOpen(false)} className="absolute right-3 top-6 z-10 rounded-md p-1 text-muted cursor-pointer">
              <X className="size-5" />
            </button>
            {sidebar}
          </aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-line bg-surface/80 px-4 py-3 backdrop-blur lg:hidden">
          <button onClick={() => setOpen(true)} className="rounded-md p-1 text-muted cursor-pointer">
            <Menu className="size-5" />
          </button>
          <Logo className="size-6" />
          <span className="font-semibold">Faultline</span>
        </header>
        <main className={cn("mx-auto w-full flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8", !user.fullWidth && "max-w-7xl")}>
          <Outlet />
        </main>
        <LiveToasts />
      </div>
    </div>
  );
}
