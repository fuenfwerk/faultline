import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { Navigate, Outlet, Route, Routes, useLocation, useParams } from "react-router";
import { api, ApiError, type AppConfig, type Org, type User } from "./lib/api";
import { OrgContext, type OrgCtx } from "./lib/org";
import { applyTheme } from "./lib/theme";
import { Loading } from "./components/ui";
import Layout from "./components/Layout";
import Login from "./pages/Login";
import Setup from "./pages/Setup";
import AcceptInvite from "./pages/AcceptInvite";
import NoOrg from "./pages/NoOrg";
import Overview from "./pages/Overview";
import Issues from "./pages/Issues";
import IssueDetail from "./pages/IssueDetail";
import Performance from "./pages/Performance";
import TransactionSummary from "./pages/TransactionSummary";
import TransactionEvent from "./pages/TransactionEvent";
import Feedback from "./pages/Feedback";
import SecurityOverview from "./pages/security/SecurityOverview";
import Vulnerabilities from "./pages/security/Vulnerabilities";
import VulnerabilityDetail from "./pages/security/VulnerabilityDetail";
import Components from "./pages/security/Components";
import Licenses from "./pages/security/Licenses";
import Alerts from "./pages/Alerts";
import Projects from "./pages/Projects";
import ProjectSettings from "./pages/ProjectSettings";
import Settings from "./pages/Settings";

type Session = {
  config: AppConfig;
  user: User | null;
  refresh: () => Promise<void>;
  setUser: (u: User | null) => void;
};

const SessionContext = createContext<Session | null>(null);

export function useSession(): Session & { user: User } {
  const s = useContext(SessionContext);
  if (!s) throw new Error("no session");
  return s as Session & { user: User };
}

export function useConfig(): AppConfig {
  return useContext(SessionContext)!.config;
}

const LAST_ORG = "faultline.lastOrg";

function rememberOrg(slug: string) {
  try {
    localStorage.setItem(LAST_ORG, slug);
  } catch {
    /* storage unavailable */
  }
}

function lastOrg(): string | null {
  try {
    return localStorage.getItem(LAST_ORG);
  } catch {
    return null;
  }
}

export default function App() {
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [loaded, setLoaded] = useState(false);
  const location = useLocation();

  const refresh = useCallback(async () => {
    const cfg = await api<AppConfig>("/config");
    setConfig(cfg);
    try {
      setUser(await api<User>("/me"));
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) throw e;
      setUser(null);
    }
    setLoaded(true);
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    if (user) applyTheme(user.theme);
  }, [user?.theme]);

  if (!loaded || !config) return <Loading />;

  const session: Session = { config, user, refresh, setUser };

  if (!user) {
    return (
      <SessionContext.Provider value={session}>
        <Routes>
          <Route path="/invite/:token" element={<AcceptInvite />} />
          <Route path="/setup" element={config.needsSetup ? <Setup /> : <Navigate to="/login" replace />} />
          <Route path="/login" element={config.needsSetup ? <Navigate to="/setup" replace /> : <Login />} />
          <Route
            path="*"
            element={<Navigate to={`${config.needsSetup ? "/setup" : "/login"}?next=${encodeURIComponent(location.pathname + location.search)}`} replace />}
          />
        </Routes>
      </SessionContext.Provider>
    );
  }

  return (
    <SessionContext.Provider value={session}>
      <OrgsProvider>
        {(orgs, reloadOrgs) => (
          <Routes>
            <Route path="/invite/:token" element={<AcceptInvite onAccepted={reloadOrgs} />} />
            <Route path="/o/:org" element={<OrgScope orgs={orgs} reloadOrgs={reloadOrgs} />}>
              <Route element={<Layout />}>
                <Route index element={<Overview />} />
                <Route path="issues" element={<Issues />} />
                <Route path="issues/:id" element={<IssueDetail />} />
                <Route path="issues/:id/events/:eventId" element={<IssueDetail />} />
                <Route path="performance" element={<Performance />} />
                <Route path="performance/summary" element={<TransactionSummary />} />
                <Route path="performance/events/:id" element={<TransactionEvent />} />
                <Route path="security" element={<SecurityOverview />} />
                <Route path="security/vulnerabilities" element={<Vulnerabilities />} />
                <Route path="security/vulnerabilities/:id" element={<VulnerabilityDetail />} />
                <Route path="security/components" element={<Components />} />
                <Route path="security/licenses" element={<Licenses />} />
                <Route path="feedback" element={<Feedback />} />
                <Route path="alerts" element={<Alerts />} />
                <Route path="projects" element={<Projects />} />
                <Route path="projects/:slug" element={<ProjectSettings />} />
                <Route path="settings" element={<Navigate to="profile" replace />} />
                <Route path="settings/:tab" element={<Settings />} />
                <Route path="*" element={<OrgHomeRedirect />} />
              </Route>
            </Route>
            <Route path="*" element={<RootRedirect orgs={orgs} />} />
          </Routes>
        )}
      </OrgsProvider>
    </SessionContext.Provider>
  );
}

function OrgsProvider({ children }: { children: (orgs: Org[], reload: () => Promise<void>) => ReactNode }) {
  const [orgs, setOrgs] = useState<Org[] | null>(null);
  const reload = useCallback(async () => setOrgs(await api<Org[]>("/orgs")), []);
  useEffect(() => {
    reload();
  }, [reload]);
  if (!orgs) return <Loading />;
  return <>{children(orgs, reload)}</>;
}

function RootRedirect({ orgs }: { orgs: Org[] }) {
  const location = useLocation();
  if (orgs.length === 0) return <NoOrg />;
  const last = lastOrg();
  const target = orgs.find((o) => o.slug === last) ?? orgs[0];
  // Keep legacy paths working (e.g. /issues/12 -> /o/acme/issues/12).
  const rest = location.pathname === "/" || location.pathname === "/login" || location.pathname === "/setup" ? "" : location.pathname;
  return <Navigate to={`/o/${target.slug}${rest}${location.search}`} replace />;
}

// Unknown paths inside an org go to its overview. An absolute target: a relative "." in a splat
// route resolves to the unknown path itself since React Router 7.
function OrgHomeRedirect() {
  const { org } = useParams();
  return <Navigate to={`/o/${org}`} replace />;
}

function OrgScope({ orgs, reloadOrgs }: { orgs: Org[]; reloadOrgs: () => Promise<void> }) {
  const { org: slug } = useParams();
  const org = orgs.find((o) => o.slug === slug);
  useEffect(() => {
    if (org) rememberOrg(org.slug);
  }, [org]);
  const ctx = useMemo<OrgCtx | null>(
    () =>
      org
        ? {
            org,
            orgs,
            to: (p: string) => `/o/${org.slug}${p.startsWith("/") || p === "" ? p : `/${p}`}`,
            api: (p: string) => `/orgs/${org.slug}${p}`,
            reloadOrgs,
          }
        : null,
    [org, orgs, reloadOrgs],
  );
  if (!ctx) return orgs.length ? <Navigate to={`/o/${orgs[0].slug}`} replace /> : <NoOrg />;
  return (
    <OrgContext.Provider value={ctx}>
      <Outlet />
    </OrgContext.Provider>
  );
}
