import { useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { KeyRound } from "lucide-react";
import { useConfig, useSession } from "../App";
import { api } from "../lib/api";
import { Button, ErrorBox, Field, Input } from "../components/ui";
import AuthShell from "./AuthShell";

export default function Login() {
  const config = useConfig();
  const { refresh } = useSession();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const next = params.get("next") || "/";
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(params.get("error"));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/auth/login", { method: "POST", body: { email, password } });
      const target = next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\") ? next : "/";
      // The OAuth consent page is served by the backend, not by this app.
      if (target.startsWith("/oauth/")) {
        window.location.assign(target);
        return;
      }
      await refresh();
      navigate(target, { replace: true });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell title="Sign in to Faultline" subtitle="Error tracking & performance monitoring">
      <div className="space-y-4">
        <ErrorBox error={error} />
        {config.oidc && (
          <a
            href={`/auth/oidc/login?next=${encodeURIComponent(next)}`}
            className="flex h-10 w-full items-center justify-center gap-2 rounded-lg bg-primary text-sm font-medium text-primary-fg shadow-sm shadow-primary/20 transition hover:brightness-110"
          >
            <KeyRound className="size-4" />
            Continue with {config.oidcName}
          </a>
        )}
        {config.oidc && config.localLogin && (
          <div className="flex items-center gap-3 text-xs text-faint">
            <div className="h-px flex-1 bg-line" />
            or with email
            <div className="h-px flex-1 bg-line" />
          </div>
        )}
        {config.localLogin && (
          <form onSubmit={submit} className="space-y-4">
            <Field label="Email">
              <Input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
            </Field>
            <Field label="Password">
              <Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
            <Button type="submit" variant={config.oidc ? "secondary" : "primary"} loading={busy} className="h-10 w-full">
              Sign in
            </Button>
          </form>
        )}
      </div>
    </AuthShell>
  );
}
