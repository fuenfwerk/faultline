import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { KeyRound } from "lucide-react";
import { useConfig, useSession } from "../App";
import { api, type User } from "../lib/api";
import { useApi } from "../lib/hooks";
import { Button, ErrorBox, Field, Input, Loading } from "../components/ui";
import AuthShell from "./AuthShell";

type Info = { org: string; orgSlug: string; email: string; role: string; userExists: boolean };

export default function AcceptInvite({ onAccepted }: { onAccepted?: () => Promise<void> }) {
  const { token } = useParams();
  const config = useConfig();
  const session = useSession() as ReturnType<typeof useSession> & { user: User | null };
  const navigate = useNavigate();
  const { data, error, loading } = useApi<Info>(`/invites/${token}`);
  const [form, setForm] = useState({ name: "", password: "" });
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<unknown>(null);
  const next = `/invite/${token}`;

  if (loading && !data) return <Loading />;
  if (error || !data)
    return (
      <AuthShell title="Invitation">
        <ErrorBox error={error} />
        <Link to="/" className="mt-4 block text-center text-sm text-primary hover:underline">
          Go to Faultline
        </Link>
      </AuthShell>
    );

  async function accept() {
    setBusy(true);
    try {
      const r = await api<{ org: string }>(`/invites/${token}/accept`, { method: "POST" });
      await onAccepted?.();
      navigate(`/o/${r.org}`, { replace: true });
    } catch (e) {
      setActionError(e);
    } finally {
      setBusy(false);
    }
  }

  async function register(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api(`/invites/${token}/register`, { method: "POST", body: form });
      await session.refresh();
      navigate(`/o/${data!.orgSlug}`, { replace: true });
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell title={`Join ${data.org}`} subtitle={`You were invited as ${data.role} (${data.email}).`}>
      <div className="space-y-4">
        <ErrorBox error={actionError} />
        {session.user ? (
          <>
            <p className="text-sm text-muted">
              Signed in as <b className="text-fg">{session.user.email}</b>.
            </p>
            <Button variant="primary" className="h-10 w-full" loading={busy} onClick={accept}>
              Join {data.org}
            </Button>
          </>
        ) : (
          <>
            {config.oidc && (
              <a
                href={`/auth/oidc/login?next=${encodeURIComponent(next)}`}
                className="flex h-10 w-full items-center justify-center gap-2 rounded-lg bg-primary text-sm font-medium text-primary-fg transition hover:brightness-110"
              >
                <KeyRound className="size-4" /> Continue with {config.oidcName}
              </a>
            )}
            {data.userExists ? (
              <Link
                to={`/login?next=${encodeURIComponent(next)}`}
                className="flex h-10 w-full items-center justify-center rounded-lg border border-line text-sm font-medium hover:bg-surface-2"
              >
                Sign in to accept
              </Link>
            ) : (
              config.localLogin && (
                <form onSubmit={register} className="space-y-4">
                  <Field label="Your name">
                    <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} autoFocus />
                  </Field>
                  <Field label="Choose a password" hint="At least 8 characters.">
                    <Input type="password" required minLength={8} autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
                  </Field>
                  <Button type="submit" variant={config.oidc ? "secondary" : "primary"} className="h-10 w-full" loading={busy}>
                    Create account &amp; join
                  </Button>
                </form>
              )
            )}
          </>
        )}
      </div>
    </AuthShell>
  );
}
