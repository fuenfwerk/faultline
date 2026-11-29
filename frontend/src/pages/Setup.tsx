import { useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useSession } from "../App";
import { api } from "../lib/api";
import { Button, ErrorBox, Field, Input } from "../components/ui";
import AuthShell from "./AuthShell";

export default function Setup() {
  const { refresh } = useSession();
  const navigate = useNavigate();
  // The setup link in the server log carries the one-time token (?token=…).
  const [params] = useSearchParams();
  const [form, setForm] = useState({ name: "", email: "", password: "", orgName: "", token: params.get("token") ?? "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/setup", { method: "POST", body: form });
      await refresh();
      navigate("/", { replace: true });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell title="Welcome to Faultline" subtitle="Create the first administrator account to get started.">
      <form onSubmit={submit} className="space-y-4">
        <ErrorBox error={error} />
        {/* Always shown, so that a token from an outdated link can be corrected. */}
        <Field label="Setup token" hint="Part of the setup link in the Faultline log (…/setup?token=…).">
          <Input required value={form.token} onChange={(e) => setForm({ ...form, token: e.target.value })} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Name">
          <Input maxLength={200} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} autoFocus />
        </Field>
        <Field label="Email">
          <Input type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        </Field>
        <Field label="Organization" hint="Your company or team name. You can add more organizations later.">
          <Input required maxLength={200} value={form.orgName} onChange={(e) => setForm({ ...form, orgName: e.target.value })} placeholder="Acme Inc." />
        </Field>
        <Field label="Password" hint="At least 8 characters.">
          <Input type="password" required minLength={8} autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
        </Field>
        <Button type="submit" variant="primary" loading={busy} className="h-10 w-full">
          Create admin account
        </Button>
      </form>
    </AuthShell>
  );
}
