import { useState, type FormEvent } from "react";
import { api } from "../lib/api";
import { useSession } from "../App";
import { Button, ErrorBox, Field, Input } from "../components/ui";
import AuthShell from "./AuthShell";

export default function NoOrg() {
  const { user, setUser } = useSession();
  const [name, setName] = useState("");
  const [error, setError] = useState<unknown>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    try {
      const o = await api<{ slug: string }>("/orgs", { method: "POST", body: { name } });
      window.location.href = `/o/${o.slug}`;
    } catch (err) {
      setError(err);
    }
  }

  async function logout() {
    await api("/auth/logout", { method: "POST" });
    setUser(null);
  }

  return (
    <AuthShell title="No organization yet" subtitle={`Signed in as ${user.email}`}>
      {user.isAdmin ? (
        <form onSubmit={create} className="space-y-4">
          <ErrorBox error={error} />
          <Field label="Create an organization">
            <Input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Inc." />
          </Field>
          <Button type="submit" variant="primary" className="h-10 w-full">
            Create
          </Button>
        </form>
      ) : (
        <p className="text-sm text-muted">You are not a member of any organization. Ask an administrator for an invitation.</p>
      )}
      <button onClick={logout} className="mt-4 w-full text-center text-sm text-muted hover:text-fg cursor-pointer">
        Sign out
      </button>
    </AuthShell>
  );
}
