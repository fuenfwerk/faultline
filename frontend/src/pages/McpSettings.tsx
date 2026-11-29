import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { api } from "../lib/api";
import { useOrg } from "../lib/org";
import { useConfig } from "../App";
import { Button, Card, CardHeader, CodeLine, CopyButton, ErrorBox, Segmented } from "../components/ui";

type Client = "claude-code" | "cursor" | "vscode" | "other";

const tools: [string, string][] = [
  ["search_issues", "Find issues with the same search syntax as the issue list"],
  ["get_issue", "Stack trace with source context, tags, breadcrumbs and comments"],
  ["comment_issue", "Add a comment"],
  ["assign_issue", "Assign to yourself, a member or a team"],
  ["set_issue_status", "Resolve, ignore or reopen"],
  ["list_vulnerabilities", "Vulnerable dependencies from uploaded SBOMs, most urgent first"],
  ["get_vulnerability", "Advisory, exploit data, dependency paths and fixed version"],
  ["get_fix_plan", "Upgrade steps with commands for a project — let the agent apply them in the repository"],
  ["find_affected_projects", "Which projects contain a given CVE"],
  ["analyze_vulnerability", "Record a triage decision (not affected, false positive, …)"],
  ["list_license_violations", "Components the license policy denies or warns about"],
  ["list_organizations / list_assignees", "Look up organizations, projects, members and teams"],
];

const examples = [
  "Which unresolved errors in production were new in the last 24 hours?",
  "Look at the latest issue assigned to me, find the cause in this repo and fix it.",
  "Resolve WEB-1A in the next release and leave a comment with what was changed.",
];

/** Setup guide for connecting AI assistants to the /mcp endpoint. */
export default function McpSettings() {
  const config = useConfig();
  const { to } = useOrg();
  const [client, setClient] = useState<Client>("claude-code");
  const [token, setToken] = useState<string | null>(null);
  const [readOnly, setReadOnly] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const url = `${config.baseUrl}/mcp`;
  const bearer = `Bearer ${token ?? "<your token>"}`;

  async function createToken() {
    setError(null);
    try {
      setToken((await api<{ token: string }>("/tokens", { method: "POST", body: { name: readOnly ? "MCP (read-only)" : "MCP", readOnly } })).token);
    } catch (err) {
      setError(err);
    }
  }

  const snippets: Record<Client, { hint: string; code: string }> = {
    "claude-code": {
      hint: "Run in your project directory (add --scope user to use it in every project):",
      code: `claude mcp add --transport http faultline ${url} --header "Authorization: ${bearer}"`,
    },
    cursor: {
      hint: "Add to ~/.cursor/mcp.json (or .cursor/mcp.json in a project):",
      code: JSON.stringify({ mcpServers: { faultline: { url, headers: { Authorization: bearer } } } }, null, 2),
    },
    vscode: {
      hint: "Add to .vscode/mcp.json (GitHub Copilot agent mode):",
      code: JSON.stringify({ servers: { faultline: { type: "http", url, headers: { Authorization: bearer } } } }, null, 2),
    },
    other: {
      hint: "Any client that supports MCP over streamable HTTP with custom headers:",
      code: `URL:     ${url}\nHeader:  Authorization: ${bearer}`,
    },
  };
  const s = snippets[client];

  return (
    <div className="max-w-3xl space-y-6">
      <Card className="p-4">
        <p className="text-sm text-muted">
          Faultline is a <span className="text-fg">Model Context Protocol</span> server. Connect an AI assistant such as Claude Code and it can search, read, comment on,
          assign and resolve issues for you, with exactly your permissions. Everything it changes appears in the issue activity under your name.
        </p>
        <div className="mt-4">
          <CodeLine value={url} />
        </div>
        <ul className="mt-4 grid gap-x-6 gap-y-1.5 text-sm sm:grid-cols-2">
          {tools.map(([name, desc]) => (
            <li key={name}>
              <span className="font-mono text-xs text-fg">{name}</span>
              <span className="block text-xs text-muted">{desc}</span>
            </li>
          ))}
        </ul>
      </Card>

      <Card>
        <CardHeader title="claude.ai and Claude Desktop" subtitle="These sign in with your Faultline account, no token needed." />
        <div className="space-y-3 p-4 text-sm text-muted">
          <p>
            Open <span className="text-fg">Settings → Connectors → Add custom connector</span>, enter the URL above and click Connect. Faultline asks you to
            sign in and to allow access, optionally read-only. The connection is listed under{" "}
            <Link to={to("/settings/tokens")} className="text-primary hover:underline">
              API Tokens
            </Link>
            , where you can revoke it.
          </p>
          <p className="text-xs">claude.ai connects from Anthropic's servers, so this Faultline must be reachable from the internet.</p>
        </div>
      </Card>

      <Card>
        <CardHeader title="1. Create a token" subtitle="The assistant signs in with a personal API token." />
        <div className="space-y-3 p-4">
          {token ? (
            <>
              <p className="text-sm font-medium">Copy your new token now — it won't be shown again. It is already filled in below.</p>
              <CodeLine value={token} />
            </>
          ) : (
            <>
              <label className="flex items-center gap-2 text-sm text-muted">
                <input type="checkbox" className="size-4 accent-primary" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
                Read-only: the assistant can search and read issues, but not comment, assign or resolve
              </label>
              <Button variant="primary" onClick={createToken}>
                <Plus className="size-4" /> Create MCP token
              </Button>
            </>
          )}
          <ErrorBox error={error} />
          <p className="text-xs text-muted">
            Revoke it any time under{" "}
            <Link to={to("/settings/tokens")} className="text-primary hover:underline">
              API Tokens
            </Link>
            .
          </p>
        </div>
      </Card>

      <Card>
        <CardHeader title="2. Connect your assistant" actions={<CopyButton value={s.code} />} />
        <div className="space-y-3 p-4">
          <Segmented
            value={client}
            onChange={setClient}
            options={[
              { id: "claude-code", label: "Claude Code" },
              { id: "cursor", label: "Cursor" },
              { id: "vscode", label: "VS Code" },
              { id: "other", label: "Other" },
            ]}
          />
          <p className="text-sm text-muted">{s.hint}</p>
          <pre className="overflow-x-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs leading-5 scrollbar-thin">{s.code}</pre>
        </div>
      </Card>

      <Card>
        <CardHeader title="3. Try it" />
        <ul className="space-y-2 p-4 text-sm">
          {examples.map((e) => (
            <li key={e} className="rounded-lg bg-surface-2 px-3 py-2 text-muted">
              “{e}”
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}
