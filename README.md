# Faultline

Self-hosted, Sentry-compatible error tracking with vulnerability and license tracking from SBOMs.
Keep using the official Sentry SDKs and `sentry-cli`; only the DSN changes.
More at [getfaultline.io](https://getfaultline.io).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/overview-dark.webp">
  <img src="assets/screenshots/overview-light.webp" alt="Faultline overview with event volume, open vulnerabilities and the busiest transactions" width="1600">
</picture>

## What it does

- **Errors and performance:** events, transactions and spans from the Sentry SDKs, grouped like Sentry, with
  stack traces, breadcrumbs, attachments and source-map symbolication. Ingest goes through a durable queue in
  PostgreSQL.
- **Workflow:** search with Sentry syntax, assign issues, comment, resolve in a release, ignore, merge. Alerts by
  e-mail, Slack, Mattermost, Microsoft Teams, Discord, Pushover, Telegram or webhooks.
- **Security from SBOMs:** upload CycloneDX or SPDX and see known vulnerabilities (OSV, NVD, EPSS, CISA KEV),
  fixed versions and license violations per project, with a summary endpoint for CI.
- **Teams:** organizations, teams and roles with project access per team; personal API tokens, optionally
  read-only.
- **Single sign-on (OIDC):** Keycloak, Authentik, Entra ID, Dex, Zitadel and other OIDC providers. Accounts can
  be created on first login and IdP groups mapped to organizations, roles and teams; local login can be switched
  off ([DOCS.md](DOCS.md#oidc)).
- **AI assistants:** a built-in MCP server. Claude Code, Cursor and VS Code connect with an API token; claude.ai
  and Claude Desktop sign in with OAuth. Assistants work with your permissions.
- **Sentry API subset:** enough of `/api/0/` for `sentry-cli` releases, deploys and source maps.

The full list is in [DOCS.md](DOCS.md#features).

Daily or weekly e-mail summary per user, with new and frequent errors and open vulnerabilities:

<img src="assets/screenshots/digest.webp" alt="Weekly e-mail summary with new issues, event counts per day and open vulnerabilities" width="800">

## Quick start

```bash
cp .env.example .env        # set FAULTLINE_BASE_URL, POSTGRES_PASSWORD, FAULTLINE_ADMIN_*
docker compose up -d --build
open http://localhost:8686
```

Without `FAULTLINE_ADMIN_*`, open the setup link from `docker compose logs faultline` to create the admin.

Create a project, copy the DSN, `Sentry.init({ dsn })`.

To try it with sample data: `FAULTLINE_DEMO_DATA=true docker compose up -d --build`, then sign in as
`admin@example.com` / `faultline`. Only on a local test instance, never on one others can reach.

## Connect an AI assistant

Settings → MCP shows the setup for each client. In short:

```bash
claude mcp add --transport http faultline https://faultline.example.com/mcp --header "Authorization: Bearer flt_…"
```

In claude.ai or Claude Desktop, add `https://faultline.example.com/mcp` as a custom connector and sign in with your
Faultline account. Details in [DOCS.md](DOCS.md#mcp-ai-assistants).

## Backup

```bash
docker compose exec -T db pg_dump -U faultline -Fc faultline > faultline.dump
```

Restore:

```bash
docker compose stop faultline
docker compose exec -T db pg_restore -U faultline -d faultline --clean --if-exists < faultline.dump
docker compose start faultline
```

## Update

Back up first (see above): migrations run automatically on startup and only forward, so going back to an older
version needs the backup.

```bash
docker compose pull
docker compose up -d
```

This pulls the Faultline image (`ghcr.io/fuenfwerk/faultline`, see [SETUP.md](SETUP.md#image)) and, with
`COMPOSE_PROFILES=caddy`, the Caddy image in front of it. For certificates via DNS-01 (RFC 2136/TSIG) set
`CADDY_IMAGE=fuenfwerk/caddy-rfc2136:latest`, a Caddy build with that DNS plugin from
[Docker Hub](https://hub.docker.com/r/fuenfwerk/caddy-rfc2136) (see [SETUP.md](SETUP.md#dns-01-with-tsig)). Keep the
`spool` volume across updates: it holds incoming attachments that are not stored yet.

The `docker-compose.yml` in this repository builds the image locally instead: there, update with `git pull` and
`docker compose up -d --build`.

## More

[SETUP.md](SETUP.md): production setup, updates, HTTPS. [DOCS.md](DOCS.md): features, configuration, SBOMs, MCP,
OIDC, development.

## Feature requests

Open an [issue on GitHub](https://github.com/fuenfwerk/faultline/issues) and describe the problem you want to
solve: your setup, what you do today and where that falls short. Search first; if an issue already exists, add
your use case there or give it a 👍. We decide by how many users a request helps and what it costs to maintain,
so we cannot promise whether or when it lands.

Security vulnerabilities do not belong in public issues; see [SECURITY.md](SECURITY.md).

## Pull requests

Pull requests are welcome once the issue is agreed: open the issue first so we can settle the approach before
you write code. Faultline is offered under AGPL-3.0 and a commercial license, so before merging we ask you to
sign a contributor license agreement (CLA) that allows both.

- Branch off `main` and keep one topic per pull request. Refactorings, formatting and dependency updates go
  into their own pull request, not alongside a feature.
- The description says which issue it solves, how, and how you tested it: the commands you ran and what you
  checked by hand. For UI changes, add a screenshot.
- Before you open it, `go vet ./...`, `go test ./...` (with the test database, see
  [DOCS.md](DOCS.md#development)) and `npm run build` in `frontend/` pass. New behaviour comes with a test.
- Schema changes go into a new file in `backend/internal/db/migrations`; never edit a migration that may
  already be applied.
- Commit messages are in English with an imperative subject line and a body that explains why.
- Changes to authentication, permissions, ingest or anything that parses client input say in the description
  which misuse you considered (other tenants, oversized or malformed input, missing rights).

## Developing with AI assistants

Faultline is built with [Claude Code](https://claude.com/claude-code), Anthropic's AI coding assistant: Claude writes
code, tests and documentation and runs security reviews against local test instances, directed by the maintainers.
AI-assisted contributions are welcome under the same rules as any other:

- [CLAUDE.md](CLAUDE.md) holds the build and test commands, conventions and known pitfalls for coding agents.
  Claude Code reads it automatically; point other assistants to it.
- You are the author. Read and understand every line before you open the pull request, and be ready to explain
  it in review; "the AI wrote it" is not an answer to a review comment.
- Say in the description whether and for what you used an assistant, and keep its `Co-Authored-By:` line in the
  commits.
- Run the tests yourself and report the real result. Integration tests are skipped without
  `FAULTLINE_TEST_DATABASE_URL`, and a skipped test looks like a pass: check with `go test -v ./... | grep SKIP`.
- Keep the diff to what the issue needs. Unrelated rewrites, renamed identifiers, comments that repeat the code
  and generated filler text in docs make a pull request hard to review, and we will ask you to remove them.
- Never let an assistant put secrets, real customer data or your internal hostnames into code, tests or
  commits.

## License

Published by 5werk UG (haftungsbeschränkt).

[AGPL-3.0](LICENSE.md), commercial license available (see [DOCS.md](DOCS.md#license)). Faultline is provided "as
is", without warranty of any kind and, to the extent permitted by law, without liability; see sections 15 and 16 of
the AGPL-3.0.
