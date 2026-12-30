# Faultline documentation

Installation and updates: [SETUP.md](SETUP.md). Quick start and backups: [README.md](README.md).

Until a user exists, Faultline logs a one-time setup link (`/setup?token=…`) on startup; only whoever has that
token can create the first admin. The token is kept in memory, so a restart logs a new one. Each Faultline process
has a token of its own: with several instances behind a load balancer, use `FAULTLINE_ADMIN_*` (or open the link on
the instance that logged it). Set `FAULTLINE_ADMIN_EMAIL` and `FAULTLINE_ADMIN_PASSWORD` to create the admin on
startup instead; then no setup is offered and no token is logged.

## Features

- **Ingest API** (`/api/{project_id}/envelope/`, `/api/{project_id}/store/`): envelopes, legacy store,
  gzip / deflate / brotli, `X-Sentry-Auth` / `sentry_key` / envelope DSN auth, CORS for browser SDKs,
  durable processing queue in PostgreSQL (attachments spooled to disk), Sentry's size limits, 429 + `Retry-After`
  when full (see [Ingest queue and limits](#ingest-queue-and-limits)).
- Item types: `event`, `transaction`, `span` (span v2 streaming of current JS SDKs), `attachment`,
  `user_report`, `feedback`. Sessions, client reports, profiles, replays etc. are accepted and dropped.
- **Grouping** like Sentry: SDK `fingerprint` (incl. `{{ default }}`), otherwise exception type + in-app
  frames (filename hashes stripped), message templates, numbers/UUIDs normalized.
- Issues with short IDs (`PROJ-1A`), frequency charts, tag facets, user counts, stack traces with source
  context & locals, breadcrumbs, request, contexts, attachments. Hovering (or focusing) an issue in the list
  previews its latest event: full message, top app frames, request, environment, release, server.
- **Workflow:** assign to users or teams, comments, activity log, bookmarks, subscriptions, resolve
  (now / in next release / in release X), ignore (forever / for a duration / until N more events), merge,
  substatus new · ongoing · regressed · escalating, assignment & comment e-mails. Issues can only be assigned to
  users and teams with access to the project; e-mails go only to recipients who can still see the project, and
  losing access (org, team, project teams) removes their subscriptions and assignments.
- **Search:** Sentry syntax — `is:unresolved level:error environment:prod browser.name:Chrome !has:user
  user.email:*@acme.com error.type:TypeError firstSeen:-24h times_seen:>10 assigned:me is:bookmarked "phrase"`,
  autocomplete for keys and values, global environment filter. At most 20 terms and 1 000 characters.
  Event conditions (tags, `has:`, `environment:`, `release:`, `user:`, event messages of free text and
  `error.value:`) only look at events of the selected period; without period at events of the retention period,
  with unlimited retention (`FAULTLINE_RETENTION_DAYS=0`) at all events. All positive event conditions must match
  the **same** event (`browser:Firefox os:Windows` finds issues with a Firefox-on-Windows event, as in Sentry);
  the global environment filter counts as such a condition. Free-text terms match on the issue (title, culprit,
  error value, short ID) or on the message of that same event. Level, status etc. are checked on the issue,
  negated event conditions (`!os:Windows`) exclude an issue if any event of the period matches. A search is
  cancelled after `FAULTLINE_SEARCH_TIMEOUT_SECONDS` (default 10, count and page together, 503 "too expensive").
  Searches that look at events (free text, event conditions, environment filter) are limited: at most
  `FAULTLINE_SEARCH_CONCURRENCY` at once (default: half the database pool, at least 2) and at most 2 per user
  (session and API tokens together); further ones wait up to 2 s and then get 503 "too many searches". Plain issue
  lists (status, level, dates, assignment, sort) are not limited. The limits apply **per process**: with several
  replicas, each has its own slots, so size `FAULTLINE_SEARCH_CONCURRENCY` against the shared database.
- **Alerts:** rules for new issues, regressions, reappearing issues, event/user frequency or every event,
  with level/tag/environment filters and throttling. Channels: e-mail, Slack, Mattermost, Microsoft Teams,
  Discord, **Pushover**, Telegram, signed webhooks. Test button and delivery history.
- **Source maps:** `sentry-cli sourcemaps inject/upload` (debug IDs, artifact bundles) and legacy
  `releases files … upload-sourcemaps`; minified JS frames are symbolicated at ingest (grouping on original frames).
- **Organizations, teams & roles:** owner / manager / admin / member, team-based project access,
  open membership, invitations (link or e-mail), superusers. With SMTP configured the invitation link goes only
  to the invited address; without SMTP the manager gets the link to pass on. An invitation stays valid only while
  the person who created it may still grant its role: demoting or removing them deletes their open invitations.
- **Performance:** transactions with p50/p95/p99, failure rate, TPM, span waterfall.
- User feedback, releases (auto-created from events and via API).
- **Auth:** local users (bcrypt, rate-limited login) + **OIDC** (PKCE, optional auto-provisioning and
  linking by verified email, admin/allowed groups, group → org/role/team mapping). Personal API tokens, optionally read-only.
  Creating or deleting tokens, changing the password and user administration need a browser session, not a
  token. Changing your password signs out other sessions and ends MCP connections (OAuth); an admin resetting
  a password or deactivating an account also deletes that user's API tokens.
- **Sentry web API subset** (`/api/0/…`, Bearer token) with Sentry response shapes and cursor `Link`
  headers: organizations, teams, projects (CRUD), client keys, issues (list / bulk update / delete),
  events, tags, event-id lookup, user feedback, releases & deploys. Works with `sentry-cli info|releases|deploys`.
- **Live updates:** issue lists, issue details and the overview refresh themselves via Server-Sent Events
  (in-process hub, no broker); toasts for new, regressed and reappearing issues.
- Retention cleanup (`FAULTLINE_RETENTION_DAYS`, default 90, `0` keeps everything).
- **Security (SBOMs):** vulnerabilities and licenses of your dependencies, see below.

## sentry-cli

```bash
export SENTRY_URL=http://localhost:8686 SENTRY_ORG=faultline SENTRY_AUTH_TOKEN=flt_…   # Settings → API Tokens
sentry-cli releases new my-app@1.0.0 && sentry-cli releases finalize my-app@1.0.0
```

## Security: vulnerabilities & licenses from SBOMs

Upload an SBOM per project and version (CycloneDX JSON/XML 1.2–1.7 or SPDX 2.x JSON, optionally gzipped), e.g. from
syft, cdxgen, trivy or the CycloneDX build plugins. Projects must exist; uploads never create them.

```bash
syft scan dir:. -o cyclonedx-json=sbom.json
curl -X POST "$FAULTLINE_URL/api/0/projects/<org>/<project>/sbom/?version=1.4.2" \
  -H "Authorization: Bearer $FAULTLINE_TOKEN" --data-binary @sbom.json
# CI gate: summary of the latest version (open vulnerabilities, fixed versions, license violations)
curl "$FAULTLINE_URL/api/0/projects/<org>/<project>/sbom/latest/" -H "Authorization: Bearer $FAULTLINE_TOKEN"
```

`version` defaults to the version named in the SBOM; `latest=false` keeps the current latest version (e.g. for
branch builds). Dashboards, statistics and alerts use the latest version of each project; older versions stay
browsable. Project settings → SBOM shows ready-made GitLab CI / GitHub Actions jobs.

**CI image:** `ghcr.io/fuenfwerk/faultline-sbom` contains syft (pinned) and `faultline-sbom`, which scans and uploads
in one step. Set `FAULTLINE_URL`, `FAULTLINE_PROJECT` (`<org>/<project>`) and `FAULTLINE_TOKEN`; the version
defaults to the tag, otherwise `<branch>-<short commit>`. `faultline-sbom --help` lists all options.

```yaml
# GitLab CI
sbom:
  image: ghcr.io/fuenfwerk/faultline-sbom:latest
  services: []                                                           # no pipeline-wide services such as docker:dind
  variables:
    FAULTLINE_URL: https://faultline.example.com
    FAULTLINE_PROJECT: acme/web
  script:
    - faultline-sbom                                                     # repository (dir:.)
    # - faultline-sbom registry:$CI_REGISTRY_IMAGE/$CI_COMMIT_REF_SLUG:$CI_COMMIT_SHA   # built image
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH || $CI_COMMIT_TAG
```

Scanning the built image (`registry:…`) covers what actually runs: installed packages without dev dependencies plus
the packages of the base image. In GitLab CI the job's registry credentials are used for `$CI_REGISTRY`.

**Without uploads (passive SBOM):** Sentry SDKs send the application's installed packages with each error event
(`modules`, name → version). Turned on per project (project settings → SBOM → *Derive an SBOM from events*, off by
default), Faultline turns them into an SBOM, shown as *from events*, so the project gets findings without any CI
setup. Turning it off removes that SBOM and the collected packages. It is not a complete inventory (only what the running process reports, no
dependency graph, no licenses), so uploads stay the better source:

- **Ecosystem** by event platform: `python` → PyPI, `node`/`javascript` → npm, `ruby` → RubyGems, `php` →
  Packagist, `java` → Maven (`group:artifact`), `go` → Go, `elixir` → Hex, `rust` → crates.io, `dart` → Pub. .NET is
  left out (its SDK reports assembly versions, not NuGet package versions), as are ranges (`^1.2`), `(devel)`,
  `dev-main` and paths.
- **Kept apart from uploads:** the derived SBOM is its own version (`events`, a name uploads cannot use) and is the
  latest version only while the project has no uploaded SBOM. Any upload, even with `latest=false`, takes over;
  deleting the last upload hands back to it. Its findings are still listed for comparison but drive no dashboards,
  statistics or alerts while an upload is the latest. An admin can make it the latest version explicitly.
- **Aging:** a package version counts as installed while it was seen in the last `FAULTLINE_PASSIVE_SBOM_DAYS`
  days. Of several versions of one package, a version is dropped once another one was seen more than 24 h after
  it (upgrade or rollback); versions seen side by side (two services in one project) stay until one goes quiet.
  Deleting the derived SBOM also forgets the collected packages; it is rebuilt from new events.
- **Ingest cost:** storing an event only fingerprints its `modules` in memory; an unchanged set is written at most
  once an hour, in the background every 30 s. The SBOM is rebuilt every 5 minutes and analyzed only when the set of
  packages changed.

- **Sources:** a local mirror of [OSV](https://osv.dev) (Google; includes GitHub advisories, PyPA, Go, RustSec,
  Debian, Alpine, Ubuntu and malicious packages) for npm, Packagist, Go, PyPI, Maven, NuGet, RubyGems, crates.io,
  Hex, Pub, Swift, GitHub Actions, Debian, Ubuntu and Alpine. Only ecosystems that occur in SBOMs (uploaded or from events) are
  downloaded, first as a full dump, then incrementally. **NVD** adds CVSS scores and descriptions, **FIRST EPSS** the
  probability of exploitation, **CISA KEV** known exploited vulnerabilities. Duplicates (GHSA, distribution advisory
  and CVE of the same flaw) count once.
- **Prioritization:** *Act now* (known exploited or malicious), *Prioritize* (EPSS ≥ 10 %), then by severity.
- **Analysis (VEX):** in triage, exploitable, not affected (with justification), false positive; responses and
  comments with history. Analyses apply to the package across versions and survive uploads; VEX export
  (CycloneDX 1.6) per version.
- **Fixes:** fixed version per finding, dependency path to the direct dependency and the upgrade command for the
  ecosystem; the MCP tool `get_fix_plan` turns this into steps for coding agents.
- **Licenses:** SPDX normalization (ids, names, URLs, expressions), categories (permissive, weak copyleft,
  copyleft, network copyleft, source available, proprietary, unknown) and an organization policy (allow / warn /
  deny per category or license).
- **Statistics:** open vulnerabilities over time, risk score (Dependency-Track compatible), time to fix, per
  project; alert rules for new vulnerabilities above a severity and for known exploited / malicious packages.

| Variable | Default | |
|---|---|---|
| `FAULTLINE_VULN_SYNC` | `true` | Download the feeds (set `false` for air-gapped installations) |
| `FAULTLINE_VULN_SYNC_HOURS` | `6` | Sync interval |
| `FAULTLINE_NVD_API_KEY` | | Optional [NVD API key](https://nvd.nist.gov/developers/request-an-api-key); without it NVD data trickles in at ~100 CVEs per sync |
| `FAULTLINE_OSV_URL` | OSV bucket | Mirror of `https://osv-vulnerabilities.storage.googleapis.com` |
| `FAULTLINE_PASSIVE_SBOM_DAYS` | `14` | How long a package reported in events counts as installed; `0` turns the feature off for all projects |

The first sync of npm downloads ~220 MB (mostly malicious-package entries); the mirror needs a few hundred MB in
PostgreSQL per large ecosystem.

## Ingest queue and limits

Accepted envelope items are written to a queue table in PostgreSQL before the SDK gets its `200`; attachments are
streamed to the spool directory (`FAULTLINE_SPOOL_DIR`, `/var/lib/faultline/spool` in the image) instead of memory.
Workers store the items and delete them from the queue, so a restart, deploy or crash does not lose events. Failed
items are retried with backoff and dropped after three attempts. An item whose process died while storing it (e.g.
out of memory) is retried on its own and dropped after three such crashes. Spool files without a queue entry
(e.g. after a crash, or of a deleted project) and uploads interrupted by a crash are removed after an hour. The spool
directory must belong to the Faultline user (a symlink is refused); it is made private (`0700`) on startup.

One Faultline process owns its spool directory. Several instances can share the database, but each needs its own
spool directory (not a shared volume): the directory holds an id (`instance` file), and queued attachments are only
stored by the instance whose directory has them. Remove an instance's volume only after its queue is empty
(`SELECT count(*) FROM ingest_queue WHERE spool_file IS NOT NULL`); its other items are taken over by the remaining
instances, its attachments are dropped once it has not been running for a day (a running instance keeps its
backlog). Instances wake each other with `LISTEN`/`NOTIFY` and poll as a fallback. The queue limits apply to all
instances together; each recounts the shared queue every 30 seconds.

Size limits are checked while reading, after decompression. An envelope with an item over its limit is
rejected with `413`; SDKs trim events before sending, so this only hits unusual payloads. The same applies to an
envelope with more than 1000 items or 100 attachments, an envelope header over 8 KiB, item headers over 4 KiB, and
JSON items nested deeper than 64 levels or with more than 100,000 values. An item header `length` that is not a
whole number from 0 to the envelope limit gets `400`. A span item stores at most 1000 spans and 32 distinct segments;
the rest is dropped and counted in the stats log. Event, transaction, span, feedback and user
report items that are not a JSON object get `400`; `\u0000` in them is replaced with `\ufffd` (PostgreSQL cannot
store NUL). Empty attachments are dropped.

Nothing is charged to the limits below before a request is authenticated. A request with the key only in the DSN of
the envelope header (not in `X-Sentry-Auth` or `sentry_key`) holds one of a few unauthenticated slots (an eighth of
`FAULTLINE_INGEST_CONCURRENCY`, 4 per address) until that header is read; such requests cannot use brotli (`415`).
The envelope header must arrive within 10 seconds, the rest at 16 KiB/s after 30 seconds and within 45 minutes in
total (a 100 MB attachment needs about 40 KB/s), otherwise the request gets `408`.

| Variable                              | Default | Purpose                                                              |
| ------------------------------------- | ------- | -------------------------------------------------------------------- |
| `FAULTLINE_MAX_EVENT_KB`              | 1024    | Event, transaction, span and feedback items, `/store/` payloads (as Sentry) |
| `FAULTLINE_MAX_ATTACHMENT_MB`         | 100     | One attachment                                                       |
| `FAULTLINE_MAX_ENVELOPE_MB`           | 200     | Whole envelope, compressed and decompressed                          |
| `FAULTLINE_INGEST_MEMORY_MB`          | 64      | Memory for payloads and decompressors of all requests together; a quarter per client address and per project |
| `FAULTLINE_INGEST_CONCURRENCY`        | 128     | Authenticated ingest requests read at once                           |
| `FAULTLINE_INGEST_CONCURRENCY_PER_IP` | 32      | Of them per client address, IPv6 per /64 (default: a quarter); a quarter also per project |
| `FAULTLINE_QUEUE_SIZE`                | 100000  | Queued items                                                         |
| `FAULTLINE_QUEUE_PROJECT_SIZE`        | 50000   | Queued items per project (default: half of the queue)                |
| `FAULTLINE_SPOOL_DIR`                 | temp dir | Spool directory for attachments (`/var/lib/faultline/spool` in the image) |
| `FAULTLINE_SPOOL_MAX_MB`              | 4096    | Size of the spool directory; half of it per project                  |
| `FAULTLINE_WORKERS`                   | 4       | Workers storing queued items                                         |

When request slots or the memory budget are exhausted, ingest answers `429` with `Retry-After: 2`. If an attachment
cannot be written to the spool directory (disk full, I/O error), the error is logged and the request gets `503` with
`Retry-After: 60`. When the queue
(or a project's share of it) is full, it answers `429` with `Retry-After: 60` and `X-Sentry-Rate-Limits:
60::organization`. Sentry SDKs drop the request and pause sending for that long (all categories). When the spool
directory (or a project's half of it) is full, attachments are dropped and the rest of the envelope is accepted.
Every request counts 192 KiB against the memory budget, a brotli request also its window (up to 16 MiB; larger than a
client's share: `413`), every spool file 4 KiB against the spool size. Workers claim new items in batches of at most
16 MiB of estimated decoded size. A claim locks its items for 10 minutes; a worker stops starting new items of a
batch a minute before that (they are released for another claim) and never stores, deletes or reschedules an item
whose claim another worker took over. Attachments are stored and downloaded in chunks of 1 MiB, so they are never held in
memory as a whole.

Behind a reverse proxy, set `FAULTLINE_TRUST_PROXY`: the client address is then the rightmost `X-Forwarded-For` entry
(the one your proxy appends), otherwise all clients share the proxy's address and its share of the limits. A
deactivated or deleted DSN key is checked when a request arrives; items it got accepted before are still stored. With
a container memory limit, also set `GOMEMLIMIT` to about 80 % of it (e.g. `GOMEMLIMIT=800MiB` for 1 GB), so the Go
runtime collects garbage before the limit is reached.

Every five minutes, while there is anything to report, Faultline logs `ingest queue stats`: queued items, the age of
the oldest, the spool size, requests rejected with `413` or `429`, dropped items and attachments dropped because the
spool was full (at warn level when anything was dropped or rejected as busy, or the queue or spool is more than half
full).

## Alert webhooks

Webhook, Slack, Mattermost, Teams and Discord deliveries do not follow redirects and refuse loopback,
private, link-local, CGNAT and multicast addresses (checked after DNS resolution). Set
`FAULTLINE_ALERT_ALLOW_PRIVATE=true` to allow internal targets such as a self-hosted Mattermost on the LAN.
Channel secrets (webhook URLs of Slack/Mattermost/Teams/Discord, tokens, signing secrets) are shown masked;
the URL of a generic webhook only to org admins, since it often carries a token.

## Reverse proxy

Set `FAULTLINE_TRUST_PROXY=true` when Faultline runs behind a reverse proxy that sets `X-Forwarded-For`
(rightmost entry is used) or `X-Real-IP`, so the login rate limit sees real client addresses.
Set `FAULTLINE_BASE_URL` to the public `https://` URL: session cookies are only marked `Secure` when it starts with
`https://`.

## E-mail (SMTP)

Set `FAULTLINE_SMTP_HOST`, `FAULTLINE_SMTP_PORT` (587), `FAULTLINE_SMTP_USER`, `FAULTLINE_SMTP_PASSWORD`,
`FAULTLINE_SMTP_FROM` and `FAULTLINE_SMTP_TLS` (`starttls` or `tls` for port 465). Used for invitations,
alert e-mails and assignment/comment notifications.

Users can subscribe to a daily or weekly **e-mail summary** in their profile: new and most frequent errors,
open / new / fixed vulnerabilities, known exploited ones and license violations of the projects they can see.
Summaries go out after `FAULTLINE_DIGEST_HOUR` (default 7, server time zone; set `TZ`, e.g. `Europe/Berlin`),
weekly ones on Mondays. Empty summaries are not sent.

## MCP (AI assistants)

`POST /mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server (streamable HTTP). It acts as
the owner of a personal API token with the same permissions as in the UI; Settings → MCP creates one and
shows the setup for Claude Code, Cursor and VS Code. Tools:
`list_organizations`, `search_issues` (Sentry search syntax), `get_issue` (stack trace, tags, comments),
`list_assignees`, `comment_issue`, `assign_issue`, `set_issue_status`, and for SBOMs `list_vulnerabilities`,
`get_vulnerability`, `get_fix_plan`, `find_affected_projects`, `analyze_vulnerability`, `list_license_violations`.
With a read-only token only the reading tools are available. Event content (messages, request data,
breadcrumbs), SBOM content (component names, licenses, dependency paths), issue comments and triage history
are passed to the assistant inside `<untrusted-data>` tags, since anyone who can send events or upload an SBOM
can put text there.

```bash
claude mcp add --transport http faultline http://localhost:8686/mcp --header "Authorization: Bearer flt_…"
```

Clients that sign in in the browser instead of taking a token, such as custom connectors in claude.ai and
Claude Desktop, use OAuth 2.1: add `https://<your Faultline>/mcp` as a connector and Faultline asks you to sign
in and allow access (optionally read-only). The connector discovers everything through
`/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server`, registers itself
at `/oauth/register` and gets an access token (1 hour, `/mcp` only) plus, if it registered the `refresh_token`
grant type, a refresh token (30 days, rotated on use). A connection ends 90 days after you allowed it, however
often it is refreshed; presenting an already rotated refresh token again ends it at once. Native clients may use
`http://127.0.0.1`, `[::1]` or `localhost` redirect URIs with any port. The connection appears under Settings → API Tokens as "<client> (MCP)"; deleting it ends the grant.
`FAULTLINE_BASE_URL` must be the public address, and for claude.ai Faultline must be reachable from the internet.

## OIDC

Register `${FAULTLINE_BASE_URL}/auth/oidc/callback` as redirect URI at your IdP (Keycloak, Authentik,
Entra ID, Dex, Zitadel, …) and set the `FAULTLINE_OIDC_*` variables (see `.env.example`).
`FAULTLINE_LOCAL_LOGIN=false` makes Faultline SSO-only.

By default only users who already have a Faultline account linked to their SSO identity can sign in.
`FAULTLINE_OIDC_AUTO_CREATE=true` creates an account on first SSO login (only if the IdP reports the email
as verified); restrict it with `FAULTLINE_OIDC_ALLOWED_GROUP` if anyone can sign up at your IdP.
`FAULTLINE_OIDC_LINK_BY_EMAIL=true` links the first SSO login to an existing account with the same verified
email — except instance admins and accounts with a password, which keep signing in locally.

New SSO users join `FAULTLINE_DEFAULT_ORG` (or the only organization) as member. With
`FAULTLINE_OIDC_GROUP_MAPPING="devs=acme:member/backend,frontend;ops=acme:admin"` IdP groups grant
organization roles and team memberships on every login (only adds, never removes).

## Not (yet) supported

Native debug files / ProGuard, minidumps, session replay, profiling, release health (sessions), crons,
metric alerts on performance data, dashboards / discover.

## Development

Demo data: `FAULTLINE_DEMO_DATA=true docker compose up -d --build` fills an empty instance with an
organization (Acme), teammates, two projects, releases, ~30 days of issues and transactions, workflow
history, comments with mentions and user feedback. Log in as `admin@example.com` / `faultline`
(or `FAULTLINE_ADMIN_EMAIL` / `FAULTLINE_ADMIN_PASSWORD` if set); teammates `dana@example.com` and
`max@example.com` use the same password. To start over: `docker compose down -v`.

```bash
docker compose up -d db            # Postgres
# backend:  cd backend && go run ./cmd/faultline   (FAULTLINE_DATABASE_URL=postgres://faultline:faultline@localhost:5432/faultline?sslmode=disable, expose db port)
# frontend: cd frontend && npm i && npm run dev  (proxies /ui-api, /api, /auth to :8000)
```

Load test: `python3 dev/loadtest.py http://<public key>@localhost:8686/<project id> --total 500000 --concurrency 24`
sends random events over 100 issues with a skewed frequency, incidents and new issues appearing (see the script
for details). Run it against your own instances only.

Tests (integration tests need a PostgreSQL server; each test gets a fresh database and is skipped otherwise):

```bash
docker run -d --rm --name faultline-test-db -e POSTGRES_USER=test -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17-alpine
cd backend && FAULTLINE_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/postgres?sslmode=disable' go test ./...
```

E-mail previews: with the test database running, `FAULTLINE_MAIL_PREVIEW=/tmp/mails go test ./internal/server -run TestMailPreview`
writes every kind of e-mail as HTML into that directory.

Behind a reverse proxy, disable response buffering for `/ui-api/orgs/*/live` (Faultline sends `X-Accel-Buffering: no` for nginx).

Layout: `backend/internal/ingest` (envelope parsing, normalization, grouping, workers),
`backend/internal/server` (UI API, Sentry API, auth/OIDC), `backend/internal/db/migrations`,
`frontend/src` (React SPA served by the Go binary).

## License

Faultline is published by 5werk UG (haftungsbeschränkt) and licensed under the [GNU Affero General Public License v3.0](LICENSE.md). You may use, modify and
self-host it freely. If you modify it, or offer it to others over a network (e.g. hosting it for customers), you
must make your complete source code, including your changes, available under the AGPL-3.0.

**Commercial license:** if you cannot meet the AGPL's obligations — for example to offer Faultline as a hosted
service without publishing your changes, or to embed it in proprietary software — a commercial license is available
from 5werk UG (haftungsbeschränkt). Contact us at team@5werk.de.

Contributions require agreeing to a contributor license agreement, so that 5werk can offer Faultline under both
licenses.
