# Faultline

Sentry-compatible error tracker: Go backend (`backend/`, Go 1.26, PostgreSQL via pgx), React/Vite frontend
(`frontend/`). User docs: README.md, SETUP.md, DOCS.md.

## Run locally

```bash
cp .env.example .env              # FAULTLINE_BASE_URL, POSTGRES_PASSWORD, FAULTLINE_ADMIN_* (no secrets in git)
docker compose up -d --build      # http://127.0.0.1:8686 (FAULTLINE_PORT changes the host port)
FAULTLINE_DEMO_DATA=true docker compose up -d --build   # demo data, login admin@example.com / faultline
```

## Tests

Integration tests need PostgreSQL and are skipped without `FAULTLINE_TEST_DATABASE_URL` (each test creates and
drops its own database):

```bash
docker run -d --rm --name faultline-test-db -e POSTGRES_USER=test -e POSTGRES_PASSWORD=test \
  -p 127.0.0.1:55432:5432 postgres:17-alpine
cd backend && go vet ./... && \
  FAULTLINE_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/postgres?sslmode=disable' go test ./...
cd frontend && npm ci && npm test && npm run build   # node --test, tsc -b + vite build; `npm run typecheck` for types only
```

`internal/server` takes about two minutes. Without a local Go toolchain, run the same in `golang:1.26-alpine`
with `--network host` (to reach the test database on 127.0.0.1), the checkout mounted and `-u $(id -u):$(id -g)`
plus writable `GOCACHE`/`GOMODCACHE`, so no root-owned files end up in the tree.

## Gotchas

- A skipped test looks like a pass: check `go test -v ... | grep SKIP` if the DB variable might be missing.
- Port 8686 or 55432 may already be taken by another local stack: pick another host port, do not stop it.
- Migrations (`backend/internal/db/migrations/NNN_*.sql`) run once by file name and never again: change a
  schema with a new file, not by editing one that may already be applied.
- Ingest (`internal/ingest`): `handler.go` has the HTTP handlers, `envelope.go` reads envelope items as a
  stream (no `io.ReadAll`) on top of `body.go` (decompression, caps, slow clients); `limits.go` holds the memory
  budget and request slots, `json.go` validates payloads without decoding them. `queue.go` is the durable queue
  (`ingest_queue` + spool directory, `stats.go` its counters), `processor.go`/`unit.go` store items in batches. Only
  `*.item`/`*.tmp` files in the spool directory belong to the queue; the `instance` file identifies it.
- Passive SBOM: `ingest/modules.go` (`ModuleTracker`) only fingerprints an event's `modules` in memory and writes
  `event_modules` in the background; never add database work for it to `storeEvent`. `vulndb/passive.go` rebuilds the
  per-project SBOM (`sboms.source = 'events'`, version `events`), which is latest only while no upload is. Opt-in per project (`projects.passive_sbom`, default off).
- Pass `-timeout` to `go test`: a handler test that waits on a request body hangs instead of failing.
- Ingest memory limits are tested with `runtime.MemStats.TotalAlloc` around one request; keep such tests
  free of other allocations between the two readings.
- Workers poll every 2 s; tests that wait for the queue use `waitFor` with a deadline, not sleeps.
- `ingest` counters are package-level: tests that check them reset them first and must not run in parallel.
- Commits: English, imperative subject, explanatory body, ending with a `Co-Authored-By:` line.

## Issue search (`internal/server/search.go`, `data.go`)

- Limits live in one place: `maxSearchTokens` (20) and `maxSearchChars` (1000 characters, not bytes), checked in
  `parseSearch`. New callers always go through `parseSearch`, never `tokenizeSearch` directly; it rejects NUL and
  invalid UTF-8 with 400 (PostgreSQL would answer 500).
- All conditions on `events` (exact/wildcard tags, `has:`, `environment:`, `release:`, `user:`/`user.*`, the global
  environment filter) go through `eventCond`: positive ones must match the **same** event (as in Sentry), negated
  ones each get their own `NOT EXISTS`. Terms that match issue columns **or** an event (free text, `error.value:`)
  go through `matchCond`, whose event branch must stay **uncorrelated** (issue condition as `func(i, p string)` with
  aliases): a correlated `EXISTS` inside the `OR` runs per issue without the trigram index (21 s instead of 90 ms
  on 1.5 M events). `TestSearchPlanNoCorrelatedEventScan` checks this with `EXPLAIN`. Everything is bounded by
  `received_at >= EventSince`; an event ID in free text is an index lookup without time bound.
- `queryIssues`: build the SQL first (parse errors → 400 without a slot). Only searches that read `events` take a
  slot: one of the user's `searchPerUser` (2), then a global `s.searchSlots` (`FAULTLINE_SEARCH_CONCURRENCY`; shared
  wait `searchWait`, 2 s → `errSearchBusy` 503). One deadline (`FAULTLINE_SEARCH_TIMEOUT_SECONDS`, 10) covers count
  and select in a read-only transaction with `statement_timeout` = deadline + 1 s and `jit = off`.
- `serverError` treats 57014 on a finished request context as client gone (499, no ERROR log). The pool uses
  `db.CancelOnContext`, so a cancelled context also cancels the query in PostgreSQL (test pools too).
- Test the timeout path by locking `issues` (`e.lockIssues()`, `e.activeSearches()` in `search_test.go`), not
  with `pg_sleep` or big data sets.
- No global `WriteTimeout` on the `http.Server`: it would cut off streaming downloads and uploads.
