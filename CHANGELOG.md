# Changelog

Notable changes to Faultline. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/).

Migrations run automatically on startup and only forward: back up before updating (see the README).

## [Unreleased]

## [1.1.0] - 2026-12-06

### Added

- **Passive SBOM:** a project can derive its SBOM from the packages Sentry SDKs report with each error event
  (`modules`), so it gets vulnerability findings without uploading an SBOM from CI. Opt-in per project (project
  settings → SBOM → *Derive an SBOM from events*); an uploaded SBOM always takes precedence. Supports PyPI, npm,
  RubyGems, Packagist, Maven, Go, Hex, crates.io and Pub. New setting `FAULTLINE_PASSIVE_SBOM_DAYS` (default `14`,
  `0` turns it off).
- **Packages in the event view:** the installed packages an event reports are listed with their versions, with
  a filter for long lists.
- **Project overview:** each project card shows unresolved issues, events in the last 24 hours and the state of
  its SBOM (open vulnerabilities by severity, number of packages, source and age). The list can be searched by
  name, slug, platform or team.
- **Project avatars in the vulnerability list**, as in the issue list.
- **More context in alert notifications:** besides project, level, environment, release, events and users,
  every channel now names where the event happened: transaction or URL, browser, OS, device, runtime, server, and
  whether the error was unhandled. No stack traces.
- **Full-width layout:** an option under Settings → Profile → Appearance lets pages use the whole window width.

### Changed

- Pushover notifications show the same details as the other channels instead of only the level and the event
  count.
- The vulnerability list no longer has a separate project column; the project avatar names the project.

### Fixed

- Deleting an issue returns to the issue list with the filters it was opened from (status, sort, search)
  instead of an unfiltered list ([#12](https://github.com/fuenfwerk/faultline/issues/12)).
- Ingest no longer deadlocks when several workers create new issues in the same project at the same time. Under
  load this slowed storing events down sharply (a test with 4,000 events now takes about 20 s instead of storing
  only a third of them in 60 s).
- Vulnerabilities of a deleted last SBOM no longer stay open.
- The hover ring of an issue assigned to a team is square like the team badge instead of round.

### Migrations

- `024_user_full_width.sql`: adds `users.full_width`.
- `025_passive_sbom.sql`: adds `projects.passive_sbom`, the `event_modules` table and `sboms.source` /
  `sboms.digest`.

Both only add columns and tables; existing data is not rewritten. Faultline needs no configuration changes.

## [1.0.1] - 2026-11-29

### Security

- **React Router 7.18.7.** React Router 6 is affected by an open redirect via a backslash in `<Link>` and
  `useNavigate` ([GHSA-wrjc-x8rr-h8h6](https://github.com/advisories/GHSA-wrjc-x8rr-h8h6)) and by constructor
  injection in `deserializeErrors` ([GHSA-337j-9hxr-rhxg](https://github.com/advisories/GHSA-337j-9hxr-rhxg)).
  Both are medium severity and fixed only in React Router 7, so the web UI moves to version 7.

### Changed

- Alert rules with only security conditions no longer show environment, event filters and throttling, which do
  not apply to them. Each vulnerability is reported once.
- The GitLab CI snippet for SBOM uploads sets `services: []`, so pipeline-wide services such as `docker:dind` do
  not start for the job.

No configuration or database changes.

## [1.0.0] - 2026-11-29

First public release. Faultline is a self-hosted, Sentry-compatible error tracker with vulnerability and license
tracking from SBOMs. Keep using the official Sentry SDKs and `sentry-cli`; only the DSN changes.

Images: `ghcr.io/fuenfwerk/faultline:1.0.0` (linux/amd64, linux/arm64) and `ghcr.io/fuenfwerk/faultline-sbom:1.0.0`
(CI image that creates an SBOM with syft and uploads it to Faultline).

- Errors and performance from the Sentry SDKs: grouping, stack traces, breadcrumbs, attachments, source maps,
  transactions and spans.
- Workflow: Sentry search syntax, assignment, comments, resolve in release, merge; alerts by e-mail, Slack,
  Mattermost, Microsoft Teams, Discord, Pushover, Telegram and webhooks.
- Security from SBOMs: CycloneDX and SPDX, vulnerabilities from OSV, NVD, EPSS and CISA KEV, fixed versions,
  license policies, VEX.
- Teams, roles and single sign-on with OIDC.
- Built-in MCP server for AI assistants.
- Enough of the Sentry API for `sentry-cli` releases, deploys and source maps.

Not supported yet: native debug files and ProGuard, minidumps, session replay, profiling, release health, crons.

[Unreleased]: https://github.com/fuenfwerk/faultline/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/fuenfwerk/faultline/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/fuenfwerk/faultline/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/fuenfwerk/faultline/releases/tag/v1.0.0
