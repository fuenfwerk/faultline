-- Passive SBOM: packages and versions reported by Sentry SDKs in the
-- "modules" map of events (name -> version).
--
-- event_modules collects what was seen; a periodic job turns the packages
-- still in use into one SBOM per project with source = 'events'. That SBOM
-- is an ordinary row in sboms, so matching, findings, statistics and alerts
-- work as for uploads. It only becomes the latest version while the project
-- has no uploaded SBOM, and it never replaces an uploaded one.

-- Opt-in per project (project settings → Security).
ALTER TABLE projects ADD COLUMN passive_sbom BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE event_modules (
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    ecosystem  TEXT NOT NULL,                  -- OSV ecosystem, from the event platform
    name       TEXT NOT NULL,                  -- as reported by the SDK
    version    TEXT NOT NULL,
    release    TEXT NOT NULL DEFAULT '',       -- last release it was seen with
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (project_id, ecosystem, name, version)
);
CREATE INDEX event_modules_seen_idx ON event_modules (last_seen);

-- 'upload': uploaded by a user or CI; 'events': derived from event_modules.
ALTER TABLE sboms ADD COLUMN source TEXT NOT NULL DEFAULT 'upload' CHECK (source IN ('upload', 'events'));
-- Content digest of a derived SBOM: it is rebuilt only when the set changes.
ALTER TABLE sboms ADD COLUMN digest TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX sboms_events_idx ON sboms (project_id) WHERE source = 'events';
