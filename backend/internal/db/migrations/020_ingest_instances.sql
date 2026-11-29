-- Processes sharing the database record when they were last alive, so the
-- spooled attachments of a process are only dropped once it has been gone
-- for a day (not merely because its backlog is old).
CREATE TABLE ingest_instances (
    instance TEXT PRIMARY KEY,
    seen_at  TIMESTAMPTZ NOT NULL
);
