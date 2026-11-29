-- Durable ingest queue. Accepted envelope items wait here until a worker has
-- stored them, so a restart or crash does not lose events. Attachments are
-- streamed to the spool directory and referenced by spool_file; all other
-- items carry their (size limited) payload inline.
CREATE TABLE ingest_queue (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT        NOT NULL,
    project_id   BIGINT      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    event_id     TEXT        NOT NULL DEFAULT '',
    header       JSONB       NOT NULL DEFAULT '{}',
    payload      BYTEA,
    spool_file   TEXT,
    size         BIGINT      NOT NULL,
    client_ip    TEXT        NOT NULL DEFAULT '',
    received_at  TIMESTAMPTZ NOT NULL,
    attempts     INT         NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ
);
