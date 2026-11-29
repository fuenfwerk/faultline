ALTER TABLE transactions ADD COLUMN span_id TEXT NOT NULL DEFAULT '';
CREATE INDEX transactions_span_idx ON transactions (project_id, span_id) WHERE span_id <> '';

-- Streamed (span v2) child spans whose segment span has not arrived yet.
CREATE TABLE pending_spans (
    id          BIGSERIAL PRIMARY KEY,
    project_id  BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    segment_id  TEXT NOT NULL,
    span        JSONB NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX pending_spans_segment_idx ON pending_spans (project_id, segment_id);
CREATE INDEX pending_spans_received_idx ON pending_spans (received_at);
