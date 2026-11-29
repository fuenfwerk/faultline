CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX issues_title_trgm_idx ON issues USING gin (title gin_trgm_ops);
CREATE INDEX issues_culprit_trgm_idx ON issues USING gin (culprit gin_trgm_ops);
CREATE INDEX events_message_trgm_idx ON events USING gin (message gin_trgm_ops);
CREATE INDEX events_tags_idx ON events USING gin (tags jsonb_path_ops);
CREATE INDEX events_tag_keys_idx ON events USING gin (tags);
CREATE INDEX events_env_idx ON events (project_id, environment);
CREATE INDEX events_user_trgm_idx ON events USING gin (user_key gin_trgm_ops);

CREATE TABLE environments (
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (project_id, name)
);
INSERT INTO environments (project_id, name, first_seen, last_seen)
    SELECT project_id, environment, min(timestamp), max(timestamp) FROM events WHERE environment <> '' GROUP BY 1, 2;
INSERT INTO environments (project_id, name, first_seen, last_seen)
    SELECT project_id, environment, min(start_ts), max(start_ts) FROM transactions WHERE environment <> '' GROUP BY 1, 2
    ON CONFLICT DO NOTHING;
