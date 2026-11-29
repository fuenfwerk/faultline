-- Distinct users per issue, kept incrementally at ingest so issue lists do not
-- have to count over all events.
CREATE TABLE issue_users (
    issue_id BIGINT NOT NULL REFERENCES issues (id) ON DELETE CASCADE,
    user_key TEXT NOT NULL,
    PRIMARY KEY (issue_id, user_key)
);

ALTER TABLE issues ADD COLUMN user_count BIGINT NOT NULL DEFAULT 0;

INSERT INTO issue_users (issue_id, user_key)
SELECT DISTINCT issue_id, user_key FROM events WHERE user_key <> '';

UPDATE issues i SET user_count = c.n
FROM (SELECT issue_id, count(*) AS n FROM issue_users GROUP BY issue_id) c
WHERE c.issue_id = i.id;

CREATE INDEX issues_user_count_idx ON issues (project_id, user_count DESC);
