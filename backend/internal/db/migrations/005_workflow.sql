-- Issue workflow: assignment, resolve/ignore conditions, merge aliases.
ALTER TABLE issues
    ADD COLUMN assignee_user_id    BIGINT REFERENCES users (id) ON DELETE SET NULL,
    ADD COLUMN assignee_team_id    BIGINT REFERENCES teams (id) ON DELETE SET NULL,
    ADD COLUMN substatus           TEXT NOT NULL DEFAULT 'new',          -- new | ongoing | regressed | escalating
    ADD COLUMN resolved_mode       TEXT NOT NULL DEFAULT '',             -- '' | in_release | in_next_release
    ADD COLUMN resolved_release    TEXT,
    ADD COLUMN resolved_release_at TIMESTAMPTZ,                          -- created_at of the release at resolve time
    ADD COLUMN ignore_until        TIMESTAMPTZ,
    ADD COLUMN ignore_count        BIGINT,
    ADD COLUMN ignore_count_base   BIGINT;
CREATE INDEX issues_assignee_user_idx ON issues (assignee_user_id) WHERE assignee_user_id IS NOT NULL;
CREATE INDEX issues_assignee_team_idx ON issues (assignee_team_id) WHERE assignee_team_id IS NOT NULL;

-- Fingerprints of merged issues point to the issue they were merged into.
CREATE TABLE issue_fingerprints (
    project_id  BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    issue_id    BIGINT NOT NULL REFERENCES issues (id) ON DELETE CASCADE,
    PRIMARY KEY (project_id, fingerprint)
);

-- type: note | set_resolved | set_unresolved | set_ignored | assigned | unassigned | merge | regression | first_seen
CREATE TABLE issue_activity (
    id         BIGSERIAL PRIMARY KEY,
    issue_id   BIGINT NOT NULL REFERENCES issues (id) ON DELETE CASCADE,
    user_id    BIGINT REFERENCES users (id) ON DELETE SET NULL,
    type       TEXT NOT NULL,
    data       JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX issue_activity_issue_idx ON issue_activity (issue_id, created_at DESC);

CREATE TABLE issue_bookmarks (
    issue_id   BIGINT NOT NULL REFERENCES issues (id) ON DELETE CASCADE,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issue_id, user_id)
);

CREATE TABLE issue_subscriptions (
    issue_id      BIGINT NOT NULL REFERENCES issues (id) ON DELETE CASCADE,
    user_id       BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    is_subscribed BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (issue_id, user_id)
);

-- Alerting
-- type: email | slack | teams | discord | pushover | telegram | webhook
CREATE TABLE alert_channels (
    id         BIGSERIAL PRIMARY KEY,
    org_id     BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    type       TEXT NOT NULL,
    config     JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE alert_rules (
    id               BIGSERIAL PRIMARY KEY,
    org_id           BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    project_ids      BIGINT[] NOT NULL DEFAULT '{}',   -- empty = all projects of the org
    environment      TEXT NOT NULL DEFAULT '',
    conditions       JSONB NOT NULL DEFAULT '{}',
    filters          JSONB NOT NULL DEFAULT '{}',
    channel_ids      BIGINT[] NOT NULL DEFAULT '{}',
    throttle_minutes INT NOT NULL DEFAULT 30,
    created_by       BIGINT REFERENCES users (id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_fired_at    TIMESTAMPTZ
);
CREATE INDEX alert_rules_org_idx ON alert_rules (org_id);

CREATE TABLE alert_history (
    id         BIGSERIAL PRIMARY KEY,
    rule_id    BIGINT NOT NULL REFERENCES alert_rules (id) ON DELETE CASCADE,
    issue_id   BIGINT REFERENCES issues (id) ON DELETE CASCADE,
    event_id   UUID,
    reason     TEXT NOT NULL,
    results    JSONB NOT NULL DEFAULT '[]',   -- per channel delivery result
    fired_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX alert_history_rule_idx ON alert_history (rule_id, fired_at DESC);
CREATE INDEX alert_history_issue_idx ON alert_history (rule_id, issue_id, fired_at DESC);

UPDATE issues SET substatus = 'ongoing' WHERE first_seen < now() - interval '3 days';
