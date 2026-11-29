CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    password_hash TEXT,
    oidc_issuer   TEXT,
    oidc_subject  TEXT,
    is_admin      BOOLEAN NOT NULL DEFAULT FALSE,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX users_email_idx ON users (lower(email));
CREATE UNIQUE INDEX users_oidc_idx ON users (oidc_issuer, oidc_subject) WHERE oidc_subject IS NOT NULL;

CREATE TABLE sessions (
    token_hash BYTEA PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   BYTEA NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ
);

CREATE TABLE projects (
    id            BIGSERIAL PRIMARY KEY,
    slug          TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    platform      TEXT NOT NULL DEFAULT '',
    issue_counter BIGINT NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project_keys (
    id         BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    label      TEXT NOT NULL DEFAULT 'Default',
    public_key TEXT NOT NULL UNIQUE,
    secret_key TEXT NOT NULL,
    is_active  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE releases (
    id            BIGSERIAL PRIMARY KEY,
    project_id    BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    version       TEXT NOT NULL,
    ref           TEXT,
    url           TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    date_released TIMESTAMPTZ,
    first_event   TIMESTAMPTZ,
    last_event    TIMESTAMPTZ,
    UNIQUE (project_id, version)
);

CREATE TABLE issues (
    id            BIGSERIAL PRIMARY KEY,
    project_id    BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    short_num     BIGINT NOT NULL,
    fingerprint   TEXT NOT NULL,
    type          TEXT NOT NULL DEFAULT 'error',
    title         TEXT NOT NULL,
    culprit       TEXT NOT NULL DEFAULT '',
    level         TEXT NOT NULL DEFAULT 'error',
    platform      TEXT NOT NULL DEFAULT '',
    metadata      JSONB NOT NULL DEFAULT '{}',
    status        TEXT NOT NULL DEFAULT 'unresolved',
    resolved_at   TIMESTAMPTZ,
    first_seen    TIMESTAMPTZ NOT NULL,
    last_seen     TIMESTAMPTZ NOT NULL,
    times_seen    BIGINT NOT NULL DEFAULT 0,
    first_release TEXT,
    last_release  TEXT,
    UNIQUE (project_id, fingerprint)
);
CREATE INDEX issues_last_seen_idx ON issues (last_seen DESC);
CREATE INDEX issues_project_status_idx ON issues (project_id, status, last_seen DESC);

CREATE TABLE events (
    id          BIGSERIAL PRIMARY KEY,
    event_id    UUID NOT NULL,
    project_id  BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    issue_id    BIGINT NOT NULL REFERENCES issues (id) ON DELETE CASCADE,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    timestamp   TIMESTAMPTZ NOT NULL,
    level       TEXT NOT NULL,
    platform    TEXT NOT NULL DEFAULT '',
    release     TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT '',
    title       TEXT NOT NULL,
    message     TEXT NOT NULL DEFAULT '',
    user_key    TEXT NOT NULL DEFAULT '',
    tags        JSONB NOT NULL DEFAULT '{}',
    data        JSONB NOT NULL,
    UNIQUE (project_id, event_id)
);
CREATE INDEX events_issue_ts_idx ON events (issue_id, timestamp DESC);
CREATE INDEX events_received_idx ON events (received_at);
CREATE INDEX events_project_ts_idx ON events (project_id, timestamp DESC);

CREATE TABLE transactions (
    id          BIGSERIAL PRIMARY KEY,
    event_id    UUID NOT NULL,
    project_id  BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    op          TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT '',
    release     TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT '',
    trace_id    TEXT NOT NULL DEFAULT '',
    start_ts    TIMESTAMPTZ NOT NULL,
    end_ts      TIMESTAMPTZ NOT NULL,
    duration_ms DOUBLE PRECISION NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    data        JSONB NOT NULL,
    UNIQUE (project_id, event_id)
);
CREATE INDEX transactions_project_name_idx ON transactions (project_id, name, start_ts DESC);
CREATE INDEX transactions_start_idx ON transactions (start_ts DESC);

CREATE TABLE attachments (
    id              BIGSERIAL PRIMARY KEY,
    project_id      BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    event_id        UUID NOT NULL,
    filename        TEXT NOT NULL,
    content_type    TEXT NOT NULL DEFAULT 'application/octet-stream',
    attachment_type TEXT NOT NULL DEFAULT 'event.attachment',
    size            BIGINT NOT NULL,
    data            BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX attachments_event_idx ON attachments (project_id, event_id);

CREATE TABLE user_reports (
    id         BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    event_id   UUID,
    name       TEXT NOT NULL DEFAULT '',
    email      TEXT NOT NULL DEFAULT '',
    comments   TEXT NOT NULL,
    url        TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX user_reports_project_idx ON user_reports (project_id, created_at DESC);
CREATE INDEX user_reports_event_idx ON user_reports (event_id);
