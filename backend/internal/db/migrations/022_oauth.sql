-- OAuth 2.1 for the MCP endpoint (claude.ai and other connectors that sign in
-- in the browser instead of taking a pasted token).

-- Clients register themselves (RFC 7591). Public clients have no secret.
CREATE TABLE oauth_clients (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    redirect_uris TEXT[] NOT NULL,
    secret_hash   BYTEA,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX oauth_clients_created_at ON oauth_clients (created_at);

-- Authorization codes live for a few minutes and are used once.
CREATE TABLE oauth_codes (
    code_hash      BYTEA PRIMARY KEY,
    client_id      TEXT NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    user_id        BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    read_only      BOOLEAN NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL
);

-- An access token is an API token bound to its client: it expires, works
-- only on /mcp and is listed (and revocable) under the user's API tokens.
ALTER TABLE api_tokens
    ADD COLUMN expires_at      TIMESTAMPTZ,
    ADD COLUMN oauth_client_id TEXT REFERENCES oauth_clients (id) ON DELETE CASCADE;

-- One refresh token per grant; revoking the API token revokes it too.
CREATE TABLE oauth_refresh_tokens (
    token_hash   BYTEA PRIMARY KEY,
    api_token_id BIGINT NOT NULL UNIQUE REFERENCES api_tokens (id) ON DELETE CASCADE,
    expires_at   TIMESTAMPTZ NOT NULL
);
