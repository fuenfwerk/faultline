-- OAuth grants end 90 days after the user agreed, however often the client
-- refreshes; existing grants count from now.
ALTER TABLE oauth_refresh_tokens
    ADD COLUMN grant_created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The refresh token replaced by the last rotation. Presenting it again
    -- means it was copied: the grant is deleted.
    ADD COLUMN previous_hash    BYTEA,
    -- When the last rotation happened: a reuse within a few seconds is a
    -- client refreshing twice at once, not a copied token.
    ADD COLUMN rotated_at       TIMESTAMPTZ;

CREATE INDEX oauth_refresh_tokens_previous ON oauth_refresh_tokens (previous_hash) WHERE previous_hash IS NOT NULL;

-- Grant types from the registration (RFC 7591): refresh tokens only for
-- clients that registered refresh_token. Existing clients keep refreshing.
ALTER TABLE oauth_clients
    ADD COLUMN grant_types TEXT[] NOT NULL DEFAULT '{authorization_code,refresh_token}';
