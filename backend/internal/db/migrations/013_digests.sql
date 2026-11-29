-- E-mail summaries users opted into (no row = off).
CREATE TABLE user_digests (
    user_id   BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    frequency TEXT NOT NULL CHECK (frequency IN ('daily', 'weekly')),
    sent_at   TIMESTAMPTZ
);
