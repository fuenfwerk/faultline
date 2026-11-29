-- When a user last opened an issue. New, regressed and escalating issues a user has not opened count as unseen
-- (browser tab title, "New" badge); a regression or reappearance makes the issue unseen again for everyone.
CREATE TABLE issue_seen (
    issue_id BIGINT NOT NULL REFERENCES issues (id) ON DELETE CASCADE,
    user_id  BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issue_id, user_id)
);
