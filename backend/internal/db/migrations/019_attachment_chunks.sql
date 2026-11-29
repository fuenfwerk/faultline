-- Attachments are stored in chunks of 1 MiB, so neither the worker storing
-- one nor the download holds a whole attachment (up to 100 MiB) in memory,
-- and PostgreSQL never handles a bytea value that large. Attachments stored
-- before keep their data in attachments.data; new ones leave it NULL.
CREATE TABLE attachment_chunks (
    attachment_id BIGINT NOT NULL REFERENCES attachments (id) ON DELETE CASCADE,
    seq           INT    NOT NULL,
    data          BYTEA  NOT NULL,
    PRIMARY KEY (attachment_id, seq)
);
ALTER TABLE attachments ALTER COLUMN data DROP NOT NULL;
