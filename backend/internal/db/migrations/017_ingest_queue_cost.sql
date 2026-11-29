-- Estimated memory a worker needs to store an item (decoded JSON), so a
-- batch of claimed items stays within a fixed budget. 0: use size.
ALTER TABLE ingest_queue ADD COLUMN cost BIGINT NOT NULL DEFAULT 0;
