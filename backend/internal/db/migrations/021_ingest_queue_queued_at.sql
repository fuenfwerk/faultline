-- When an item entered the queue, by the database clock. Whether an event
-- was accepted before its issue was resolved is decided with it, since
-- resolved_at is set by the database too and the clocks of several
-- Faultline instances may disagree with it.
ALTER TABLE ingest_queue ADD COLUMN queued_at TIMESTAMPTZ NOT NULL DEFAULT now();
