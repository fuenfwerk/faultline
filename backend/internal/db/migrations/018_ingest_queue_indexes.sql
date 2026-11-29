-- Claims whose process died (attempts counted, lock expired, no failure
-- recorded) are looked up before every claim, and the spool GC looks up
-- files by name: keep both off a full scan of a long queue.
CREATE INDEX ingest_queue_suspect_idx ON ingest_queue (id) WHERE attempts > 0 AND claimed_by <> '';
CREATE INDEX ingest_queue_spool_idx ON ingest_queue (spool_file) WHERE spool_file IS NOT NULL;
