-- Several Faultline processes may share the database, each with its own spool
-- directory. instance names the process whose directory holds an item's spool
-- file (only it can store the item); claimed_by the process whose worker holds
-- the lock, so a restarting process releases only its own claims.
ALTER TABLE ingest_queue
    ADD COLUMN instance   TEXT NOT NULL DEFAULT '',
    ADD COLUMN claimed_by TEXT NOT NULL DEFAULT '';
