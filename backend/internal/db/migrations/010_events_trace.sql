-- Look up error events of a trace (transaction page: "Errors in this trace").
CREATE INDEX events_trace_idx ON events ((data->'contexts'->'trace'->>'trace_id'))
    WHERE data->'contexts'->'trace'->>'trace_id' IS NOT NULL;
