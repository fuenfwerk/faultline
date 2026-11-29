-- Read-only API tokens may only make GET requests (e.g. for AI assistants via MCP).
ALTER TABLE api_tokens ADD COLUMN read_only BOOLEAN NOT NULL DEFAULT FALSE;
