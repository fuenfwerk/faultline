-- Chunks uploaded via the chunk-upload API (sentry-cli), assembled into bundles.
CREATE TABLE upload_chunks (
    org_id     BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    sha1       TEXT NOT NULL,
    data       BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, sha1)
);
CREATE INDEX upload_chunks_created_idx ON upload_chunks (created_at);

-- Artifact bundles (debug-id or release based) and legacy release files.
CREATE TABLE artifact_bundles (
    id         BIGSERIAL PRIMARY KEY,
    org_id     BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    checksum   TEXT NOT NULL,
    bundle_id  TEXT NOT NULL DEFAULT '',
    release    TEXT NOT NULL DEFAULT '',
    dist       TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT 'bundle', -- bundle | release_files
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, checksum)
);
CREATE INDEX artifact_bundles_release_idx ON artifact_bundles (org_id, release, dist);

-- No rows = bundle is visible to every project of the organization.
CREATE TABLE artifact_bundle_projects (
    bundle_id  BIGINT NOT NULL REFERENCES artifact_bundles (id) ON DELETE CASCADE,
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    PRIMARY KEY (bundle_id, project_id)
);
CREATE INDEX artifact_bundle_projects_project_idx ON artifact_bundle_projects (project_id);

CREATE TABLE artifact_files (
    id         BIGSERIAL PRIMARY KEY,
    bundle_id  BIGINT NOT NULL REFERENCES artifact_bundles (id) ON DELETE CASCADE,
    url        TEXT NOT NULL,
    type       TEXT NOT NULL, -- minified_source | source_map | source
    debug_id   TEXT NOT NULL DEFAULT '',
    headers    JSONB NOT NULL DEFAULT '{}',
    size       BIGINT NOT NULL,
    sha1       TEXT NOT NULL DEFAULT '',
    data       BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX artifact_files_bundle_idx ON artifact_files (bundle_id, url);
CREATE INDEX artifact_files_debug_idx ON artifact_files (debug_id, type) WHERE debug_id <> '';
CREATE INDEX artifact_files_url_idx ON artifact_files (url);
