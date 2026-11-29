CREATE TABLE organizations (
    id              BIGSERIAL PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    open_membership BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- role: owner | manager | admin | member
CREATE TABLE org_members (
    org_id     BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role       TEXT NOT NULL DEFAULT 'member',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX org_members_user_idx ON org_members (user_id);

CREATE TABLE teams (
    id         BIGSERIAL PRIMARY KEY,
    org_id     BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    slug       TEXT NOT NULL,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug)
);

CREATE TABLE team_members (
    team_id BIGINT NOT NULL REFERENCES teams (id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_members_user_idx ON team_members (user_id);

CREATE TABLE project_teams (
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    team_id    BIGINT NOT NULL REFERENCES teams (id) ON DELETE CASCADE,
    PRIMARY KEY (project_id, team_id)
);
CREATE INDEX project_teams_team_idx ON project_teams (team_id);

CREATE TABLE invites (
    id         BIGSERIAL PRIMARY KEY,
    org_id     BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    email      TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'member',
    team_ids   BIGINT[] NOT NULL DEFAULT '{}',
    token_hash BYTEA NOT NULL UNIQUE,
    invited_by BIGINT REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX invites_org_email_idx ON invites (org_id, lower(email));

-- Move the existing single-tenant data into a default organization and team.
INSERT INTO organizations (slug, name) VALUES ('faultline', 'Faultline');
INSERT INTO teams (org_id, slug, name) SELECT id, 'default', 'Default' FROM organizations;

ALTER TABLE projects ADD COLUMN org_id BIGINT REFERENCES organizations (id) ON DELETE CASCADE;
UPDATE projects SET org_id = (SELECT id FROM organizations ORDER BY id LIMIT 1);
ALTER TABLE projects ALTER COLUMN org_id SET NOT NULL;
ALTER TABLE projects DROP CONSTRAINT projects_slug_key;
ALTER TABLE projects ADD CONSTRAINT projects_org_slug_key UNIQUE (org_id, slug);

INSERT INTO org_members (org_id, user_id, role)
    SELECT o.id, u.id, CASE WHEN u.is_admin THEN 'owner' ELSE 'member' END FROM organizations o, users u;
INSERT INTO team_members (team_id, user_id) SELECT t.id, u.id FROM teams t, users u;
INSERT INTO project_teams (project_id, team_id) SELECT p.id, t.id FROM projects p, teams t;
