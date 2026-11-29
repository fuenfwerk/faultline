-- Vulnerability and license tracking based on uploaded SBOMs.
--
-- Severities are stored as SMALLINT: 0 unknown, 1 low, 2 medium, 3 high, 4 critical.

-- Packages as identified by OSV: an ecosystem ("npm", "Debian:12") and a
-- normalized name. Shared by SBOM components, advisories and findings.
CREATE TABLE packages (
    id        BIGSERIAL PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    name      TEXT NOT NULL,
    UNIQUE (ecosystem, name)
);

-- Software bills of materials: one per project version; re-uploading a
-- version replaces it. Dashboards, statistics and alerts use the latest one.
CREATE TABLE sboms (
    id              BIGSERIAL PRIMARY KEY,
    project_id      BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    version         TEXT NOT NULL CHECK (version <> ''),
    is_latest       BOOLEAN NOT NULL DEFAULT FALSE,
    format          TEXT NOT NULL,          -- e.g. "CycloneDX 1.6", "SPDX 2.3"
    tool            TEXT NOT NULL DEFAULT '',
    subject         TEXT NOT NULL DEFAULT '',
    has_graph       BOOLEAN NOT NULL DEFAULT FALSE,
    component_count INT NOT NULL DEFAULT 0,
    raw             BYTEA,                  -- gzipped original document
    uploaded_by     BIGINT REFERENCES users (id) ON DELETE SET NULL,
    uploaded_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    analyzed_at     TIMESTAMPTZ,
    UNIQUE (project_id, version)
);
CREATE UNIQUE INDEX sboms_latest_idx ON sboms (project_id) WHERE is_latest;

CREATE TABLE sbom_components (
    id         BIGSERIAL PRIMARY KEY,
    sbom_id    BIGINT NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    package_id BIGINT REFERENCES packages (id),   -- NULL: no advisory database covers it
    type       TEXT NOT NULL DEFAULT 'library',
    grp        TEXT NOT NULL DEFAULT '',
    name       TEXT NOT NULL,
    version    TEXT NOT NULL DEFAULT '',
    purl       TEXT NOT NULL DEFAULT '',
    licenses   TEXT NOT NULL DEFAULT '',          -- SPDX expression, '' = unknown
    direct     BOOLEAN NOT NULL DEFAULT FALSE,
    children   BIGINT[] NOT NULL DEFAULT '{}'     -- dependency edges (component ids)
);
CREATE INDEX sbom_components_sbom_idx ON sbom_components (sbom_id);
CREATE INDEX sbom_components_package_idx ON sbom_components (package_id) WHERE package_id IS NOT NULL;

-- A vulnerability under its canonical id (the CVE when there is exactly
-- one), merged from OSV, NVD, EPSS and KEV. Refreshed when a feed changes.
CREATE TABLE vulnerabilities (
    id          TEXT PRIMARY KEY,               -- CVE-…, GHSA-…, MAL-…
    cve         TEXT,
    aliases     TEXT[] NOT NULL DEFAULT '{}',
    summary     TEXT NOT NULL DEFAULT '',
    severity    SMALLINT NOT NULL DEFAULT 0 CHECK (severity BETWEEN 0 AND 4),
    cvss_score  REAL CHECK (cvss_score BETWEEN 0 AND 10),
    cvss_vector TEXT NOT NULL DEFAULT '',
    epss        REAL CHECK (epss BETWEEN 0 AND 1),
    epss_pct    REAL CHECK (epss_pct BETWEEN 0 AND 1),
    kev         BOOLEAN NOT NULL DEFAULT FALSE,
    malicious   BOOLEAN NOT NULL DEFAULT FALSE,
    published   TIMESTAMPTZ,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX vulnerabilities_cve_idx ON vulnerabilities (cve) WHERE cve IS NOT NULL;

-- Mirror of the OSV database (only ecosystems that occur in SBOMs).
CREATE TABLE vuln_advisories (
    id          TEXT PRIMARY KEY,
    source      TEXT NOT NULL,                  -- OSV dump, e.g. npm, Debian
    vuln_id     TEXT NOT NULL,                  -- canonical id, see vulnerabilities
    aliases     TEXT[] NOT NULL DEFAULT '{}',
    summary     TEXT NOT NULL DEFAULT '',
    details     TEXT NOT NULL DEFAULT '',
    severity    SMALLINT NOT NULL DEFAULT 0 CHECK (severity BETWEEN 0 AND 4),
    cvss_score  REAL CHECK (cvss_score BETWEEN 0 AND 10),
    cvss_vector TEXT NOT NULL DEFAULT '',
    cwes        TEXT[] NOT NULL DEFAULT '{}',
    refs        JSONB NOT NULL DEFAULT '[]',
    published   TIMESTAMPTZ,
    modified    TIMESTAMPTZ NOT NULL,
    withdrawn   TIMESTAMPTZ,
    malicious   BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX vuln_advisories_vuln_idx ON vuln_advisories (vuln_id);
CREATE INDEX vuln_advisories_source_idx ON vuln_advisories (source);

-- Affected ranges (OSV events) and explicitly listed versions of a package.
CREATE TABLE vuln_affected (
    advisory_id TEXT NOT NULL REFERENCES vuln_advisories (id) ON DELETE CASCADE,
    package_id  BIGINT NOT NULL REFERENCES packages (id),
    ranges      JSONB NOT NULL DEFAULT '[]',
    versions    TEXT[] NOT NULL DEFAULT '{}'
);
CREATE INDEX vuln_affected_package_idx ON vuln_affected (package_id);
CREATE INDEX vuln_affected_advisory_idx ON vuln_affected (advisory_id);

-- NVD details of CVEs that occur in findings (fetched on demand).
CREATE TABLE vuln_cves (
    id          TEXT PRIMARY KEY,
    found       BOOLEAN NOT NULL DEFAULT TRUE,
    description TEXT NOT NULL DEFAULT '',
    severity    SMALLINT NOT NULL DEFAULT 0 CHECK (severity BETWEEN 0 AND 4),
    cvss_score  REAL CHECK (cvss_score BETWEEN 0 AND 10),
    cvss_vector TEXT NOT NULL DEFAULT '',
    cwes        TEXT[] NOT NULL DEFAULT '{}',
    published   TIMESTAMPTZ,
    modified    TIMESTAMPTZ,
    fetched_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- FIRST EPSS: probability of exploitation within 30 days, for every CVE.
CREATE TABLE vuln_epss (
    cve        TEXT PRIMARY KEY,
    score      REAL NOT NULL CHECK (score BETWEEN 0 AND 1),
    percentile REAL NOT NULL CHECK (percentile BETWEEN 0 AND 1)
);

-- CISA catalog of known exploited vulnerabilities.
CREATE TABLE vuln_kev (
    cve        TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    date_added DATE,
    due_date   DATE,
    ransomware BOOLEAN NOT NULL DEFAULT FALSE,
    action     TEXT NOT NULL DEFAULT ''
);

-- Sync state per feed: "osv:<ecosystem>", "nvd", "epss", "kev".
CREATE TABLE vuln_sources (
    name       TEXT PRIMARY KEY,
    cursor     TIMESTAMPTZ,                     -- newest change already imported
    records    INT NOT NULL DEFAULT 0,
    synced_at  TIMESTAMPTZ,
    error      TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A vulnerability of a package in a project. Carries the analysis across
-- uploads and versions and the lifecycle in the latest SBOM (active =
-- present there; first_seen / fixed_at for time-to-fix statistics).
CREATE TABLE project_vulns (
    id            BIGSERIAL PRIMARY KEY,
    project_id    BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    package_id    BIGINT NOT NULL REFERENCES packages (id),
    vuln_id       TEXT NOT NULL REFERENCES vulnerabilities (id),
    state         TEXT NOT NULL DEFAULT 'new'
                  CHECK (state IN ('new', 'in_triage', 'exploitable', 'not_affected', 'false_positive')),
    justification TEXT NOT NULL DEFAULT ''
                  CHECK (justification IN ('', 'code_not_present', 'code_not_reachable', 'requires_configuration',
                         'requires_dependency', 'requires_environment', 'protected_by_compiler',
                         'protected_at_runtime', 'protected_at_perimeter', 'protected_by_mitigating_control')),
    response      TEXT NOT NULL DEFAULT ''
                  CHECK (response IN ('', 'can_not_fix', 'will_not_fix', 'update', 'rollback', 'workaround_available')),
    details       TEXT NOT NULL DEFAULT '',
    active        BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen    TIMESTAMPTZ,
    fixed_at      TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, package_id, vuln_id)
);
CREATE INDEX project_vulns_active_idx ON project_vulns (project_id) WHERE active;
CREATE INDEX project_vulns_vuln_idx ON project_vulns (vuln_id);

-- Which components of an SBOM a project vulnerability was found in.
CREATE TABLE sbom_findings (
    sbom_id         BIGINT NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    component_id    BIGINT NOT NULL REFERENCES sbom_components (id) ON DELETE CASCADE,
    project_vuln_id BIGINT NOT NULL REFERENCES project_vulns (id) ON DELETE CASCADE,
    advisories      TEXT[] NOT NULL,            -- vuln_advisories ids that matched
    fixed_in        TEXT NOT NULL DEFAULT '',   -- lowest fixed version above the installed one
    PRIMARY KEY (component_id, project_vuln_id)
);
CREATE INDEX sbom_findings_sbom_idx ON sbom_findings (sbom_id);
CREATE INDEX sbom_findings_vuln_idx ON sbom_findings (project_vuln_id);

CREATE TABLE project_vuln_activity (
    id              BIGSERIAL PRIMARY KEY,
    project_vuln_id BIGINT NOT NULL REFERENCES project_vulns (id) ON DELETE CASCADE,
    user_id         BIGINT REFERENCES users (id) ON DELETE SET NULL,
    type            TEXT NOT NULL CHECK (type IN ('detected', 'fixed', 'reopened', 'analysis', 'comment')),
    data            JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX project_vuln_activity_idx ON project_vuln_activity (project_vuln_id, id);

-- rule: SPDX id, "category:<category>" or "unknown" (no license information).
CREATE TABLE license_policies (
    org_id BIGINT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    rule   TEXT NOT NULL CHECK (rule <> ''),
    action TEXT NOT NULL CHECK (action IN ('allow', 'warn', 'deny')),
    PRIMARY KEY (org_id, rule)
);

-- Daily snapshot per project for trends (latest SBOM, unsuppressed findings).
CREATE TABLE vuln_metrics (
    project_id   BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    day          DATE NOT NULL,
    critical     INT NOT NULL DEFAULT 0,
    high         INT NOT NULL DEFAULT 0,
    medium       INT NOT NULL DEFAULT 0,
    low          INT NOT NULL DEFAULT 0,
    unknown      INT NOT NULL DEFAULT 0,
    suppressed   INT NOT NULL DEFAULT 0,
    kev          INT NOT NULL DEFAULT 0,
    risk_score   INT NOT NULL DEFAULT 0,
    components   INT NOT NULL DEFAULT 0,
    vulnerable   INT NOT NULL DEFAULT 0,
    license_deny INT NOT NULL DEFAULT 0,
    license_warn INT NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, day)
);

-- Security alerts reference a project vulnerability instead of an issue.
ALTER TABLE alert_history ADD COLUMN project_id BIGINT REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE alert_history ADD COLUMN project_vuln_id BIGINT REFERENCES project_vulns (id) ON DELETE CASCADE;
