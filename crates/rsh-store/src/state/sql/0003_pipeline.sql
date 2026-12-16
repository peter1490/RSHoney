-- rsh-store state schema, migration 0003: the tables the workers pipeline writes and the API
-- reads (session and visit summaries, findings, source links, alert details). Idempotent;
-- never edited once released. The CREATE statements are generated from the table
-- specifications in src/state/pipeline.rs (`cargo test --lib draft_pipeline_ddl -- --ignored
-- --nocapture`); a unit test fails if a specification and this file disagree.

CREATE TABLE IF NOT EXISTS sessions (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    version bigint NOT NULL,
    closed boolean NOT NULL,
    close_reason text,
    started_at timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    duration_ms bigint NOT NULL,
    decoy_id text,
    sensor_id text,
    persona text,
    profile text,
    exposure text CHECK (exposure IN ('lab', 'internal', 'external_unattributed', 'external_branded')),
    source_ip inet,
    source_port bigint,
    asn bigint,
    as_org text,
    country text,
    destination_ip inet,
    destination_port bigint,
    transport text,
    protocol text,
    protocols text[] NOT NULL DEFAULT '{}',
    event_count bigint NOT NULL,
    transaction_count bigint NOT NULL,
    credential_count bigint NOT NULL,
    credentials_accepted bigint NOT NULL,
    file_count bigint NOT NULL,
    command_count bigint NOT NULL,
    token_trip_count bigint NOT NULL,
    response_sources text[] NOT NULL DEFAULT '{}',
    stage text,
    outcome text NOT NULL,
    vulns text[] NOT NULL DEFAULT '{}',
    techniques text[] NOT NULL DEFAULT '{}',
    tool text,
    source_class text,
    actor_ref text,
    actor_id uuid,
    severity text CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    novelty_max double precision,
    ja3 text,
    ja4 text,
    hassh text,
    user_agent text,
    usernames text[] NOT NULL DEFAULT '{}',
    paths text[] NOT NULL DEFAULT '{}',
    file_digests text[] NOT NULL DEFAULT '{}',
    honey_credential_used boolean NOT NULL,
    capture_sha256 text,
    detail jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_started_at_idx ON sessions (started_at);
CREATE INDEX IF NOT EXISTS sessions_last_seen_idx ON sessions (last_seen);
CREATE INDEX IF NOT EXISTS sessions_source_ip_idx ON sessions (source_ip);
CREATE INDEX IF NOT EXISTS sessions_decoy_id_idx ON sessions (decoy_id);
CREATE INDEX IF NOT EXISTS sessions_actor_id_idx ON sessions (actor_id);

CREATE TABLE IF NOT EXISTS visits (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    visit_key text NOT NULL,
    version bigint NOT NULL,
    closed boolean NOT NULL,
    close_reason text,
    source_ip inet,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    sessions text[] NOT NULL DEFAULT '{}',
    session_count bigint NOT NULL,
    decoys text[] NOT NULL DEFAULT '{}',
    decoy_count bigint NOT NULL,
    protocols text[] NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX IF NOT EXISTS visits_visit_key_key ON visits (visit_key);
CREATE INDEX IF NOT EXISTS visits_last_seen_idx ON visits (last_seen);
CREATE INDEX IF NOT EXISTS visits_source_ip_idx ON visits (source_ip);

CREATE TABLE IF NOT EXISTS findings (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    record_key text NOT NULL,
    stage text NOT NULL,
    kind text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    detected_at timestamptz NOT NULL,
    source_ip inet,
    session_id text,
    decoy_id text,
    event_key text,
    summary text NOT NULL,
    detail jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS findings_record_key_key ON findings (record_key);
CREATE INDEX IF NOT EXISTS findings_detected_at_idx ON findings (detected_at);
CREATE INDEX IF NOT EXISTS findings_kind_idx ON findings (kind);
CREATE INDEX IF NOT EXISTS findings_session_id_idx ON findings (session_id);
CREATE INDEX IF NOT EXISTS findings_source_ip_idx ON findings (source_ip);

CREATE TABLE IF NOT EXISTS source_links (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    record_key text NOT NULL,
    link_type text NOT NULL,
    from_ref text NOT NULL,
    to_ref text NOT NULL,
    strength double precision NOT NULL,
    evidence text[] NOT NULL DEFAULT '{}',
    linked_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS source_links_record_key_key ON source_links (record_key);
CREATE INDEX IF NOT EXISTS source_links_from_ref_idx ON source_links (from_ref);
CREATE INDEX IF NOT EXISTS source_links_to_ref_idx ON source_links (to_ref);

CREATE TABLE IF NOT EXISTS alert_details (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    rule text NOT NULL,
    title text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    status text NOT NULL,
    raised_at timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    occurrences bigint NOT NULL,
    sessions text[] NOT NULL DEFAULT '{}',
    decoy_id text,
    decoys text[] NOT NULL DEFAULT '{}',
    source_ip inet,
    sources text[] NOT NULL DEFAULT '{}',
    actor_id text,
    actors text[] NOT NULL DEFAULT '{}',
    reasons text[] NOT NULL DEFAULT '{}',
    dedup_key text,
    summary text,
    decoy_exposure text CHECK (decoy_exposure IN ('lab', 'internal', 'external_unattributed', 'external_branded')),
    exposure_correlation jsonb,
    assignee text,
    acknowledged_by text,
    acknowledged_at timestamptz,
    closed_by text,
    closed_at timestamptz,
    close_reason text,
    close_comment text,
    case_id text,
    suppressed_by text
);
CREATE INDEX IF NOT EXISTS alert_details_raised_at_idx ON alert_details (raised_at);
CREATE INDEX IF NOT EXISTS alert_details_status_idx ON alert_details (status);
CREATE INDEX IF NOT EXISTS alert_details_rule_idx ON alert_details (rule);
CREATE INDEX IF NOT EXISTS alert_details_source_ip_idx ON alert_details (source_ip);
CREATE INDEX IF NOT EXISTS alert_details_assignee_idx ON alert_details (assignee);
CREATE INDEX IF NOT EXISTS alert_details_case_id_idx ON alert_details (case_id);
CREATE TABLE IF NOT EXISTS alert_details_history (
    id uuid NOT NULL,
    revision bigint NOT NULL,
    operation text NOT NULL CHECK (operation IN ('insert', 'update', 'delete', 'restore')),
    changed_at timestamptz NOT NULL,
    changed_by text NOT NULL,
    snapshot jsonb NOT NULL,
    PRIMARY KEY (id, revision)
);

-- The application role reads and writes the pipeline tables; history stays append-only by
-- convention, as for the entity tables of migration 0002.
GRANT SELECT, INSERT, UPDATE, DELETE ON sessions, visits, findings, source_links, alert_details,
    alert_details_history TO rsh_app;
