-- rsh-store state schema, migration 0002: entity tables (docs/05 §7). Idempotent; never
-- edited once released. The CREATE statements are generated from the table specifications
-- in src/state/model.rs (`cargo test --lib draft_entity_ddl -- --ignored --nocapture`); a
-- unit test fails if a specification and this file disagree.
--
-- Every table: id uuid (typed rsh-core identifier, UUIDv7), revision (optimistic
-- concurrency), created_at / updated_at (writer's clock), deleted_at (soft delete).
-- Unique indexes ignore soft-deleted rows. *_history tables keep one JSON snapshot per
-- revision.

CREATE TABLE IF NOT EXISTS users (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    username text NOT NULL,
    display_name text,
    email text,
    disabled boolean NOT NULL,
    auth_provider text NOT NULL,
    external_id text
);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_key ON users (username) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS users_auth_provider_external_id_key ON users (auth_provider, external_id) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS personas (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    name text NOT NULL,
    description text,
    descriptor jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS personas_name_key ON personas (name) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS profile_versions (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    profile text NOT NULL,
    version text NOT NULL,
    bundle_sha256 text NOT NULL,
    status text NOT NULL CHECK (status IN ('draft', 'verified', 'active', 'retired')),
    verified_against text,
    notes text
);
CREATE UNIQUE INDEX IF NOT EXISTS profile_versions_profile_version_key ON profile_versions (profile, version);

CREATE TABLE IF NOT EXISTS vuln_packs (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    name text NOT NULL,
    version text NOT NULL,
    cves text[] NOT NULL DEFAULT '{}',
    bundle_sha256 text NOT NULL,
    enabled boolean NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS vuln_packs_name_version_key ON vuln_packs (name, version);

CREATE TABLE IF NOT EXISTS sensors (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    name text NOT NULL,
    site text,
    address inet,
    status text NOT NULL CHECK (status IN ('pending', 'online', 'offline', 'retired')),
    software_version text,
    last_seen timestamptz,
    labels text[] NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX IF NOT EXISTS sensors_name_key ON sensors (name) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS decoys (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    name text NOT NULL,
    sensor_id uuid REFERENCES sensors (id),
    persona_id uuid NOT NULL REFERENCES personas (id),
    profile_version_id uuid REFERENCES profile_versions (id),
    exposure text NOT NULL CHECK (exposure IN ('lab', 'internal', 'external_unattributed', 'external_branded')),
    status text NOT NULL CHECK (status IN ('draft', 'deployed', 'paused', 'retired')),
    address inet
);
CREATE UNIQUE INDEX IF NOT EXISTS decoys_name_key ON decoys (name) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS decoys_sensor_id_idx ON decoys (sensor_id);
CREATE INDEX IF NOT EXISTS decoys_persona_id_idx ON decoys (persona_id);
CREATE INDEX IF NOT EXISTS decoys_profile_version_id_idx ON decoys (profile_version_id);

CREATE TABLE IF NOT EXISTS decoy_links (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    from_decoy uuid NOT NULL REFERENCES decoys (id),
    to_decoy uuid NOT NULL REFERENCES decoys (id),
    relation text NOT NULL,
    note text,
    CONSTRAINT decoy_links_from_decoy_to_decoy_distinct CHECK (from_decoy IS NULL OR to_decoy IS NULL OR from_decoy <> to_decoy)
);
CREATE UNIQUE INDEX IF NOT EXISTS decoy_links_from_decoy_to_decoy_relation_key ON decoy_links (from_decoy, to_decoy, relation);
CREATE INDEX IF NOT EXISTS decoy_links_to_decoy_idx ON decoy_links (to_decoy);

CREATE TABLE IF NOT EXISTS desired_state_documents (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    generation bigint NOT NULL,
    status text NOT NULL CHECK (status IN ('draft', 'approved', 'active', 'superseded')),
    document jsonb NOT NULL,
    approved_by uuid REFERENCES users (id)
);
CREATE UNIQUE INDEX IF NOT EXISTS desired_state_documents_generation_key ON desired_state_documents (generation);
CREATE INDEX IF NOT EXISTS desired_state_documents_status_idx ON desired_state_documents (status);
CREATE INDEX IF NOT EXISTS desired_state_documents_approved_by_idx ON desired_state_documents (approved_by);
CREATE TABLE IF NOT EXISTS desired_state_documents_history (
    id uuid NOT NULL,
    revision bigint NOT NULL,
    operation text NOT NULL CHECK (operation IN ('insert', 'update', 'delete', 'restore')),
    changed_at timestamptz NOT NULL,
    changed_by text NOT NULL,
    snapshot jsonb NOT NULL,
    PRIMARY KEY (id, revision)
);

CREATE TABLE IF NOT EXISTS actors (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    label text NOT NULL,
    summary text,
    confidence double precision NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    tags text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS actors_last_seen_idx ON actors (last_seen);

CREATE TABLE IF NOT EXISTS campaigns (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    name text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'dormant', 'closed')),
    summary text,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    tags text[] NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX IF NOT EXISTS campaigns_name_key ON campaigns (name) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS actor_links (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    actor_id uuid NOT NULL REFERENCES actors (id),
    target_kind text NOT NULL,
    target text NOT NULL,
    relation text NOT NULL,
    confidence double precision NOT NULL,
    evidence jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS actor_links_actor_id_target_kind_target_relation_key ON actor_links (actor_id, target_kind, target, relation);
CREATE INDEX IF NOT EXISTS actor_links_target_kind_target_idx ON actor_links (target_kind, target);

CREATE TABLE IF NOT EXISTS honeytokens (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    kind text NOT NULL,
    label text NOT NULL,
    decoy_id uuid REFERENCES decoys (id),
    placement text,
    fingerprint text NOT NULL,
    state text NOT NULL CHECK (state IN ('planted', 'tripped', 'retired'))
);
CREATE UNIQUE INDEX IF NOT EXISTS honeytokens_fingerprint_key ON honeytokens (fingerprint) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS honeytokens_decoy_id_idx ON honeytokens (decoy_id);

CREATE TABLE IF NOT EXISTS honeytoken_trips (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    token_id uuid NOT NULL REFERENCES honeytokens (id),
    tripped_at timestamptz NOT NULL,
    source_ip inet,
    event_key text,
    detail jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS honeytoken_trips_tripped_at_idx ON honeytoken_trips (tripped_at);
CREATE INDEX IF NOT EXISTS honeytoken_trips_token_id_idx ON honeytoken_trips (token_id);

CREATE TABLE IF NOT EXISTS cases (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    title text NOT NULL,
    status text NOT NULL CHECK (status IN ('open', 'investigating', 'closed')),
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    summary text,
    assignee uuid REFERENCES users (id),
    legal_hold boolean NOT NULL,
    closed_at timestamptz,
    retain_until timestamptz
);
CREATE INDEX IF NOT EXISTS cases_status_idx ON cases (status);
CREATE INDEX IF NOT EXISTS cases_assignee_idx ON cases (assignee);
CREATE TABLE IF NOT EXISTS cases_history (
    id uuid NOT NULL,
    revision bigint NOT NULL,
    operation text NOT NULL CHECK (operation IN ('insert', 'update', 'delete', 'restore')),
    changed_at timestamptz NOT NULL,
    changed_by text NOT NULL,
    snapshot jsonb NOT NULL,
    PRIMARY KEY (id, revision)
);

CREATE TABLE IF NOT EXISTS alerts (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    rule text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    status text NOT NULL CHECK (status IN ('open', 'acknowledged', 'resolved', 'suppressed')),
    title text NOT NULL,
    summary text,
    source_ip inet,
    session_id text,
    actor_id uuid REFERENCES actors (id),
    case_id uuid REFERENCES cases (id),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    occurrences bigint NOT NULL,
    assignee uuid REFERENCES users (id)
);
CREATE INDEX IF NOT EXISTS alerts_status_idx ON alerts (status);
CREATE INDEX IF NOT EXISTS alerts_rule_idx ON alerts (rule);
CREATE INDEX IF NOT EXISTS alerts_last_seen_idx ON alerts (last_seen);
CREATE INDEX IF NOT EXISTS alerts_actor_id_idx ON alerts (actor_id);
CREATE INDEX IF NOT EXISTS alerts_case_id_idx ON alerts (case_id);
CREATE INDEX IF NOT EXISTS alerts_assignee_idx ON alerts (assignee);
CREATE TABLE IF NOT EXISTS alerts_history (
    id uuid NOT NULL,
    revision bigint NOT NULL,
    operation text NOT NULL CHECK (operation IN ('insert', 'update', 'delete', 'restore')),
    changed_at timestamptz NOT NULL,
    changed_by text NOT NULL,
    snapshot jsonb NOT NULL,
    PRIMARY KEY (id, revision)
);

CREATE TABLE IF NOT EXISTS case_items (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    case_id uuid NOT NULL REFERENCES cases (id),
    item_kind text NOT NULL CHECK (item_kind IN ('event', 'session', 'object', 'alert', 'actor', 'indicator', 'note')),
    item_ref text NOT NULL,
    note text,
    sha256 text,
    added_by uuid REFERENCES users (id)
);
CREATE INDEX IF NOT EXISTS case_items_item_kind_item_ref_idx ON case_items (item_kind, item_ref);
CREATE INDEX IF NOT EXISTS case_items_case_id_idx ON case_items (case_id);
CREATE INDEX IF NOT EXISTS case_items_added_by_idx ON case_items (added_by);

CREATE TABLE IF NOT EXISTS feeds (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    name text NOT NULL,
    format text NOT NULL,
    audience text NOT NULL,
    tlp text NOT NULL CHECK (tlp IN ('clear', 'green', 'amber', 'amber_strict', 'red')),
    enabled boolean NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS feeds_name_key ON feeds (name) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS published_indicators (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    feed_id uuid NOT NULL REFERENCES feeds (id),
    indicator_type text NOT NULL,
    value text NOT NULL,
    confidence double precision,
    first_published timestamptz NOT NULL,
    expires_at timestamptz,
    withdrawn_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS published_indicators_feed_id_indicator_type_value_key ON published_indicators (feed_id, indicator_type, value);
CREATE INDEX IF NOT EXISTS published_indicators_value_idx ON published_indicators (value);

CREATE TABLE IF NOT EXISTS suppression_rules (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    kind text NOT NULL CHECK (kind IN ('suppress', 'mute')),
    name text NOT NULL,
    matcher jsonb NOT NULL,
    reason text NOT NULL,
    expires_at timestamptz,
    created_by uuid REFERENCES users (id),
    enabled boolean NOT NULL
);
CREATE INDEX IF NOT EXISTS suppression_rules_kind_idx ON suppression_rules (kind);
CREATE INDEX IF NOT EXISTS suppression_rules_created_by_idx ON suppression_rules (created_by);

CREATE TABLE IF NOT EXISTS role_grants (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    user_id uuid NOT NULL REFERENCES users (id),
    role text NOT NULL CHECK (role IN ('viewer', 'analyst', 'intel', 'detection', 'deception', 'admin', 'auditor')),
    granted_by uuid REFERENCES users (id)
);
CREATE UNIQUE INDEX IF NOT EXISTS role_grants_user_id_role_key ON role_grants (user_id, role);
CREATE INDEX IF NOT EXISTS role_grants_granted_by_idx ON role_grants (granted_by);

CREATE TABLE IF NOT EXISTS approvals (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    action text NOT NULL,
    subject text NOT NULL,
    reason text NOT NULL,
    requested_by uuid NOT NULL REFERENCES users (id),
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    decided_by uuid REFERENCES users (id),
    decided_at timestamptz,
    expires_at timestamptz NOT NULL,
    payload jsonb NOT NULL,
    CONSTRAINT approvals_requested_by_decided_by_distinct CHECK (requested_by IS NULL OR decided_by IS NULL OR requested_by <> decided_by)
);
CREATE INDEX IF NOT EXISTS approvals_status_idx ON approvals (status);
CREATE INDEX IF NOT EXISTS approvals_requested_by_idx ON approvals (requested_by);
CREATE INDEX IF NOT EXISTS approvals_decided_by_idx ON approvals (decided_by);
CREATE TABLE IF NOT EXISTS approvals_history (
    id uuid NOT NULL,
    revision bigint NOT NULL,
    operation text NOT NULL CHECK (operation IN ('insert', 'update', 'delete', 'restore')),
    changed_at timestamptz NOT NULL,
    changed_by text NOT NULL,
    snapshot jsonb NOT NULL,
    PRIMARY KEY (id, revision)
);

CREATE TABLE IF NOT EXISTS named_grants (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    user_id uuid NOT NULL REFERENCES users (id),
    grant_name text NOT NULL,
    granted_by uuid REFERENCES users (id),
    approval_id uuid REFERENCES approvals (id),
    expires_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS named_grants_user_id_grant_name_key ON named_grants (user_id, grant_name);
CREATE INDEX IF NOT EXISTS named_grants_granted_by_idx ON named_grants (granted_by);
CREATE INDEX IF NOT EXISTS named_grants_approval_id_idx ON named_grants (approval_id);

CREATE TABLE IF NOT EXISTS api_keys (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    user_id uuid NOT NULL REFERENCES users (id),
    name text NOT NULL,
    prefix text NOT NULL,
    key_hash text NOT NULL,
    scopes text[] NOT NULL DEFAULT '{}',
    expires_at timestamptz,
    last_used_at timestamptz,
    revoked_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS api_keys_prefix_key ON api_keys (prefix);
CREATE INDEX IF NOT EXISTS api_keys_user_id_idx ON api_keys (user_id);

CREATE TABLE IF NOT EXISTS integrations (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    kind text NOT NULL,
    name text NOT NULL,
    config jsonb NOT NULL,
    secret jsonb,
    enabled boolean NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS integrations_name_key ON integrations (name) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS saved_searches (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    owner_id uuid NOT NULL REFERENCES users (id),
    name text NOT NULL,
    query jsonb NOT NULL,
    shared boolean NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS saved_searches_owner_id_name_key ON saved_searches (owner_id, name) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS objects (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    kind text NOT NULL CHECK (kind IN ('capture', 'artifact', 'sample', 'profile')),
    sha256 text NOT NULL,
    size bigint NOT NULL,
    session_id text,
    severity text CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    flagged boolean NOT NULL,
    legal_hold boolean NOT NULL,
    source_ip inet
);
CREATE UNIQUE INDEX IF NOT EXISTS objects_kind_sha256_key ON objects (kind, sha256) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS objects_sha256_idx ON objects (sha256);
CREATE INDEX IF NOT EXISTS objects_session_id_idx ON objects (session_id);
CREATE INDEX IF NOT EXISTS objects_source_ip_idx ON objects (source_ip);

CREATE TABLE IF NOT EXISTS erasure_requests (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    subject inet NOT NULL,
    requested_by uuid REFERENCES users (id),
    reason text NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'completed', 'failed')),
    report jsonb NOT NULL,
    completed_at timestamptz
);
CREATE INDEX IF NOT EXISTS erasure_requests_requested_by_idx ON erasure_requests (requested_by);

CREATE TABLE IF NOT EXISTS settings (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    key text NOT NULL,
    value jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS settings_key_key ON settings (key);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO rsh_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM rsh_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO rsh_app;
