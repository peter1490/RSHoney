-- rsh-store state schema, migration 0004: the intake tables the workers pipeline writes
-- (protected credential records, late enrichment updates, quarantined events), which were
-- generic documents only before. Idempotent; never edited once released. The CREATE
-- statements are generated from the table specifications in src/state/pipeline.rs
-- (`intake_tables`); a unit test fails if a specification and this file disagree.

CREATE TABLE IF NOT EXISTS credential_records (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    record_id text NOT NULL,
    record_key text NOT NULL,
    schema_version bigint NOT NULL,
    observed_at timestamptz NOT NULL,
    decoy_id text,
    product text,
    service text NOT NULL,
    source_ip inet,
    source_port bigint,
    session_id text,
    source_class text,
    internal_decoy boolean NOT NULL,
    mechanism text NOT NULL,
    username text,
    auth_domain text,
    workstation text,
    user_hash text,
    secret_kind text NOT NULL,
    secret_scheme text,
    secret_hash text,
    pair_hash text,
    public_key_fingerprint text,
    secret_len bigint NOT NULL,
    truncated boolean NOT NULL,
    crackable boolean NOT NULL,
    sealed boolean NOT NULL,
    detail jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS credential_records_record_id_key ON credential_records (record_id);
CREATE INDEX IF NOT EXISTS credential_records_observed_at_idx ON credential_records (observed_at);
CREATE INDEX IF NOT EXISTS credential_records_source_ip_idx ON credential_records (source_ip);
CREATE INDEX IF NOT EXISTS credential_records_session_id_idx ON credential_records (session_id);
CREATE INDEX IF NOT EXISTS credential_records_secret_hash_idx ON credential_records (secret_hash);
CREATE INDEX IF NOT EXISTS credential_records_user_hash_idx ON credential_records (user_hash);

CREATE TABLE IF NOT EXISTS enrichment_updates (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    record_key text NOT NULL,
    source_ip inet,
    session_id text,
    event_key text NOT NULL,
    enriched_at timestamptz NOT NULL,
    changed text[] NOT NULL DEFAULT '{}',
    asn bigint,
    as_org text,
    country text,
    reverse_dns text,
    reverse_dns_confirmed boolean NOT NULL,
    classes text[] NOT NULL DEFAULT '{}',
    allow_listed boolean NOT NULL,
    context jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS enrichment_updates_record_key_key ON enrichment_updates (record_key);
CREATE INDEX IF NOT EXISTS enrichment_updates_enriched_at_idx ON enrichment_updates (enriched_at);
CREATE INDEX IF NOT EXISTS enrichment_updates_source_ip_idx ON enrichment_updates (source_ip);
CREATE INDEX IF NOT EXISTS enrichment_updates_session_id_idx ON enrichment_updates (session_id);

CREATE TABLE IF NOT EXISTS quarantines (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    record_key text NOT NULL,
    stage text NOT NULL,
    code text NOT NULL,
    detail text NOT NULL,
    subject text,
    stream text,
    stream_sequence bigint,
    producer text,
    payload_sha256 text NOT NULL,
    payload_len bigint NOT NULL,
    quarantined_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS quarantines_record_key_key ON quarantines (record_key);
CREATE INDEX IF NOT EXISTS quarantines_quarantined_at_idx ON quarantines (quarantined_at);
CREATE INDEX IF NOT EXISTS quarantines_code_idx ON quarantines (code);
CREATE INDEX IF NOT EXISTS quarantines_producer_idx ON quarantines (producer);

-- The application role reads and writes the intake tables, as the pipeline tables of
-- migration 0003.
GRANT SELECT, INSERT, UPDATE, DELETE ON credential_records, enrichment_updates, quarantines
    TO rsh_app;
