-- rsh-store state schema, migration 0007: which sessions recorded which stored objects, so that
-- recordings expire, are held and are erased without taking an object another session names.
-- Idempotent; never edited once released. The statements are generated from the table
-- specifications (`state::recording`); a unit test fails if a specification and this file
-- disagree.

CREATE TABLE IF NOT EXISTS recordings (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    session_id text NOT NULL,
    aggregate boolean NOT NULL,
    manifest_sha256 text NOT NULL,
    last_event timestamptz NOT NULL,
    source_ip inet,
    status text NOT NULL CHECK (status IN ('registered', 'listed', 'unreadable')),
    tries bigint NOT NULL,
    next_try timestamptz NOT NULL,
    from_session boolean NOT NULL,
    marks_reoffers boolean NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS recordings_session_id_manifest_sha256_key ON recordings (session_id, manifest_sha256);
CREATE INDEX IF NOT EXISTS recordings_status_next_try_idx ON recordings (status, next_try);
CREATE INDEX IF NOT EXISTS recordings_status_last_event_idx ON recordings (status, last_event);
CREATE INDEX IF NOT EXISTS recordings_manifest_sha256_idx ON recordings (manifest_sha256);
CREATE INDEX IF NOT EXISTS recordings_source_ip_idx ON recordings (source_ip);
CREATE INDEX IF NOT EXISTS recordings_marks_reoffers_last_event_idx ON recordings (marks_reoffers, last_event);

CREATE TABLE IF NOT EXISTS recording_objects (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    sha256 text NOT NULL,
    recording text NOT NULL,
    session_id text NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS recording_objects_sha256_recording_key ON recording_objects (sha256, recording);
CREATE INDEX IF NOT EXISTS recording_objects_recording_idx ON recording_objects (recording);
CREATE INDEX IF NOT EXISTS recording_objects_session_id_idx ON recording_objects (session_id);

-- A pass registers the recordings of the sessions above low severity that nobody registered.
CREATE INDEX IF NOT EXISTS sessions_severity_idx ON sessions (severity);

-- The application role reads and writes these tables, as those of the earlier migrations.
GRANT SELECT, INSERT, UPDATE, DELETE ON recordings, recording_objects
    TO rsh_app;
