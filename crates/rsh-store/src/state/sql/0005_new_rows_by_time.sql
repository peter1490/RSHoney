-- rsh-store state schema, migration 0005: indexes for the readers that follow new rows by the
-- time they were written (rsh-api reads new alerts, honeytoken trips and objects every few
-- seconds, ordered by (created_at, id)). Idempotent; never edited once released. The CREATE
-- statements are generated from the table specifications (`later_indexes`); a unit test fails
-- if a specification and this file disagree.

CREATE INDEX IF NOT EXISTS honeytoken_trips_created_at_id_idx ON honeytoken_trips (created_at, id);
CREATE INDEX IF NOT EXISTS objects_created_at_id_idx ON objects (created_at, id);
CREATE INDEX IF NOT EXISTS alert_details_created_at_id_idx ON alert_details (created_at, id);
