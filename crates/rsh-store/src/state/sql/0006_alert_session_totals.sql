-- rsh-store state schema, migration 0006: how many sessions an alert has when its list holds
-- only some of them (retention resolves the others). Idempotent; never edited once released.
-- The statements are generated from the table specification (`later_columns`); a unit test
-- fails if the specification and this file disagree.

ALTER TABLE alert_details ADD COLUMN IF NOT EXISTS sessions_total bigint;
ALTER TABLE alert_details ADD COLUMN IF NOT EXISTS sessions_cut boolean;
