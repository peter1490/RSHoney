-- Persona northwind: reporting database and an application role.
-- Loaded once by the official image's entrypoint on first start.
CREATE ROLE reporting LOGIN PASSWORD 'reporting-2026';
CREATE TABLE shipments (
  id serial PRIMARY KEY,
  reference text NOT NULL,
  carrier text NOT NULL,
  shipped_at timestamptz NOT NULL
);
INSERT INTO shipments (reference, carrier, shipped_at) VALUES
  ('NWT-2026-00141', 'DPD', '2026-01-06 15:02:00+00'),
  ('NWT-2026-00188', 'Royal Mail', '2026-01-19 10:45:00+00'),
  ('NWT-2026-00230', 'DPD', '2026-02-11 16:30:00+00');
GRANT SELECT ON shipments TO reporting;
