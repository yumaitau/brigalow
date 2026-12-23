-- MITRE ATT&CK techniques, from a feed. They explain findings and never decide anything.
CREATE TABLE brigalow.techniques (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    feed text NOT NULL,
    id text NOT NULL CHECK (octet_length(id) BETWEEN 1 AND 200),
    technique text NOT NULL CHECK (technique ~ '^T[0-9]{4}(\.[0-9]{3})?$'),
    name text NOT NULL,
    tactics text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, feed, id)
);
CREATE INDEX techniques_technique ON brigalow.techniques (org_id, technique);
ALTER TABLE brigalow.techniques ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.techniques FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.techniques TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT, DELETE ON brigalow.techniques TO brigalow_app;
