-- Names shown beside actors. Display only: nothing here grants or decides anything.
CREATE TABLE brigalow.people (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    actor text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    login text CHECK (char_length(login) BETWEEN 1 AND 320),
    seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, actor)
);
ALTER TABLE brigalow.people ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.people FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.people TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON brigalow.people TO brigalow_app;
GRANT UPDATE (name, login, seen_at) ON brigalow.people TO brigalow_app;
