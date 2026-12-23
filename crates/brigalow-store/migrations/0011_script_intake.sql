-- Opt-in script intake. Uploaded content is tenant-scoped and immutable after insert.
CREATE TABLE brigalow.script_intakes (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    submitter text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    content bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 1048576),
    state text NOT NULL CHECK (state IN ('scanning','submitted','blocked','failed')),
    record jsonb NOT NULL,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, project_id) REFERENCES brigalow.projects (org_id, id),
    CHECK ((record->>'id')::uuid = id AND (record->>'project')::uuid = project_id AND record->>'state' = state)
);
CREATE INDEX script_intake_recent ON brigalow.script_intakes (org_id, created_at DESC, id);
CREATE INDEX script_intake_scanning ON brigalow.script_intakes (org_id, created_at) WHERE state = 'scanning';
ALTER TABLE brigalow.script_intakes ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.script_intakes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.script_intakes TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON brigalow.script_intakes TO brigalow_app;
GRANT UPDATE (record, state) ON brigalow.script_intakes TO brigalow_app;
