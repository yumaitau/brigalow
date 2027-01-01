-- Signing policies that wait for a second administrator. They're kept apart from the real ones, so nothing can sign with one by
-- mistake, and neither can an older version that doesn't know about waiting.
-- Pointing at the projects has to wait for anyone saving one. So give up soon. Nothing is changed then, and it's safe to run again.
SET LOCAL lock_timeout = '10s';
CREATE TABLE brigalow.policy_proposals (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    name text NOT NULL,
    record jsonb NOT NULL,
    proposed_by text NOT NULL,
    proposed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, name),
    FOREIGN KEY (org_id, project_id) REFERENCES brigalow.projects (org_id, id),
    CHECK ((record->>'id')::uuid = id AND (record->>'project')::uuid = project_id AND record->>'name' = name)
);
ALTER TABLE brigalow.policy_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.policy_proposals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.policy_proposals TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
-- Nobody can change one: a second administrator has to see what will really be used.
GRANT SELECT, INSERT, DELETE ON brigalow.policy_proposals TO brigalow_app;
