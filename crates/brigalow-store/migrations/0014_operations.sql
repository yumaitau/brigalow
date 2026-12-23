-- Access an administrator gives in Brigalow, on top of roles from the identity provider's groups.
-- Key custodians are missing on purpose: only the identity provider can name them.
CREATE TABLE brigalow.access (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    actor text NOT NULL,
    roles text[] NOT NULL DEFAULT '{}'
        CHECK (roles <@ ARRAY['org_admin', 'project_admin', 'approver', 'submitter', 'auditor']),
    -- NULL allows every type of script.
    file_types text[] CHECK (file_types <@ ARRAY['ps1', 'psm1', 'psd1']),
    blocked boolean NOT NULL DEFAULT false,
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, actor)
);
-- How far each event feed has got, so nothing is lost while a SIEM is away.
CREATE TABLE brigalow.event_feeds (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    name text NOT NULL,
    seq bigint NOT NULL DEFAULT 0 CHECK (seq >= 0),
    sent_at timestamptz,
    failing_since timestamptz,
    problem text,
    PRIMARY KEY (org_id, name)
);
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['access', 'event_feeds'] LOOP
        EXECUTE format('ALTER TABLE brigalow.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE brigalow.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY tenant_isolation ON brigalow.%I TO brigalow_app
            USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
            WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)$p$, t);
    END LOOP;
END $$;
GRANT SELECT, INSERT ON brigalow.access, brigalow.event_feeds TO brigalow_app;
GRANT UPDATE (roles, file_types, blocked, changed_by, changed_at) ON brigalow.access TO brigalow_app;
GRANT UPDATE (seq, sent_at, failing_since, problem) ON brigalow.event_feeds TO brigalow_app;

-- What the identity provider said at the last sign-in, so administrators can see it.
ALTER TABLE brigalow.people ADD COLUMN group_roles text[] NOT NULL DEFAULT '{}';
GRANT UPDATE (group_roles) ON brigalow.people TO brigalow_app;

-- Scripts can be up to 20 MB.
ALTER TABLE brigalow.script_intakes DROP CONSTRAINT script_intakes_content_check;
ALTER TABLE brigalow.script_intakes ADD CONSTRAINT script_intakes_content_check
    CHECK (octet_length(content) BETWEEN 1 AND 20971520);
