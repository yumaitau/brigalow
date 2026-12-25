-- Signed files, looked at again each day with the newest rules and list of malware. One row each, for the last time.
CREATE TABLE brigalow.rechecks (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    -- Which rules and list of malware. NULL if the last look didn't finish.
    kit text CHECK (octet_length(kit) BETWEEN 1 AND 200),
    checked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- How many looks in a row didn't finish. A file that keeps failing is looked at by itself.
    unfinished integer NOT NULL DEFAULT 0,
    -- What nobody knew when it was signed. NULL if there's nothing.
    found jsonb,
    found_at timestamptz,
    -- Who has read the file since. If they said not to use it, that's kept for good, and this is why.
    read_by text,
    read_at timestamptz,
    stopped_reason text CHECK (char_length(btrim(stopped_reason)) BETWEEN 1 AND 1000),
    PRIMARY KEY (org_id, intake_id),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id),
    CHECK ((found IS NULL) = (found_at IS NULL)),
    CHECK ((read_by IS NULL) = (read_at IS NULL)),
    CHECK (stopped_reason IS NULL OR (read_by IS NOT NULL AND found IS NOT NULL))
);
CREATE INDEX rechecks_latest ON brigalow.rechecks (org_id, checked_at DESC) WHERE kit IS NOT NULL;
CREATE INDEX rechecks_found ON brigalow.rechecks (org_id, found_at DESC) WHERE found IS NOT NULL;
ALTER TABLE brigalow.rechecks ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.rechecks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.rechecks TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE (kit, checked_at, unfinished, found, found_at, read_by, read_at, stopped_reason) ON brigalow.rechecks TO brigalow_app;

-- Whether a person had to approve it, so counting them doesn't mean reading every signing record.
ALTER TABLE brigalow.sign_requests ADD COLUMN by_a_person boolean
    GENERATED ALWAYS AS (coalesce(jsonb_typeof(record->'approval'), 'null') = 'object') STORED;
