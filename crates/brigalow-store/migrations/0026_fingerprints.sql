-- What each file is known by after it's signed: for a script, program or installer, the hash Windows works out, with or
-- without a signature. A block list needs it, even after the file itself has been deleted. Two files with the same one are
-- the same file.
CREATE TABLE brigalow.fingerprints (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    value bytea NOT NULL CHECK (octet_length(value) = 32),
    PRIMARY KEY (org_id, intake_id),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);
CREATE INDEX fingerprints_value ON brigalow.fingerprints (org_id, value);
ALTER TABLE brigalow.fingerprints ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.fingerprints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.fingerprints TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON brigalow.fingerprints TO brigalow_app;
