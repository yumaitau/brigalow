-- Programs and installers: bigger uploads, a choice of who may send them, and what was read in each one.
ALTER TABLE brigalow.access DROP CONSTRAINT access_file_types_check;
ALTER TABLE brigalow.access ADD CONSTRAINT access_file_types_check
    CHECK (file_types <@ ARRAY['ps1', 'psm1', 'psd1', 'office', 'program']);

ALTER TABLE brigalow.script_intakes DROP CONSTRAINT script_intakes_content_check;
ALTER TABLE brigalow.script_intakes ADD CONSTRAINT script_intakes_content_check
    CHECK (octet_length(content) BETWEEN 1 AND 52428800);

-- Kept so that showing a page never means reading the whole file again.
CREATE TABLE brigalow.script_readings (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    reading jsonb NOT NULL,
    PRIMARY KEY (org_id, intake_id),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);
ALTER TABLE brigalow.script_readings ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.script_readings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.script_readings TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON brigalow.script_readings TO brigalow_app;
