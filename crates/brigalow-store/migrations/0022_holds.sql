-- An administrator can keep one file past its period, such as for an investigation. Each change is a new row, so
-- nobody can hide that a file was held, and ending a hold takes a day.
CREATE TABLE brigalow.file_holds (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    held boolean NOT NULL,
    reason text NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 1 AND 500),
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, intake_id, changed_at),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);
ALTER TABLE brigalow.file_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.file_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.file_holds TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
-- The website can't choose when a hold was placed or ended.
GRANT SELECT, INSERT (org_id, intake_id, held, reason, changed_by) ON brigalow.file_holds TO brigalow_app;

-- The latest change to each file that's on hold now, or was until less than a day ago.
CREATE VIEW brigalow.files_on_hold WITH (security_invoker = true) AS
SELECT h.org_id, h.intake_id, h.held, h.reason, h.changed_by, h.changed_at,
       CASE WHEN NOT h.held THEN h.changed_at + interval '24 hours' END AS ends_at
FROM (SELECT DISTINCT ON (org_id, intake_id) * FROM brigalow.file_holds ORDER BY org_id, intake_id, changed_at DESC) h
WHERE h.held OR h.changed_at + interval '24 hours' > clock_timestamp();
GRANT SELECT ON brigalow.files_on_hold TO brigalow_app;

-- As in migration 0020, but a file on hold never expires. The trigger there refuses to erase anything not in here.
CREATE OR REPLACE VIEW brigalow.expired_files WITH (security_invoker = true) AS
SELECT f.org_id, f.id, f.bytes, d.days
FROM brigalow.stored_files f
CROSS JOIN LATERAL (
    SELECT c.signed_days, c.other_days, c.starts_at FROM brigalow.retention_changes c
    WHERE c.org_id = f.org_id ORDER BY c.changed_at DESC LIMIT 1
) c
CROSS JOIN LATERAL (
    SELECT CASE f.kind WHEN 'signed' THEN c.signed_days WHEN 'other' THEN c.other_days END AS days
) d
WHERE f.deleted_at IS NULL AND c.starts_at <= clock_timestamp()
  AND f.ended_at < clock_timestamp() - make_interval(days => d.days)
  AND NOT EXISTS (SELECT 1 FROM brigalow.files_on_hold h WHERE h.org_id = f.org_id AND h.intake_id = f.id);
