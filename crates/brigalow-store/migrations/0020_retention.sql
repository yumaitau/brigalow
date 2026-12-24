-- Uploaded files can be deleted after a time an administrator chooses. Until someone chooses, nothing is.
-- Each change is a new row, so the last one can't be rewritten, and none takes effect for a day. That leaves
-- time to notice a mistake, or someone trying to get rid of evidence.
CREATE TABLE brigalow.retention_changes (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    -- Days from when a file was signed, or finished some other way. NULL keeps files for good.
    signed_days integer CHECK (signed_days BETWEEN 7 AND 36500),
    other_days integer CHECK (other_days BETWEEN 7 AND 36500),
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    starts_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '24 hours',
    PRIMARY KEY (org_id, changed_at)
);
ALTER TABLE brigalow.retention_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.retention_changes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.retention_changes TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
-- The website can't choose when a change was made or when it starts.
GRANT SELECT, INSERT (org_id, signed_days, other_days, changed_by) ON brigalow.retention_changes TO brigalow_app;

ALTER TABLE brigalow.script_intakes
    ALTER COLUMN content DROP NOT NULL,
    ADD COLUMN deleted_at timestamptz,
    ADD CONSTRAINT deleted_means_gone CHECK ((content IS NULL) = (deleted_at IS NOT NULL));

-- Every upload, and which period applies to it. A file that's still being checked, reviewed or signed is 'open',
-- and is never deleted. These views run with the reader's own rights, so one organisation can't see another's.
CREATE VIEW brigalow.stored_files WITH (security_invoker = true) AS
SELECT i.org_id, i.id, coalesce(r.closed_at, i.checked_at, i.created_at) AS ended_at, i.deleted_at,
       octet_length(i.content)::bigint AS bytes,
       CASE WHEN r.state = 'signed' THEN 'signed'
            WHEN r.state IN ('rejected', 'expired', 'failed') OR (r.id IS NULL AND i.state IN ('blocked', 'failed')) THEN 'other'
            ELSE 'open' END AS kind
FROM brigalow.script_intakes i
LEFT JOIN brigalow.sign_requests r ON r.org_id = i.org_id AND r.id = i.id;

-- The files that can be deleted now.
CREATE VIEW brigalow.expired_files WITH (security_invoker = true) AS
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
  AND f.ended_at < clock_timestamp() - make_interval(days => d.days);
GRANT SELECT ON brigalow.stored_files, brigalow.expired_files TO brigalow_app;

-- The website may erase a file that's past its period. It can never change one, or erase one early.
CREATE FUNCTION brigalow.erase_only_expired_files() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.content IS NOT NULL OR OLD.content IS NULL THEN
        RAISE EXCEPTION 'an uploaded file cannot be changed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM brigalow.expired_files e WHERE e.org_id = OLD.org_id AND e.id = OLD.id) THEN
        RAISE EXCEPTION 'this file has not reached the end of its retention period' USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.deleted_at := clock_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER erase_only_expired_files BEFORE UPDATE OF content, deleted_at ON brigalow.script_intakes
    FOR EACH ROW EXECUTE FUNCTION brigalow.erase_only_expired_files();
GRANT UPDATE (content) ON brigalow.script_intakes TO brigalow_app;

-- What was read in a program goes with the program, and not before it.
CREATE FUNCTION brigalow.keep_readings_with_files() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM brigalow.script_intakes i WHERE i.org_id = OLD.org_id AND i.id = OLD.intake_id AND i.content IS NOT NULL) THEN
        RAISE EXCEPTION 'this file has not been deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER keep_readings_with_files BEFORE DELETE ON brigalow.script_readings
    FOR EACH ROW EXECUTE FUNCTION brigalow.keep_readings_with_files();
GRANT DELETE ON brigalow.script_readings TO brigalow_app;
