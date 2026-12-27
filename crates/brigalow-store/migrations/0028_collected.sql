-- A build that signs the same file each night gets back the copy signed the first time. That copy shouldn't be deleted
-- while builds still use it, so a signed file's period starts again each time a build collects it.
ALTER TABLE brigalow.script_intakes ADD COLUMN collected_at timestamptz;

-- The website can say that a file was collected, but not when.
CREATE FUNCTION brigalow.collected_now() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.collected_at := clock_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER collected_now BEFORE UPDATE OF collected_at ON brigalow.script_intakes
    FOR EACH ROW EXECUTE FUNCTION brigalow.collected_now();
GRANT UPDATE (collected_at) ON brigalow.script_intakes TO brigalow_app;

-- As in migration 0020, apart from when a signed file's period starts. `greatest` ignores a time that isn't there.
CREATE OR REPLACE VIEW brigalow.stored_files WITH (security_invoker = true) AS
SELECT i.org_id, i.id,
       CASE WHEN r.state = 'signed' THEN greatest(r.closed_at, i.collected_at)
            ELSE coalesce(r.closed_at, i.checked_at, i.created_at) END AS ended_at,
       i.deleted_at,
       octet_length(i.content)::bigint AS bytes,
       CASE WHEN r.state = 'signed' THEN 'signed'
            WHEN r.state IN ('rejected', 'expired', 'failed') OR (r.id IS NULL AND i.state IN ('blocked', 'failed')) THEN 'other'
            ELSE 'open' END AS kind
FROM brigalow.script_intakes i
LEFT JOIN brigalow.sign_requests r ON r.org_id = i.org_id AND r.id = i.id;
