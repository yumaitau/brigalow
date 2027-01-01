-- Messages for another system that haven't arrived yet, so a restart doesn't lose them. A row goes as soon as its message
-- has arrived or been given up, and there's a limit on how many wait. It has what the message has, and nothing more.
-- Pointing at the organisations has to wait for anyone changing one. So give up soon. Nothing is changed then, and it's safe
-- to run again.
SET LOCAL lock_timeout = '10s';
CREATE TABLE brigalow.webhook_outbox (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    -- The message's event_id, which stays the same for every try.
    id uuid NOT NULL,
    event text NOT NULL CHECK (octet_length(event) BETWEEN 1 AND 100),
    project_id uuid NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    next_try timestamptz NOT NULL DEFAULT clock_timestamp(),
    tries integer NOT NULL DEFAULT 0,
    -- Why the last try failed: one of Brigalow's own fixed codes, never what the other system said.
    problem text,
    PRIMARY KEY (org_id, id)
);
ALTER TABLE brigalow.webhook_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.webhook_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.webhook_outbox TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT, DELETE ON brigalow.webhook_outbox TO brigalow_app;
GRANT UPDATE (next_try, tries, problem) ON brigalow.webhook_outbox TO brigalow_app;
