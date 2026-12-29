-- Someone who approved a file can still reject it while it's waiting. Decisions are never rewritten, so the rejection is kept
-- beside the approval that came first. Insert-only, like the decisions themselves.
-- Pointing at the decisions has to wait for anyone saving one, and everyone after them would wait for this. So give up
-- soon. Nothing is changed then, and it's safe to run again.
SET LOCAL lock_timeout = '10s';
CREATE TABLE brigalow.changed_minds (
    org_id uuid NOT NULL,
    request_id uuid NOT NULL,
    actor text NOT NULL,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 1000),
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, request_id, actor),
    FOREIGN KEY (org_id, request_id, actor) REFERENCES brigalow.approval_decisions (org_id, request_id, actor)
);
ALTER TABLE brigalow.changed_minds ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.changed_minds FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.changed_minds TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON brigalow.changed_minds TO brigalow_app;
