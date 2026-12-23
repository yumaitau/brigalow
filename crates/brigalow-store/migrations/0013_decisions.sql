-- Who decided, when and why. Insert-only, so a decision can't be rewritten. It's separate from the
-- signing record because existing command-line clients reject records with fields they don't know.
CREATE TABLE brigalow.approval_decisions (
    org_id uuid NOT NULL,
    request_id uuid NOT NULL,
    actor text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approve', 'deny')),
    reason text CHECK (char_length(reason) BETWEEN 1 AND 1000),
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, request_id, actor),
    FOREIGN KEY (org_id, request_id) REFERENCES brigalow.sign_requests (org_id, id)
);
ALTER TABLE brigalow.approval_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.approval_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.approval_decisions TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON brigalow.approval_decisions TO brigalow_app;

ALTER TABLE brigalow.sign_requests ADD COLUMN closed_at timestamptz;
GRANT UPDATE (closed_at) ON brigalow.sign_requests TO brigalow_app;
CREATE INDEX closed_requests ON brigalow.sign_requests (org_id, closed_at DESC) WHERE closed_at IS NOT NULL;
ALTER TABLE brigalow.script_intakes ADD COLUMN checked_at timestamptz;
GRANT UPDATE (checked_at) ON brigalow.script_intakes TO brigalow_app;

-- The audit log already knows who decided earlier requests, and when. Nobody was asked why.
INSERT INTO brigalow.approval_decisions (org_id, request_id, actor, decision, decided_at)
SELECT r.org_id, r.id, a.entry->>'actor', a.entry->'details'->>'decision',
       to_timestamp((a.entry->>'at')::bigint / 1000.0)
FROM brigalow.audit_entries a
JOIN brigalow.sign_requests r ON r.org_id = a.org_id AND r.id::text = a.entry->>'subject'
WHERE a.entry->>'action' = 'approval.decided'
ON CONFLICT DO NOTHING;
UPDATE brigalow.sign_requests r SET closed_at = a.at
FROM (SELECT org_id, entry->>'subject' AS subject, max(to_timestamp((entry->>'at')::bigint / 1000.0)) AS at
      FROM brigalow.audit_entries
      WHERE entry->>'action' IN ('request.signed', 'request.rejected', 'request.expired', 'request.failed')
      GROUP BY 1, 2) a
WHERE r.org_id = a.org_id AND r.id::text = a.subject
  AND r.state IN ('signed', 'rejected', 'expired', 'failed');
UPDATE brigalow.script_intakes i SET checked_at = a.at
FROM (SELECT org_id, entry->>'subject' AS subject, max(to_timestamp((entry->>'at')::bigint / 1000.0)) AS at
      FROM brigalow.audit_entries
      WHERE entry->>'action' IN ('script.scanned', 'script.failed')
      GROUP BY 1, 2) a
WHERE i.org_id = a.org_id AND i.id::text = a.subject;

-- From now on a denial needs a reason. NOT VALID leaves the earlier ones alone.
ALTER TABLE brigalow.approval_decisions ADD CONSTRAINT denial_has_reason
    CHECK (decision <> 'deny' OR reason IS NOT NULL) NOT VALID;
