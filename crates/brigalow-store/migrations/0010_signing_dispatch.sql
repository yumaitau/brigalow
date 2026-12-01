-- NULL leaves pre-migration in-flight intents untouched. Their external outcome is unknown.
ALTER TABLE brigalow.sign_requests ADD COLUMN dispatch_at timestamptz,
    ADD COLUMN dispatched boolean NOT NULL DEFAULT false;
GRANT UPDATE(dispatch_at, dispatched) ON brigalow.sign_requests TO brigalow_app;
CREATE INDEX signing_dispatch_due ON brigalow.sign_requests(org_id, dispatch_at, id)
    WHERE dispatch_at IS NOT NULL;
CREATE UNIQUE INDEX policy_attestation_key ON brigalow.policies(org_id, (record->>'attestation_key'))
    WHERE record->>'attestation_key' IS NOT NULL;
CREATE INDEX rate_limit_expiry ON brigalow.rate_limits(org_id, resets_at);
