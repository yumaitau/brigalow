-- A row was kept for good each time someone signed in, with who they are and their roles, though a session lasts an hour
-- at most. The website can now delete one 30 days after it ended. The second policy means it can delete nothing else,
-- whatever it asks for: no API tokens, and no newer sessions. The audit log still says who signed in, and when.
GRANT DELETE ON brigalow.credentials TO brigalow_app;
CREATE POLICY only_old_sessions ON brigalow.credentials AS RESTRICTIVE FOR DELETE TO brigalow_app
    USING (kind = 'session' AND expires_at < clock_timestamp() - interval '30 days');
CREATE INDEX old_sessions ON brigalow.credentials (org_id, expires_at) WHERE kind = 'session';
