-- A server takes a request before it signs anything. If the database saved that but the answer was lost, nobody signed it,
-- and ten minutes later it failed. This is a mark that server chose, so it can hand back the request if it's still the
-- one that has it, and never one that another server is signing.
-- Everything that signs waits while this waits, so give up soon. Nothing is changed then, and it's safe to run again.
SET LOCAL lock_timeout = '10s';
ALTER TABLE brigalow.sign_requests ADD COLUMN claim uuid;
GRANT UPDATE (claim) ON brigalow.sign_requests TO brigalow_app;
