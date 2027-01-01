-- When somebody last used each session, so that one nobody is using can lock. Sessions from before this go by when they
-- started. Within half a minute, because writing it down for every request would be a lot of writing.
ALTER TABLE brigalow.credentials ADD COLUMN active_at timestamptz;
ALTER TABLE brigalow.credentials ALTER COLUMN active_at SET DEFAULT clock_timestamp();
GRANT UPDATE (active_at) ON brigalow.credentials TO brigalow_app;
