-- When a script went to the Windows sandbox, which takes much longer than the other checks. Without this, one that's
-- getting on fine looks stuck.
ALTER TABLE brigalow.script_intakes ADD COLUMN windows_at timestamptz;
GRANT UPDATE (windows_at) ON brigalow.script_intakes TO brigalow_app;
