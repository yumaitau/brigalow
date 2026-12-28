-- When each API token was last used, to the hour, so an administrator can find the ones nobody needs. Nobody knows
-- whether the ones made before this have been used, so those are told apart from ones that never have.
ALTER TABLE brigalow.credentials ADD COLUMN used_at timestamptz;
ALTER TABLE brigalow.credentials ADD COLUMN use_recorded boolean NOT NULL DEFAULT false;
ALTER TABLE brigalow.credentials ALTER COLUMN use_recorded SET DEFAULT true;
GRANT UPDATE (used_at) ON brigalow.credentials TO brigalow_app;
