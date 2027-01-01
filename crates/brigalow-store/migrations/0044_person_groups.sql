-- Directory groups from the sign-in service, so policies can name a group as approver and check membership again later.
ALTER TABLE brigalow.people ADD COLUMN IF NOT EXISTS groups text[] NOT NULL DEFAULT '{}';
GRANT UPDATE (groups) ON brigalow.people TO brigalow_app;
