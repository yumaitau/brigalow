-- The directory groups somebody was in when they last signed in, but only ones that a policy names as approvers. So a policy can go
-- by a group, and Brigalow can check again before it signs. Each is the sign-in service's issuer and the group, like an actor.
ALTER TABLE brigalow.people ADD COLUMN IF NOT EXISTS groups text[] NOT NULL DEFAULT '{}';
GRANT UPDATE (groups) ON brigalow.people TO brigalow_app;
