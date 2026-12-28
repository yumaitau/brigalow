-- Microsoft Entra ID leaves out the list of groups for someone in more than about 200. That isn't the same as being in
-- none of them, and an administrator needs to know which it was.
ALTER TABLE brigalow.people ADD COLUMN groups_left_out boolean NOT NULL DEFAULT false;
GRANT UPDATE (groups_left_out) ON brigalow.people TO brigalow_app;
