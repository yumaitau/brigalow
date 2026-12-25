-- A restart used to lose every file a server was checking, or had waiting. Now another server carries on with them.
ALTER TABLE brigalow.script_intakes
    -- When a server last said it had this file in hand. Empty for one that has only just arrived.
    ADD COLUMN seen_at timestamptz,
    -- How many times its checks have started. A file that keeps stopping the server isn't tried for ever.
    ADD COLUMN starts smallint NOT NULL DEFAULT 0 CHECK (starts >= 0);
GRANT UPDATE (seen_at, starts) ON brigalow.script_intakes TO brigalow_app;
