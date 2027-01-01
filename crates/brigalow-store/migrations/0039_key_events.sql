-- Pages ask what happened to a key, and without this that means reading an organisation's whole audit log. It's small, because it
-- only has the entries about keys. Row security keeps an index on what's inside an entry from being used, so this one goes by
-- the organisation, and the condition does the rest.
-- Making it has to wait for anyone writing to the log, and they wait for it. So give up soon. It's safe to run again.
SET LOCAL lock_timeout = '10s';
CREATE INDEX audit_key_events ON brigalow.audit_entries (org_id, seq) WHERE entry->>'action' LIKE 'key.%';
