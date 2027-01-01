-- People can have a role in one project only, and then see nothing of any other. Each connection of the website says how far it
-- reaches, for one transaction at a time, and the database keeps to that, whatever a page forgets:
--   brigalow.reach     'all', 'limited' or 'none'. A server from before this never says anything, and reaches everything as it
--                      always did. This one starts every connection at 'none'.
--   brigalow.projects  with 'limited': the projects whose files they see
--   brigalow.person    with 'limited': who they are, because people always see what they sent
--   brigalow.requests  with 'limited': 'all' if they see every request that isn't about an uploaded file, wherever it is. Anybody
--                      with a role for the whole organisation does, and a role in a project mustn't take that away.
-- Each rule reads a setting once, as (SELECT current_setting(...)), and not again for every row. That's over 50 times faster on
-- a long list. A test checks it.

-- Files that were stopped only because they're the same as one that somebody had stopped. The log says so. Reading all of it can take
-- a moment, so most of that comes before anything that others wait for. What's added meanwhile is read again below.
CREATE TEMP TABLE read_so_far ON COMMIT DROP AS SELECT org_id, max(seq) AS seq FROM brigalow.audit_entries GROUP BY org_id;
CREATE TEMP TABLE stopped_copies ON COMMIT DROP AS
SELECT org_id, (entry->>'subject')::uuid AS id FROM brigalow.audit_entries
WHERE entry->>'action' = 'script.stopped' AND entry->'details'->>'same_file' = 'true';

-- This changes nearly every table, and the old server can still be answering. A page that reads one of them and then needs another
-- would wait for this, while this waits for the page. So it takes all of them first, and it lets go of every one if it can't have them
-- all within 0.3 seconds. Then it waits for the one it couldn't have, without holding any other, and tries again.
-- It waits for that one a little longer than `deadlock_timeout`: Postgres only stops an automatic clean-up of a table for somebody who
-- has waited that long. After 60 seconds this gives up. Nothing is changed then, and it's safe to run again.
DO $$
DECLARE
    -- The busiest first.
    tables text[] := ARRAY['audit_entries', 'script_intakes', 'sign_requests', 'rechecks', 'folders', 'folder_files', 'fingerprints',
        'file_owners', 'still_needed', 'files_due', 'file_holds', 'script_readings', 'script_observables', 'late_matches',
        'approval_decisions', 'changed_minds', 'audit_checkpoints', 'outbox', 'webhook_outbox', 'projects'];
    patience int := extract(epoch FROM current_setting('deadlock_timeout')::interval) * 1000 + 300;
    gives_up timestamptz := clock_timestamp() + interval '60 seconds';
    this_try timestamptz;
    t text;
BEGIN
    LOOP
        this_try := clock_timestamp() + interval '300 milliseconds';
        BEGIN
            FOREACH t IN ARRAY tables LOOP
                PERFORM set_config('lock_timeout',
                    greatest(1, ceil(extract(epoch FROM this_try - clock_timestamp()) * 1000))::int || 'ms', true);
                EXECUTE format('LOCK TABLE brigalow.%I IN ACCESS EXCLUSIVE MODE', t);
            END LOOP;
            EXIT;
        EXCEPTION WHEN lock_not_available OR deadlock_detected THEN
            IF clock_timestamp() > gives_up THEN
                RAISE EXCEPTION 'something has used the table % for a minute', t
                    USING HINT = 'Nothing was changed. Run this again, or stop the old server first.', ERRCODE = 'lock_not_available';
            END IF;
        END;
        -- An error is the only way to let go of a lock before the end.
        BEGIN
            PERFORM set_config('lock_timeout', patience || 'ms', true);
            EXECUTE format('LOCK TABLE brigalow.%I IN ACCESS EXCLUSIVE MODE', t);
            RAISE EXCEPTION USING ERRCODE = 'lock_not_available';
        EXCEPTION WHEN lock_not_available THEN
            NULL;
        END;
        -- For pages that waited behind this one.
        PERFORM pg_sleep(0.05);
    END LOOP;
END $$;
SET LOCAL lock_timeout = '10s';

INSERT INTO stopped_copies
SELECT o.org_id, (e.entry->>'subject')::uuid FROM brigalow.organisations o LEFT JOIN read_so_far r ON r.org_id = o.org_id
JOIN brigalow.audit_entries e ON e.org_id = o.org_id AND e.seq > coalesce(r.seq, -1)
WHERE e.entry->>'action' = 'script.stopped' AND e.entry->'details'->>'same_file' = 'true';

-- These roles are kept apart from the ones for the whole organisation, so that an older version can't take one for the other.
CREATE TABLE brigalow.project_roles (
    org_id uuid NOT NULL,
    actor text NOT NULL,
    -- Administrators give out the roles, and custodians have to see everything a key signed. So neither fits in one project.
    role text NOT NULL CHECK (role IN ('submitter', 'approver', 'auditor', 'project_admin')),
    project_id uuid NOT NULL,
    -- 'group' comes from the sign-in service, and is replaced each time they sign in. 'given' comes from an administrator.
    source text NOT NULL CHECK (source IN ('group', 'given')),
    -- Who gave it, or 'system' for one from a group.
    given_by text NOT NULL,
    given_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, actor, project_id, role, source),
    FOREIGN KEY (org_id, project_id) REFERENCES brigalow.projects (org_id, id)
);
CREATE INDEX project_roles_role ON brigalow.project_roles (org_id, project_id, role);
ALTER TABLE brigalow.project_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.project_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.project_roles TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
-- The website can't choose when a role was given, or change one. It takes one away and gives another.
GRANT SELECT, DELETE, INSERT (org_id, actor, role, project_id, source, given_by) ON brigalow.project_roles TO brigalow_app;

-- The file that somebody did stop, if this one was only stopped because it's the same. What they said was about that file, so only
-- people who can open that one may read it. For an old one whose other file nobody can tell any more, it's the empty ID.
ALTER TABLE brigalow.rechecks ADD COLUMN copied_from uuid;
GRANT UPDATE (copied_from) ON brigalow.rechecks TO brigalow_app;
UPDATE brigalow.rechecks c SET copied_from = coalesce((
    SELECT s.intake_id FROM brigalow.fingerprints a
    JOIN brigalow.fingerprints b ON b.org_id = a.org_id AND b.value = a.value AND b.intake_id <> a.intake_id
    JOIN brigalow.rechecks s ON s.org_id = b.org_id AND s.intake_id = b.intake_id AND s.stopped_reason = c.stopped_reason
    WHERE a.org_id = c.org_id AND a.intake_id = c.intake_id
      AND NOT EXISTS (SELECT 1 FROM stopped_copies o WHERE o.org_id = s.org_id AND o.id = s.intake_id)
    ORDER BY s.read_at LIMIT 1), '00000000-0000-0000-0000-000000000000')
FROM stopped_copies o WHERE o.org_id = c.org_id AND o.id = c.intake_id AND c.stopped_reason IS NOT NULL;
-- An old server that's still running stops copies without saying so. It always writes down the same words, after the file that they
-- were about, so the database fills it in. If two people really typed the same words about the same file, nobody is told too much.
CREATE FUNCTION brigalow.copied_from() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    SELECT coalesce(s.copied_from, s.intake_id) INTO NEW.copied_from
    FROM brigalow.fingerprints a
    JOIN brigalow.fingerprints b ON b.org_id = a.org_id AND b.value = a.value AND b.intake_id <> a.intake_id
    JOIN brigalow.rechecks s ON s.org_id = b.org_id AND s.intake_id = b.intake_id AND s.stopped_reason = NEW.stopped_reason
    WHERE a.org_id = NEW.org_id AND a.intake_id = NEW.intake_id
    ORDER BY s.copied_from IS NULL DESC, s.read_at DESC LIMIT 1;
    RETURN NEW;
END $$;
CREATE TRIGGER copied_from BEFORE INSERT OR UPDATE OF stopped_reason ON brigalow.rechecks
    FOR EACH ROW WHEN (NEW.stopped_reason IS NOT NULL AND NEW.copied_from IS NULL) EXECUTE FUNCTION brigalow.copied_from();

-- Who sent a request, so that a rule doesn't have to unpack its whole record. Working it out for every request here would keep
-- signing waiting for half a minute on a large site. So it starts empty, and `brigalow-admin migrate` fills it in afterwards, a few
-- at a time. Until then the rule below reads the record. The database fills it in itself, also for an older server, and the website
-- has no right to change it.
ALTER TABLE brigalow.sign_requests ADD COLUMN sender text;
CREATE FUNCTION brigalow.sender_of_request() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.sender := NEW.record->>'requester';
    RETURN NEW;
END $$;
CREATE TRIGGER sender_of_request BEFORE INSERT ON brigalow.sign_requests
    FOR EACH ROW EXECUTE FUNCTION brigalow.sender_of_request();

DO $$
DECLARE
    -- Both are a yes or a no, worked out once. Compared row by row, Postgres guesses that hardly any row is let through, and then
    -- it sorts every file instead of using an index for the newest ones.
    everything text := $q$(SELECT coalesce(current_setting('brigalow.reach', true), 'all') = 'all')$q$;
    limited text := $q$(SELECT current_setting('brigalow.reach', true) = 'limited')$q$;
    theirs text := $q$project_id = ANY ((SELECT nullif(current_setting('brigalow.projects', true), '')::uuid[])::uuid[])$q$;
    me text := $q$(SELECT current_setting('brigalow.person', true))$q$;
    -- The policy says what a request is about, and nobody can change one. Asking whether there's a file with the same ID would be
    -- wrong: somebody who may not see that file would hear that there's none, and then see the request.
    no_file text := $q$(SELECT current_setting('brigalow.requests', true) = 'all') AND policy_id = ANY (
        (SELECT array_agg(p.id) FROM brigalow.policies p WHERE p.record->>'purpose' <> 'intake')::uuid[])$q$;
    make text := 'CREATE POLICY reach ON brigalow.%I AS RESTRICTIVE TO brigalow_app USING (%s)';
    t text;
BEGIN
    -- Files, requests and folders show if they're in one of somebody's projects, or they sent them.
    EXECUTE format(make, 'script_intakes', format('%s OR (%s AND (%s OR submitter = %s))', everything, limited, theirs, me));
    EXECUTE format(make, 'folders', format('%s OR (%s AND (%s OR owner = %s))', everything, limited, theirs, me));
    EXECUTE format(make, 'sign_requests', format(
        $q$%s OR (%s AND (%s OR sender = %s OR (sender IS NULL AND record->>'requester' = %s) OR (%s)))$q$, everything, limited, theirs, me, me, no_file));
    -- What's known about a file shows if the file does.
    FOREACH t IN ARRAY ARRAY['rechecks', 'fingerprints', 'file_owners', 'still_needed', 'files_due', 'file_holds',
                             'script_readings', 'script_observables', 'late_matches'] LOOP
        EXECUTE format(make, t, format(
            '%s OR EXISTS (SELECT 1 FROM brigalow.script_intakes i WHERE i.org_id = %I.org_id AND i.id = %I.intake_id)', everything, t, t));
    END LOOP;
    FOREACH t IN ARRAY ARRAY['approval_decisions', 'changed_minds'] LOOP
        EXECUTE format(make, t, format(
            '%s OR EXISTS (SELECT 1 FROM brigalow.sign_requests r WHERE r.org_id = %I.org_id AND r.id = %I.request_id)', everything, t, t));
    END LOOP;
    EXECUTE format(make, 'folder_files', format(
        '%s OR EXISTS (SELECT 1 FROM brigalow.folders f WHERE f.org_id = folder_files.org_id AND f.id = folder_files.folder_id)', everything));
    -- Nothing in these says which project it's about, so they're only for work that reaches everything.
    FOREACH t IN ARRAY ARRAY['audit_entries', 'audit_checkpoints', 'outbox', 'webhook_outbox'] LOOP
        EXECUTE format(make, t, everything);
    END LOOP;
END $$;
