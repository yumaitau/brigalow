-- People can have a role in one project only, and then see nothing of any other. Each connection of the website says how far it
-- reaches, for one transaction at a time, and the database keeps to that, whatever a page forgets:
--   brigalow.reach     'all', 'limited' or 'none'. A server from before this never says anything, and reaches everything as it
--                      always did. This one starts every connection at 'none'.
--   brigalow.projects  with 'limited': the projects whose files they see
--   brigalow.person    with 'limited': who they are, because people always see what they sent
-- Each rule reads a setting once, as (SELECT current_setting(...)), and not again for every row. That's over 50 times faster on
-- a long list. A test checks it.

-- This changes nearly every table, and the old server can still be answering. A page that reads one of them and then needs another
-- would wait for this, while this waits for the page. So this takes all of them first. If it can't have them all within a moment, it
-- lets go of every one, so that pages can finish, and tries again. After about 30 seconds it gives up. Nothing is changed then, and
-- it's safe to run again.
DO $$
DECLARE
    tries int := 0;
BEGIN
    -- Well under the second after which Postgres stops one of two that wait for each other.
    PERFORM set_config('lock_timeout', '200ms', true);
    LOOP
        BEGIN
            LOCK TABLE brigalow.script_intakes, brigalow.sign_requests, brigalow.folders, brigalow.rechecks, brigalow.fingerprints,
                brigalow.file_owners, brigalow.still_needed, brigalow.files_due, brigalow.file_holds, brigalow.script_readings,
                brigalow.script_observables, brigalow.late_matches, brigalow.approval_decisions, brigalow.changed_minds,
                brigalow.folder_files, brigalow.audit_entries, brigalow.audit_checkpoints, brigalow.outbox, brigalow.webhook_outbox,
                brigalow.projects IN ACCESS EXCLUSIVE MODE;
            EXIT;
        EXCEPTION WHEN lock_not_available OR deadlock_detected THEN
            tries := tries + 1;
            IF tries >= 100 THEN
                RAISE;
            END IF;
            PERFORM pg_sleep(0.1);
        END;
    END LOOP;
END $$;
SET LOCAL lock_timeout = '10s';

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
    make text := 'CREATE POLICY reach ON brigalow.%I AS RESTRICTIVE TO brigalow_app USING (%s)';
    t text;
BEGIN
    -- Files, requests and folders show if they're in one of somebody's projects, or they sent them.
    EXECUTE format(make, 'script_intakes', format('%s OR (%s AND (%s OR submitter = %s))', everything, limited, theirs, me));
    EXECUTE format(make, 'folders', format('%s OR (%s AND (%s OR owner = %s))', everything, limited, theirs, me));
    EXECUTE format(make, 'sign_requests', format(
        $q$%s OR (%s AND (%s OR sender = %s OR (sender IS NULL AND record->>'requester' = %s)))$q$, everything, limited, theirs, me, me));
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
