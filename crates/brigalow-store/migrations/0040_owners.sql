-- Who looks after each signed file, and when somebody has to say again that it's still needed.
-- Pointing at the uploads and adding an index to them has to wait for anyone sending one, and they wait for this. So give up soon.
-- Nothing is changed then, and it's safe to run again.
SET LOCAL lock_timeout = '10s';

-- Only files that an administrator handed to somebody. Any other belongs to whoever sent it, if that's a person, so nothing has to
-- be filled in here for old files. Who uploaded a file and who approved it is kept elsewhere, and never changes.
CREATE TABLE brigalow.file_owners (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    owner text NOT NULL,
    given_by text NOT NULL,
    given_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Files that were handed over together, so that the new owner gets one email about them.
    handover uuid NOT NULL,
    PRIMARY KEY (org_id, intake_id),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);
CREATE INDEX file_owners_owner ON brigalow.file_owners (org_id, owner);
CREATE INDEX script_intake_submitter ON brigalow.script_intakes (org_id, submitter);

-- How often somebody has to say that a signed file is still needed. Each change is a new row. Until there's one, nobody is asked.
CREATE TABLE brigalow.review_periods (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    -- NULL turns it off.
    months integer CHECK (months BETWEEN 1 AND 36),
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- When it was turned on. No older file is due until two weeks after that. See `review_dates`.
    counted_from timestamptz NOT NULL,
    -- Nothing is due before this: two weeks after it was turned on or got shorter, so that owners hear about it first.
    not_before timestamptz NOT NULL,
    PRIMARY KEY (org_id, changed_at)
);

-- Each time an owner said that a file is still needed, and why. Never changed.
CREATE TABLE brigalow.still_needed (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    said_by text NOT NULL,
    said_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reason text NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 1 AND 500),
    PRIMARY KEY (org_id, intake_id, said_at),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);
CREATE INDEX still_needed_lately ON brigalow.still_needed (org_id, said_at);

-- The files to ask about now: due within two weeks, or overdue. Brigalow works this out once an hour, so that no page has to read
-- every signed file. `key_id` is what it was signed with, `owner` is who looks after it, and `own` is whether they also sent it. They're
-- kept here because counting one person's files would otherwise mean looking each one up.
CREATE TABLE brigalow.files_due (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    key_id uuid NOT NULL,
    due_at timestamptz NOT NULL,
    owner text,
    own boolean NOT NULL,
    PRIMARY KEY (org_id, intake_id),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);
CREATE INDEX files_due_at ON brigalow.files_due (org_id, due_at);
CREATE INDEX files_due_owner ON brigalow.files_due (org_id, owner, due_at);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['file_owners', 'review_periods', 'still_needed', 'files_due'] LOOP
        EXECUTE format('ALTER TABLE brigalow.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE brigalow.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY tenant_isolation ON brigalow.%I TO brigalow_app
            USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
            WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)$p$, t);
        EXECUTE format('GRANT SELECT ON brigalow.%I TO brigalow_app', t);
    END LOOP;
END $$;
-- The website can't choose when somebody answered, or when the period changed.
GRANT INSERT (org_id, intake_id, owner, given_by, handover), UPDATE (owner, given_by, given_at, handover) ON brigalow.file_owners TO brigalow_app;
GRANT INSERT (org_id, months, changed_by, counted_from, not_before) ON brigalow.review_periods TO brigalow_app;
GRANT INSERT (org_id, intake_id, said_by, reason) ON brigalow.still_needed TO brigalow_app;
GRANT INSERT, UPDATE (due_at, key_id, owner, own), DELETE ON brigalow.files_due TO brigalow_app;

-- When each signed file is due, whether or not anyone is asked about it. That's a period after it was signed, or after somebody last
-- said that it's needed. An older file is due a whole number of periods after it was signed: the first one that's at least two weeks
-- after this was turned on. So old files are spread over the first period, by the day they were signed. It's always the end of a day, in UTC, so that files from
-- one day are due together. It runs with the reader's own rights, so one organisation can't see another's.
CREATE VIEW brigalow.review_dates WITH (security_invoker = true) AS
SELECT r.org_id, r.id,
       date_trunc('day', greatest(p.not_before, b.at + make_interval(months => p.months * greatest(1, b.months / p.months + 1))), 'UTC')
           + interval '1 day' AS due_at
FROM brigalow.sign_requests r
JOIN LATERAL (
    SELECT c.months, c.counted_from, c.not_before FROM brigalow.review_periods c
    WHERE c.org_id = r.org_id ORDER BY c.changed_at DESC LIMIT 1
) p ON p.months IS NOT NULL
LEFT JOIN LATERAL (
    SELECT s.said_at FROM brigalow.still_needed s
    WHERE s.org_id = r.org_id AND s.intake_id = r.id ORDER BY s.said_at DESC LIMIT 1
) n ON true
-- How many whole months there are from then until two weeks after it was turned on.
CROSS JOIN LATERAL (
    SELECT g.at, (12 * extract(year FROM g.past) + extract(month FROM g.past))::integer AS months
    FROM (SELECT greatest(r.closed_at, n.said_at) AS at,
                 age((p.counted_from + interval '14 days') AT TIME ZONE 'UTC', greatest(r.closed_at, n.said_at) AT TIME ZONE 'UTC') AS past) g
) b
WHERE r.state = 'signed' AND r.closed_at IS NOT NULL;
GRANT SELECT ON brigalow.review_dates TO brigalow_app;
