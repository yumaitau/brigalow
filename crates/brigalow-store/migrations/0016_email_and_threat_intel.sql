-- What each script could reach, so it can be compared again when a threat feed changes.
CREATE TABLE brigalow.script_observables (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('sha256', 'sha1', 'md5', 'domain', 'ip', 'url')),
    value text NOT NULL CHECK (octet_length(value) BETWEEN 1 AND 2048),
    line integer,
    PRIMARY KEY (org_id, intake_id, kind, value),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);
CREATE INDEX script_observables_value ON brigalow.script_observables (org_id, kind, value);

-- Indicators from threat feeds. Replaced and removed as each feed says.
CREATE TABLE brigalow.indicators (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    feed text NOT NULL,
    id text NOT NULL CHECK (octet_length(id) BETWEEN 1 AND 200),
    kind text NOT NULL CHECK (kind IN ('sha256', 'sha1', 'md5', 'domain', 'ip', 'range', 'url')),
    value text NOT NULL CHECK (octet_length(value) BETWEEN 1 AND 2048),
    name text NOT NULL DEFAULT '',
    valid_from timestamptz,
    valid_until timestamptz,
    PRIMARY KEY (org_id, feed, id, kind, value)
);
CREATE INDEX indicators_value ON brigalow.indicators (org_id, kind, value);

-- How far each threat feed has got.
CREATE TABLE brigalow.threat_feeds (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    name text NOT NULL,
    added_after text,
    checked_at timestamptz,
    -- The last try, whether or not it worked.
    tried_at timestamptz,
    failing_since timestamptz,
    problem text,
    -- Indicators we can't use, such as patterns that need several things to be true together.
    unused bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, name)
);

-- Signed scripts that a feed listed later. Kept, so nobody has to notice at the time.
CREATE TABLE brigalow.late_matches (
    org_id uuid NOT NULL,
    intake_id uuid NOT NULL,
    match jsonb NOT NULL,
    found_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, intake_id),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id)
);

-- Email waiting to go. `reason` is unique, so nobody gets the same message twice, even after a restart.
CREATE TABLE brigalow.outbox (
    org_id uuid NOT NULL REFERENCES brigalow.organisations (org_id),
    id uuid NOT NULL,
    reason text NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 700),
    actor text NOT NULL,
    kind text NOT NULL,
    subject text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    next_try timestamptz NOT NULL DEFAULT clock_timestamp(),
    tries integer NOT NULL DEFAULT 0,
    done_at timestamptz,
    -- 'sent', or why it wasn't needed any more.
    outcome text,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, reason)
);
CREATE INDEX outbox_due ON brigalow.outbox (org_id, next_try) WHERE done_at IS NULL;

CREATE TABLE brigalow.mail_status (
    org_id uuid PRIMARY KEY REFERENCES brigalow.organisations (org_id),
    sent_at timestamptz,
    failing_since timestamptz,
    problem text
);
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['script_observables', 'indicators', 'threat_feeds', 'late_matches', 'outbox', 'mail_status'] LOOP
        EXECUTE format('ALTER TABLE brigalow.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE brigalow.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY tenant_isolation ON brigalow.%I TO brigalow_app
            USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
            WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)$p$, t);
        EXECUTE format('GRANT SELECT, INSERT ON brigalow.%I TO brigalow_app', t);
    END LOOP;
END $$;
GRANT UPDATE (name, valid_from, valid_until), DELETE ON brigalow.indicators TO brigalow_app;
GRANT UPDATE (added_after, checked_at, tried_at, failing_since, problem, unused) ON brigalow.threat_feeds TO brigalow_app;
GRANT UPDATE (next_try, tries, done_at, outcome), DELETE ON brigalow.outbox TO brigalow_app;
GRANT UPDATE (sent_at, failing_since, problem) ON brigalow.mail_status TO brigalow_app;
