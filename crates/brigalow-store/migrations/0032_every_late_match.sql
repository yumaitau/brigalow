-- A signed file can match more than one entry on a threat list. Only the first was recorded, so once an administrator
-- chose to ignore that one, the file could be downloaded again whatever else it matched. Each match worth recording now
-- has its own row. As before, the website can add rows but never change or remove one.
ALTER TABLE brigalow.late_matches DROP CONSTRAINT late_matches_pkey;
ALTER TABLE brigalow.late_matches ADD PRIMARY KEY (org_id, intake_id, found_at);
