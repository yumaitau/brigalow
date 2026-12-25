-- A whole folder of files, sent a few at a time. Each file is still checked, decided and signed by itself.
-- These tables only say which folder a file came from, and why any others were left out.
CREATE TABLE brigalow.folders (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    owner text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    reference text CHECK (char_length(reference) BETWEEN 1 AND 100),
    -- How many files the browser set out to send, and when it got to the end. Without these, a folder that
    -- stopped part way would look finished.
    expected integer NOT NULL CHECK (expected BETWEEN 1 AND 1000),
    sent_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, project_id) REFERENCES brigalow.projects (org_id, id)
);
CREATE INDEX folders_recent ON brigalow.folders (org_id, created_at DESC, id);

CREATE TABLE brigalow.folder_files (
    org_id uuid NOT NULL,
    folder_id uuid NOT NULL,
    -- Where the file was, starting inside the folder, with forward slashes.
    path text NOT NULL CHECK (char_length(path) BETWEEN 1 AND 1000),
    -- The upload. Identical copies with the same name share one.
    intake_id uuid,
    -- Or why there isn't one.
    problem text CHECK (char_length(problem) BETWEEN 1 AND 500),
    added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, folder_id, path),
    FOREIGN KEY (org_id, folder_id) REFERENCES brigalow.folders (org_id, id),
    FOREIGN KEY (org_id, intake_id) REFERENCES brigalow.script_intakes (org_id, id),
    CONSTRAINT sent_or_left_out CHECK ((intake_id IS NULL) <> (problem IS NULL))
);
CREATE INDEX folder_files_intake ON brigalow.folder_files (org_id, intake_id) WHERE intake_id IS NOT NULL;

-- An upload remembers its folder even after a fixed file takes its place there.
ALTER TABLE brigalow.script_intakes
    ADD COLUMN folder_id uuid,
    ADD COLUMN folder_path text,
    ADD CONSTRAINT script_intakes_folder FOREIGN KEY (org_id, folder_id) REFERENCES brigalow.folders (org_id, id);

ALTER TABLE brigalow.folders ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.folders FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.folders TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);
ALTER TABLE brigalow.folder_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE brigalow.folder_files FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON brigalow.folder_files TO brigalow_app
    USING (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('brigalow.org_id', true), '')::uuid);

-- Only a file that was left out can be taken off the list, so a folder never forgets one it checked.
CREATE POLICY only_left_out ON brigalow.folder_files AS RESTRICTIVE FOR DELETE TO brigalow_app
    USING (problem IS NOT NULL);

GRANT SELECT, INSERT, UPDATE (expected, sent_at) ON brigalow.folders TO brigalow_app;
-- A fixed file takes the place of the one before it. The audit log has both.
GRANT SELECT, INSERT, DELETE, UPDATE (intake_id, problem, added_at) ON brigalow.folder_files TO brigalow_app;
