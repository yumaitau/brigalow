-- Finds the last signed version of a file quickly, to show a reviewer what's changed since.
CREATE INDEX script_intake_names ON brigalow.script_intakes (org_id, project_id, lower(record->>'name'), created_at DESC);
