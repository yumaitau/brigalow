-- An API token that's about to stop working is worth a warning, unless it was only ever meant to last a short time. This
-- says when each was made. Ones made before this have nothing here, and count as long ones.
ALTER TABLE brigalow.credentials ADD COLUMN made_at timestamptz;
ALTER TABLE brigalow.credentials ALTER COLUMN made_at SET DEFAULT clock_timestamp();
