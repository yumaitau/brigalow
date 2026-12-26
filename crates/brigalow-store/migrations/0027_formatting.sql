-- Formatting files (.ps1xml) are a type of their own, which an administrator can allow or not.
ALTER TABLE brigalow.access DROP CONSTRAINT access_file_types_check;
ALTER TABLE brigalow.access ADD CONSTRAINT access_file_types_check
    CHECK (file_types <@ ARRAY['ps1', 'psm1', 'psd1', 'ps1xml', 'office', 'program']);
