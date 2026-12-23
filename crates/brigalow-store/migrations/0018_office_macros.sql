-- Lets an administrator choose who may upload Office files with macros.
ALTER TABLE brigalow.access DROP CONSTRAINT access_file_types_check;
ALTER TABLE brigalow.access ADD CONSTRAINT access_file_types_check
    CHECK (file_types <@ ARRAY['ps1', 'psm1', 'psd1', 'office']);
