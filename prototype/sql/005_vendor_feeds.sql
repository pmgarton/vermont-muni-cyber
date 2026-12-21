-- Vendor and partner feeds (Cisco, Fortinet, Palo Alto Networks, MS-ISAC,
-- NIST NVD scores). Run once in the Azure portal Query editor, signed in as
-- the database administrator.
--
-- The new sources fit the existing tables: dbo.advisories already holds one
-- row per source and CVE. This adds one column to the run record, a short
-- JSON summary of what each feed returned in that run, so a feed that stops
-- working is noticed.

ALTER TABLE dbo.refresh_runs ADD feed_counts NVARCHAR(4000) NULL;

SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS
WHERE TABLE_NAME = 'refresh_runs' ORDER BY ORDINAL_POSITION;
