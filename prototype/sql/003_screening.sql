-- Step 4c and 4d: results of matching and screening.
-- Run once in the Azure portal Query editor, signed in as the database
-- administrator.

-- One row per vulnerability that matched the town profile in a run, whether
-- or not it was kept, so the record shows what was considered and why each
-- item was kept or dropped.
CREATE TABLE dbo.screening_results (
    id                INT IDENTITY(1,1) PRIMARY KEY,
    run_id            INT NOT NULL,
    cve_id            NVARCHAR(30)  NOT NULL,
    title             NVARCHAR(500) NOT NULL,
    vendor            NVARCHAR(200) NOT NULL,
    product           NVARCHAR(300) NOT NULL,
    sources           NVARCHAR(100) NOT NULL,   -- for example 'cisa_kev, msrc'
    in_kev            BIT NOT NULL,
    ms_exploited      BIT NOT NULL,
    severity          NVARCHAR(20)  NOT NULL,
    cvss_base         DECIMAL(3,1)  NULL,
    newest_date       DATE NULL,
    profile_item_id   NVARCHAR(50)  NOT NULL,
    profile_item_name NVARCHAR(200) NOT NULL,
    matched_on        NVARCHAR(200) NOT NULL,
    passed_rule       BIT NOT NULL,
    rule_reasons      NVARCHAR(300) NOT NULL,
    rank_position     INT NOT NULL,             -- 1..n when kept, 0 otherwise
    kept              BIT NOT NULL,
    created_at        DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME()
);

CREATE INDEX IX_screening_results_run ON dbo.screening_results (run_id, kept, rank_position);

-- The run record also notes what the screening did.
ALTER TABLE dbo.refresh_runs ADD
    profile_version  NVARCHAR(100) NULL,
    screening_note   NVARCHAR(1000) NULL,
    matched_count    INT NULL,
    passed_count     INT NULL,
    kept_count       INT NULL;

SELECT name FROM sys.tables ORDER BY name;
