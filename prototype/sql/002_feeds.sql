-- Step 4b: tables for the public advisory feeds.
-- Run once in the Azure portal Query editor, signed in as the database
-- administrator. The app's identity can read and write rows but cannot
-- create tables, so table changes are always made here, by a person.

CREATE TABLE dbo.refresh_runs (
    id            INT IDENTITY(1,1) PRIMARY KEY,
    started_at    DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    finished_at   DATETIME2(0) NULL,
    started_by    NVARCHAR(200) NOT NULL,
    status        NVARCHAR(20)  NOT NULL DEFAULT 'running',  -- running, ok, failed
    kev_count     INT NULL,
    msrc_count    INT NULL,
    new_count     INT NULL,
    note          NVARCHAR(MAX) NULL
);

-- One row per source and CVE. The same CVE can appear once per source;
-- matching across sources is done by cve_id.
CREATE TABLE dbo.advisories (
    id                 INT IDENTITY(1,1) PRIMARY KEY,
    source             NVARCHAR(20)  NOT NULL,   -- cisa_kev, msrc
    cve_id             NVARCHAR(30)  NOT NULL,
    title              NVARCHAR(500) NOT NULL,
    vendor             NVARCHAR(200) NULL,
    product            NVARCHAR(300) NULL,
    description        NVARCHAR(MAX) NULL,
    severity           NVARCHAR(20)  NULL,       -- Microsoft's rating
    exploited          BIT NOT NULL DEFAULT 0,
    publicly_disclosed BIT NULL,
    exploit_assessment NVARCHAR(100) NULL,
    ransomware_use     NVARCHAR(50)  NULL,
    date_published     DATE NULL,
    due_date           DATE NULL,
    cvss_base          DECIMAL(3,1) NULL,
    required_action    NVARCHAR(MAX) NULL,
    reference_notes    NVARCHAR(MAX) NULL,
    source_url         NVARCHAR(500) NULL,
    source_release     NVARCHAR(50)  NULL,
    first_seen_run     INT NOT NULL,
    last_seen_run      INT NOT NULL,
    updated_at         DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT UQ_advisories_source_cve UNIQUE (source, cve_id)
);

CREATE INDEX IX_advisories_cve ON dbo.advisories (cve_id);

-- Holding area for one run's download. Everything is text here; values are
-- converted to their proper types when they are merged into dbo.advisories.
CREATE TABLE dbo.advisories_staging (
    source             NVARCHAR(20)  NOT NULL,
    cve_id             NVARCHAR(30)  NOT NULL,
    title              NVARCHAR(500) NOT NULL,
    vendor             NVARCHAR(200) NOT NULL,
    product            NVARCHAR(300) NOT NULL,
    description        NVARCHAR(MAX) NOT NULL,
    severity           NVARCHAR(20)  NOT NULL,
    exploited          NVARCHAR(5)   NOT NULL,
    publicly_disclosed NVARCHAR(5)   NOT NULL,
    exploit_assessment NVARCHAR(100) NOT NULL,
    ransomware_use     NVARCHAR(50)  NOT NULL,
    date_published     NVARCHAR(10)  NOT NULL,
    due_date           NVARCHAR(10)  NOT NULL,
    cvss_base          NVARCHAR(10)  NOT NULL,
    required_action    NVARCHAR(MAX) NOT NULL,
    reference_notes    NVARCHAR(MAX) NOT NULL,
    source_url         NVARCHAR(500) NOT NULL,
    source_release     NVARCHAR(50)  NOT NULL
);

SELECT name FROM sys.tables ORDER BY name;
