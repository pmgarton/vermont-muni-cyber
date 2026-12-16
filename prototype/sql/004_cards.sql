-- Step 4e: plain-language cards and the record of how each was generated.
-- Run once in the Azure portal Query editor, signed in as the database
-- administrator.

-- Microsoft's "Customer Action Required" flag, used to set aside fixes that
-- Microsoft applies on its own side.
ALTER TABLE dbo.advisories ADD customer_action NVARCHAR(10) NULL;
ALTER TABLE dbo.advisories_staging ADD customer_action NVARCHAR(10) NOT NULL
    CONSTRAINT DF_staging_customer_action DEFAULT '';

-- Which card each screened item belongs to, and any note about why it was
-- set aside.
ALTER TABLE dbo.screening_results ADD
    card_key NVARCHAR(60) NULL,
    note     NVARCHAR(300) NULL;

ALTER TABLE dbo.refresh_runs ADD
    cards_count     INT NULL,
    cards_generated INT NULL;

-- One row for every request sent to the model, successful or not: what was
-- sent, under which rule and profile, to which model, what came back, when,
-- and who started the run. Rows are added and never changed.
CREATE TABLE dbo.generation_records (
    id               INT IDENTITY(1,1) PRIMARY KEY,
    run_id           INT NOT NULL,
    card_key         NVARCHAR(60)  NOT NULL,
    started_by       NVARCHAR(200) NOT NULL,
    requested_at     DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME(),
    duration_ms      INT NULL,
    status           NVARCHAR(20)  NOT NULL,      -- ok, failed
    error            NVARCHAR(2000) NULL,
    rule_text        NVARCHAR(MAX) NOT NULL,
    profile_version  NVARCHAR(100) NOT NULL,
    prompt_version   NVARCHAR(50)  NOT NULL,
    source_hash      NVARCHAR(64)  NOT NULL,
    source_text      NVARCHAR(MAX) NOT NULL,
    system_prompt    NVARCHAR(MAX) NOT NULL,
    user_prompt      NVARCHAR(MAX) NOT NULL,
    model_deployment NVARCHAR(100) NOT NULL,
    model_reported   NVARCHAR(100) NULL,
    raw_response     NVARCHAR(MAX) NULL,
    input_tokens     INT NULL,
    output_tokens    INT NULL
);

-- The card shown on the page. A card is written again only when its source
-- text, the prompt or the model changes; the earlier version is kept and
-- marked superseded.
CREATE TABLE dbo.cards (
    id               INT IDENTITY(1,1) PRIMARY KEY,
    card_key         NVARCHAR(60)  NOT NULL,
    kind             NVARCHAR(30)  NOT NULL,      -- single, microsoft_monthly
    status           NVARCHAR(20)  NOT NULL DEFAULT 'current',  -- current, superseded
    source_hash      NVARCHAR(64)  NOT NULL,
    generation_id    INT NOT NULL,
    created_run      INT NOT NULL,
    created_at       DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME(),
    urgency          NVARCHAR(100) NOT NULL,
    headline         NVARCHAR(300) NOT NULL,
    what_happened    NVARCHAR(MAX) NOT NULL,
    affects_us       NVARCHAR(MAX) NOT NULL,
    what_to_do       NVARCHAR(MAX) NOT NULL,
    technical        NVARCHAR(MAX) NOT NULL,
    links            NVARCHAR(MAX) NOT NULL,      -- one web address per line
    cve_list         NVARCHAR(MAX) NOT NULL
);

CREATE INDEX IX_cards_key ON dbo.cards (card_key, status);

SELECT name FROM sys.tables ORDER BY name;
