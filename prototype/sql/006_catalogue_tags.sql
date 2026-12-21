-- Device catalogue, tags and the wider notice pool.
-- Run once in the Azure portal Query editor, signed in as the database
-- administrator.

-- One row per notice (card) per refresh run: its rank, urgency and links as
-- worked out in that run, and whether it has an AI-written text. Refreshed
-- every run, so these never go stale when the AI text is reused.
CREATE TABLE dbo.run_cards (
    id            INT IDENTITY(1,1) PRIMARY KEY,
    run_id        INT NOT NULL,
    card_key      NVARCHAR(60)   NOT NULL,
    rank_position INT NOT NULL,
    kind          NVARCHAR(30)   NOT NULL,
    tier          INT NOT NULL,
    urgency       NVARCHAR(100)  NOT NULL,
    title         NVARCHAR(500)  NOT NULL,   -- original advisory title, shown when there is no AI text
    newest_date   DATE NULL,
    cve_list      NVARCHAR(MAX)  NULL,
    links         NVARCHAR(MAX)  NULL,
    reasons       NVARCHAR(1000) NULL,
    categories    NVARCHAR(1000) NULL,
    member_count  INT NOT NULL,
    in_ai_budget  BIT NOT NULL,
    card_id       INT NULL                    -- the exact dbo.cards row shown for this run; NULL means no AI text
);
CREATE INDEX IX_run_cards_run ON dbo.run_cards (run_id, rank_position);
ALTER TABLE dbo.run_cards ADD CONSTRAINT UQ_run_cards_run_key UNIQUE (run_id, card_key);
ALTER TABLE dbo.run_cards ADD CONSTRAINT FK_run_cards_card FOREIGN KEY (card_id) REFERENCES dbo.cards (id);

-- Which category-and-maker pairs each notice concerns, per run. The page
-- filters on these pairs in the viewer's browser.
CREATE TABLE dbo.card_tags (
    run_id      INT NOT NULL,
    card_key    NVARCHAR(60) NOT NULL,
    category_id NVARCHAR(50) NOT NULL,
    maker_id    NVARCHAR(60) NOT NULL
);
CREATE INDEX IX_card_tags_run ON dbo.card_tags (run_id, card_key);
ALTER TABLE dbo.card_tags ADD CONSTRAINT UQ_card_tags UNIQUE (run_id, card_key, category_id, maker_id);

-- When a run's notices were all written (the page shows the latest
-- published run), and the result of the refresh's model check.
ALTER TABLE dbo.refresh_runs ADD published_at DATETIME2(0) NULL, model_check NVARCHAR(2000) NULL;

-- Room for every category-and-maker match in the audit trail.
ALTER TABLE dbo.screening_results ALTER COLUMN matched_on NVARCHAR(1000) NOT NULL;

SELECT name FROM sys.tables ORDER BY name;
