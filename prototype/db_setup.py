"""One-time database setup. Run from your own computer after `az login`.

Creates the test table, creates a database user for the web app's managed
identity with read and write access only, writes one record, and reads it back.
Safe to run more than once.
"""
import os
import sys

from dotenv import load_dotenv
from mssql_python import connect

load_dotenv()

CONNECTION_STRING = os.getenv("AZURE_SQL_CONNECTIONSTRING", "")
APP_IDENTITY = os.getenv("APP_IDENTITY_NAME", "vt-muni-cyber")

if not CONNECTION_STRING:
    sys.exit("AZURE_SQL_CONNECTIONSTRING is not set. Copy .env.example to .env first.")

STATEMENTS = [
    (
        "Create table dbo.app_checks",
        """
        IF OBJECT_ID('dbo.app_checks', 'U') IS NULL
        CREATE TABLE dbo.app_checks (
            id INT IDENTITY(1,1) PRIMARY KEY,
            created_at DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
            source NVARCHAR(50) NOT NULL,
            note NVARCHAR(200) NOT NULL
        )
        """,
    ),
    (
        f"Create database user for managed identity [{APP_IDENTITY}]",
        f"""
        IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = '{APP_IDENTITY}')
        CREATE USER [{APP_IDENTITY}] FROM EXTERNAL PROVIDER
        """,
    ),
    ("Grant read access", f"ALTER ROLE db_datareader ADD MEMBER [{APP_IDENTITY}]"),
    ("Grant write access", f"ALTER ROLE db_datawriter ADD MEMBER [{APP_IDENTITY}]"),
]

print("Connecting (the first connection can take up to a minute if the database is asleep)...")
conn = connect(CONNECTION_STRING)
conn.setautocommit(True)
cursor = conn.cursor()

for label, sql in STATEMENTS:
    cursor.execute(sql)
    print(f"OK: {label}")

cursor.execute(
    "INSERT INTO dbo.app_checks (source, note) VALUES (?, ?)",
    ("setup", "Written by db_setup.py from the developer's computer"),
)
print("OK: wrote one record")

cursor.execute("SELECT TOP 5 id, created_at, source, note FROM dbo.app_checks ORDER BY id DESC")
print("Latest records:")
for row in cursor.fetchall():
    print("  ", tuple(row))

conn.close()
print("Done.")
