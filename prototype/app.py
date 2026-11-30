"""Vermont Municipal Cybersecurity Assistant: prototype web app.

Step 2: the page reads records from Azure SQL Database, connecting with
Microsoft Entra authentication (no database password).
"""
import os
from datetime import datetime, timezone

from flask import Flask
from markupsafe import escape

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # python-dotenv is only needed for local development
    pass

app = Flask(__name__)

CONNECTION_STRING = os.getenv("AZURE_SQL_CONNECTIONSTRING", "")
ENVIRONMENT = os.getenv("APP_ENVIRONMENT", "local")

_start_logged = False


def read_database():
    """Return (ok, message, rows). Never raises: a sleeping or unreachable
    database must not take the page down."""
    global _start_logged
    if not CONNECTION_STRING:
        return False, "No database connection is configured.", []
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            conn.setautocommit(True)
            cursor = conn.cursor()
            if not _start_logged:
                cursor.execute(
                    "INSERT INTO dbo.app_checks (source, note) VALUES (?, ?)",
                    (ENVIRONMENT, "App process started and reached the database"),
                )
                _start_logged = True
            cursor.execute("SELECT COUNT(*) FROM dbo.app_checks")
            total = cursor.fetchone()[0]
            cursor.execute(
                "SELECT TOP 5 id, created_at, source, note "
                "FROM dbo.app_checks ORDER BY id DESC"
            )
            rows = [tuple(row) for row in cursor.fetchall()]
        finally:
            conn.close()
        return True, f"Connected. {total} record(s) in dbo.app_checks.", rows
    except Exception:
        app.logger.exception("Database check failed")
        return (
            False,
            "The database could not be reached. It may be waking from sleep; "
            "reload the page in a minute.",
            [],
        )


@app.route("/")
def home():
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ok, message, rows = read_database()
    table = ""
    if rows:
        body = "".join(
            "<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in row) + "</tr>"
            for row in rows
        )
        table = (
            "<table><thead><tr><th>ID</th><th>Created (UTC)</th><th>Source</th>"
            f"<th>Note</th></tr></thead><tbody>{body}</tbody></table>"
        )
    status_class = "ok" if ok else "warn"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vermont Municipal Cybersecurity Assistant (prototype)</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 760px; margin: 3rem auto; padding: 0 1rem; color: #1f2933; }}
    h1 {{ color: #1F3A5F; font-size: 1.6rem; }}
    h2 {{ color: #1F3A5F; font-size: 1.1rem; margin-top: 2rem; }}
    .note {{ background: #EEF3F8; border-left: 4px solid #1F3A5F; padding: .75rem 1rem; }}
    .ok {{ background: #E6F2F1; border-left: 4px solid #2E7D7A; padding: .6rem 1rem; }}
    .warn {{ background: #FFF4DC; border-left: 4px solid #B7791F; padding: .6rem 1rem; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; font-size: .9rem; }}
    th, td {{ border: 1px solid #C9D3DE; padding: .35rem .5rem; text-align: left; }}
    th {{ background: #1F3A5F; color: #fff; }}
    footer {{ margin-top: 2rem; color: #5A6472; font-size: .85rem; }}
  </style>
</head>
<body>
  <h1>Vermont Municipal Cybersecurity Assistant</h1>
  <p class="note"><strong>Prototype.</strong> Step 2 of 5: the page is running on Azure and reads from
  Azure SQL Database. No advisories are shown yet.</p>
  <h2>Database check</h2>
  <p class="{status_class}">{escape(message)}</p>
  {table}
  <footer>Environment: {escape(ENVIRONMENT)}. Page generated {now}. Not an official State of Vermont service.</footer>
</body>
</html>"""


if __name__ == "__main__":
    app.run(debug=True, port=8000)
