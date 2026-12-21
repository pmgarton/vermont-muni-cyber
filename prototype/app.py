"""Municipal Cybersecurity Dashboard: prototype web app.

Step 2: the page reads records from Azure SQL Database, connecting with
Microsoft Entra authentication (no database password).

Step 3: the page shows a reply from a model deployed in Microsoft Foundry,
also signed in with Microsoft Entra authentication (no API key).
"""
import json
import os
import re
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

# The model is a setting, not code: change the deployment name to change model.
FOUNDRY_BASE_URL = os.getenv("FOUNDRY_BASE_URL", "")
MODEL_DEPLOYMENT = os.getenv("MODEL_DEPLOYMENT", "")
FOUNDRY_TOKEN_SCOPE = "https://ai.azure.com/.default"

FEED_NAMES = [
    ("cisa_kev", "CISA Known Exploited Vulnerabilities"),
    ("msrc", "Microsoft security updates"),
    ("cisco", "Cisco PSIRT"),
    ("fortinet", "Fortinet PSIRT"),
    ("paloalto", "Palo Alto Networks"),
    ("msisac", "MS-ISAC advisories"),
    ("nvd", "NIST NVD scores (lookups)"),
]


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


def read_feeds():
    """Return (ok, message, summary_rows, recent_rows) for the advisory feeds.
    Never raises."""
    if not CONNECTION_STRING:
        return False, "No database connection is configured.", [], []
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT TOP 1 id, started_at, started_by, status, kev_count, "
                "msrc_count, new_count FROM dbo.refresh_runs ORDER BY id DESC"
            )
            last = cursor.fetchone()
            if last is None:
                return False, "The feeds have not been pulled yet.", [], []
            cursor.execute(
                "SELECT source, COUNT(*), SUM(CAST(exploited AS INT)), "
                "SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END), "
                "MAX(date_published) FROM dbo.advisories GROUP BY source"
            )
            stored = {row[0]: row for row in cursor.fetchall()}
            summary = []
            for source, name in FEED_NAMES:
                row = stored.get(source)
                if row is None:
                    continue
                if source == "cisa_kev":
                    rating = "not rated by CISA"
                elif source == "msrc":
                    rating = f"{row[3]} Critical"
                elif source == "msisac":
                    rating = f"{row[4]} High for small governments"
                elif source == "nvd":
                    rating = "scores only"
                else:
                    rating = f"{row[3]} Critical, {row[4]} High"
                exploited = "" if source in ("msisac", "nvd", "paloalto") else row[2]
                summary.append((name, row[1], exploited, rating, row[5]))
            health = None
            try:
                cursor.execute("SELECT TOP 1 feed_counts FROM dbo.refresh_runs "
                               "WHERE feed_counts IS NOT NULL ORDER BY id DESC")
                found = cursor.fetchone()
                health = json.loads(found[0]) if found and found[0] else None
            except Exception:
                health = None
            cursor.execute(
                "SELECT COUNT(*) FROM dbo.advisories AS m WHERE m.source = 'msrc' "
                "AND EXISTS (SELECT 1 FROM dbo.advisories AS k "
                "WHERE k.source = 'cisa_kev' AND k.cve_id = m.cve_id)"
            )
            overlap = cursor.fetchone()[0]
            cursor.execute(
                "SELECT TOP 8 date_published, cve_id, vendor, product "
                "FROM dbo.advisories WHERE source = 'cisa_kev' "
                "ORDER BY date_published DESC, cve_id DESC"
            )
            recent = [tuple(row) for row in cursor.fetchall()]
        finally:
            conn.close()
        run_id, started_at, started_by, status, kev_count, msrc_count, new_count = last
        message = (
            f"Last run: number {run_id}, {started_at} UTC, started by {started_by}, "
            f"status {status}. It read {kev_count} CISA entries and {msrc_count} "
            f"Microsoft entries ({new_count} new). Microsoft "
            f"vulnerabilities that also appear in the CISA catalog: {overlap}."
        )
        if health:
            parts = [f"{h['name']} {h['count']}" + ("" if h["ok"] else " (PROBLEM)")
                     for h in health.values()]
            problems = [h["name"] for h in health.values() if not h["ok"]]
            message += " Feeds in the latest full run: " + "; ".join(parts) + "."
            if problems:
                message += " Problem: " + ", ".join(problems) + " returned nothing or failed."
                status = "problem"
        return status == "ok", message, summary, recent
    except Exception:
        app.logger.exception("Feed summary failed")
        return (
            False,
            "The feed tables could not be read. They may not have been created yet.",
            [],
            [],
        )


def read_screening(state):
    """Return (ok, message, rows) for the run chosen by published_state(), one
    row per notice. Never raises."""
    if not CONNECTION_STRING:
        return False, "No database connection is configured.", []
    if state[0] == "none":
        return False, "The first refresh with the new layout has not finished yet.", []
    if state[0] == "error":
        return False, "The screening results could not be read.", []
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            if state[0] == "run":
                # Only the published run; never fall back to a newer, unpublished one.
                published = state[1]
                cursor.execute("SELECT profile_version, screening_note FROM dbo.refresh_runs WHERE id = ?",
                               (published,))
                version, note = cursor.fetchone()
                cursor.execute(
                    "SELECT rank_position, title, categories, reasons, newest_date FROM dbo.run_cards "
                    "WHERE run_id = ? AND rank_position <= ? ORDER BY rank_position",
                    (published, DISPLAY_LIMIT),
                )
                rows = [(row[0], row[1], row[2], row[3], str(row[4] or "")) for row in cursor.fetchall()]
                return True, f"Run {published}, {version}. {note}", rows
            cursor.execute(
                "SELECT TOP 1 id, profile_version, screening_note FROM dbo.refresh_runs "
                "WHERE status = 'ok' AND kept_count IS NOT NULL ORDER BY id DESC"
            )
            last = cursor.fetchone()
            if last is None:
                return False, "No screening has been run yet.", []
            run_id, profile_version, note = last
            cursor.execute(
                "SELECT rank_position, cve_id, vendor, product, profile_item_name, "
                "rule_reasons, newest_date, severity, cvss_base "
                "FROM dbo.screening_results WHERE run_id = ? AND kept = 1 "
                "ORDER BY rank_position, in_kev DESC, ms_exploited DESC, "
                "cvss_base DESC, cve_id",
                (run_id,),
            )
            groups = {}
            for row in cursor.fetchall():
                groups.setdefault(row[0], []).append(row)
        finally:
            conn.close()
        rows = []
        for rank in sorted(groups):
            members = groups[rank]
            first = members[0]
            reasons = []
            for member in members:
                for reason in (member[5] or "").split("; "):
                    if reason and reason not in reasons:
                        reasons.append(reason)
            if len(members) == 1:
                what = f"{first[2]}: {first[3]} ({first[1]})"
                category = first[4]
            else:
                what = f"Microsoft monthly updates: {len(members)} fixes combined"
                category = ", ".join(sorted({member[4] for member in members}))
            newest = max(str(member[6]) for member in members if member[6] is not None)
            rows.append((rank, what, category, "; ".join(reasons), newest))
        message = f"Run {run_id}, profile \"{profile_version}\". {note}"
        return True, message, rows
    except Exception:
        app.logger.exception("Screening summary failed")
        return (
            False,
            "The screening results could not be read. The table may not have been created yet.",
            [],
        )


def _catalogue_setting(name, default):
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "device_catalogue.json")
        with open(path, encoding="utf-8") as handle:
            return int(json.load(handle).get(name, default))
    except Exception:
        return default


DISPLAY_LIMIT = _catalogue_setting("display_limit", 10)


def published_state():
    """Which run the page should show, decided once per page request.

    Returns ("run", id) for the latest run whose notices were all written;
    ("none", None) when the new tables exist but no run has finished yet
    (the page waits rather than showing a half-finished run); ("legacy",
    None) only when sql/006 has not been run, so the older layout is used;
    ("error", None) when the database cannot be read."""
    if not CONNECTION_STRING:
        return ("error", None)
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COL_LENGTH('dbo.refresh_runs', 'published_at')")
            if cursor.fetchone()[0] is None:
                return ("legacy", None)
            cursor.execute("SELECT TOP 1 id FROM dbo.refresh_runs "
                           "WHERE published_at IS NOT NULL AND status = 'ok' ORDER BY id DESC")
            row = cursor.fetchone()
            return ("run", row[0]) if row else ("none", None)
        finally:
            conn.close()
    except Exception:
        app.logger.exception("Published run could not be determined")
        return ("error", None)


def read_cards(state):
    """Return (ok, message, cards) for the run chosen by published_state(),
    most urgent first. A notice without AI text (outside the budget, or its
    writing failed) is shown with its original advisory title. Never raises."""
    kind, run_id = state
    if kind == "error":
        return False, "The notices could not be read.", []
    if kind == "none":
        return False, ("The first refresh with the new layout has not finished yet. "
                       "Notices will appear when it has."), []
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            if kind == "run":
                cursor.execute(
                    "SELECT r.rank_position, r.urgency, c.headline, c.what_happened, "
                    "c.affects_us, c.what_to_do, c.technical, r.links, r.cve_list, "
                    "c.generation_id, c.created_at, g.model_reported, r.kind, r.title "
                    "FROM dbo.run_cards AS r "
                    "LEFT JOIN dbo.cards AS c ON c.id = r.card_id "
                    "LEFT JOIN dbo.generation_records AS g ON g.id = c.generation_id "
                    "WHERE r.run_id = ? AND r.rank_position <= ? ORDER BY r.rank_position",
                    (run_id, DISPLAY_LIMIT),
                )
                found = [tuple(row) for row in cursor.fetchall()]
                cursor.execute("SELECT COUNT(*), SUM(CASE WHEN card_id IS NULL THEN 0 ELSE 1 END) "
                               "FROM dbo.run_cards WHERE run_id = ?", (run_id,))
                possible, written = cursor.fetchone()
                message = (f"Showing the {len(found)} most urgent of {possible} possible notices "
                           f"(run {run_id}); {written or 0} have AI-written text.")
            else:
                cursor.execute(
                    "SELECT TOP 1 id FROM dbo.refresh_runs "
                    "WHERE status = 'ok' AND cards_count IS NOT NULL ORDER BY id DESC"
                )
                last = cursor.fetchone()
                if last is None:
                    return False, "No cards have been written yet.", []
                cursor.execute(
                    "SELECT k.rank_position, c.urgency, c.headline, c.what_happened, "
                    "c.affects_us, c.what_to_do, c.technical, c.links, c.cve_list, "
                    "c.generation_id, c.created_at, g.model_reported, c.kind, NULL "
                    "FROM (SELECT DISTINCT card_key, rank_position FROM dbo.screening_results "
                    "      WHERE run_id = ? AND kept = 1) AS k "
                    "JOIN dbo.cards AS c ON c.card_key = k.card_key AND c.status = 'current' "
                    "JOIN dbo.generation_records AS g ON g.id = c.generation_id "
                    "ORDER BY k.rank_position",
                    (last[0],),
                )
                found = [tuple(row) for row in cursor.fetchall()][:DISPLAY_LIMIT]
                message = f"{len(found)} notices, most urgent first."
        finally:
            conn.close()
        if not found:
            return False, "No notices are ready for this run.", []
        return True, message, found
    except Exception:
        app.logger.exception("Cards could not be read")
        return False, "The notices could not be read.", []


def read_ms_handled(state=("legacy", None)):
    """Return (ok, rows) of Microsoft items marked 'Customer Action Required:
    No' in the releases read. Each row ends with True when the item matched
    the device catalogue and would otherwise have been shown. Never raises."""
    if not CONNECTION_STRING:
        return False, []
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT a.date_published, a.cve_id, a.product, a.title, a.severity, "
                "a.source_url, CASE WHEN EXISTS (SELECT 1 FROM dbo.screening_results AS r "
                "WHERE r.cve_id = a.cve_id AND r.note LIKE 'set aside%' AND r.run_id = "
                "COALESCE(?, (SELECT MAX(id) FROM dbo.refresh_runs WHERE status = 'ok' AND kept_count IS NOT NULL))) "
                "THEN 1 ELSE 0 END "
                "FROM dbo.advisories AS a WHERE a.source = 'msrc' AND a.customer_action = 'No' "
                "ORDER BY 7 DESC, CASE a.severity WHEN 'Critical' THEN 0 WHEN 'Important' THEN 1 ELSE 2 END, "
                "a.date_published DESC, a.cve_id",
                (state[1] if state[0] == "run" else None,),
            )
            rows = [tuple(row) for row in cursor.fetchall()]
        finally:
            conn.close()
        return True, rows
    except Exception:
        app.logger.exception("Microsoft-handled items could not be read")
        return False, []


def _handled_html(ok, rows):
    if not ok:
        return ('<p class="warn">The list of items Microsoft has fixed on its side '
                'could not be read.</p>')
    if not rows:
        return ('<p class="small">No items in the Microsoft releases read are marked '
                '"Customer Action Required: No".</p>')
    flagged = sum(1 for row in rows if row[6])
    body = "".join(
        f'<tr><td>{escape("" if r[0] is None else str(r[0]))}</td>'
        f'<td><a href="{escape(r[5] or "")}" rel="noopener noreferrer">{escape(r[1])}</a></td>'
        f'<td>{escape(r[2] or "")}</td><td>{escape(r[3] or "")}</td>'
        f'<td>{escape(r[4] or "")}</td>'
        f'<td>{"Yes" if r[6] else ""}</td></tr>'
        for r in rows
    )
    noun = "item" if len(rows) == 1 else "items"
    return f"""
  <details class="handled">
    <summary>No action needed: {len(rows)} {noun} Microsoft has fixed on its side (show)</summary>
    <p class="small">Microsoft applies these fixes to its own online services, so there is nothing for a
    town to install. They are listed for completeness, in Microsoft's own words; no AI text is used here.
    {flagged} of them matched the device catalogue and would otherwise have appeared as a notice
    (marked "Yes" in the last column).</p>
    <table><thead><tr><th>Published</th><th>CVE</th><th>Product</th><th>Microsoft's title</th>
    <th>Microsoft rating</th><th>Would otherwise have been shown</th></tr></thead><tbody>{body}</tbody></table>
  </details>"""


def _card_html(card):
    (rank, urgency, headline, what_happened, affects_us, what_to_do, technical,
     links, cve_list, generation_id, created_at, model_reported, kind, title) = card
    urgent = "urgent" if str(urgency).startswith("Act now") else "routine"
    link_items = "".join(
        f'<li><a href="{escape(link)}" rel="noopener noreferrer">{escape(link)}</a></li>'
        for link in (links or "").splitlines() if link.startswith("http")
    )
    cves = [c for c in (cve_list or "").split(", ") if c]
    cve_text = ", ".join(cves[:12]) + (f" and {len(cves) - 12} more" if len(cves) > 12 else "")
    if not headline:
        # No AI text for this notice in this run: show the source facts only.
        return f"""
  <article class="card {urgent}">
    <p class="urgency">{escape(urgency)}</p>
    <h3>{escape(title or "Security advisory")}</h3>
    <p>No plain-language summary is available for this notice yet. The original advisory title is shown;
    ask your IT vendor to read the source below.</p>
    <p class="small">Identifiers: {escape(cve_text)}</p>
    <ul class="small">{link_items}</ul>
  </article>"""
    return f"""
  <article class="card {urgent}">
    <p class="urgency">{escape(urgency)}</p>
    <h3>{escape(headline)}</h3>
    <p><strong>What happened.</strong> {escape(what_happened)}</p>
    <p><strong>Does this affect us?</strong> {escape(affects_us)}</p>
    <p><strong>What to do.</strong> {escape(what_to_do)}</p>
    <details>
      <summary>For your IT vendor</summary>
      <p>{escape(technical)}</p>
      <p class="small">Identifiers: {escape(cve_text)}</p>
      <ul class="small">{link_items}</ul>
    </details>
    <p class="small">Written by an AI model ({escape(model_reported or 'unknown')}) from public advisories on
    {escape(str(created_at))} UTC. Not reviewed by a person.
    <a href="/record/{int(generation_id)}">How this notice was written (record {int(generation_id)})</a></p>
  </article>"""


def _table(headers, rows):
    if not rows:
        return ""
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(
            f"<td>{escape('' if value is None else str(value))}</td>" for value in row
        ) + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def read_model_check(state):
    """Return (ok, message, detail, question) from the model check of the run
    the page shows (or the latest check, before sql/006). The page itself
    never calls the model. Never raises."""
    if not CONNECTION_STRING:
        return False, "No database connection is configured.", "", ""
    if state[0] in ("none", "error"):
        return False, "No published run yet.", "", ""
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT id, model_check FROM dbo.refresh_runs WHERE id = ? "
                           "AND model_check IS NOT NULL", (state[1],))
            row = cursor.fetchone()
        finally:
            conn.close()
        if row is None:
            return False, "No refresh has run the model check yet.", "", ""
        try:
            check = json.loads(row[1])
        except ValueError:
            return False, f"The model check stored by run {row[0]} could not be read.", "", ""
        if not check.get("ok"):
            return False, f"The model could not be reached in run {row[0]}: {check.get('error', '')}", "", check.get("question", "")
        detail = (f"Run {row[0]}. Deployment: {check.get('deployment')}. Model reported: "
                  f"{check.get('model_reported')}. Tokens: {check.get('input_tokens')} in, "
                  f"{check.get('output_tokens')} out.")
        return True, check.get("answer", ""), detail, check.get("question", "")
    except Exception:
        app.logger.exception("Model check could not be read")
        return False, "No model check is stored yet (sql/006_catalogue_tags.sql adds it).", "", ""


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
    waking = bool(CONNECTION_STRING) and not ok
    refresh_tag = '<meta http-equiv="refresh" content="20">' if waking else ""
    waking_note = (
        '<p class="warn"><strong>Waking up.</strong> The database pauses when idle and is starting '
        'again. This page will reload itself in 20 seconds; the notices will appear then.</p>'
        if waking else ""
    )
    feeds_ok, feeds_message, feed_summary, feed_recent = read_feeds()
    feeds_class = "ok" if feeds_ok else "warn"
    summary_table = _table(
        ["Source", "Records stored", "Reported exploited", "Ratings", "Newest"],
        feed_summary,
    )
    recent_table = _table(
        ["Added to CISA catalog", "CVE", "Vendor", "Product"], feed_recent
    )
    recent_heading = (
        '<p class="small">Most recent additions to the CISA catalog:</p>'
        if recent_table else ""
    )
    state = published_state()
    screen_ok, screen_message, screen_rows = read_screening(state)
    screen_class = "ok" if screen_ok else "warn"
    screen_table = _table(
        ["Rank", "Item", "Kinds of equipment", "Why kept", "Newest date"],
        screen_rows,
    )
    cards_ok, cards_message, card_rows = read_cards(state)
    cards_class = "ok" if cards_ok else "warn"
    cards_html = "".join(_card_html(card) for card in card_rows)
    handled_html = _handled_html(*read_ms_handled(state))
    model_ok, model_message, model_detail, model_question = read_model_check(state)
    model_class = "ok" if model_ok else "warn"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Municipal Cybersecurity Dashboard (prototype)</title>
  {refresh_tag}
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 980px; margin: 3rem auto; padding: 0 1rem; color: #1f2933; }}
    h1 {{ color: #1F3A5F; font-size: 1.6rem; }}
    h2 {{ color: #1F3A5F; font-size: 1.1rem; margin-top: 2rem; }}
    .note {{ background: #EEF3F8; border-left: 4px solid #1F3A5F; padding: .75rem 1rem; }}
    .ok {{ background: #E6F2F1; border-left: 4px solid #2E7D7A; padding: .6rem 1rem; }}
    .warn {{ background: #FFF4DC; border-left: 4px solid #B7791F; padding: .6rem 1rem; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; font-size: .9rem; }}
    th, td {{ border: 1px solid #C9D3DE; padding: .35rem .5rem; text-align: left; }}
    th {{ background: #1F3A5F; color: #fff; }}
    .small {{ color: #5A6472; font-size: .85rem; }}
    .tech {{ color: #3A4654; font-size: .88rem; border-left: 3px solid #C9D3DE; padding: .1rem 0 .1rem .8rem; }}
    code {{ background: #F4F6F8; padding: 0 .2rem; font-size: .85em; }}
    .card {{ border: 1px solid #C9D3DE; border-left: 6px solid #2E7D7A; border-radius: 4px;
             padding: .25rem 1.1rem .5rem; margin: 1rem 0; background: #fff; }}
    .card.urgent {{ border-left-color: #B7791F; }}
    .card h3 {{ margin: .2rem 0 .6rem; color: #1F3A5F; font-size: 1.15rem; }}
    .card .urgency {{ font-size: .8rem; font-weight: 600; text-transform: uppercase;
                      letter-spacing: .03em; color: #2E7D7A; margin: .6rem 0 0; }}
    .card.urgent .urgency {{ color: #8A5A12; }}
    details {{ margin: .5rem 0; }}
    details.handled {{ border: 1px solid #C9D3DE; border-left: 6px solid #8795A6; border-radius: 4px;
                       background: #F4F6F8; padding: .5rem 1.1rem; margin: 1rem 0; }}
    details.handled summary {{ color: #3A4654; }}
    details.handled table {{ background: #fff; }}
    summary {{ cursor: pointer; color: #1F3A5F; font-weight: 600; }}
    pre {{ white-space: pre-wrap; word-wrap: break-word; background: #F4F6F8;
           border: 1px solid #C9D3DE; padding: .75rem; font-size: .82rem; }}
    footer {{ margin-top: 2rem; color: #5A6472; font-size: .85rem; }}
  </style>
</head>
<body>
  <h1>Municipal Cybersecurity Dashboard</h1>
  <p class="note"><strong>Prototype.</strong> The app pulls public security feeds (CISA, Microsoft,
  three firewall vendors and MS-ISAC) into Azure SQL Database, matches them by CVE, matches each to the kinds of equipment and makers it names in a generic device catalogue, and asks an AI model to
  rewrite the kept items in plain language. The catalogue is generic; it does not describe any real
  town. Everything on this page is live output.</p>
  <p class="tech"><strong>Architecture.</strong> A Python (Flask, gunicorn) app in a container on Azure
  Container Apps, scaled to zero when idle; the image is built in Azure Container Registry. Data is in
  Azure SQL Database and the model is deployed in Microsoft Foundry. The app reaches both with its
  system-assigned managed identity, so there are no passwords, keys or connection secrets in the code,
  the image or the configuration. The first load after an idle period can take up to a minute.</p>
  {waking_note}
  <h2>This period's notices</h2>
  <p class="tech">Each AI-written notice comes from one request to <code>{escape(MODEL_DEPLOYMENT or 'the model')}</code> in
  Microsoft Foundry (Anthropic Messages API, Data Zone Standard US deployment), made by the refresh, never by
  this page; a reply that is not valid JSON is retried once. The model is given only the advisory text and
  returns a plain layer and a technical layer; urgency and order are set by code. Every request, including
  failures, is stored in <code>dbo.generation_records</code>. Text is reused until its source, prompt or model
  changes; rank, urgency and links are worked out afresh each run, and the page shows the exact text version
  recorded for the latest complete run. A notice without AI text shows its original advisory title.</p>
  <p class="{cards_class}">{escape(cards_message)}</p>
  {cards_html}
  {handled_html}
  <p class="tech">The collapsed list above is read straight from <code>dbo.advisories</code>: every
  Microsoft-issued CVE whose CVRF record carries "Customer Action Required: No". The screening sets these
  aside unless the CVE is also in the CISA catalog.</p>
  <h2>How these were chosen</h2>
  <p class="tech">Deterministic Python, no model involved (<code>screening.py</code>). Rows from all sources
  are merged on CVE ID, matched to <code>device_catalogue.json</code> (every category-and-maker pair an advisory names, by maker and whole-word product terms),
  then filtered, grouped and ranked by the rule below. Every matched item, kept or dropped, is
  written to <code>dbo.screening_results</code> with its reasons, so the decision trail can be queried.</p>
  <p class="small">Keep rule: the item matches the device catalogue and (it is in the CISA Known Exploited
  Vulnerabilities catalog, or Microsoft reports it exploited, or Microsoft rates it Critical, or Cisco, Fortinet
  or Palo Alto Networks rates it Critical or High or reports it exploited, or MS-ISAC rates the risk to small
  government entities High). NIST NVD scores are used only for ranking. Fixes Microsoft
  applies on its own side are set aside. Microsoft's own fixes are combined into one notice per product family
  (Windows, Office, Exchange, Edge and so on), keeping only each family's newest monthly release, because
  updates within a family are cumulative. A vendor or MS-ISAC advisory covering several CVEs becomes one notice.
  Every possible notice is ranked and tagged; AI-written text goes first to the top notices, to every notice
  with confirmed exploitation, and to the most urgent notice for each kind of equipment and maker, up to a
  budget of about 40 per run. Notices are ranked: known ransomware use or exploitation confirmed
  by Microsoft or the vendor first, then other items in the CISA catalog, then the rest; newest first, then
  highest severity score, within each group.</p>
  <p class="{screen_class}">{escape(screen_message)}</p>
  {screen_table}
  <h2>Advisory feeds</h2>
  <p class="tech"><code>refresh.py</code> downloads the CISA Known Exploited Vulnerabilities JSON catalog,
  the Microsoft Security Response Center CVRF v3 documents for this month and last (CVEs Microsoft itself
  issued), Cisco's CSAF advisories, Fortinet's PSIRT feed, Palo Alto Networks' advisory JSON and MS-ISAC's
  public advisories (CVE numbers and government risk ratings read from each advisory page), and upserts
  them into <code>dbo.advisories</code> through a staging table, one row per source and CVE. For a few
  kept CVEs that no source scores, it looks up the score at NIST NVD (keyless, rate-limited). All sources
  are public web pages or feeds that need no account or key; nothing restricted to members is read. A vendor feed
  that fails or returns nothing is recorded and flagged below; the run carries on. A run is started by an operator with <code>az containerapp exec</code> and logged in
  <code>dbo.refresh_runs</code>; nothing on this page can trigger a download or a model call.</p>
  <p class="{feeds_class}">{escape(feeds_message)}</p>
  {summary_table}
  {recent_heading}
  {recent_table}
  <h2>Database check</h2>
  <p class="tech">Azure SQL Database (serverless, Microsoft Entra authentication only, no SQL logins). The
  app's managed identity holds <code>db_datareader</code> and <code>db_datawriter</code> and nothing more;
  tables are created by an administrator from versioned SQL scripts. One row is written here each time the
  app process starts.</p>
  <p class="{status_class}">{escape(message)}</p>
  {table}
  <h2>Model check</h2>
  <p class="tech">One short test request made by each refresh (not by this page) to prove the Foundry
  connection on its own: an Entra token for scope <code>https://ai.azure.com/.default</code> from the managed
  identity, which holds the Cognitive Services User role on the Foundry resource. No API key is used. The
  result is stored in <code>dbo.refresh_runs</code> and shown here.</p>
  <p class="small">Question sent: {escape(model_question)}</p>
  <p class="{model_class}">{escape(model_message)}</p>
  <p class="small">{escape(model_detail)}</p>
  <footer>Page generated {now}.</footer>
</body>
</html>"""


@app.route("/record/<int:record_id>")
def record(record_id):
    """Show the full generation record behind a card: what was sent to the
    model, under which rule, and what came back."""
    labels = [
        ("Record", "id"), ("Run", "run_id"), ("Card", "card_key"),
        ("Run started by", "started_by"), ("Requested (UTC)", "requested_at"),
        ("Time taken (ms)", "duration_ms"), ("Status", "status"), ("Error", "error"),
        ("Catalogue or profile version", "profile_version"), ("Prompt version", "prompt_version"),
        ("Model deployment", "model_deployment"), ("Model reported", "model_reported"),
        ("Tokens in", "input_tokens"), ("Tokens out", "output_tokens"),
        ("Source fingerprint (SHA-256)", "source_hash"),
    ]
    blocks = [
        ("Rule applied", "rule_text"), ("Source text given to the model", "source_text"),
        ("Instructions to the model", "system_prompt"), ("Request", "user_prompt"),
        ("Raw reply from the model", "raw_response"),
    ]
    columns = [name for _, name in labels + blocks]
    row = None
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT {', '.join(columns)} FROM dbo.generation_records WHERE id = ?",
                (record_id,),
            )
            row = cursor.fetchone()
        finally:
            conn.close()
    except Exception:
        app.logger.exception("Generation record could not be read")
    if row is None:
        return "<p>That record was not found.</p><p><a href='/'>Back</a></p>", 404
    values = dict(zip(columns, row))
    facts = "".join(
        f"<tr><th>{escape(label)}</th><td>{escape('' if values[name] is None else str(values[name]))}</td></tr>"
        for label, name in labels
    )
    sections = "".join(
        f"<h2>{escape(label)}</h2><pre>{escape(values[name] or '')}</pre>"
        for label, name in blocks
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Generation record {record_id}</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 980px; margin: 2rem auto; padding: 0 1rem; color: #1f2933; }}
  h1, h2 {{ color: #1F3A5F; }} h2 {{ font-size: 1.05rem; margin-top: 1.5rem; }}
  table {{ border-collapse: collapse; font-size: .9rem; }}
  th, td {{ border: 1px solid #C9D3DE; padding: .3rem .6rem; text-align: left; vertical-align: top; }}
  th {{ background: #EEF3F8; }}
  pre {{ white-space: pre-wrap; word-wrap: break-word; background: #F4F6F8; border: 1px solid #C9D3DE; padding: .75rem; font-size: .82rem; }}
</style></head><body>
<p><a href="/">Back to the notices</a></p>
<h1>How this notice was written</h1>
<p>This is the stored record of one request to the AI model. It is written once and not changed.</p>
<table>{facts}</table>
{sections}
</body></html>"""


if __name__ == "__main__":
    app.run(debug=True, port=8000)
