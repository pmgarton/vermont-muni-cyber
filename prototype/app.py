"""Municipal Cybersecurity Dashboard: prototype web app.

Step 2: the page reads records from Azure SQL Database, connecting with
Microsoft Entra authentication (no database password).

Step 3: the page shows a reply from a model deployed in Microsoft Foundry,
also signed in with Microsoft Entra authentication (no API key).
"""
import base64
import hashlib
import json
import os
import re
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone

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


def _safe_url(link):
    """The link if it is a plain http or https address with a host name, else ''."""
    try:
        parts = urlsplit((link or "").strip())
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    return (link or "").strip()


_EM_DASH = re.compile(r"\s*\u2014\s*")


_HREF = re.compile(r'href="([^"]*)"')


def _clean_page(page):
    """House style for the whole public page, applied once at the end so no
    field can slip through: an em dash inside a link address is percent-
    encoded (the link still goes to the same place), and every other em dash
    becomes a comma. The panel script contains none, so its CSP hash is
    unchanged. The /record audit page is not cleaned."""
    page = _HREF.sub(lambda m: 'href="' + m.group(1).replace("\u2014", "%E2%80%94") + '"', page)
    return _EM_DASH.sub(", ", page)


def _plain(text):
    """Source text for display: house style allows no em dashes. The stored
    record keeps the original wording for audit."""
    return _EM_DASH.sub(", ", text or "")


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


def _feed_limits(health):
    """One line naming the sources whose own list did not go back far enough
    in the latest full run (see vendor_feeds._reach_note), or "". This is a
    limit of the source, not a problem. Runs before v26 have no such notes."""
    found = []
    for feed in (health or {}).values():
        match = re.search(r"list goes back only to ([\d-]+), not to ([\d-]+)", str(feed.get("note") or ""))
        if match:
            found.append(f"{feed.get('name')} goes back only to {match.group(1)} ({match.group(2)} was wanted)")
    return "Limits of the sources' own lists in that run: " + "; ".join(found) + "." if found else ""


def read_feeds():
    """Return (ok, message, summary_rows, recent_rows, limits) for the advisory
    feeds; limits is a line of text or "". Never raises."""
    if not CONNECTION_STRING:
        return False, "No database connection is configured.", [], [], ""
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
                return False, "The feeds have not been pulled yet.", [], [], ""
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
                exploited = "" if source in ("msisac", "nvd") else row[2]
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
                message += " Problem: " + ", ".join(problems) + " returned nothing, failed or was cut short."
                status = "problem"
        return status == "ok", message, summary, recent, _feed_limits(health)
    except Exception:
        app.logger.exception("Feed summary failed")
        return (
            False,
            "The feed tables could not be read. They may not have been created yet.",
            [],
            [],
            "",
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
STALE_DAYS = 14             # after this the page warns that the bulletins are old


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
    """Return (ok, message, cards, run_info) for the run chosen by published_state():
    every possible notice of that run, most urgent first, each with the
    category-and-maker pairs it concerns. The viewer's browser filters them;
    nothing about the viewer's choices reaches the server. A notice without AI
    text is shown with its original advisory title. Never raises."""
    kind, run_id = state
    if kind == "error":
        return False, "The notices could not be read.", [], {}
    if kind == "none":
        return False, ("The first refresh with the new layout has not finished yet. "
                       "Notices will appear when it has."), [], {}
    if kind == "legacy":
        return False, "The database needs sql/006_catalogue_tags.sql before notices can be shown.", [], {}
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT r.rank_position, r.urgency, c.headline, c.what_happened, "
                "c.affects_us, c.what_to_do, c.technical, r.links, r.cve_list, "
                "c.generation_id, c.created_at, g.model_reported, r.kind, r.title, "
                "r.reasons, r.card_key, r.in_ai_budget "
                "FROM dbo.run_cards AS r "
                "LEFT JOIN dbo.cards AS c ON c.id = r.card_id "
                "LEFT JOIN dbo.generation_records AS g ON g.id = c.generation_id "
                "WHERE r.run_id = ? ORDER BY r.rank_position",
                (run_id,),
            )
            names = ["rank", "urgency", "headline", "what_happened", "affects_us", "what_to_do",
                     "technical", "links", "cve_list", "generation_id", "created_at",
                     "model_reported", "kind", "title", "reasons", "card_key", "in_ai_budget"]
            found = [dict(zip(names, row)) for row in cursor.fetchall()]
            cursor.execute("SELECT card_key, category_id, maker_id FROM dbo.card_tags WHERE run_id = ?",
                           (run_id,))
            tags = {}
            for card_key, category_id, maker_id in cursor.fetchall():
                tags.setdefault(card_key, []).append((category_id, maker_id))
            cursor.execute("SELECT profile_version FROM dbo.refresh_runs WHERE id = ?", (run_id,))
            version = cursor.fetchone()
            # The newest run, up to this one, that downloaded the sources: a run
            # that only screened stored advisories does not make them newer.
            cursor.execute("SELECT TOP 1 started_at FROM dbo.refresh_runs WHERE id <= ? AND status = 'ok' "
                           "AND kev_count IS NOT NULL ORDER BY id DESC", (run_id,))
            downloaded = cursor.fetchone()
            run_info = {"catalogue": (version[0] if version else "") or "",
                        "updated": downloaded[0] if downloaded else None}
        finally:
            conn.close()
        if not found:
            return False, "No notices are ready for this run.", [], {}
        for card in found:
            card["tags"] = sorted(tags.get(card["card_key"], []))
        written = sum(1 for card in found if card["headline"])
        message = (f"{len(found)} possible notices this period (run {run_id}); {written} have AI-written "
                   f"text. Without any choices, the {min(DISPLAY_LIMIT, len(found))} most urgent are shown.")
        return True, message, found, run_info
    except Exception:
        app.logger.exception("Cards could not be read")
        return False, "The notices could not be read.", [], {}


_HANDLED_ORDER = "ORDER BY 7 DESC, CASE a.severity WHEN 'Critical' THEN 0 WHEN 'Important' THEN 1 ELSE 2 END, "
# The list as it was when the published run was made.
_HANDLED_OF_RUN = (
    "SELECT a.newest_date, a.cve_id, a.product, a.title, a.severity, "
    "'https://msrc.microsoft.com/update-guide/vulnerability/' + a.cve_id, "
    "CASE WHEN EXISTS (SELECT 1 FROM dbo.screening_results AS r WHERE r.run_id = a.run_id "
    "AND r.cve_id = a.cve_id AND r.note LIKE 'set aside%') THEN 1 ELSE 0 END "
    "FROM dbo.screening_results AS a WHERE a.run_id = ? AND a.note LIKE 'no action needed%' "
    + _HANDLED_ORDER + "a.newest_date DESC, a.cve_id")
# Runs up to 16 did not keep a copy: read the stored advisories as they are now.
_HANDLED_NOW = (
    "SELECT a.date_published, a.cve_id, a.product, a.title, a.severity, "
    "a.source_url, CASE WHEN EXISTS (SELECT 1 FROM dbo.screening_results AS r "
    "WHERE r.cve_id = a.cve_id AND r.note LIKE 'set aside%' AND r.run_id = "
    "COALESCE(?, (SELECT MAX(id) FROM dbo.refresh_runs WHERE status = 'ok' AND kept_count IS NOT NULL))) "
    "THEN 1 ELSE 0 END "
    "FROM dbo.advisories AS a WHERE a.source = 'msrc' AND a.customer_action = 'No' "
    + _HANDLED_ORDER + "a.date_published DESC, a.cve_id")


def read_ms_handled(state=("legacy", None)):
    """Return (ok, rows) of Microsoft items marked 'Customer Action Required:
    No', from the published run's own copy when it has one. Each row ends with
    True when the item matched the device catalogue and would otherwise have
    been shown. Never raises."""
    if not CONNECTION_STRING:
        return False, []
    run_id = state[1] if state[0] == "run" else None
    try:
        from mssql_python import connect

        conn = connect(CONNECTION_STRING)
        try:
            cursor = conn.cursor()
            rows = []
            if run_id is not None:
                cursor.execute(_HANDLED_OF_RUN, (run_id,))
                rows = [tuple(row) for row in cursor.fetchall()]
            if not rows:
                cursor.execute(_HANDLED_NOW, (run_id,))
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
        + (f'<td><a href="{escape(_safe_url(r[5]))}" rel="noopener noreferrer">{escape(_plain(r[1]))}</a></td>'
           if _safe_url(r[5]) else f'<td>{escape(_plain(r[1]))}</td>')
        + f'<td>{escape(_plain(r[2]))}</td><td>{escape(_plain(r[3]))}</td>'
        f'<td>{escape(_plain(r[4]))}</td>'
        f'<td>{"Yes" if r[6] else ""}</td></tr>'
        for r in rows
    )
    noun = "item" if len(rows) == 1 else "items"
    return f"""
  <details class="handled" data-count="{len(rows)}">
    <summary>No action needed: {len(rows)} {noun} Microsoft has fixed on its side (show)</summary>
    <p class="small">Microsoft applies these fixes to its own online services, so there is nothing for a
    town to install. They are listed for completeness, in Microsoft's own words; no AI text is used here.
    {len(rows) - flagged} of them would not have been shown anyway (they did not match the device
    catalogue or did not meet the keep rule); {flagged} matched the catalogue and met the keep rule, so
    they would otherwise have appeared as a notice (marked "Yes" in the last column).</p>
    <table><thead><tr><th scope="col">Published</th><th scope="col">CVE</th><th scope="col">Product</th>
    <th scope="col">Microsoft's title</th><th scope="col">Microsoft rating</th>
    <th scope="col">Would otherwise have been shown</th></tr></thead><tbody>{body}</tbody></table>
  </details>"""


def _load_catalogue():
    """The device catalogue shipped with the app: kinds of equipment, makers,
    coverage and presets for the selection panel. Never raises."""
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "device_catalogue.json")
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        app.logger.exception("Device catalogue could not be read")
        return {"categories": [], "presets": []}


CATALOGUE = _load_catalogue()


def _load_static(name):
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", name)
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except Exception:
        app.logger.exception("Static file %s could not be read", name)
        return ""


def _load_pillars():
    """The assessment content: pillars, questions, levels and next steps.
    Never raises."""
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pillars.json")
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        app.logger.exception("Assessment content could not be read")
        return {}


PILLARS = _load_pillars()
STYLE = _load_static("style.css")

# The page's scripts, inlined in this order. They work on what is already on
# the page and make no network requests. The easy view listens for the panel,
# and both listen for the assessment, so the assessment comes last.
SCRIPT_NAMES = ["steps.js", "easy.js", "panel.js", "assessment.js"]
SCRIPTS = [text for text in (_load_static(name) for name in SCRIPT_NAMES) if text]


def _script_hash(text):
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return f"'sha256-{base64.b64encode(digest).decode('ascii')}'"


CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    f"script-src {' '.join(_script_hash(text) for text in SCRIPTS) or chr(39) + 'none' + chr(39)}; "
    "style-src 'unsafe-inline'; "
    "img-src 'self'; "
    "connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)


@app.after_request
def _security_headers(response):
    """Only the page's own scripts may run, each allowed by its hash; the page
    may not connect anywhere or submit forms."""
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
CATEGORY_NAMES = {c["id"]: c["name"] for c in CATALOGUE.get("categories", [])}
MAKER_NAMES = {(c["id"], m["id"]): m["name"]
               for c in CATALOGUE.get("categories", []) for m in c["makers"]}


def _ask_phrase(category, maker):
    """How a question names this equipment: "do we use Cisco firewalls or VPNs?"
    """
    name = re.sub(r"\s*\([^)]*\)", "", maker["name"]).replace(" and ", " or ")
    return (maker.get("ask") or category.get("ask") or "{maker}").replace("{maker}", name)


# Who a bulletin is for and how to ask, unless the catalogue says otherwise for a
# kind of equipment. {ask} is the equipment, {bulletins} is "this bulletin" or similar.
DEFAULT_WORDING = {
    "who": "your IT provider",
    "question": "do we use {ask}? If so, are we updated for {bulletins}?",
    "question_known": "we use {ask}. Are we updated for {bulletins}?",
}


def _wording(category):
    return {key: category.get(key) or text for key, text in DEFAULT_WORDING.items()}


def _reader(tags):
    """Who the technical part of a notice is for: the IT vendor, unless all the
    equipment it concerns is looked after by the same other person."""
    own = {c["id"]: c.get("who") for c in CATALOGUE.get("categories", [])}
    people = {own.get(category_id) for category_id, _ in tags}
    return (people.pop() if len(people) == 1 else None) or "your IT vendor"


def _updated_html(started, now=None):
    """The date the public sources were last read, in Vermont time, with a
    warning when that is more than STALE_DAYS ago."""
    if not started:
        return ""
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    try:
        from zoneinfo import ZoneInfo

        local = started.astimezone(ZoneInfo("America/New_York"))
    except Exception:  # no time zone data in the image
        local = started
    text = f"Bulletins last updated {local.day} {local.strftime('%B %Y')}."
    if now - started > timedelta(days=STALE_DAYS):
        return f'<p class="warn" id="updated">{text} Newer warnings may be missing.</p>'
    return f'<p class="small" id="updated">{text}</p>'


def _panel_data(run_catalogue=""):
    """What the selection panel needs, as JSON for the page's own script."""
    data = {
        "display_limit": DISPLAY_LIMIT,
        "catalogue_version": CATALOGUE.get("catalogue_version", ""),
        "run_catalogue_version": run_catalogue,
        "presets": [{"id": p["id"], "name": p["name"], "description": p.get("description", ""),
                     "categories": p["categories"]} for p in CATALOGUE.get("presets", [])],
        "optional_any_size": CATALOGUE.get("optional_any_size", []),
        "wording": DEFAULT_WORDING,
        "categories": [{"id": c["id"], "name": c["name"], "wording": _wording(c),
                        "makers": [{"id": m["id"], "name": m["name"], "ask": _ask_phrase(c, m),
                                    "direct": m.get("coverage") == "direct"} for m in c["makers"]]}
                       for c in CATALOGUE.get("categories", [])],
    }
    # Safe inside a <script type="application/json"> element.
    return json.dumps(data, ensure_ascii=True).replace("</", "<\\/")


def _embedded_json(data):
    """JSON that is safe inside a <script type="application/json"> element."""
    return json.dumps(data, ensure_ascii=True).replace("</", "<\\/")


def _tier(urgency):
    """2: attackers are using it now; 1: used in attacks; 0: rated serious."""
    text = str(urgency)
    return 2 if text.startswith("Act now") else 1 if text.startswith("Check this week") else 0


def _tag_label(category_id, maker_id):
    return (f"{CATEGORY_NAMES.get(category_id, category_id)}: "
            f"{MAKER_NAMES.get((category_id, maker_id), maker_id)}")


def _card_html(card):
    urgent = "urgent" if str(card["urgency"]).startswith("Act now") else "routine"
    link_items = "".join(
        f'<li><a href="{escape(link)}" rel="noopener noreferrer">{escape(link)}</a></li>'
        for link in (_safe_url(line) for line in (card["links"] or "").splitlines()) if link
    )
    cves = [c for c in (card["cve_list"] or "").split(", ") if c]
    cve_text = ", ".join(cves[:12]) + (f" and {len(cves) - 12} more" if len(cves) > 12 else "")
    tags = card.get("tags") or []
    data_tags = " ".join(f"{c}/{m}" for c, m in tags)
    concerns = "; ".join(_tag_label(c, m) for c, m in tags) or "not tagged"
    hidden = "" if card["rank"] <= DISPLAY_LIMIT else " hidden"
    reader = escape(_reader(tags))
    why = f"""
    <details class="why">
      <summary>Why am I seeing this?</summary>
      <p class="small"><span class="why-match"></span> It concerns: {escape(concerns)}.
      Kept because: {escape(card["reasons"] or "it met the keep rule")}. Ranked {int(card["rank"])} of all
      possible notices this period by urgency, then date, then severity score.</p>
    </details>"""
    attributes = (f'class="card {urgent}" data-tags="{escape(data_tags)}" data-rank="{int(card["rank"])}" '
                  f'data-tier="{_tier(card["urgency"])}" data-ai="{1 if card["headline"] else 0}"{hidden}')
    if not card["headline"]:
        reason = ("The AI text for this notice could not be produced in this run."
                  if card["in_ai_budget"] else
                  "No plain-language summary was written for this notice: AI text goes to the most urgent "
                  "notices first, up to a budget each run.")
        return f"""
  <article {attributes}>
    <p class="urgency">{escape(card["urgency"])}</p>
    <h3 class="c-head">{escape(_plain(card["title"]) or "Security advisory")}</h3>
    <p class="small">{reason} The original advisory title is shown; ask {reader} to read the source
    below.</p>
    <p class="small">Identifiers: <span class="c-ids">{escape(cve_text)}</span></p>
    <ul class="small c-links">{link_items}</ul>
    {why}
  </article>"""
    generation_id = int(card["generation_id"])
    return f"""
  <article {attributes}>
    <p class="urgency">{escape(card["urgency"])}</p>
    <h3 class="c-head">{escape(card["headline"])}</h3>
    <p><strong>What happened.</strong> {escape(card["what_happened"])}</p>
    <p><strong>Does this affect us?</strong> {escape(card["affects_us"])}</p>
    <p><strong>What to do.</strong> <span class="c-todo">{escape(card["what_to_do"])}</span></p>
    <details>
      <summary>For {reader}</summary>
      <p class="c-tech">{escape(card["technical"])}</p>
      <p class="small">Identifiers: <span class="c-ids">{escape(cve_text)}</span></p>
      <ul class="small c-links">{link_items}</ul>
    </details>
    {why}
    <p class="small">Written by an AI model ({escape(card["model_reported"] or 'unknown')}) from public advisories on
    {escape(str(card["created_at"]))} UTC. Not reviewed by a person.
    <a href="/record/{generation_id}">How this notice was written (record {generation_id})</a></p>
  </article>"""


def _table(headers, rows):
    if not rows:
        return ""
    head = "".join(f'<th scope="col">{escape(h)}</th>' for h in headers)
    body = "".join(
        "<tr>" + "".join(
            f"<td>{escape(_plain('' if value is None else str(value)))}</td>" for value in row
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


def _shell(title, body):
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)}</title>
  <style>
{STYLE}
  </style>
</head>
<body>
{body}
</body>
</html>"""


@app.route("/")
def home():
    """Three steps on one page: assessment, next steps, bulletins. The first
    two need no database, so they work while it wakes."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ok, _message, _rows = read_database()
    waking = bool(CONNECTION_STRING) and not ok
    # While the database wakes, skip the other reads so the page loads sooner.
    state = ("error", None) if waking else published_state()
    cards_ok, cards_message, card_rows, run_info = read_cards(state)
    cards_html = "".join(_card_html(card) for card in card_rows)
    handled_html = "" if waking else _handled_html(*read_ms_handled(state))
    if waking:
        bulletins_note = (
            '<div class="warn" id="waking"><p><strong>The bulletins are waking up.</strong> The database '
            'pauses when idle. Reload in about 20 seconds to see them. The assessment works now; answers '
            'you have not chosen to remember are lost when the page reloads.</p>'
            '<button type="button" id="waking-reload" hidden>Reload now</button> '
            '<span id="waking-ready" role="status"></span></div>')
    else:
        bulletins_note = _updated_html(run_info.get("updated")) if cards_ok else f'<p class="warn">{escape(cards_message)}</p>'
    panel_html = ""
    if card_rows and SCRIPTS and CATALOGUE.get("categories") and CATALOGUE.get("presets"):
        panel_html = f"""
  <details id="choose-wrap" class="panel">
    <summary>Choose your equipment</summary>
    <section id="choose" hidden aria-label="Choose your equipment">
      <p class="small">Pick a starting point, then tick the kinds of equipment your office uses. Open
      "Makers" under a kind to narrow it to the makers you have. The bulletins below change to match.</p>
    </section>
    <noscript><p class="small">With JavaScript turned on you can choose the kinds of equipment your office
    uses. Without it, the {DISPLAY_LIMIT} most urgent bulletins are shown.</p></noscript>
  </details>
  <div id="view-switch" class="switch" role="group" aria-label="Bulletin view" hidden>
    <button type="button" data-view="easy" aria-pressed="true">Basic view</button>
    <button type="button" data-view="advanced" aria-pressed="false">Advanced view</button>
  </div>
  <div id="easy-view" hidden></div>
  <script type="application/json" id="panel-data">{_panel_data(run_info.get("catalogue", ""))}</script>"""
    scripts = "".join(f"<script>{text}</script>\n" for text in SCRIPTS)
    body = f"""  <main>
  <h1>Municipal Cybersecurity Dashboard</h1>
  <p class="note intro"><strong>Prototype.</strong> Find out where your town stands on cybersecurity, what to do
  first, and which current warnings may matter to you. Questions, next steps and estimates are drafts. This is
  not an official State of Vermont service. <a href="/how-it-works">How this works</a></p>
  <nav id="steps" class="steps" aria-label="Steps" hidden>
    <button type="button" data-step="1">1. Assessment</button>
    <button type="button" data-step="2">2. Your next steps</button>
    <button type="button" data-step="3">3. Current bulletins</button>
  </nav>
  <section id="step-1">
    <h2>Assessment</h2>
    <p>About 20 questions, 10 to 15 minutes. Pick the answer closest to how things are today. "I'm not sure" is
    a useful answer: it becomes a question for your IT provider.</p>
    <noscript><p class="warn">The assessment needs JavaScript, because your answers stay in your browser.</p></noscript>
    <div id="assessment" hidden></div>
  </section>
  <section id="step-2">
    <h2>Your next steps</h2>
    <div id="results" hidden></div>
  </section>
  <section id="step-3">
    <h2>Current bulletins</h2>
    <div id="signin-note" class="note" hidden></div>
    {bulletins_note}
    {panel_html}
    <div id="advanced-view">
      {f'<p class="small">{escape(cards_message)}</p>' if cards_ok else ""}
      <div id="panel-status"></div>
      <div id="advanced-tools" class="actions"></div>
      <div id="notice-list">
      {cards_html}
      </div>
      {handled_html}
    </div>
  </section>
  </main>
  <script type="application/json" id="assessment-data">{_embedded_json(PILLARS)}</script>
  <footer>Page generated {now}. <a href="/how-it-works">How this works</a></footer>
  {scripts}"""
    return _clean_page(_shell("Municipal Cybersecurity Dashboard (prototype)", body))


@app.route("/how-it-works")
def how_it_works():
    """The methods, sources and live checks, for technical readers."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ok, message, rows = read_database()
    table = _table(["ID", "Created (UTC)", "Source", "Note"], rows)
    status_class = "ok" if ok else "warn"
    waking = bool(CONNECTION_STRING) and not ok
    state = ("error", None) if waking else published_state()
    feeds_ok, feeds_message, feed_summary, feed_recent, feed_limits = (
        (False, "The database is waking up. Reload in about 20 seconds.", [], [], "") if waking else read_feeds())
    limits_line = f'<p class="small">{escape(feed_limits)}</p>' if feed_limits else ""
    feeds_class = "ok" if feeds_ok else "warn"
    summary_table = _table(["Source", "Records stored", "Reported exploited", "Ratings", "Newest"], feed_summary)
    recent_table = _table(["Added to CISA catalog", "CVE", "Vendor", "Product"], feed_recent)
    recent_heading = '<p class="small">Most recent additions to the CISA catalog:</p>' if recent_table else ""
    screen_ok, screen_message, screen_rows = read_screening(state)
    screen_class = "ok" if screen_ok else "warn"
    screen_table = _table(["Rank", "Item", "Kinds of equipment", "Why kept", "Newest date"], screen_rows)
    model_ok, model_message, model_detail, model_question = read_model_check(state)
    model_class = "ok" if model_ok else "warn"
    drafts = "".join(f"<li>{escape(item)}</li>" for item in PILLARS.get("drafts", []))
    body = f"""  <main>
  <p><a href="/">Back to the dashboard</a></p>
  <h1>How this works</h1>
  <p class="note"><strong>Prototype.</strong> The app pulls public security feeds (CISA, Microsoft, three
  firewall vendors and MS-ISAC) into Azure SQL Database, matches them to a generic device catalogue, and asks an
  AI model to rewrite the kept items in plain language. It holds no information about any real town.</p>
  <p class="tech"><strong>Architecture.</strong> A Python (Flask, gunicorn) app in a container on Azure
  Container Apps, scaled to zero when idle; the image is built in Azure Container Registry. Data is in
  Azure SQL Database and the model is deployed in Microsoft Foundry. The app reaches both with its
  system-assigned managed identity, so there are no passwords, keys or connection secrets in the code,
  the image or the configuration. The first load after an idle period can take up to a minute.</p>
  <h2>The assessment and next steps</h2>
  <p class="tech">Fixed rules in the viewer's browser (<code>static/assessment.js</code>), no AI and no network
  requests. The questions follow the State's 14 cybersecurity pillars and their Level 0 to 3 descriptions
  (<code>pillars.json</code>, {escape(PILLARS.get("version", "not loaded"))}). Each answer allows a pillar up to a
  certain level, and the pillar takes the lowest level any of its answers allows. "I'm not sure" leaves the pillar
  not confirmed. The first steps shown are those at Level 0, led by the five the State's FAQ suggests for the first
  week, then the State's order of phases. Each step moves one pillar up one level.</p>
  <p class="small">Drafts, to be confirmed with the State:</p>
  <ul class="small">{drafts}</ul>
  <h2>The Basic view of the bulletins</h2>
  <p class="tech">Fixed rules (<code>static/easy.js</code>). Bulletins are combined into one item for each kind of
  equipment and maker, and each bulletin is counted once. Red: known ransomware use, or Microsoft or the vendor
  confirms attacks. Yellow: in the CISA catalog of exploited flaws, or rated serious with no attacks reported.
  Green: no bulletin for that kind of equipment. The Advanced view lists every bulletin.</p>
  <h2>The bulletins</h2>
  <p class="tech">Each AI-written notice comes from one request to <code>{escape(MODEL_DEPLOYMENT or 'the model')}</code> in
  Microsoft Foundry (Anthropic Messages API, Data Zone Standard US deployment), made by the refresh, never by
  this page; a reply that is not valid JSON is retried once. The model is given only the advisory text and
  returns a plain layer and a technical layer; urgency and order are set by code. Every request, including
  failures, is stored in <code>dbo.generation_records</code>. Text is reused until its source, prompt or model
  changes; rank, urgency and links are worked out afresh each run, and the page shows the exact text version
  recorded for the latest complete run. A notice without AI text shows its original advisory title. Every
  possible notice is sent with the page, tagged with the kinds of equipment and makers it concerns, and the
  equipment panel filters them in your browser: your choices are never sent to the server.</p>
  <p class="tech">The "No action needed" list holds every Microsoft-issued CVE whose CVRF record carries
  "Customer Action Required: No" and that is not in the CISA catalog. Each refresh keeps its own copy in
  <code>dbo.screening_results</code>, so the list agrees with the bulletins shown.</p>
  <h2>How these were chosen</h2>
  <p class="tech">Deterministic Python, no model involved (<code>screening.py</code>). Rows from all sources
  are merged on CVE ID, matched to <code>device_catalogue.json</code> (every category-and-maker pair an advisory names, by maker and whole-word product terms),
  then filtered, grouped and ranked by the rule below. Every matched item, kept or dropped, is
  written to <code>dbo.screening_results</code> with its reasons, so the decision trail can be queried.</p>
  <p class="small">Keep rule: the item matches the device catalogue and (it is in the CISA Known Exploited
  Vulnerabilities catalog, or Microsoft reports it exploited, or Microsoft rates it Critical, or Cisco, Fortinet
  or Palo Alto Networks rates it Critical or High or reports it exploited, or MS-ISAC rates the risk to small
  government entities High). NIST NVD scores are used only for ranking. Fixes Microsoft
  applies on its own side are set aside. Items count for {CATALOGUE.get("lookback_days", 45)} days,
  and flaws known to be used in attacks for {CATALOGUE.get("exploited_lookback_days", 90)} days. The makers' own
  public lists (Cisco, Fortinet and Palo Alto Networks) hold only their newest entries and may not go back that far.
  For older flaws the app relies on the CISA catalog and on what earlier refreshes stored, so a flaw used in attacks
  that only the maker reported could be missing. The days run from the newest of the
  publication dates and the day CISA added the flaw to its catalog; the date a vendor revised an advisory counts
  only when that vendor reports attacks, the flaw is not in the CISA catalog, and the advisory was first published
  within the last {CATALOGUE.get("revision_lookback_days", 365)} days. Microsoft's own fixes are combined into one notice per
  product family (Windows, Office, Exchange, Edge, Hyper-V) and monthly release. An older release is replaced by the newest one when that is
  expected to include its fixes (Windows, Edge and Exchange updates are cumulative; an Office release only
  when it covers the same Office applications), and is kept, with a request to confirm its fixes are
  installed, when it holds a fix known to be exploited. Hyper-V releases always stay as separate notices. In a
  release older than the normal window, only the fixes known to be used in attacks are shown. A vendor or MS-ISAC
  advisory covering several CVEs becomes one notice, and so do flaws with no Microsoft or vendor record that CISA
  added to its catalog on the same day under one product entry. A Hyper-V flaw used in attacks is also shown under
  Windows. For the town website, add-ons such as plugins and themes are covered only when the source names WordPress,
  Drupal or Joomla as the maker. Flaws in products outside the equipment list are not shown, even when they are used in attacks; each
  refresh counts them and names those with known ransomware use.
  Every possible notice is ranked and tagged; AI-written text goes first to the top notices, to every notice marked
  "Act now", to other flaws used in attacks and dated inside the normal window, and to the most urgent notice for each kind of equipment and maker, up to a
  budget of {CATALOGUE.get("ai_budget", 45)} per run. Notices are ranked: known ransomware use or exploitation confirmed
  by Microsoft or the vendor first, then other items in the CISA catalog, then the rest; newest first, then
  highest severity score, within each group.</p>
  <p class="{screen_class}">{escape(screen_message)}</p>
  <p class="small">The table shows the {DISPLAY_LIMIT} most urgent notices across all equipment, before any
  choices of equipment.</p>
  {screen_table}
  <h2>Advisory feeds</h2>
  <p class="tech"><code>refresh.py</code> downloads the CISA Known Exploited Vulnerabilities JSON catalog,
  the Microsoft Security Response Center CVRF v3 documents for this month and last (CVEs
  Microsoft itself issued; from older months, only those reported exploited), Cisco's CSAF advisories, Fortinet's PSIRT feed, Palo Alto Networks' RSS feed
  (with the official CVE Program record for each CVE that company assigned) and MS-ISAC's
  public advisories (CVE numbers and government risk ratings read from each advisory page), and upserts
  them into <code>dbo.advisories</code> through a staging table, one row per source and CVE. For a few
  kept CVEs that no source scores, it looks up the score at NIST NVD (keyless, rate-limited). All sources
  are public web pages or feeds that need no account or key; nothing restricted to members is read. A vendor feed
  that fails or returns nothing is recorded and flagged below; the run carries on. A run is started by an operator with <code>az containerapp exec</code> and logged in
  <code>dbo.refresh_runs</code>; nothing on this page can trigger a download or a model call.</p>
  <p class="{feeds_class}">{escape(feeds_message)}</p>
  {limits_line}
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
  </main>
  <footer>Page generated {now}.</footer>"""
    return _clean_page(_shell("How this works: Municipal Cybersecurity Dashboard (prototype)", body))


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
        return _clean_page(_shell("Record not found", "<main><h1>Record not found</h1>"
                                  "<p><a href=\"/\">Back to the dashboard</a></p></main>")), 404
    values = dict(zip(columns, row))
    facts = "".join(
        f"<tr><th scope=\"row\">{escape(label)}</th><td>{escape('' if values[name] is None else str(values[name]))}</td></tr>"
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
<main>
<p><a href="/">Back to the notices</a></p>
<h1>How this notice was written</h1>
<p>This is the stored record of one request to the AI model. It is written once and not changed.</p>
<table>{facts}</table>
{sections}
</main>
</body></html>"""


if __name__ == "__main__":
    app.run(debug=True, port=8000)
