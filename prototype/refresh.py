"""Pull the public feeds and save them to Azure SQL Database.

Feeds: CISA KEV and Microsoft (required), then Cisco, Fortinet, Palo Alto
Networks and MS-ISAC (each optional: a failure is recorded and the run goes
on), then NIST NVD scores for a few CVEs no other source scores.

Run inside the Azure container app, so it signs in to the database with the
app's managed identity:

    az containerapp exec -n vt-muni-cyber -g vt-muni-cyber-prototype \
        --command "python refresh.py"

Each run is recorded in dbo.refresh_runs (who started it, when, how many
advisories each source returned, and whether it succeeded).
"""
import argparse
import json
import os
import signal
import sys
import time
import traceback

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

import cards
import feeds
import screening
import vendor_feeds

CONNECTION_STRING = os.getenv("AZURE_SQL_CONNECTIONSTRING", "")
BATCH_SIZE = 200
# A run marked 'running' that started within this time is taken to be in
# progress, and no other may start. Older ones were cut off. The Container
# Apps job's replica timeout must not be longer than this.
IN_PROGRESS_MINUTES = 90
# What the process returns. Only a published run is a success.
EXIT_PUBLISHED, EXIT_FAILED, EXIT_ALREADY_RUNNING, EXIT_NOT_PUBLISHED = 0, 1, 3, 4
CONNECT_ATTEMPTS = 6        # the serverless database can take a minute to wake
CONNECT_WAIT_SECONDS = 20
NVD_LOOKUPS_PER_RUN = 20    # NVD's keyless limit makes each lookup take about 6.5 seconds

# Vendor and partner feeds. A failure in one of these is recorded and the run
# carries on; the CISA and Microsoft feeds are required.
VENDOR_LOADERS = [
    ("cisco", "Cisco PSIRT", vendor_feeds.load_cisco),
    ("fortinet", "Fortinet PSIRT", vendor_feeds.load_fortinet),
    ("paloalto", "Palo Alto Networks", vendor_feeds.load_paloalto),
    ("msisac", "MS-ISAC advisories", vendor_feeds.load_msisac),
]

# Text columns are cut to the width of their database column.
_LIMITS = {
    "source": 20, "cve_id": 30, "title": 500, "vendor": 200, "product": 300,
    "severity": 20, "exploited": 5, "publicly_disclosed": 5,
    "exploit_assessment": 100, "ransomware_use": 50, "date_published": 10,
    "due_date": 10, "cvss_base": 10, "source_url": 500, "source_release": 50,
    "customer_action": 10,
}

_COLUMNS = ", ".join(feeds.FIELDS)
_INSERT_STAGING = (
    f"INSERT INTO dbo.advisories_staging ({_COLUMNS}) "
    f"VALUES ({', '.join('?' for _ in feeds.FIELDS)})"
)

_SOURCE_SELECT = """
    SELECT source, cve_id, title,
           NULLIF(vendor, '') AS vendor, NULLIF(product, '') AS product,
           NULLIF(description, '') AS description,
           NULLIF(severity, '') AS severity,
           CASE WHEN exploited = '1' THEN 1 ELSE 0 END AS exploited,
           CASE publicly_disclosed WHEN '1' THEN 1 WHEN '0' THEN 0 END AS publicly_disclosed,
           NULLIF(exploit_assessment, '') AS exploit_assessment,
           NULLIF(ransomware_use, '') AS ransomware_use,
           TRY_CONVERT(date, NULLIF(date_published, '')) AS date_published,
           TRY_CONVERT(date, NULLIF(due_date, '')) AS due_date,
           TRY_CONVERT(decimal(3,1), NULLIF(cvss_base, '')) AS cvss_base,
           NULLIF(required_action, '') AS required_action,
           NULLIF(reference_notes, '') AS reference_notes,
           NULLIF(source_url, '') AS source_url,
           NULLIF(source_release, '') AS source_release,
           NULLIF(customer_action, '') AS customer_action
    FROM dbo.advisories_staging
"""

_UPDATE_EXISTING = f"""
    UPDATE t SET
        t.title = s.title, t.vendor = s.vendor, t.product = s.product,
        t.description = s.description, t.severity = s.severity,
        t.exploited = s.exploited, t.publicly_disclosed = s.publicly_disclosed,
        t.exploit_assessment = s.exploit_assessment,
        t.ransomware_use = s.ransomware_use,
        t.date_published = s.date_published, t.due_date = s.due_date,
        t.cvss_base = s.cvss_base, t.required_action = s.required_action,
        t.reference_notes = s.reference_notes, t.source_url = s.source_url,
        t.source_release = s.source_release,
        t.customer_action = s.customer_action,
        t.last_seen_run = ?, t.updated_at = SYSUTCDATETIME()
    FROM dbo.advisories AS t
    JOIN ({_SOURCE_SELECT}) AS s
      ON s.source = t.source AND s.cve_id = t.cve_id
"""

_INSERT_NEW = f"""
    INSERT INTO dbo.advisories (
        source, cve_id, title, vendor, product, description, severity,
        exploited, publicly_disclosed, exploit_assessment, ransomware_use,
        date_published, due_date, cvss_base, required_action,
        reference_notes, source_url, source_release, customer_action,
        first_seen_run, last_seen_run)
    SELECT s.source, s.cve_id, s.title, s.vendor, s.product, s.description,
           s.severity, s.exploited, s.publicly_disclosed, s.exploit_assessment,
           s.ransomware_use, s.date_published, s.due_date, s.cvss_base,
           s.required_action, s.reference_notes, s.source_url,
           s.source_release, s.customer_action, ?, ?
    FROM ({_SOURCE_SELECT}) AS s
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.advisories AS t
        WHERE t.source = s.source AND t.cve_id = s.cve_id)
"""


_SELECT_ADVISORIES = (
    "SELECT source, cve_id, title, vendor, product, description, severity, "
    "exploited, date_published, due_date, cvss_base, ransomware_use, "
    "required_action, source_url, reference_notes, source_release, "
    "customer_action FROM dbo.advisories"
)
_ADVISORY_KEYS = [
    "source", "cve_id", "title", "vendor", "product", "description", "severity",
    "exploited", "date_published", "due_date", "cvss_base", "ransomware_use",
    "required_action", "source_url", "reference_notes", "source_release",
    "customer_action",
]

_INSERT_RESULT = (
    "INSERT INTO dbo.screening_results (run_id, cve_id, title, vendor, product, "
    "sources, in_kev, ms_exploited, severity, cvss_base, newest_date, "
    "profile_item_id, profile_item_name, matched_on, passed_rule, rule_reasons, "
    "rank_position, kept, card_key, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, "
    "TRY_CONVERT(decimal(3,1), NULLIF(?, '')), TRY_CONVERT(date, NULLIF(?, '')), "
    "?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

_INSERT_GENERATION = (
    "INSERT INTO dbo.generation_records (run_id, card_key, started_by, duration_ms, "
    "status, error, rule_text, profile_version, prompt_version, source_hash, "
    "source_text, system_prompt, user_prompt, model_deployment, model_reported, "
    "raw_response, input_tokens, output_tokens) OUTPUT INSERTED.id "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

_INSERT_CARD = (
    "INSERT INTO dbo.cards (card_key, kind, source_hash, generation_id, created_run, "
    "urgency, headline, what_happened, affects_us, what_to_do, technical, links, "
    "cve_list) OUTPUT INSERTED.id VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


_INSERT_RUN_CARD = (
    "INSERT INTO dbo.run_cards (run_id, card_key, rank_position, kind, tier, urgency, title, "
    "newest_date, cve_list, links, reasons, categories, member_count, in_ai_budget) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, TRY_CONVERT(date, NULLIF(?, '')), ?, ?, ?, ?, ?, ?)"
)
_INSERT_TAG = "INSERT INTO dbo.card_tags (run_id, card_key, category_id, maker_id) VALUES (?, ?, ?, ?)"


def _with_heartbeat(function, *args):
    """Run a slow call (a model request can take minutes with retries) while
    printing a line every 30 seconds. Azure drops an operator's exec session
    that prints nothing for a couple of minutes, which ends the refresh."""
    import threading

    done = threading.Event()

    def beat():
        waited = 0
        while not done.wait(30):
            waited += 30
            print(f"      still waiting for the model ({waited} s)...", flush=True)

    ticker = threading.Thread(target=beat, daemon=True)
    ticker.start()
    try:
        return function(*args)
    finally:
        done.set()


def _link_card(cursor, run_id, card_key, card_id):
    """Record which stored card text belongs to this run's notice, so the
    page shows exactly that version even while a later run is writing."""
    cursor.execute("UPDATE dbo.run_cards SET card_id = ? WHERE run_id = ? AND card_key = ?",
                   (card_id, run_id, card_key[:60]))


def write_cards(cursor, run_id, started_by, kept_cards, profile_version):
    """Write a card for each kept item that does not already have an
    up-to-date one. Every request to the model is recorded, including
    failures. Returns (generated, reused, failed)."""
    generated = reused = failed = 0
    client = None
    for card in kept_cards:
        source_text = cards.build_source_text(card)
        digest = cards.source_hash(source_text)
        cursor.execute(
            "SELECT TOP 1 id FROM dbo.cards WHERE card_key = ? AND status = 'current' "
            "AND source_hash = ? ORDER BY id DESC",
            (card["card_key"], digest),
        )
        existing = cursor.fetchone()
        if existing:
            reused += 1
            _link_card(cursor, run_id, card["card_key"], existing[0])
            print(f"  {card['rank']:>2}. {card['card_key']}: unchanged, existing card kept.")
            continue

        if client is None:
            try:
                client = cards.make_client()
            except Exception as error:
                client_error = f"{type(error).__name__}: {error}"[:300]
                client = False
                print(f"  Model client could not be created ({client_error}); notices without "
                      f"reusable text will show their original advisory titles.")
        if client is False:
            failed += 1
            continue
        # A reply that is not valid JSON is retried once; both attempts are recorded.
        for attempt in (1, 2):
            outcome = _with_heartbeat(cards.generate, client, source_text)
            cursor.execute(_INSERT_GENERATION, (
                run_id, card["card_key"], started_by[:200], outcome["duration_ms"],
                outcome["status"], outcome["error"], cards.RULE_TEXT,
                profile_version[:100], cards.PROMPT_VERSION, digest, source_text,
                cards.SYSTEM_PROMPT, outcome["user_prompt"], cards.MODEL_DEPLOYMENT,
                outcome["model_reported"], outcome["raw_response"],
                outcome["input_tokens"], outcome["output_tokens"],
            ))
            generation_id = cursor.fetchone()[0]
            if outcome["status"] == "ok" or "cut off" in outcome["error"]:
                break
            if attempt == 1:
                print(f"  {card['rank']:>2}. {card['card_key']}: reply not usable "
                      f"(record {generation_id}); trying once more.")

        if outcome["status"] != "ok":
            # No AI text for this run: the page shows the original advisory
            # title, urgency and links from dbo.run_cards instead.
            failed += 1
            print(f"  {card['rank']:>2}. {card['card_key']}: FAILED ({outcome['error'][:120]}); "
                  f"the page will show the original advisory title.")
            continue

        fields = outcome["fields"]
        cursor.execute(
            "UPDATE dbo.cards SET status = 'superseded' WHERE card_key = ? AND status = 'current'",
            (card["card_key"],),
        )
        cursor.execute(_INSERT_CARD, (
            card["card_key"], card["kind"], digest, generation_id, run_id,
            cards.urgency_label(card), fields["headline"][:300],
            fields["what_happened"], fields["affects_us"], fields["what_to_do"],
            fields["technical"], "\n".join(cards.card_links(card)),
            ", ".join(member["cve_id"] for member in card["members"]),
        ))
        _link_card(cursor, run_id, card["card_key"], cursor.fetchone()[0])
        generated += 1
        print(f"  {card['rank']:>2}. {card['card_key']}: written "
              f"({outcome['input_tokens']} tokens in, {outcome['output_tokens']} out, "
              f"record {generation_id}).")
    return generated, reused, failed


def card_title(card):
    """The original, not AI-written, title of a notice."""
    first, count = card["members"][0], len(card["members"])
    if card["kind"] == "microsoft_monthly":
        fixes = "fix" if count == 1 else "fixes"
        if all(screening.is_exploited(member) for member in card["members"]):
            what = f"{count} {fixes} used in attacks"
        else:
            what = f"{count} {fixes}{'' if count == 1 else ' combined'}"
        return f"Microsoft {card.get('family_name') or 'monthly'} updates, {first['ms_release']}: {what}"
    if card["kind"] == "kev_group":
        return f"{first['vendor']} {first['product']}: {count} flaws used in attacks"
    if card["kind"] == "advisory" and count > 1:
        return f"{first.get('vendor_title') or first['title']} ({count} CVEs)"
    return f"{first['vendor']}: {first['title'] or first['product']}"


def load_older_msrc(since, known):
    """Fixes Microsoft reports as exploited in releases before the two that are
    always read, back to since. known: CVEs already read. A month that cannot
    be read does not stop the run. Returns (records, months read, months failed)."""
    records, found, failed = [], [], []
    known, usual = set(known), feeds.msrc_release_ids()
    for month in feeds.msrc_release_ids(since=since):
        if month in usual:
            continue
        try:
            loaded, read = feeds.load_msrc([month])
        except Exception as error:
            failed.append(month)
            print(f"  FAILED {month}: {type(error).__name__}: {error}")
            continue
        found += read
        fresh = [r for r in loaded if r["exploited"] == "1" and r["cve_id"] not in known]
        records += fresh
        known |= {r["cve_id"] for r in loaded}
    return records, found, failed


def no_action_rows(records, run_id):
    """This run's copy of the "No action needed" list: Microsoft items marked
    'Customer Action Required: No', matched or not. Kept with the run, so that
    the page's list agrees with its bulletins while a later refresh changes
    dbo.advisories. Items in the CISA catalog are left out: they are bulletins."""
    in_kev = {r["cve_id"] for r in records if r["source"] == feeds.SOURCE_KEV}
    return [
        (run_id, r["cve_id"][:30], (r["title"] or "")[:500], (r["vendor"] or "")[:200],
         (r["product"] or "")[:300], r["source"], 0, 1 if r["exploited"] == "1" else 0,
         (r["severity"] or "")[:20], r["cvss_base"] or "", r["date_published"] or "",
         "", "", "", 0, "", 0, 0, "", screening.NO_ACTION_NOTE)
        for r in records
        if r["source"] == feeds.SOURCE_MSRC and r["customer_action"] == "No" and r["cve_id"] not in in_kev
    ]


def gap_note(counts, room):
    """What the equipment list misses, in at most `room` characters: how many
    flaws used in attacks match no equipment, and which have known ransomware
    use. As many names as fit; the rest are counted."""
    text = (f" Flaws used in attacks that match no equipment in the catalogue: {counts['unmatched_exploited']}; "
            f"known ransomware use: ")
    names = counts["unmatched_ransomware"]
    for shown in range(len(names), -1, -1):
        rest = len(names) - shown
        listed = ", ".join(names[:shown] + ([f"{rest} {'more' if shown else 'of them'}"] if rest else [])) or "none"
        if len(text) + len(listed) + 1 <= room:
            return f"{text}{listed}."
    return ""


def screen_and_save(cursor, run_id):
    """Read every stored advisory, apply the device catalogue and the keep rule,
    and save what was considered. Returns (note, kept_cards, profile_version)."""
    profile = screening.load_catalogue()
    profile["profile_version"] = profile.get("catalogue_version", "device catalogue")
    records = read_stored(cursor)
    results, all_cards, counts = screening.screen(records, profile)
    kept_cards = [card for card in all_cards if card["in_ai_budget"]]
    rows = [
        (
            run_id, r["cve_id"][:30], (r["title"] or "")[:500],
            (r["vendor"] or "")[:200], (r["product"] or "")[:300],
            ", ".join(sorted(set(r["sources"])))[:100],
            1 if r["in_kev"] else 0, 1 if r["ms_exploited"] else 0,
            (r["severity"] or "")[:20], r["cvss_base"] or "", r["newest_date"] or "",
            r["profile_item_id"][:50], r["profile_item_name"][:200],
            r["matched_on"][:1000], 1 if r["passed_rule"] else 0,
            "; ".join(r["reasons"])[:300], int(r["rank"]), 1 if r["kept"] else 0,
            r["card_key"][:60], r["note"][:300],
        )
        for r in results
    ] + no_action_rows(records, run_id)
    for start in range(0, len(rows), BATCH_SIZE):
        cursor.executemany(_INSERT_RESULT, rows[start:start + BATCH_SIZE])

    # Notices for this run: metadata for every possible notice, refreshed
    # every run, and the category-and-maker pairs each one concerns.
    card_rows, tag_rows = [], []
    for card in all_cards:
        card_rows.append((
            run_id, card["card_key"][:60], card["rank"], card["kind"][:30], card["tier"],
            cards.urgency_label(card)[:100], card_title(card)[:500], card["newest_date"] or "",
            ", ".join(m["cve_id"] for m in card["members"]),
            "\n".join(cards.card_links(card)), "; ".join(card["reasons"])[:1000],
            "; ".join(card["categories"])[:1000], len(card["members"]),
            1 if card["in_ai_budget"] else 0,
        ))
        for category_id, maker_id in card["tags"]:
            tag_rows.append((run_id, card["card_key"][:60], category_id[:50], maker_id[:60]))
    for start in range(0, len(card_rows), BATCH_SIZE):
        cursor.executemany(_INSERT_RUN_CARD, card_rows[start:start + BATCH_SIZE])
    for start in range(0, len(tag_rows), BATCH_SIZE):
        cursor.executemany(_INSERT_TAG, tag_rows[start:start + BATCH_SIZE])

    note = (
        f"{counts['distinct_cves']} distinct vulnerabilities; "
        f"{counts['in_window']} published since {counts['cutoff']} "
        f"({profile['lookback_days']} days), or used in attacks and published since "
        f"{counts['exploited_cutoff']}; {counts['matched_profile']} matched "
        f"the device catalogue; {counts['passed_cves']} CVEs passed the keep rule "
        f"(and {counts['set_aside']} more would have, but Microsoft fixes them on its own side; they "
        f"are among the items under \"No action needed\"), "
        f"in {counts['cards_possible']} possible notices; {counts['cards']} selected for AI "
        f"writing (budget {profile.get('ai_budget', 45)}); any without AI text are shown "
        f"with their original advisory titles."
    )
    note += gap_note(counts, 1000 - len(note))      # screening_note holds 1000 characters
    cursor.execute(
        "UPDATE dbo.refresh_runs SET profile_version = ?, screening_note = ?, "
        "matched_count = ?, passed_count = ?, kept_count = ?, cards_count = ? "
        "WHERE id = ?",
        (profile["profile_version"][:100], note[:1000], counts["matched_profile"],
         counts["passed_rule"], counts["kept"], counts["cards"], run_id),
    )
    return note, kept_cards, profile["profile_version"]


def screen_and_write(cursor, run_id, started_by, with_cards):
    """Returns the number of notices written, or None with --no-cards."""
    note, kept_cards, profile_version = screen_and_save(cursor, run_id)
    print(f"  {note}")
    if not with_cards:
        print("Cards skipped (--no-cards).")
        return None
    print("Model check...")
    check = _with_heartbeat(cards.model_check)
    print(f"  {'ok' if check['ok'] else 'FAILED: ' + check.get('error', '')}")
    cursor.execute("UPDATE dbo.refresh_runs SET model_check = ? WHERE id = ?",
                   (json.dumps(check, ensure_ascii=False), run_id))
    print(f"Writing plain-language notices ({len(kept_cards)} in the AI budget)...")
    generated, reused, failed = write_cards(
        cursor, run_id, started_by, kept_cards, profile_version
    )
    print(f"  {generated} written, {reused} unchanged, {failed} failed.")
    return generated


def finish_run(cursor, run_id, written):
    """Close the run. Published: the page switches to this run's notices only
    now, when all of them have been written (or have failed and are shown with
    their original titles). Until here the run is marked 'running', so that no
    other can start. Returns the exit code."""
    if written is None:
        cursor.execute("UPDATE dbo.refresh_runs SET status = 'ok', finished_at = SYSUTCDATETIME() WHERE id = ?",
                       (run_id,))
        return EXIT_NOT_PUBLISHED
    cursor.execute(
        "UPDATE dbo.refresh_runs SET status = 'ok', finished_at = SYSUTCDATETIME(), "
        "cards_generated = ?, published_at = SYSUTCDATETIME() WHERE id = ?",
        (written, run_id),
    )
    return EXIT_PUBLISHED


def _row(record):
    values = []
    for field in feeds.FIELDS:
        value = record.get(field) or ""
        limit = _LIMITS.get(field)
        values.append(value[:limit] if limit else value)
    return tuple(values)


def connect_with_retry():
    """Connect, waiting for the serverless database to wake if it is paused."""
    from mssql_python import connect

    for attempt in range(1, CONNECT_ATTEMPTS + 1):
        try:
            return connect(CONNECTION_STRING)
        except Exception as error:
            if attempt == CONNECT_ATTEMPTS:
                raise
            print(f"  Database not reachable yet ({type(error).__name__}); "
                  f"waiting {CONNECT_WAIT_SECONDS} s (attempt {attempt} of {CONNECT_ATTEMPTS})...")
            time.sleep(CONNECT_WAIT_SECONDS)


def save_records(cursor, run_id, records):
    """Upsert records into dbo.advisories through the staging table.
    One row per source and CVE (the last one wins). Returns rows added."""
    unique = {}
    for record in records:
        unique[(record["source"], record["cve_id"][:30])] = record
    rows = [_row(record) for record in unique.values()]
    cursor.execute("DELETE FROM dbo.advisories_staging")
    for start in range(0, len(rows), BATCH_SIZE):
        cursor.executemany(_INSERT_STAGING, rows[start:start + BATCH_SIZE])
    cursor.execute("SELECT COUNT(*) FROM dbo.advisories")
    before = cursor.fetchone()[0]
    cursor.execute(_UPDATE_EXISTING, (run_id,))
    cursor.execute(_INSERT_NEW, (run_id, run_id))
    cursor.execute("SELECT COUNT(*) FROM dbo.advisories")
    after = cursor.fetchone()[0]
    cursor.execute("DELETE FROM dbo.advisories_staging")
    return after - before


def read_stored(cursor):
    cursor.execute(_SELECT_ADVISORIES)
    records = []
    for row in cursor.fetchall():
        record = {}
        for key, value in zip(_ADVISORY_KEYS, row):
            if value is None:
                record[key] = ""
            elif key == "exploited":
                record[key] = "1" if value else "0"
            else:
                record[key] = str(value)
        records.append(record)
    return records


def nvd_candidates(records, profile):
    """CVEs that will be screened in, have no score from any source, and have
    not been looked up before: the ones an NVD score would help rank."""
    cutoffs = screening.window_cutoffs(profile)
    looked_up = {r["cve_id"] for r in records if r["source"] == "nvd"}
    wanted = []
    for item in screening.merge_by_cve(records, screening.revision_floor(profile)):
        if (not screening.in_window(item, cutoffs) or item["cvss_base"] or item["cve_id"] in looked_up
                or not item["cve_id"].startswith("CVE-")):
            continue
        if item["customer_action"] == "No" and not item["in_kev"]:
            continue  # set aside by the screening, so a score would not be used
        if screening.match_catalogue(item, profile) and screening.rule_reasons(item):
            # CISA catalog and vendor items first; MS-ISAC-only items last.
            priority = 0 if item["in_kev"] else (1 if item["vendor_sources"] else 2)
            wanted.append((priority, item["newest_date"], item["cve_id"]))
    # Priority group first, then newest, then CVE number for a fixed order.
    wanted.sort(key=lambda w: w[2])
    wanted.sort(key=lambda w: w[1], reverse=True)
    wanted.sort(key=lambda w: w[0])
    return [cve for _, _, cve in wanted[:NVD_LOOKUPS_PER_RUN]]


def start_run(cursor, started_by):
    """Record a new run and return its id, or None when another is in
    progress. One statement checks and records, and holds the table while it
    does, so two starts at the same moment cannot both go ahead."""
    cursor.execute(
        "INSERT INTO dbo.refresh_runs (started_by) OUTPUT INSERTED.id "
        "SELECT ? WHERE NOT EXISTS (SELECT 1 FROM dbo.refresh_runs WITH (TABLOCKX, HOLDLOCK) "
        "WHERE status = 'running' AND started_at > DATEADD(minute, ?, SYSUTCDATETIME()))",
        (started_by[:200], -IN_PROGRESS_MINUTES),
    )
    row = cursor.fetchone()
    return row[0] if row else None


class Stopped(BaseException):
    """Azure asked the process to stop (a job stopped or timed out, or the app
    restarted). Not an Exception, so that no feed or notice handler takes it
    for a failure of its own and carries on."""


def _stop(signum, frame):
    raise Stopped("stopped by the system before it finished")


def run(started_by, screen_only=False, with_cards=True):
    """One refresh. Returns one of the EXIT_ codes."""
    if not CONNECTION_STRING:
        print("Not started: no database connection is configured (AZURE_SQL_CONNECTIONSTRING).")
        return EXIT_FAILED

    conn = connect_with_retry()
    conn.setautocommit(True)
    cursor = conn.cursor()

    run_id = start_run(cursor, started_by)
    if run_id is None:
        print(f"Not started: another refresh began less than {IN_PROGRESS_MINUTES} minutes ago and has not "
              f"finished. If it was cut off, try again when that time has passed.")
        conn.close()
        return EXIT_ALREADY_RUNNING
    print(f"Run {run_id} started by {started_by}.")

    try:
        if screen_only:
            print("Screening the advisories already stored (no download)...")
            written = screen_and_write(cursor, run_id, started_by, with_cards)
            cursor.execute("UPDATE dbo.refresh_runs SET note = ? WHERE id = ?",
                           ("Screening only; feeds not downloaded in this run.", run_id))
            code = finish_run(cursor, run_id, written)
            print(f"Run {run_id} finished.")
            return code

        print("Downloading the CISA KEV catalog...")
        kev = feeds.load_kev()
        print(f"  {len(kev)} entries.")

        print("Downloading Microsoft security update releases...")
        msrc, releases = feeds.load_msrc()
        print(f"  {len(msrc)} Microsoft-issued entries from {', '.join(releases) or 'no release'}.")

        profile = screening.load_catalogue()
        cutoff, exploited_cutoff = screening.window_cutoffs(profile)
        older, older_found, older_failed = load_older_msrc(exploited_cutoff, {r["cve_id"] for r in msrc})
        msrc += older
        print(f"  {len(older)} more reported exploited, from {', '.join(older_found) or 'no older release'}.")
        health = {
            "cisa_kev": {"name": "CISA Known Exploited Vulnerabilities", "count": len(kev), "ok": True, "note": ""},
            "msrc": {"name": "Microsoft security updates", "count": len(msrc), "ok": not older_failed,
                     "note": (", ".join(releases) or "no release found")
                             + (f"; could not read {', '.join(older_failed)}" if older_failed else "")},
        }
        vendor_records = []
        for source, name, loader in VENDOR_LOADERS:
            print(f"Downloading {name}...")
            try:
                # Vendors' own reports of attacks need the longer window.
                options = {}
                if source == "paloalto":
                    options["also"] = [r["cve_id"] for r in kev if r["vendor"].startswith("Palo Alto")
                                       and r["date_published"] >= exploited_cutoff]
                found, detail, complete = loader(cutoff if source == "msisac" else exploited_cutoff, **options)
                vendor_records.extend(found)
                # A feed cut short by the file limit is a problem too, not a detail.
                health[source] = {"name": name, "count": len(found), "ok": len(found) > 0 and complete,
                                  "note": detail}
                print(f"  {len(found)} records ({detail}).")
            except Exception as error:
                health[source] = {"name": name, "count": 0, "ok": False,
                                  "note": f"failed: {type(error).__name__}: {str(error)[:200]}"}
                print(f"  FAILED: {type(error).__name__}: {error}")

        # The downloads take several minutes, long enough for an idle database
        # connection to be dropped on the way, so save over a new one.
        try:
            conn.close()
        except Exception:
            pass
        conn = connect_with_retry()
        conn.setautocommit(True)
        cursor = conn.cursor()
        print("Saving to the database...")
        added = save_records(cursor, run_id, kev + msrc + vendor_records)
        cursor.execute("SELECT COUNT(*) FROM dbo.advisories")
        after = cursor.fetchone()[0]

        candidates = nvd_candidates(read_stored(cursor), profile)
        if candidates:
            print(f"Looking up {len(candidates)} severity scores at NIST NVD "
                  f"(about {round(len(candidates) * vendor_feeds.NVD_PAUSE_SECONDS)} s)...")
            try:
                nvd_records, detail = vendor_feeds.load_nvd_scores(candidates)
                added += save_records(cursor, run_id, nvd_records)
                health["nvd"] = {"name": "NIST NVD scores", "count": len(nvd_records),
                                 "ok": len(nvd_records) > 0 or not candidates, "note": detail}
                print(f"  {detail}.")
            except Exception as error:
                health["nvd"] = {"name": "NIST NVD scores", "count": 0, "ok": False,
                                 "note": f"failed: {type(error).__name__}"}
                print(f"  FAILED: {type(error).__name__}: {error}")
        else:
            health["nvd"] = {"name": "NIST NVD scores", "count": 0, "ok": True,
                             "note": "no new lookups needed"}

        problems = [h["name"] for h in health.values() if not h["ok"]]
        note = (f"MSRC releases: {', '.join(releases) or 'none found'}. "
                f"Feed problems: {', '.join(problems) if problems else 'none'}.")
        cursor.execute(
            "UPDATE dbo.refresh_runs SET kev_count = ?, msrc_count = ?, new_count = ?, note = ? "
            "WHERE id = ?",
            (len(kev), len(msrc), added, note, run_id),
        )
        try:
            cursor.execute("UPDATE dbo.refresh_runs SET feed_counts = ? WHERE id = ?",
                           (json.dumps(health)[:4000], run_id))
        except Exception:
            print("  (feed_counts column missing: run sql/005_vendor_feeds.sql)")
        print(f"  {added} new, {after} advisories in total. Feed problems: "
              f"{', '.join(problems) if problems else 'none'}.")

        # The feeds are saved now, whatever happens to a later step.
        print("Matching by CVE and screening against the device catalogue...")
        code = finish_run(cursor, run_id, screen_and_write(cursor, run_id, started_by, with_cards))
        print(f"Run {run_id} finished.")
        return code
    except (Exception, Stopped) as error:
        traceback.print_exc()
        try:
            cursor.execute(
                "UPDATE dbo.refresh_runs SET finished_at = SYSUTCDATETIME(), "
                "status = 'failed', note = ? WHERE id = ?",
                (f"{type(error).__name__}: {error}"[:2000], run_id),
            )
        except Exception:
            pass
        print(f"Run {run_id} failed.")
        return EXIT_FAILED
    finally:
        conn.close()


LOG_PATH = "/tmp/refresh.log"


def _log_finished(lines):
    return any(line.startswith("Not started:")
               or (line.startswith("Run ") and line.endswith((" finished.", " failed."))) for line in lines)


def start_detached(arguments):
    """Start the refresh as a background process inside the container and
    return at once. The operator's exec session can then close (or drop)
    without ending the run. Output goes to LOG_PATH; read it with --log."""
    import subprocess

    # Starting again must not wipe the log of a run that is still writing to it.
    try:
        with open(LOG_PATH) as log:
            busy = not _log_finished(log.read().splitlines())
        if busy and time.time() - os.path.getmtime(LOG_PATH) < 300:
            print("Not started: a refresh is still running here. Check it with:  python refresh.py --log")
            return EXIT_ALREADY_RUNNING
    except FileNotFoundError:
        pass

    command = [sys.executable, "-u", os.path.abspath(__file__), "--by", arguments.by]
    if arguments.screen_only:
        command.append("--screen-only")
    if arguments.no_cards:
        command.append("--no-cards")
    with open(LOG_PATH, "w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, start_new_session=True)
    print(f"Refresh started in the background (process {process.pid}).")
    print("Keep the app awake (min-replicas 1) until it finishes.")
    print("Check progress with:  python refresh.py --log")
    return 0


def show_log(lines=40):
    """Print the end of the background refresh log and whether it finished."""
    try:
        with open(LOG_PATH) as log:
            content = log.read().splitlines()
    except FileNotFoundError:
        print("No background refresh log on this replica (it may have restarted).")
        return 1
    for line in content[-lines:]:
        print(line)
    finished = _log_finished(content)
    print("\n[finished]" if finished else "\n[still running: check again in a minute]")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Refresh the advisory feeds.")
    parser.add_argument("--by", default=os.getenv("REFRESH_STARTED_BY", "operator (command line)"),
                        help="Who started this run; stored with the run record.")
    parser.add_argument("--screen-only", action="store_true",
                        help="Skip the download; re-screen what is already stored "
                             "(for example after editing device_catalogue.json).")
    parser.add_argument("--no-cards", action="store_true",
                        help="Do not call the model; stop after screening.")
    parser.add_argument("--detach", action="store_true",
                        help="Run in the background inside the container and return at once.")
    parser.add_argument("--log", action="store_true",
                        help="Show the end of the background refresh log.")
    arguments = parser.parse_args()
    if arguments.log:
        sys.exit(show_log())
    if arguments.detach:
        sys.exit(start_detached(arguments))
    # Show each line at once in the job's log, and close the run properly when
    # Azure stops the container.
    sys.stdout.reconfigure(line_buffering=True)
    signal.signal(signal.SIGTERM, _stop)
    sys.exit(run(arguments.by, arguments.screen_only, not arguments.no_cards))
