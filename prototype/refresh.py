"""Pull the public feeds and save them to Azure SQL Database.

Run inside the Azure container app, so it signs in to the database with the
app's managed identity:

    az containerapp exec -n vt-muni-cyber -g vt-muni-cyber-prototype \
        --command "python refresh.py"

Each run is recorded in dbo.refresh_runs (who started it, when, how many
advisories each source returned, and whether it succeeded).
"""
import argparse
import os
import sys
import traceback

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

import cards
import feeds
import screening

CONNECTION_STRING = os.getenv("AZURE_SQL_CONNECTIONSTRING", "")
BATCH_SIZE = 200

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
    "cve_list) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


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
            "SELECT COUNT(*) FROM dbo.cards WHERE card_key = ? AND status = 'current' "
            "AND source_hash = ?",
            (card["card_key"], digest),
        )
        if cursor.fetchone()[0] > 0:
            reused += 1
            print(f"  {card['rank']:>2}. {card['card_key']}: unchanged, existing card kept.")
            continue

        if client is None:
            client = cards.make_client()
        outcome = cards.generate(client, source_text)
        cursor.execute(_INSERT_GENERATION, (
            run_id, card["card_key"], started_by[:200], outcome["duration_ms"],
            outcome["status"], outcome["error"], cards.RULE_TEXT,
            profile_version[:100], cards.PROMPT_VERSION, digest, source_text,
            cards.SYSTEM_PROMPT, outcome["user_prompt"], cards.MODEL_DEPLOYMENT,
            outcome["model_reported"], outcome["raw_response"],
            outcome["input_tokens"], outcome["output_tokens"],
        ))
        generation_id = cursor.fetchone()[0]

        if outcome["status"] != "ok":
            failed += 1
            print(f"  {card['rank']:>2}. {card['card_key']}: FAILED ({outcome['error'][:120]})")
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
        generated += 1
        print(f"  {card['rank']:>2}. {card['card_key']}: written "
              f"({outcome['input_tokens']} tokens in, {outcome['output_tokens']} out, "
              f"record {generation_id}).")
    return generated, reused, failed


def screen_and_save(cursor, run_id):
    """Read every stored advisory, apply the town profile and the keep rule,
    and save what was considered. Returns (note, kept_cards, profile_version)."""
    profile = screening.load_profile()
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

    results, kept_cards, counts = screening.screen(records, profile)
    rows = [
        (
            run_id, r["cve_id"][:30], (r["title"] or "")[:500],
            (r["vendor"] or "")[:200], (r["product"] or "")[:300],
            ", ".join(sorted(set(r["sources"])))[:100],
            1 if r["in_kev"] else 0, 1 if r["ms_exploited"] else 0,
            (r["severity"] or "")[:20], r["cvss_base"] or "", r["newest_date"] or "",
            r["profile_item_id"][:50], r["profile_item_name"][:200],
            r["matched_on"][:200], 1 if r["passed_rule"] else 0,
            "; ".join(r["reasons"])[:300], int(r["rank"]), 1 if r["kept"] else 0,
            r["card_key"][:60], r["note"][:300],
        )
        for r in results
    ]
    for start in range(0, len(rows), BATCH_SIZE):
        cursor.executemany(_INSERT_RESULT, rows[start:start + BATCH_SIZE])

    note = (
        f"{counts['distinct_cves']} distinct vulnerabilities; "
        f"{counts['in_window']} published since {counts['cutoff']} "
        f"({profile['lookback_days']} days); {counts['matched_profile']} matched "
        f"the town profile; {counts['passed_rule']} passed the keep rule "
        f"({counts['set_aside']} set aside as fixed on Microsoft's side); "
        f"grouped into {counts['cards_possible']} cards; top {counts['cards']} "
        f"kept (limit {profile['max_cards']})."
    )
    cursor.execute(
        "UPDATE dbo.refresh_runs SET profile_version = ?, screening_note = ?, "
        "matched_count = ?, passed_count = ?, kept_count = ?, cards_count = ? "
        "WHERE id = ?",
        (profile["profile_version"][:100], note[:1000], counts["matched_profile"],
         counts["passed_rule"], counts["kept"], counts["cards"], run_id),
    )
    return note, kept_cards, profile["profile_version"]


def screen_and_write(cursor, run_id, started_by, with_cards):
    note, kept_cards, profile_version = screen_and_save(cursor, run_id)
    print(f"  {note}")
    if not with_cards:
        print("Cards skipped (--no-cards).")
        return
    print("Writing plain-language cards...")
    generated, reused, failed = write_cards(
        cursor, run_id, started_by, kept_cards, profile_version
    )
    cursor.execute(
        "UPDATE dbo.refresh_runs SET cards_generated = ? WHERE id = ?",
        (generated, run_id),
    )
    print(f"  {generated} written, {reused} unchanged, {failed} failed.")


def _row(record):
    values = []
    for field in feeds.FIELDS:
        value = record.get(field) or ""
        limit = _LIMITS.get(field)
        values.append(value[:limit] if limit else value)
    return tuple(values)


def run(started_by, screen_only=False, with_cards=True):
    if not CONNECTION_STRING:
        print("No database connection is configured (AZURE_SQL_CONNECTIONSTRING).")
        return 1

    from mssql_python import connect

    conn = connect(CONNECTION_STRING)
    conn.setautocommit(True)
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO dbo.refresh_runs (started_by) OUTPUT INSERTED.id VALUES (?)",
        (started_by[:200],),
    )
    run_id = cursor.fetchone()[0]
    print(f"Run {run_id} started by {started_by}.")

    try:
        if screen_only:
            print("Screening the advisories already stored (no download)...")
            screen_and_write(cursor, run_id, started_by, with_cards)
            cursor.execute(
                "UPDATE dbo.refresh_runs SET finished_at = SYSUTCDATETIME(), "
                "status = 'ok', note = ? WHERE id = ?",
                ("Screening only; feeds not downloaded in this run.", run_id),
            )
            print(f"Run {run_id} finished.")
            return 0

        print("Downloading the CISA KEV catalog...")
        kev = feeds.load_kev()
        print(f"  {len(kev)} entries.")

        print("Downloading Microsoft security update releases...")
        msrc, releases = feeds.load_msrc()
        print(f"  {len(msrc)} Microsoft-issued entries from {', '.join(releases) or 'no release'}.")

        rows = [_row(record) for record in kev + msrc]

        print("Saving to the database...")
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

        note = f"MSRC releases: {', '.join(releases) or 'none found'}."
        cursor.execute(
            "UPDATE dbo.refresh_runs SET finished_at = SYSUTCDATETIME(), "
            "status = 'ok', kev_count = ?, msrc_count = ?, new_count = ?, note = ? "
            "WHERE id = ?",
            (len(kev), len(msrc), after - before, note, run_id),
        )
        print(f"  {after - before} new, {after} advisories in total.")

        # Mark the run complete before the cards: the feeds are saved even
        # if a later step fails.
        print("Matching by CVE and screening against the town profile...")
        screen_and_write(cursor, run_id, started_by, with_cards)
        print(f"Run {run_id} finished.")
        return 0
    except Exception as error:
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
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Refresh the advisory feeds.")
    parser.add_argument("--by", default="operator (command line)",
                        help="Who started this run; stored with the run record.")
    parser.add_argument("--screen-only", action="store_true",
                        help="Skip the download; re-screen what is already stored "
                             "(for example after editing town_profile.json).")
    parser.add_argument("--no-cards", action="store_true",
                        help="Do not call the model; stop after screening.")
    arguments = parser.parse_args()
    sys.exit(run(arguments.by, arguments.screen_only, not arguments.no_cards))
