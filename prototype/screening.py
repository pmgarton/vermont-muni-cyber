"""Match advisories across sources and screen them against the town profile.

Pure functions: no database and no network here, so the rules can be tested
and read on their own.

The keep rule (agreed 2026-11):
    an item is kept when it matches the town profile
    AND (it is in the CISA KEV catalog
         OR Microsoft reports it as exploited
         OR Microsoft rates it Critical).

Vendor advisories (2026-12-20): Cisco, Fortinet and Palo Alto Networks items
are also kept when the vendor rates them Critical or High or says they are
exploited; MS-ISAC items when MS-ISAC rates the risk to small government
entities High. NIST NVD scores are used only for ranking.

Practical additions (2026-12-04):
    - only items published in the last `lookback_days` days are considered;
    - items Microsoft marks "Customer Action Required: No" (fixed on
      Microsoft's side, nothing for a town to do) are set aside, unless
      they are in the CISA KEV catalog;
    - Microsoft's own monthly fixes for the products listed in
      `microsoft_monthly_items` are combined into one card per monthly
      release, so a town gets one "install this month's updates" card
      instead of dozens of similar ones;
    - cards are ranked (known ransomware use or Microsoft-confirmed
      exploitation first, then other CISA KEV items, then the rest; within
      each group newest first, then highest severity score) and the top
      `max_cards` are kept.
"""
import json
import os
import re
from datetime import date, timedelta

PROFILE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "town_profile.json")

VENDOR_SOURCES = ("cisco", "fortinet", "paloalto")
VENDOR_NAMES = {"cisco": "Cisco", "fortinet": "Fortinet", "paloalto": "Palo Alto Networks"}
_SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def load_profile(path=PROFILE_PATH):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _has_term(term, text):
    """True when term appears in text as whole words, ignoring case."""
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])",
                     text, re.IGNORECASE) is not None


def merge_by_cve(records):
    """Combine the per-source rows for each CVE into one item.

    `records` are dictionaries with the advisory fields (source, cve_id,
    title, vendor, product, description, severity, exploited,
    date_published, cvss_base, source_url, ...). Values may be text.
    """
    items = {}
    records_by_cve = {}
    for record in records:
        records_by_cve.setdefault(record["cve_id"], []).append(record)
    for record in records:
        cve = record["cve_id"]
        item = items.setdefault(cve, {
            "cve_id": cve, "sources": [], "in_kev": False, "ms_exploited": False,
            "severity": "", "cvss_base": "", "title": "", "vendor": "",
            "product": "", "kev_description": "", "ms_description": "",
            "kev_date": "", "ms_date": "", "kev_due_date": "",
            "ransomware_use": "", "required_action": "", "links": [],
            "customer_action": "", "ms_release": "", "reference_notes": "",
            "vendor_sources": [], "vendor_severity": "", "vendor_score": "",
            "vendor_exploited": False, "vendor_date": "", "vendor_description": "",
            "vendor_title": "", "vendor_name": "", "advisory_id": "",
            "vendor_action": "", "msisac": None, "nvd_score": "", "nvd_severity": "",
            "nvd_date": "",
        })
        source = record["source"]
        item["sources"].append(source)
        exploited = str(record.get("exploited") or "") in ("1", "True", "true")
        link = record.get("source_url") or ""
        if link and link not in item["links"]:
            item["links"].append(link)
        if source == "cisa_kev":
            item["in_kev"] = True
            item["kev_date"] = str(record.get("date_published") or "")[:10]
            item["kev_due_date"] = str(record.get("due_date") or "")[:10]
            item["kev_description"] = record.get("description") or ""
            item["ransomware_use"] = record.get("ransomware_use") or ""
            item["required_action"] = record.get("required_action") or ""
            item["reference_notes"] = record.get("reference_notes") or ""
            # Microsoft's own wording wins for title and product when present.
            item["title"] = item["title"] or (record.get("title") or "")
            item["vendor"] = item["vendor"] or (record.get("vendor") or "")
            item["product"] = item["product"] or (record.get("product") or "")
        elif source == "msrc":
            item["ms_exploited"] = exploited
            item["severity"] = record.get("severity") or ""
            item["cvss_base"] = str(record.get("cvss_base") or "")
            item["ms_date"] = str(record.get("date_published") or "")[:10]
            item["ms_description"] = record.get("description") or ""
            item["customer_action"] = record.get("customer_action") or ""
            item["ms_release"] = record.get("source_release") or ""
            item["title"] = record.get("title") or item["title"]
            item["vendor"] = record.get("vendor") or item["vendor"]
            item["product"] = record.get("product") or item["product"]
        elif source in VENDOR_SOURCES:
            severity = record.get("severity") or ""
            if _SEVERITY_RANK.get(severity, 0) >= _SEVERITY_RANK.get(item["vendor_severity"], 0):
                item["vendor_severity"] = severity
                item["vendor_score"] = str(record.get("cvss_base") or "")
                item["vendor_name"] = record.get("vendor") or ""
                item["vendor_title"] = record.get("title") or ""
                item["vendor_description"] = record.get("description") or ""
                item["vendor_action"] = record.get("required_action") or ""
                item["advisory_id"] = record.get("source_release") or ""
            item["vendor_sources"].append(source)
            item["vendor_exploited"] = item["vendor_exploited"] or exploited
            item["vendor_date"] = max(item["vendor_date"], str(record.get("date_published") or "")[:10])
        elif source == "msisac":
            notes = record.get("reference_notes") or ""
            item["msisac"] = {
                "id": record.get("source_release") or "",
                "title": record.get("title") or "",
                "date": str(record.get("date_published") or "")[:10],
                "risk_small": record.get("severity") or "",
                "risk_note": notes,
                "summary": record.get("description") or "",
                "vendor": record.get("vendor") or "",
                "product": record.get("product") or "",
            }
        elif source == "nvd":
            item["nvd_score"] = str(record.get("cvss_base") or "")
            item["nvd_severity"] = record.get("severity") or ""
            item["nvd_date"] = str(record.get("date_published") or "")[:10]
    for item in items.values():
        # Wording: Microsoft first, then the vendor advisory, then CISA, then MS-ISAC.
        if "msrc" not in item["sources"] and item["vendor_sources"]:
            first = next(r for r in records_by_cve.get(item["cve_id"], [])
                         if r["source"] in VENDOR_SOURCES)
            item["title"] = first.get("title") or item["title"]
            item["vendor"] = first.get("vendor") or item["vendor"]
            item["product"] = first.get("product") or item["product"]
        if item["msisac"]:
            item["title"] = item["title"] or item["msisac"]["title"]
            item["vendor"] = item["vendor"] or item["msisac"]["vendor"]
            item["product"] = item["product"] or item["msisac"]["product"]
        if not item["cvss_base"]:
            item["cvss_base"] = item["vendor_score"] or item["nvd_score"]
        msisac_date = item["msisac"]["date"] if item["msisac"] else ""
        # NVD's date is when the CVE was published, not news of it, so it
        # does not count toward the lookback window.
        item["newest_date"] = max(item["kev_date"], item["ms_date"], item["vendor_date"], msisac_date)
    return list(items.values())


def match_profile(item, profile):
    """Return (profile_item_id, profile_item_name, matched_on) for the first
    profile entry this item matches, or None."""
    vendor = item.get("vendor") or ""
    text = f"{item.get('product') or ''} | {item.get('title') or ''}"
    # Exclusions also look at the descriptions, where details such as
    # "plugin for a web-hosting control panel" appear.
    wider = " | ".join([text, item.get("kev_description") or "", item.get("ms_description") or "",
                        item.get("vendor_description") or ""])
    for entry in profile["items"]:
        if any(_has_term(term, wider) for term in entry.get("exclude", [])):
            continue
        for rule in entry["rules"]:
            rule_vendor = rule.get("vendor")
            if rule_vendor and not _has_term(rule_vendor, vendor):
                continue
            terms = rule.get("terms")
            if not terms:
                return entry["id"], entry["name"], f"vendor {rule_vendor}"
            for term in terms:
                if _has_term(term, text):
                    return entry["id"], entry["name"], f"term '{term}'"
    return None


def rule_reasons(item):
    """The parts of the keep rule this item satisfies, as short labels."""
    reasons = []
    if item["in_kev"]:
        reasons.append("in CISA KEV")
    if item["ms_exploited"]:
        reasons.append("Microsoft reports exploited")
    if item["severity"] == "Critical":
        reasons.append("Microsoft rates Critical")
    if item.get("vendor_exploited"):
        reasons.append("vendor reports exploited")
    if item.get("vendor_severity") in ("Critical", "High"):
        reasons.append(f"vendor rates {item['vendor_severity']}")
    # MS-ISAC's rating covers a whole advisory. For Microsoft's own fixes it
    # would pull every fix in the monthly roll-up into the monthly notice, so
    # Microsoft items keep Microsoft's own rule (Critical or exploited).
    if (item.get("msisac") and item["msisac"]["risk_small"] == "High"
            and "msrc" not in item["sources"]):
        reasons.append("MS-ISAC rates High for small governments")
    return reasons


def _score(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


SERVICE_SIDE_NOTE = "set aside: Microsoft says no customer action is required"
SUPERSEDED_NOTE = "superseded: a newer Microsoft monthly release is shown; its updates include this fix"


def _card_sort(cards):
    """Most urgent tier first, then newest, then highest severity score.

    Tier 2: known ransomware use, or Microsoft or the vendor confirms exploitation.
    Tier 1: in the CISA Known Exploited Vulnerabilities catalog.
    Tier 0: everything else that passed the keep rule.
    """
    cards.sort(key=lambda c: c["card_key"])
    cards.sort(key=lambda c: c["top_score"], reverse=True)
    cards.sort(key=lambda c: c["newest_date"], reverse=True)
    cards.sort(key=lambda c: c["tier"], reverse=True)


def _newest_monthly_only(cards):
    """Keep only the newest Microsoft monthly card. Windows and Office updates
    are cumulative, so installing the newest release also installs the
    earlier months' fixes; showing two months would ask towns to do the same
    work twice. Items in older releases stay in the screening results with a
    note saying why they were not shown."""
    monthly = [c for c in cards if c["kind"] == "microsoft_monthly"]
    if len(monthly) < 2:
        return cards
    newest = max(monthly, key=lambda c: max(m["ms_date"] for m in c["members"]))
    for card in monthly:
        if card is not newest:
            for member in card["members"]:
                member["note"] = SUPERSEDED_NOTE
    return [c for c in cards if c["kind"] != "microsoft_monthly" or c is newest]


def build_cards(passed, profile):
    """Group the items that passed the keep rule into cards.

    Microsoft's monthly fixes for everyday products become one card per
    release (card_key 'microsoft-<release>'), and only the newest release's
    card is kept; every other item is its own card (card_key = the CVE id).
    """
    monthly_ids = set(profile.get("microsoft_monthly_items", []))
    groups = {}
    for item in passed:
        monthly = (
            "msrc" in item["sources"] and item["ms_release"]
            and item["profile_item_id"] in monthly_ids
        )
        advisory = item["advisory_id"] or (item["msisac"]["id"] if item["msisac"] else "")
        if monthly:
            key, kind = f"microsoft-{item['ms_release']}", "microsoft_monthly"
        elif advisory and not item["in_kev"] and "msrc" not in item["sources"]:
            # One vendor or MS-ISAC advisory often covers several CVEs; one card.
            key, kind = advisory, "advisory"
        else:
            key, kind = item["cve_id"], "single"
        card = groups.setdefault(key, {"card_key": key, "kind": kind, "members": []})
        card["members"].append(item)
    cards = list(groups.values())
    cards = _newest_monthly_only(cards)
    for card in cards:
        members = card["members"]
        members.sort(key=lambda m: m["cve_id"])
        members.sort(key=lambda m: _score(m["cvss_base"]), reverse=True)
        members.sort(key=lambda m: m["in_kev"] or m["ms_exploited"] or m["vendor_exploited"], reverse=True)
        card["exploited"] = any(m["in_kev"] or m["ms_exploited"] or m["vendor_exploited"] for m in members)
        if any(m["ransomware_use"] == "Known" or m["ms_exploited"] or m["vendor_exploited"]
               for m in members):
            card["tier"] = 2
        elif card["exploited"]:
            card["tier"] = 1
        else:
            card["tier"] = 0
        card["newest_date"] = max(m["newest_date"] for m in members)
        card["top_score"] = max(_score(m["cvss_base"]) for m in members)
        card["rank"] = 0
    _card_sort(cards)
    return cards


def screen(records, profile, today=None):
    """Apply the profile, the lookback window, the keep rule, the grouping
    into cards and the ranking.

    Returns (results, cards, counts).
      results: one dictionary per item that matched the profile inside the
               window, with passed_rule, reasons, card_key, rank (the rank of
               its card, 0 when not kept) and kept.
      cards:   the kept cards in rank order, each with its member items.
      counts:  a summary for the run record.
    """
    today = today or date.today()
    cutoff = (today - timedelta(days=int(profile["lookback_days"]))).isoformat()
    merged = merge_by_cve(records)

    in_window = [item for item in merged if item["newest_date"] >= cutoff]
    results = []
    set_aside = 0
    for item in in_window:
        match = match_profile(item, profile)
        if match is None:
            continue
        reasons = rule_reasons(item)
        service_side = item["customer_action"] == "No" and not item["in_kev"]
        if service_side and reasons:
            set_aside += 1
        result = dict(item)
        result.update(
            profile_item_id=match[0], profile_item_name=match[1],
            matched_on=match[2], reasons=reasons,
            passed_rule=bool(reasons) and not service_side,
            note=SERVICE_SIDE_NOTE if (service_side and reasons) else "",
            card_key="", rank=0, kept=False,
        )
        results.append(result)

    passed = [r for r in results if r["passed_rule"]]
    all_cards = build_cards(passed, profile)
    cards = all_cards[: int(profile["max_cards"])]
    for position, card in enumerate(cards, start=1):
        card["rank"] = position
        for member in card["members"]:
            member["rank"] = position
            member["kept"] = True
            member["card_key"] = card["card_key"]

    results.sort(key=lambda r: (not r["kept"], r["rank"], not r["passed_rule"], r["cve_id"]))
    counts = {
        "distinct_cves": len(merged),
        "in_window": len(in_window),
        "matched_profile": len(results),
        "passed_rule": len(passed),
        "set_aside": set_aside,
        "cards_possible": len(all_cards),
        "cards": len(cards),
        "kept": sum(1 for r in results if r["kept"]),
        "cutoff": cutoff,
    }
    return results, cards, counts
