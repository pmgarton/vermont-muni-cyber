"""Match advisories across sources and screen them against the device catalogue.

Pure functions: no database and no network here, so the rules can be tested
and read on their own.

The keep rule (agreed 2026-11):
    an item is kept when it matches the device catalogue
    AND (it is in the CISA KEV catalog
         OR Microsoft reports it as exploited
         OR Microsoft rates it Critical).

Vendor advisories (2026-12-20): Cisco, Fortinet and Palo Alto Networks items
are also kept when the vendor rates them Critical or High or says they are
exploited; MS-ISAC items when MS-ISAC rates the risk to small government
entities High. NIST NVD scores are used only for ranking.

Practical additions (2026-12-04, revised 2026-12-21):
    - only items published in the last `lookback_days` days are considered;
    - items Microsoft marks "Customer Action Required: No" (fixed on
      Microsoft's side, nothing for a town to do) are set aside, unless
      they are in the CISA KEV catalog;
    - each item is matched to every category-and-maker pair in the device
      catalogue that it names (device_catalogue.json);
    - Microsoft's own fixes are combined into one card per update family
      (Windows, Office, Exchange, Edge) and monthly release; an older release
      is dropped only when the newest one can be expected to include its
      fixes, and is always kept when it holds a fix known to be exploited
      (see _newest_monthly_only);
    - every card is ranked (known ransomware use or confirmed exploitation
      first, then other CISA KEV items, then the rest; within each group
      newest first, then highest severity score); `ai_budget` cards get an
      AI-written notice, chosen by allocate_ai_budget.
"""
import hashlib
import json
import os
import re
from datetime import date, timedelta

CATALOGUE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "device_catalogue.json")

VENDOR_SOURCES = ("cisco", "fortinet", "paloalto")
VENDOR_NAMES = {"cisco": "Cisco", "fortinet": "Fortinet", "paloalto": "Palo Alto Networks"}
_SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
# Whose wording wins when several sources describe the same CVE.
_SOURCE_PREFERENCE = {"msrc": 0, "cisco": 1, "fortinet": 2, "paloalto": 3, "cisa_kev": 4,
                      "msisac": 5, "nvd": 6}


def load_catalogue(path=CATALOGUE_PATH):
    """The device catalogue: categories, makers and their matching rules,
    presets and the run settings (lookback window, AI budget, display limit)."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


# Older callers use this name.
load_profile = load_catalogue


# Ordinary equipment nouns that may appear in the plural ("Routers").
# Product names such as Word or Edge must match exactly.
_PLURAL_NOUNS = {"router", "switch", "firewall", "access point", "printer", "gateway",
                 "appliance", "device", "nas", "mfp", "cpe"}


def _has_term(term, text):
    """True when term appears in text as whole words, ignoring case. Common
    equipment nouns also match their plural (-s or -es)."""
    plural = r"(?:e?s)?" if term.lower() in _PLURAL_NOUNS else ""
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(term) + plural + r"(?![A-Za-z0-9])",
                     text, re.IGNORECASE) is not None


def _has_prefix(prefix, text):
    """True when a word in text starts with prefix and continues as a model
    name, for example 'MX' in 'MX64' or 'FortiSwitch' in 'FortiSwitchOS'.
    Short letter prefixes (four letters or fewer, such as MX, RV, GS, NAS)
    must be followed directly by a digit, so 'MX record', 'MRA' or 'GSM' do
    not match. Short prefixes ending in a digit (three characters or fewer,
    such as T4 or J1) also need another digit, so 'T46S' matches and a bare
    'T4' does not. A prefix ending in '-' (such as RT-) is followed by anything."""
    if (prefix[-1].isalpha() and len(prefix) <= 4) or (prefix[-1].isdigit() and len(prefix) <= 3):
        rest = r"\d[A-Za-z0-9-]*"
    else:
        rest = r"[A-Za-z0-9-]*"
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(prefix) + rest,
                     text, re.IGNORECASE) is not None


_REVISED = re.compile(r"\bRevised: (\d{4}-\d{2}-\d{2})")


def revised_date(record):
    """The date the vendor last revised the advisory, or ''."""
    found = _REVISED.search(record.get("reference_notes") or "")
    return found.group(1) if found else ""


def revision_floor(profile, today=None):
    """The oldest first publication date for which a later revision counts."""
    today = today or date.today()
    return (today - timedelta(days=int(profile.get("revision_lookback_days", 365)))).isoformat()


def merge_by_cve(records, revisions_since="9999"):
    """Combine the per-source rows for each CVE into one item.

    revisions_since: a vendor's revision date counts toward newest_date only
    for a flaw the vendor reports as exploited and CISA does not list, in an
    advisory first published on or after this date (see revision_floor). For a
    flaw in the CISA catalog the day CISA added it is the news; a later edit is
    not. By default no revision counts.

    `records` are dictionaries with the advisory fields (source, cve_id,
    title, vendor, product, description, severity, exploited,
    date_published, cvss_base, source_url, ...). Values may be text.
    """
    items = {}
    records_by_cve = {}
    # A fixed order, so the same data always gives the same result whatever
    # order the database returns rows in.
    records = sorted(records, key=lambda r: (r["cve_id"], _SOURCE_PREFERENCE.get(r["source"], 9), r["source"]))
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
            "vendor_exploited": False, "vendor_date": "", "vendor_revised": "", "vendor_description": "",
            "vendor_title": "", "vendor_name": "", "advisory_id": "",
            "vendor_action": "", "msisac": None, "nvd_score": "", "nvd_severity": "",
            "nvd_date": "", "variants": [], "vendor_advisories": [], "vendor_exploited_by": [],
        })
        source = record["source"]
        item["sources"].append(source)
        exploited = str(record.get("exploited") or "") in ("1", "True", "true")
        # Each source's own evidence, kept together so matching and the text
        # given to the model never attribute one source's words to another.
        variant = {
            "source": source, "vendor": record.get("vendor") or "",
            "product": record.get("product") or "", "title": record.get("title") or "",
            "description": record.get("description") or "",
            "severity": record.get("severity") or "", "score": str(record.get("cvss_base") or ""),
            "exploited": exploited, "date": str(record.get("date_published") or "")[:10],
            "advisory_id": record.get("source_release") or "",
            "action": record.get("required_action") or "",
        }
        item["variants"].append(variant)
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
            if (not item["vendor_sources"]
                    or _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(item["vendor_severity"], 0)):
                item["vendor_severity"] = severity
                item["vendor_score"] = str(record.get("cvss_base") or "")
                item["vendor_name"] = record.get("vendor") or ""
                item["vendor_title"] = record.get("title") or ""
                item["vendor_description"] = record.get("description") or ""
                item["vendor_action"] = record.get("required_action") or ""
                item["advisory_id"] = record.get("source_release") or ""
            item["vendor_sources"].append(source)
            item["vendor_advisories"].append(variant)
            item["vendor_exploited"] = item["vendor_exploited"] or exploited
            if exploited and variant["vendor"] not in item["vendor_exploited_by"]:
                item["vendor_exploited_by"].append(variant["vendor"] or VENDOR_NAMES.get(source, source))
            item["vendor_date"] = max(item["vendor_date"], variant["date"])
            if exploited and variant["date"] >= revisions_since:
                item["vendor_revised"] = max(item["vendor_revised"], revised_date(record))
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
            # The same vendor advisory that supplies the vendor rating (highest
            # rating, ties broken by the fixed source order) supplies the wording.
            primary = next((v for v in item["vendor_advisories"] if v["advisory_id"] == item["advisory_id"]
                            and (v["vendor"] or "") == item["vendor_name"]), item["vendor_advisories"][0])
            item["title"] = primary["title"] or item["title"]
            item["vendor"] = primary["vendor"] or item["vendor"]
            item["product"] = primary["product"] or item["product"]
        if item["msisac"]:
            item["title"] = item["title"] or item["msisac"]["title"]
            item["vendor"] = item["vendor"] or item["msisac"]["vendor"]
            item["product"] = item["product"] or item["msisac"]["product"]
        if not item["cvss_base"]:
            item["cvss_base"] = item["vendor_score"] or item["nvd_score"]
        msisac_date = item["msisac"]["date"] if item["msisac"] else ""
        # NVD's date is when the CVE was published, not news of it, so it
        # does not count toward the lookback window.
        item["newest_date"] = max(item["kev_date"], item["ms_date"], item["vendor_date"],
                                  "" if item["in_kev"] else item["vendor_revised"], msisac_date)
    return list(items.values())


def _match_texts(item):
    """One (vendors, names, wider) triple per source that describes the item.
    Each source is matched on its own vendor, product, title and description,
    so a vendor named by one source is never combined with product words from
    another. Items built without per-source records fall back to one triple."""
    triples = []
    for variant in item.get("variants") or []:
        if variant["source"] == "nvd":
            continue  # scores only; NVD records carry no vendor or product here
        names = f"{variant['product']} | {variant['title']}"
        triples.append((variant["vendor"], names, f"{names} | {variant['description']}"))
    if not triples:
        msisac = item.get("msisac") or {}
        names = " | ".join(filter(None, [item.get("product"), item.get("title")]))
        descriptions = " | ".join(filter(None, [item.get("kev_description"), item.get("ms_description"),
                                                item.get("vendor_description"), msisac.get("summary")]))
        triples.append((item.get("vendor") or "", names, f"{names} | {descriptions}"))
    return triples


def _rule_evidence(rule, vendors, names, wider):
    """The evidence for one matching rule, or '' when it does not match."""
    rule_vendor = rule.get("vendor")
    if rule_vendor and not _has_term(rule_vendor, vendors):
        return ""
    if any(_has_term(term, wider) for term in rule.get("exclude", [])):
        return ""
    if any(_has_prefix(prefix, wider) for prefix in rule.get("exclude_prefixes", [])):
        return ""
    # exclude_names: checked against the product and title only, so a passing
    # mention in a description cannot remove a strong product match.
    if any(_has_term(term, names) for term in rule.get("exclude_names", [])):
        return ""
    if any(_has_prefix(prefix, names) for prefix in rule.get("exclude_name_prefixes", [])):
        return ""
    terms = rule.get("terms")
    prefixes = rule.get("prefixes")
    if not terms and not prefixes:
        return f"vendor {rule_vendor}"
    where = wider if rule.get("also_description") else names
    label = f"{rule_vendor} " if rule_vendor else ""
    for term in terms or []:
        if _has_term(term, where):
            return f"{label}'{term}'"
    for prefix in prefixes or []:
        if _has_prefix(prefix, where):
            return f"{label}'{prefix}...'"
    return ""


def match_catalogue(item, catalogue):
    """Every category-and-maker pair this item matches, in catalogue order.

    Returns a list of dictionaries: category_id, category_name, maker_id,
    maker_name, coverage, evidence. An item can match several pairs (for
    example a Cisco advisory naming both firewall and Wi-Fi products); the
    pairs are kept together so a selection matches only what was named.
    """
    triples = _match_texts(item)
    matches = []
    for category in catalogue["categories"]:
        usable = [tr for tr in triples
                  if not any(_has_term(term, tr[2]) for term in category.get("exclude", []))]
        if not usable:
            continue
        for maker in category["makers"]:
            for rule in maker["rules"]:
                evidence = ""
                for vendors, names, wider in usable:
                    evidence = _rule_evidence(rule, vendors, names, wider)
                    if evidence:
                        break
                if evidence:
                    matches.append({
                        "category_id": category["id"], "category_name": category["name"],
                        "maker_id": maker["id"], "maker_name": maker["name"],
                        "coverage": maker.get("coverage", "indirect"), "evidence": evidence,
                    })
                    break
    # Some Hyper-V parts are in ordinary Windows computers, so a Hyper-V flaw
    # used in attacks concerns offices that chose only Windows as well.
    pairs = {(m["category_id"], m["maker_id"]) for m in matches}
    if ("virtualisation", "microsoft-hyperv") in pairs and is_exploited(item):
        for category in catalogue["categories"]:
            for maker in category["makers"]:
                pair = (category["id"], maker["id"])
                if pair == ("windows", "microsoft-windows") and pair not in pairs:
                    matches.append({
                        "category_id": category["id"], "category_name": category["name"],
                        "maker_id": maker["id"], "maker_name": maker["name"],
                        "coverage": maker.get("coverage", "indirect"), "evidence": "Hyper-V flaw used in attacks",
                    })
    return matches


def match_profile(item, catalogue):
    """First match as (category_id, category_name, evidence), or None.
    Kept for callers that need one label."""
    matches = match_catalogue(item, catalogue)
    if not matches:
        return None
    first = matches[0]
    return first["category_id"], first["category_name"], first["evidence"]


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
        reasons.append(f"{' and '.join(item.get('vendor_exploited_by') or ['vendor'])} reports exploited")
    if item.get("vendor_severity") in ("Critical", "High"):
        reasons.append(f"{item.get('vendor_name') or 'vendor'} rates {item['vendor_severity']}")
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
# Marks the rows that keep a run's own copy of the page's "No action needed" list.
NO_ACTION_NOTE = "no action needed: Microsoft says no customer action is required"
SUPERSEDED_NOTE = ("superseded: a newer Microsoft monthly release covering the same products is shown; "
                   "updates within this family are normally cumulative")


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


MICROSOFT_FAMILIES = {
    "windows": "Windows",
    "office": "Office and Microsoft 365",
    "exchange": "Exchange Server",
    "browsers": "Microsoft Edge",
    "hyperv": "Hyper-V",
}
_MS_SEPARATE = ["Defender", "Entra", "Azure", "Android", "iOS", "macOS", "Mac", "SDK",
                "Agents", "Linux"]
_OFFICE_TERMS = ["Office", "Excel", "Word", "Outlook", "PowerPoint", "OneNote", "Microsoft Access",
                 "Teams", "Microsoft 365", "OneDrive"]


def microsoft_family(item):
    """The Microsoft update family a Microsoft-issued fix belongs to, decided
    from Microsoft's own product family and title, not from catalogue order.
    Hyper-V is its own family, because it mostly concerns offices with virtual
    servers. Returns '' for products updated on their own schedule; such fixes stay
    as separate notices."""
    if "msrc" not in item["sources"] or not item.get("ms_release"):
        return ""
    product = item.get("product") or ""
    title = item.get("title") or ""
    both = f"{product} | {title}"
    # Products updated on their own schedule, or not clearly part of the
    # cumulative desktop updates, stay as separate notices.
    if any(_has_term(term, both) for term in _MS_SEPARATE):
        return ""
    if _has_term("Hyper-V", both):
        return "hyperv"
    if _has_term("Exchange Server", title):
        return "exchange"
    if product == "Browser" or _has_term("Edge", title):
        return "browsers"
    if product == "Microsoft Office" or any(_has_term(term, title) for term in _OFFICE_TERMS):
        return "office"
    if product in ("Windows", "ESU") or product.startswith("Windows") or _has_term("Windows", title):
        return "windows"
    return ""


# Families whose monthly updates are cumulative for the whole family: the
# Windows cumulative update, Edge, and Exchange security updates. Office is
# not treated as one block: an Office release supersedes an older one only
# when it covers every Office application the older release fixed, because
# some Office installations are updated application by application.
CUMULATIVE_FAMILIES = {"windows", "browsers", "exchange"}


# Office applications named in Microsoft's titles, normalised. A title that
# names none of them (for example "Microsoft Office Remote Code Execution")
# is generic: the code cannot tell what it covers.
_OFFICE_APPS = [
    ("Excel", "Excel"), ("Word", "Word"), ("Outlook", "Outlook"), ("PowerPoint", "PowerPoint"),
    ("OneNote", "OneNote"), ("Microsoft Access", "Access"), ("Office Access", "Access"),
    ("Visio", "Visio"), ("Publisher", "Publisher"), ("Teams", "Teams"), ("OneDrive", "OneDrive"),
]


_APP_WORDS = r"(?:Excel|Word|Outlook|PowerPoint|OneNote|Visio|Publisher)"
_ACCESS_IN_LIST = re.compile(
    r"\b" + _APP_WORDS + r"(?:\s*,\s*" + _APP_WORDS + r")*\s*(?:,|and|&)\s*(?:Microsoft\s+)?Access\b"
    r"|\bAccess\s*(?:,|and|&)\s*(?:Microsoft\s+)?" + _APP_WORDS + r"\b", re.IGNORECASE)


def _office_apps(card):
    """(applications, generic): the Office applications this card's fixes
    name, and whether any fix names none. "Access" counts as the application
    only as "Microsoft Access", "Office Access" or in a list of applications
    ("Excel and Access"), never as the security word ("Unauthorized Access")."""
    apps, generic = set(), False
    for member in card["members"]:
        title = member.get("title") or ""
        found = {name for term, name in _OFFICE_APPS if _has_term(term, title)}
        if _ACCESS_IN_LIST.search(title):
            found.add("Access")
        apps |= found
        generic = generic or not found
    return apps, generic


_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _release_order(card):
    """Order Microsoft releases by their release month ('2026-Dec'), falling
    back to the newest fix date when the release name cannot be read."""
    release = card["members"][0].get("ms_release") or ""
    year, _, month = release.partition("-")
    if year.isdigit() and month in _MONTHS:
        return (int(year), _MONTHS.index(month) + 1)
    newest = max(str(m["ms_date"] or "") for m in card["members"])
    if len(newest) >= 7 and newest[:4].isdigit() and newest[5:7].isdigit():
        return (int(newest[:4]), int(newest[5:7]))
    return (0, 0)


def _covers(newer, older):
    """True only when the newer release can be expected to include the older
    one's fixes. Uncertain coverage counts as not covered."""
    if older["family"] in CUMULATIVE_FAMILIES:
        return True
    if older["family"] != "office":
        return False
    older_apps, older_generic = _office_apps(older)
    newer_apps, _ = _office_apps(newer)
    return bool(older_apps) and not older_generic and older_apps <= newer_apps


def _newest_monthly_only(cards):
    """Keep only the newest Microsoft monthly card for each product family,
    where the newer release can be expected to include the older fixes.

    Windows, Edge and Exchange updates are cumulative within the family, so
    an older release is superseded by the newest one. An Office release
    supersedes an older one only when it covers every Office application the
    older one fixed. An older release that holds a fix known to be exploited
    always stays visible: the code has no proof that the newer release
    replaces that fix. A kept older release carries newer_release, so its
    notice asks the IT vendor to confirm the latest updates cover its fixes.
    Items in superseded releases stay in the screening results with a note."""
    newest = {}
    for card in cards:
        if card["kind"] != "microsoft_monthly":
            continue
        order = _release_order(card)
        family = card["family"]
        if family not in newest or order > newest[family][0]:
            newest[family] = (order, card)
    # Two releases of one family that resolve to the same month cannot be put
    # in order reliably: keep every release of that family.
    tied = {family for family, (order, chosen) in newest.items()
            if sum(1 for c in cards if c["kind"] == "microsoft_monthly" and c["family"] == family
                   and _release_order(c) == order) > 1}
    kept = []
    for card in cards:
        if card["kind"] != "microsoft_monthly":
            kept.append(card)
            continue
        latest = newest[card["family"]][1]
        if card is latest or card["family"] in tied:
            kept.append(card)
            continue
        exploited = any(m["in_kev"] or m["ms_exploited"] for m in card["members"])
        covered = _covers(latest, card)
        if exploited or not covered:
            card["newer_release"] = latest["members"][0]["ms_release"]
            kept.append(card)
        else:
            for member in card["members"]:
                member["note"] = SUPERSEDED_NOTE
    return kept


def _kev_group_key(item):
    """One key for CISA-only flaws in the same product, for the same equipment,
    added to the catalog on the same day. At most 60 characters."""
    pairs = sorted((m["category_id"], m["maker_id"]) for m in item["matches"])
    exact = json.dumps([item["vendor"], item["product"], pairs])
    name = re.sub(r"[^a-z0-9]+", "-", f"{item['vendor']} {item['product']}".lower()).strip("-")[:32]
    return f"kev-{name}-{hashlib.sha256(exact.encode('utf-8')).hexdigest()[:8]}-{item['kev_date'][:10]}"


def is_exploited(item):
    """CISA, Microsoft or the vendor says the flaw has been used in attacks."""
    return bool(item["in_kev"] or item["ms_exploited"] or item["vendor_exploited"])


def window_cutoffs(profile, today=None):
    """(general, exploited): the oldest dates considered. Flaws known to be used
    in attacks stay longer, because an office that missed the update is still
    exposed."""
    today = today or date.today()
    general = int(profile["lookback_days"])
    exploited = max(general, int(profile.get("exploited_lookback_days", general)))
    return tuple((today - timedelta(days=days)).isoformat() for days in (general, exploited))


def in_window(item, cutoffs):
    """An attacked flaw with no date at all is kept: better shown than lost."""
    general, exploited = cutoffs
    if is_exploited(item):
        return not item["newest_date"] or item["newest_date"] >= exploited
    return item["newest_date"] >= general


def build_cards(passed, profile):
    """Group the items that passed the keep rule into cards.

    Microsoft's own fixes become one card per product family and monthly
    release (card_key 'microsoft-<category>-<release>', for example
    microsoft-windows-2026-Dec); older releases are dropped only as
    _newest_monthly_only allows. A vendor or MS-ISAC advisory covering several
    CVEs is one card. Flaws known only from the CISA catalog are one card when
    they are in the same product, concern the same equipment and were added on
    the same day.
    Every other item is its own card (card_key = the CVE id). Each card
    carries the category-and-maker pairs of its members.
    """
    groups = {}
    for item in passed:
        family = microsoft_family(item)
        monthly = bool(family)
        advisory = item["advisory_id"] or (item["msisac"]["id"] if item["msisac"] else "")
        if monthly:
            key, kind = f"microsoft-{family}-{item['ms_release']}", "microsoft_monthly"
        elif advisory and not item["in_kev"] and "msrc" not in item["sources"]:
            # One vendor or MS-ISAC advisory often covers several CVEs; one card.
            key, kind = advisory, "advisory"
        elif item["in_kev"] and not item["vendor_sources"] and "msrc" not in item["sources"]:
            key, kind = _kev_group_key(item), "kev_group"
        else:
            key, kind = item["cve_id"], "single"
        card = groups.setdefault(key, {"card_key": key, "kind": kind, "members": [],
                                       "family": family,
                                       "family_name": MICROSOFT_FAMILIES.get(family, "")})
        card["members"].append(item)
    cards = list(groups.values())
    for card in cards:
        if card["kind"] == "kev_group" and len(card["members"]) == 1:
            card["kind"], card["card_key"] = "single", card["members"][0]["cve_id"]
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
        pairs, categories = [], []
        for member in members:
            for match in member["matches"]:
                pair = (match["category_id"], match["maker_id"])
                if pair not in pairs:
                    pairs.append(pair)
                if match["category_name"] not in categories:
                    categories.append(match["category_name"])
        card["tags"] = pairs
        card["categories"] = categories
        card["reasons"] = []
        for member in members:
            for reason in member["reasons"]:
                if reason not in card["reasons"]:
                    card["reasons"].append(reason)
    _card_sort(cards)
    return cards


def own_reader(tags, catalogue):
    """Who looks after the equipment a card concerns, when the catalogue names
    the same person for all of it ("who"); '' means the usual IT vendor."""
    named = {category["id"]: category.get("who", "") for category in catalogue.get("categories", [])}
    people = {named.get(category_id, "") for category_id, _ in tags}
    return people.pop() if len(people) == 1 else ""


def allocate_ai_budget(cards, budget, display_limit, recent_from=""):
    """Choose which cards get an AI-written notice, within the budget.

    Order of choice: the overall top cards (so the default view is always
    written), every "Act now" card whatever its date, every other card known to
    be exploited and dated on or after recent_from, the most urgent card in
    each category, the most urgent card for each category-and-maker pair, then the rest by rank. Cards outside the budget are still listed
    on the page with their original advisory title and link."""
    chosen = []

    def add(card):
        if len(chosen) < budget and card["card_key"] not in chosen:
            chosen.append(card["card_key"])

    for card in cards[:display_limit]:
        add(card)
    for card in cards:
        if card["tier"] == 2:
            add(card)
    for card in cards:
        if card["exploited"] and card["newest_date"] >= recent_from:
            add(card)
    seen_categories, seen_pairs = set(), set()
    for card in cards:
        for category in {pair[0] for pair in card["tags"]} - seen_categories:
            seen_categories.add(category)
            add(card)
    for card in cards:
        for pair in set(card["tags"]) - seen_pairs:
            seen_pairs.add(pair)
            add(card)
    for card in cards:
        add(card)
    chosen = set(chosen)
    for card in cards:
        card["in_ai_budget"] = card["card_key"] in chosen
    return sum(1 for card in cards if card["in_ai_budget"])


def screen(records, profile, today=None):
    """Apply the profile, the lookback window, the keep rule, the grouping
    into cards and the ranking.

    Returns (results, cards, counts).
      results: one dictionary per item that matched the profile inside the
               window, with passed_rule, reasons, card_key, rank (the rank of
               its card, 0 when not kept) and kept.
      cards:   every card in rank order, each with its member items, tags
               (category-and-maker pairs) and in_ai_budget.
      counts:  a summary for the run record.
    """
    cutoffs = window_cutoffs(profile, today)
    merged = merge_by_cve(records, revision_floor(profile, today))

    considered = [item for item in merged if in_window(item, cutoffs)]
    results = []
    set_aside = 0
    unmatched = []      # used in attacks, but in no product of the catalogue
    for item in considered:
        matches = match_catalogue(item, profile)
        if not matches:
            if is_exploited(item):
                unmatched.append(item)
            continue
        first = matches[0]
        match = (first["category_id"], first["category_name"],
                 "; ".join(f"{m['category_id']}/{m['maker_id']} ({m['evidence']})" for m in matches))
        reasons = rule_reasons(item)
        service_side = item["customer_action"] == "No" and not item["in_kev"]
        if service_side and reasons:
            set_aside += 1
        result = dict(item)
        result.update(
            profile_item_id=match[0], profile_item_name=match[1],
            matched_on=match[2], matches=matches, reasons=reasons,
            passed_rule=bool(reasons) and not service_side,
            note=SERVICE_SIDE_NOTE if (service_side and reasons) else "",
            card_key="", rank=0, kept=False,
        )
        results.append(result)

    passed = [r for r in results if r["passed_rule"]]
    all_cards = build_cards(passed, profile)
    # Microsoft releases partly older than the normal window: their other
    # fixes are left out, and the text given to the model must say so.
    aged = {(microsoft_family(item), item["ms_release"]) for item in merged
            if item["ms_release"] and item["ms_date"] and item["ms_date"] < cutoffs[0]}
    for card in all_cards:
        card["older_fixes_left_out"] = (card["kind"] == "microsoft_monthly"
                                        and (card["family"], card["members"][0]["ms_release"]) in aged)
    written = allocate_ai_budget(all_cards, int(profile.get("ai_budget", 50)),
                                 int(profile.get("display_limit", 10)), cutoffs[0])
    for position, card in enumerate(all_cards, start=1):
        card["rank"] = position
        card["who"] = own_reader(card["tags"], profile)
        for member in card["members"]:
            member["rank"] = position
            member["kept"] = card["in_ai_budget"]
            member["card_key"] = card["card_key"]
    cards = all_cards

    results.sort(key=lambda r: (not r["kept"], r["rank"], not r["passed_rule"], r["cve_id"]))
    counts = {
        "distinct_cves": len(merged),
        "in_window": len(considered),
        "matched_profile": len(results),
        "passed_rule": len(passed),
        "set_aside": set_aside,
        "cards_possible": len(all_cards),
        "cards": written,
        "passed_cves": len(passed),
        "kept": sum(1 for r in results if r["kept"]),
        "cutoff": cutoffs[0],
        "exploited_cutoff": cutoffs[1],
        "unmatched_exploited": len(unmatched),
        "unmatched_ransomware": sorted(
            f"{item['vendor']} {item['product']}"[:60] + f" ({item['cve_id']})"
            for item in unmatched if item["ransomware_use"] == "Known"),
    }
    return results, cards, counts
