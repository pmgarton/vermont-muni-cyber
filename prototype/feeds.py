"""Read public security feeds into one common shape.

Two sources, both public and marked for unrestricted sharing:
  - CISA Known Exploited Vulnerabilities (KEV) catalog
  - Microsoft Security Response Center (MSRC) monthly security update release

Each function returns a list of dictionaries with the same keys (see FIELDS),
all values as text, so the two sources can be stored and compared together.
Nothing here touches the database.
"""
import html
import json
import re
import urllib.error
import urllib.request
from datetime import date

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MSRC_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{release}"
USER_AGENT = "vt-muni-cyber-prototype/0.1 (public advisory reader)"

SOURCE_KEV = "cisa_kev"
SOURCE_MSRC = "msrc"

FIELDS = [
    "source", "cve_id", "title", "vendor", "product", "description",
    "severity", "exploited", "publicly_disclosed", "exploit_assessment",
    "ransomware_use", "date_published", "due_date", "cvss_base",
    "required_action", "reference_notes", "source_url", "source_release",
    "customer_action",
]

_SEVERITY_ORDER = {"Critical": 4, "Important": 3, "Moderate": 2, "Low": 1}
_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
_TAG = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")


def fetch_json(url, timeout=120):
    """Download a URL and parse it as JSON. Returns None if the page does not
    exist (HTTP 404); raises on any other failure."""
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def _clean(text):
    """Plain text from a value that may hold HTML."""
    if not text:
        return ""
    return _SPACE.sub(" ", html.unescape(_TAG.sub(" ", str(text)))).strip()


def _blank_record():
    return {field: "" for field in FIELDS}


def parse_kev(catalog):
    """CISA KEV catalog (parsed JSON) to common records. Every entry in this
    catalog is, by definition, known to be exploited."""
    release = str(catalog.get("catalogVersion", ""))
    records = []
    for item in catalog.get("vulnerabilities", []):
        cve = (item.get("cveID") or "").strip()
        if not cve:
            continue
        record = _blank_record()
        record.update(
            source=SOURCE_KEV,
            cve_id=cve,
            title=_clean(item.get("vulnerabilityName")),
            vendor=_clean(item.get("vendorProject")),
            product=_clean(item.get("product")),
            description=_clean(item.get("shortDescription")),
            exploited="1",
            ransomware_use=_clean(item.get("knownRansomwareCampaignUse")),
            date_published=(item.get("dateAdded") or "")[:10],
            due_date=(item.get("dueDate") or "")[:10],
            required_action=_clean(item.get("requiredAction")),
            reference_notes=_clean(item.get("notes")),
            source_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            source_release=release,
        )
        records.append(record)
    return records


def _notes(vulnerability, note_type):
    return [
        note.get("Value") or ""
        for note in vulnerability.get("Notes", [])
        if note.get("Type") == note_type
    ]


def parse_msrc(document, microsoft_only=True):
    """MSRC monthly release (parsed JSON) to common records.

    The monthly release also lists vulnerabilities in other vendors' software
    that Microsoft ships (Linux kernel, Chrome and so on). With
    microsoft_only=True, only those issued by Microsoft itself are kept.

    Note types used: 2 description, 6 customer action required (Yes or No),
    7 product family, 8 issuing organisation.
    Threat types used: 1 exploit status, 3 severity.
    """
    release = (
        document.get("DocumentTracking", {})
        .get("Identification", {})
        .get("ID", {})
        .get("Value", "")
    )
    records = []
    for item in document.get("Vulnerability", []):
        cve = (item.get("CVE") or "").strip()
        if not cve:
            continue
        issuer = (_notes(item, 8) or [""])[0]
        if microsoft_only and issuer != "Microsoft":
            continue

        severities, status_texts = [], []
        for threat in item.get("Threats", []):
            value = (threat.get("Description") or {}).get("Value") or ""
            if threat.get("Type") == 3 and value in _SEVERITY_ORDER:
                severities.append(value)
            elif threat.get("Type") == 1 and value:
                status_texts.append(value)
        severity = max(severities, key=_SEVERITY_ORDER.get) if severities else ""
        exploited = any("Exploited:Yes" in text for text in status_texts)
        disclosed = any("Publicly Disclosed:Yes" in text for text in status_texts)
        assessment = ""
        for text in status_texts:
            for part in text.split(";"):
                if part.startswith("Latest Software Release:"):
                    assessment = part.split(":", 1)[1].strip()
            if assessment:
                break

        scores = [
            score.get("BaseScore")
            for score in item.get("CVSSScoreSets", [])
            if isinstance(score.get("BaseScore"), (int, float))
        ]
        dates = sorted(
            revision.get("Date", "")[:10]
            for revision in item.get("RevisionHistory", [])
            if revision.get("Date", "")[:4] not in ("", "0001")
        )

        record = _blank_record()
        record.update(
            source=SOURCE_MSRC,
            cve_id=cve,
            title=_clean((item.get("Title") or {}).get("Value")),
            vendor=issuer or "Microsoft",
            product=_clean((_notes(item, 7) or [""])[0]),
            description=_clean((_notes(item, 2) or [""])[0]),
            severity=severity,
            exploited="1" if exploited else "0",
            publicly_disclosed="1" if disclosed else "0",
            exploit_assessment=assessment,
            date_published=dates[0] if dates else "",
            cvss_base=str(max(scores)) if scores else "",
            source_url=f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
            source_release=release,
            customer_action=_clean((_notes(item, 6) or [""])[0]),
        )
        records.append(record)
    return records


def msrc_release_ids(today=None, months=2, since=""):
    """Release names for this month and the ones before it, newest first,
    for example ['2026-Dec', '2026-Nov']. With since (YYYY-MM-DD), every
    month back to that date is included when that is more than `months`."""
    today = today or date.today()
    year, month = today.year, today.month
    if since:
        months = max(months, (year - int(since[:4])) * 12 + month - int(since[5:7]) + 1)
    names = []
    for _ in range(months):
        names.append(f"{year}-{_MONTHS[month - 1]}")
        month -= 1
        if month == 0:
            year, month = year - 1, 12
    return names


def load_kev():
    catalog = fetch_json(KEV_URL)
    if catalog is None:
        raise RuntimeError("The CISA KEV catalog was not found at its usual address.")
    return parse_kev(catalog)


def load_msrc(releases=None):
    """Fetch the given monthly releases (default: this month and last month).
    A month that has not been published yet is skipped. If a vulnerability
    appears in more than one month, the newest release wins.
    Returns (records, releases_found)."""
    releases = releases or msrc_release_ids()
    by_cve, found = {}, []
    for release in releases:  # newest first
        document = fetch_json(MSRC_URL.format(release=release))
        if document is None:
            continue
        found.append(release)
        for record in parse_msrc(document):
            by_cve.setdefault(record["cve_id"], record)
    return list(by_cve.values()), found
