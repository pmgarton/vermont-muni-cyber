"""Read vendor and partner security advisories into the common record shape.

Sources (all public, no account, key or secret needed):
  - Cisco PSIRT: public CSAF index (RSS) and one CSAF JSON file per advisory
  - Fortinet PSIRT: public RSS feed, plus the CSAF file an item links to when
    the feed text does not name the CVE
  - Palo Alto Networks: public JSON list of advisories
  - MS-ISAC: public advisory feed (RSS); CVE numbers and risk ratings are read
    from each linked advisory page. Public advisories only, never member-only
    material.
  - NIST National Vulnerability Database (NVD): severity scores looked up for
    a few CVEs that no other source scores. Adds scores, not alerts.

Every function returns records with the keys in feeds.FIELDS. One record per
source and CVE; when an advisory names no CVE, its advisory number is used in
place of the CVE so it can still be stored and shown. Nothing here touches the
database. Parsing is kept separate from downloading so it can be tested
against saved sample files.
"""
import html
import json
import re
import time
import urllib.error
import urllib.request
from datetime import date, datetime
from email.utils import parsedate_to_datetime

from feeds import FIELDS, USER_AGENT

SOURCE_CISCO = "cisco"
SOURCE_FORTINET = "fortinet"
SOURCE_PALOALTO = "paloalto"
SOURCE_MSISAC = "msisac"
SOURCE_NVD = "nvd"

VENDOR_SOURCES = (SOURCE_CISCO, SOURCE_FORTINET, SOURCE_PALOALTO)

CISCO_INDEX_URL = "https://sec.cloudapps.cisco.com/security/center/csaf_20.xml"
FORTINET_URL = "https://fortiguard.fortinet.com/rss/ir.xml"
PALOALTO_URL = "https://security.paloaltonetworks.com/json"
MSISAC_URL = "https://www.cisecurity.org/feed/advisories"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"

# Limits that keep one run polite to each site and reasonably quick.
MAX_ADVISORY_FILES = 30     # per source, per run (Cisco, Fortinet, MS-ISAC pages)
PAUSE_SECONDS = 1.0         # between per-advisory downloads from one site
NVD_PAUSE_SECONDS = 6.5     # NVD allows about 5 requests in 30 seconds without a key

_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_TAG = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")
_ITEM = re.compile(r"<item>(.*?)</item>", re.S)


# ---------------------------------------------------------------- helpers

def fetch_text(url, timeout=60, accept="*/*"):
    """Download a URL as text. Raises on failure."""
    request = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def fetch_json(url, timeout=60):
    return json.loads(fetch_text(url, timeout=timeout, accept="application/json"))


def _clean(text):
    if not text:
        return ""
    return _SPACE.sub(" ", html.unescape(_TAG.sub(" ", str(text)))).strip()


def _tag(block, name):
    match = re.search(rf"<{re.escape(name)}[^>]*>(.*?)</{re.escape(name)}>", block, re.S)
    if not match:
        return ""
    value = match.group(1).strip()
    if value.startswith("<![CDATA[") and value.endswith("]]>"):
        value = value[9:-3]
    return value.strip()


def _record(**values):
    record = {field: "" for field in FIELDS}
    record.update({key: ("" if value is None else str(value)) for key, value in values.items()})
    return record


def severity_from_score(score):
    """CVSS v3 bands, used only when a source gives a score but no rating."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value >= 9.0:
        return "Critical"
    if value >= 7.0:
        return "High"
    if value >= 4.0:
        return "Medium"
    if value > 0:
        return "Low"
    return "None"


def _title_case(word):
    return word.strip().capitalize() if word else ""


def _rss_date(text):
    """RSS dates in either RFC 822 form or 'YYYY-MM-DD hh:mm:ss' form."""
    text = (text or "").strip()
    if not text:
        return ""
    if re.match(r"\d{4}-\d{2}-\d{2}", text):
        return text[:10]
    try:
        return parsedate_to_datetime(text).date().isoformat()
    except (TypeError, ValueError):
        return ""


def _recent(published, cutoff):
    return not cutoff or not published or published >= cutoff


# ---------------------------------------------------------------- CSAF (Cisco, Fortinet)

_EXPLOITED_TEXT = re.compile(
    r"\baware of ((attempted|additional|active|continued|ongoing|limited|reports|instances|cases|of|the|this) ){0,4}"
    r"(exploitation|malicious use|exploits?)\b"
    r"|\bobserved (this|these|it) to be exploited\b|\bexploited in the wild\b"
    r"|\bunder active exploitation\b|\bbeing (actively )?exploited\b|\bactively exploit(ed|ing)\b",
    re.IGNORECASE,
)
_NOT_AWARE = re.compile(r"\b(not|un)\s*aware of\b", re.IGNORECASE)
# Words just before the phrase that turn it into a denial or a possibility.
_DENIED_BEFORE = re.compile(
    r"(\b(not|never|if|whether|could|might|may|can|cannot|would)|n't)(\s+[\w-]+){0,3}\s*$"
    r"|\b(no|without|any) ([\w-]+ ){0,3}(evidence|reports?|indications?|signs?|knowledge)\b.*$", re.IGNORECASE)


def _says_exploited(text):
    """True when advisory text says the vendor knows of exploitation. A denial
    or a possibility just before the phrase does not count; another phrase in
    the same text still can."""
    if not text:
        return False
    # Feed text sometimes joins sentences without a space ("administrator.This").
    for sentence in re.split(r"(?<=[.!?])\s+|(?<=[a-z)][.!?])(?=[A-Z])", text):
        if _NOT_AWARE.search(sentence):
            continue
        for match in _EXPLOITED_TEXT.finditer(sentence):
            if not _DENIED_BEFORE.search(sentence[:match.start()]):
                return True
    return False


def parse_csaf(document, source, vendor, url=""):
    """One CSAF 2.0 advisory (parsed JSON) to records, one per CVE."""
    doc = document.get("document", {})
    tracking = doc.get("tracking", {})
    advisory_id = tracking.get("id", "")
    title = _clean(doc.get("title"))
    published = (tracking.get("initial_release_date") or tracking.get("current_release_date") or "")[:10]
    notes = doc.get("notes", [])
    summary = next((_clean(n.get("text")) for n in notes if n.get("category") == "summary"), "")
    exploitation_notes = " ".join(
        _clean(n.get("text")) for n in notes
        if "exploit" in (n.get("title") or "").lower() or n.get("category") == "description"
    )
    doc_exploited = _says_exploited(exploitation_notes)
    if not url:
        url = next((r.get("url") for r in doc.get("references", [])
                    if r.get("category") == "self" or "Advisory" in (r.get("url") or "")), "")
    product = re.sub(r"\s+(Vulnerabilit(y|ies))$", "", title)

    records = []
    vulnerabilities = document.get("vulnerabilities", []) or [{}]
    for vuln in vulnerabilities:
        cve = vuln.get("cve") or advisory_id
        if not cve:
            continue
        scores, ratings = [], []
        for score in vuln.get("scores", []):
            for key in ("cvss_v4", "cvss_v3"):
                data = score.get(key) or {}
                if isinstance(data.get("baseScore"), (int, float)):
                    scores.append(data["baseScore"])
                    if data.get("baseSeverity"):
                        ratings.append(_title_case(data["baseSeverity"]))
        best = max(scores) if scores else ""
        severity = (ratings[scores.index(best)] if ratings and len(ratings) == len(scores)
                    else severity_from_score(best))
        threats = " ".join((t.get("details") or "") for t in vuln.get("threats", [])
                           if t.get("category") == "exploit_status")
        vuln_notes = " ".join(_clean(n.get("text")) for n in vuln.get("notes", [])
                              if n.get("category") in ("description", "summary"))
        exploited = doc_exploited or _says_exploited(threats)
        records.append(_record(
            source=source, cve_id=cve, title=_clean(vuln.get("title")) or title,
            vendor=vendor, product=product, description=vuln_notes or summary,
            severity=severity, exploited="1" if exploited else "0",
            date_published=published, cvss_base=best, source_url=url,
            source_release=advisory_id,
        ))
    return records


def parse_cisco_index(xml):
    """Cisco's CSAF index (RSS) to a list of (advisory_id, csaf_url, date)."""
    entries = []
    for block in _ITEM.findall(xml):
        advisory_id = _clean(_tag(block, "title"))
        link = _clean(_tag(block, "link"))
        link = link.split("?", 1)[0].replace("http://", "https://").replace(":80/", "/")
        if advisory_id and link:
            entries.append((advisory_id, link, _rss_date(_tag(block, "pubDate"))))
    return entries


def load_cisco(cutoff=""):
    """Returns (records, note)."""
    entries = parse_cisco_index(fetch_text(CISCO_INDEX_URL))
    recent = [e for e in entries if _recent(e[2], cutoff)][:MAX_ADVISORY_FILES]
    records, failures = [], 0
    for number, (advisory_id, link, _) in enumerate(recent, start=1):
        if number % 5 == 0:
            print(f"    {number}/{len(recent)} Cisco advisories read", flush=True)
        page = ("https://sec.cloudapps.cisco.com/security/center/content/"
                f"CiscoSecurityAdvisory/{advisory_id}")
        try:
            records.extend(parse_csaf(fetch_json(link), SOURCE_CISCO, "Cisco", page))
        except Exception:
            failures += 1
        time.sleep(PAUSE_SECONDS)
    records = [r for r in records if _recent(r["date_published"], cutoff)]
    note = f"{len(entries)} in index, {len(recent)} recent read"
    if failures:
        note += f", {failures} could not be read"
    return records, note


# ---------------------------------------------------------------- Fortinet

def parse_fortinet_rss(xml):
    """Fortinet PSIRT RSS to records. Returns (records, items_needing_csaf):
    the second list holds (index, csaf_url) for items whose text names no CVE."""
    records, need_csaf = [], []
    for block in _ITEM.findall(xml):
        link = _clean(_tag(block, "link"))
        advisory_id = link.rstrip("/").rsplit("/", 1)[-1] if link else ""
        title = _clean(_tag(block, "title"))
        text = _clean(_tag(block, "description"))
        score_match = re.search(r"CVSSv3 Score:\s*([\d.]+)", text)
        score = score_match.group(1) if score_match else ""
        body = re.sub(r"^CVSSv3 Score:\s*[\d.]+\s*", "", text)
        body = re.sub(r"\s*Revised on .*$", "", body)
        cves = sorted(set(_CVE.findall(body)))
        body = _CVE.sub("", body, count=1).strip() if cves else body
        products = sorted(set(re.findall(r"\bForti[A-Z][A-Za-z]*", body)))
        base = dict(
            source=SOURCE_FORTINET, title=title, vendor="Fortinet",
            product=", ".join(products) or title, description=body,
            severity=severity_from_score(score),
            exploited="1" if _says_exploited(body) else "0",
            date_published=_rss_date(_tag(block, "pubDate")), cvss_base=score,
            source_url=link, source_release=advisory_id,
        )
        for cve in cves or [advisory_id]:
            records.append(_record(cve_id=cve, **base))
        if not cves:
            csaf = _clean(_tag(block, "csaf:link"))
            if csaf:
                need_csaf.append((len(records) - 1, csaf))
    return records, need_csaf


def load_fortinet(cutoff=""):
    """Returns (records, note). For recent items rated High or Critical whose
    feed text names no CVE, the linked CSAF file is read for the CVE numbers;
    if that fails the advisory number stands in for the CVE."""
    records, need_csaf = parse_fortinet_rss(fetch_text(FORTINET_URL))
    records_recent = []
    looked_up = failures = 0
    csaf_for = dict(need_csaf)
    for index, record in enumerate(records):
        if not _recent(record["date_published"], cutoff):
            continue
        url = csaf_for.get(index)
        if url and record["severity"] in ("Critical", "High") and looked_up < MAX_ADVISORY_FILES:
            looked_up += 1
            if looked_up % 5 == 0:
                print(f"    {looked_up} Fortinet CSAF files read", flush=True)
            try:
                found = parse_csaf(fetch_json(url), SOURCE_FORTINET, "Fortinet", record["source_url"])
                found = [r for r in found if _CVE.fullmatch(r["cve_id"])]
                if found:
                    for item in found:
                        # Keep the feed's own wording and score where CSAF lacks them.
                        for key in ("title", "product", "description", "date_published"):
                            item[key] = record[key] or item[key]
                        if not item["cvss_base"]:
                            item["cvss_base"], item["severity"] = record["cvss_base"], record["severity"]
                        item["exploited"] = "1" if "1" in (item["exploited"], record["exploited"]) else "0"
                    records_recent.extend(found)
                    time.sleep(PAUSE_SECONDS)
                    continue
            except Exception:
                failures += 1
            time.sleep(PAUSE_SECONDS)
        records_recent.append(record)
    note = f"{len(records)} items, {len(records_recent)} recent records, {looked_up} CSAF files read"
    if failures:
        note += f", {failures} could not be read"
    return records_recent, note


# ---------------------------------------------------------------- Palo Alto Networks

def parse_paloalto(entries):
    """Palo Alto Networks advisory JSON (a list) to records."""
    records = []
    for entry in entries:
        advisory_id = entry.get("ID") or ""
        if not advisory_id:
            continue
        rating = _title_case(entry.get("baseSeverity") or entry.get("severity") or "")
        problem = " ".join(_clean(p.get("value")) for p in entry.get("problem", []) if isinstance(p, dict))
        solution = " ".join(_clean(p.get("value")) for p in entry.get("solution", []) if isinstance(p, dict))
        text = " ".join([problem, solution, " ".join(
            _clean(p.get("value")) for p in entry.get("work_around", []) if isinstance(p, dict))])
        records.append(_record(
            source=SOURCE_PALOALTO, cve_id=advisory_id, title=_clean(entry.get("title")),
            vendor="Palo Alto Networks", product=", ".join(entry.get("product") or []),
            description=problem, severity=rating,
            exploited="1" if _says_exploited(text) else "0",
            date_published=(entry.get("date") or "")[:10],
            cvss_base=entry.get("baseScore") if isinstance(entry.get("baseScore"), (int, float)) else "",
            required_action=solution[:4000],
            source_url=f"https://security.paloaltonetworks.com/{advisory_id}",
            source_release=advisory_id,
        ))
    return records


def load_paloalto(cutoff=""):
    records = [r for r in parse_paloalto(fetch_json(PALOALTO_URL)) if _recent(r["date_published"], cutoff)]
    return records, f"{len(records)} recent advisories"


# ---------------------------------------------------------------- MS-ISAC

def parse_msisac_rss(xml):
    """MS-ISAC advisory feed to a list of dicts: id, title, url, date, summary."""
    entries = []
    for block in _ITEM.findall(xml):
        url = _clean(_tag(block, "link"))
        title = _clean(_tag(block, "title"))
        number = re.search(r"_(\d{4}-\d+)/?$", url)
        advisory_id = f"MS-ISAC-{number.group(1)}" if number else ""
        if not (url and title and advisory_id):
            continue
        entries.append({
            "id": advisory_id, "title": title, "url": url,
            "date": _rss_date(_tag(block, "pubDate")),
            "summary": _clean(_tag(block, "description")),
        })
    return entries


def msisac_subject(title):
    """The product named in an MS-ISAC title, for example 'Google Chrome' from
    'Multiple Vulnerabilities in Google Chrome Could Allow for ...'."""
    match = re.search(r"\bin (.+?)(?: Products?)? Could\b", title)
    if match:
        return match.group(1).strip()
    match = re.search(r"\bfor (.+?)(?: Products?)?(?:,|$)", title)
    return match.group(1).strip() if match else ""


def parse_msisac_page(page_html):
    """CVE numbers and government risk ratings from one advisory page.
    Reads the page as plain text, so it does not depend on the page layout."""
    page_html = re.sub(r"<(script|style)\b.*?</\1>", " ", page_html, flags=re.S | re.I)
    text = _clean(page_html)
    # The advisory body starts at OVERVIEW; CVE numbers elsewhere on the page
    # (menus, related advisories) are ignored.
    start = text.find("OVERVIEW")
    body = text[start:] if start >= 0 else text
    cves = sorted(set(_CVE.findall(body)))
    # The page writes, for example, "Large and medium government entities HIGH
    # Small government MEDIUM", with or without colons.
    small = re.search(r"Small government(?: entities)?:?\s*(High|Medium|Low)\b", body, re.IGNORECASE)
    large = re.search(r"Large and medium government(?: entities)?:?\s*(High|Medium|Low)\b",
                      body, re.IGNORECASE)
    return {
        "cves": cves,
        "risk_small": _title_case(small.group(1)) if small else "",
        "risk_large": _title_case(large.group(1)) if large else "",
    }


def msisac_records(entry, details):
    subject = msisac_subject(entry["title"])
    risk = (f"MS-ISAC risk: small government entities {details['risk_small'] or 'not given'}; "
            f"large and medium government entities {details['risk_large'] or 'not given'}")
    base = dict(
        source=SOURCE_MSISAC, title=entry["title"], vendor=subject, product=subject,
        description=entry["summary"], severity=details["risk_small"],
        date_published=entry["date"], source_url=entry["url"],
        source_release=entry["id"], reference_notes=risk,
    )
    return [_record(cve_id=cve, **base) for cve in (details["cves"] or [entry["id"]])]


def load_msisac(cutoff=""):
    entries = [e for e in parse_msisac_rss(fetch_text(MSISAC_URL)) if _recent(e["date"], cutoff)]
    records, failures = [], 0
    for number, entry in enumerate(entries[:MAX_ADVISORY_FILES], start=1):
        if number % 5 == 0:
            print(f"    {number}/{min(len(entries), MAX_ADVISORY_FILES)} MS-ISAC pages read", flush=True)
        try:
            details = parse_msisac_page(fetch_text(entry["url"], accept="text/html"))
        except Exception:
            failures += 1
            details = {"cves": [], "risk_small": "", "risk_large": ""}
        records.extend(msisac_records(entry, details))
        time.sleep(PAUSE_SECONDS)
    note = f"{len(entries)} recent advisories, {len(records)} records"
    if failures:
        note += f", {failures} pages could not be read"
    return records, note


# ---------------------------------------------------------------- NVD

def parse_nvd(document):
    """NVD API 2.0 reply for one CVE to a record (or None)."""
    for wrapper in document.get("vulnerabilities", []):
        cve = wrapper.get("cve", {})
        metrics = cve.get("metrics", {})
        chosen = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key) or []
            primary = [m for m in entries if m.get("type") == "Primary"] or entries
            if primary:
                chosen = primary[0].get("cvssData", {})
                break
        if not chosen or not isinstance(chosen.get("baseScore"), (int, float)):
            return None
        description = next((d.get("value") for d in cve.get("descriptions", [])
                            if d.get("lang") == "en"), "")
        return _record(
            source=SOURCE_NVD, cve_id=cve.get("id", ""), title=cve.get("id", ""),
            description=_clean(description)[:4000],
            severity=_title_case(chosen.get("baseSeverity") or severity_from_score(chosen["baseScore"])),
            date_published=(cve.get("published") or "")[:10],
            cvss_base=chosen["baseScore"],
            source_url=f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
            source_release=f"NVD {chosen.get('version', '')}".strip(),
        )
    return None


def load_nvd_scores(cve_ids):
    """Look up a few CVEs, slowly, to stay inside NVD's keyless limit.
    Returns (records, note)."""
    records, failures = [], 0
    for position, cve in enumerate(cve_ids):
        if position:
            time.sleep(NVD_PAUSE_SECONDS)
        try:
            record = parse_nvd(fetch_json(NVD_URL.format(cve=cve)))
        except Exception:
            failures += 1
            record = None
        if record:
            records.append(record)
        # One line per lookup: keeps the operator's exec session from going
        # idle (Azure drops a silent connection) and shows progress.
        print(f"    {position + 1}/{len(cve_ids)} {cve}: "
              f"{record['cvss_base'] + ' ' + record['severity'] if record else 'no score'}", flush=True)
    note = f"{len(cve_ids)} looked up, {len(records)} scored"
    if failures:
        note += f", {failures} failed"
    return records, note
