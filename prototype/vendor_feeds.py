"""Read vendor and partner security advisories into the common record shape.

Sources (all public, no account, key or secret needed):
  - Cisco PSIRT: public CSAF index (RSS) and one CSAF JSON file per advisory
  - Fortinet PSIRT: public RSS feed, plus the CSAF file an item links to when
    the feed text does not name the CVE
  - Palo Alto Networks: public RSS feed, plus the official CVE record (CVE
    Program) for each CVE that Palo Alto Networks itself assigned. The site's
    robots.txt disallows its /json pages, so those are not used.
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
PALOALTO_URL = "https://security.paloaltonetworks.com/rss.xml"
CVE_RECORD_URL = "https://cveawg.mitre.org/api/cve/{cve}"
MSISAC_URL = "https://www.cisecurity.org/feed/advisories"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"

# Limits that keep one run polite to each site and reasonably quick.
MAX_ADVISORY_FILES = 60     # per source, per run; anything beyond it is reported as a problem
# Seconds between requests to one site. Fortinet and cisecurity.org (MS-ISAC)
# ask for 2 and 10 in their robots.txt.
PAUSE_SECONDS = {SOURCE_CISCO: 1.0, SOURCE_FORTINET: 2.0, SOURCE_PALOALTO: 1.0, SOURCE_MSISAC: 10.0}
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


def _revised_note(revised, published=""):
    """The revision date, kept in reference_notes for screening.revised_date()."""
    revised = (revised or "")[:10]
    return f"Revised: {revised}" if revised and revised > (published or "") else ""


def _limited(items):
    """(items to read, how many were left out) under MAX_ADVISORY_FILES."""
    return items[:MAX_ADVISORY_FILES], max(0, len(items) - MAX_ADVISORY_FILES)


def _skipped_note(skipped):
    return f", {skipped} SKIPPED over the limit of {MAX_ADVISORY_FILES}" if skipped else ""


# ---------------------------------------------------------------- CSAF (Cisco, Fortinet)

_AWARE_WORDS = (r"(?:(?:attempted|additional|active|continued|ongoing|limited|very|malicious|in-the-wild|targeted|"
                r"increasing|number|reports?|instances?|cases?|a|an|of|the|this|some),? ){0,6}")
_ATTACKERS = r"(?:attackers|threat actors|adversaries|hackers|criminals)"
_EXPLOITED_TEXT = re.compile(
    r"\baware of " + _AWARE_WORDS + r"(?:exploitation|malicious use|exploit attempts?|attacks)\b"
    r"|\baware of (?:(?:active|limited|reports|of|the|this) ){0,3}exploits?\b(?! code)"
    r"|\baware of (?:an instance|instances|cases|reports) (?:where|in which|that) [^.;]{0,60}\b(?:was|were|has been|is) exploited\b"
    # The words between must still be about the exploitation itself, not
    # "exploitation could allow ... and was reported by ...".
    r"|\bexploitation(?:\s+(?!(?:which|that|who|could|can|may|might|would|and|or|requires?|allows?|is|was|were|has|"
    r"have|results?|leads?)\b)[\w/()-]+){0,10}\s+(?:has been|have been|was|were) "
    r"(?:observed|reported|detected|confirmed)\b"
    r"|\b" + _ATTACKERS + r" (?:have|are|were) (?:(?:also|already|actively|been) ){0,2}exploit(?:ed|ing)\b"
    r"|\b(?:has been|have been|was|were) (?:actively )?exploited by (?:[\w-]+ ){0,2}" + _ATTACKERS + r"\b"
    r"|\bconfirmed (?:(?:active|limited|successful|ongoing) ){0,2}exploitation\b"
    r"|\bconfirmed (?:that )?(?:this|these|the|CVE-[\d-]+)(?: (?!not\b)[\w-]+){0,3} (?:was|were|has been|have been) exploited\b"
    r"|\bknown to (?:be|have been) (?:actively )?exploited\b"
    r"|\bobserved (?:exploit attempts|exploitation|threat activity exploiting)\b"
    r"|\bobserved (?:this|these|it) to be exploited\b|\bexploited in (?:the wild|attacks)\b"
    r"|\bunder active exploitation\b|\bbeing (?:actively )?exploited\b|\bactively exploit(?:ed|ing)\b",
    re.IGNORECASE,
)
_NOT_AWARE = re.compile(r"\b(not|un)\s*aware of\b", re.IGNORECASE)
# Words that may stand between "not" and the phrase in a real denial ("has not
# been observed being exploited"). Any other word breaks the link, so "systems
# that have not been updated are being exploited" is not read as a denial.
_DENIAL_GAP = (r"(?:\s+(?:been|be|is|are|was|were|has|have|yet|currently|known|to|observed|seen|reported|reporting|"
               r"believed|confirmed|considered|that|this|these|the|it|its|as|any|issue|flaw|vulnerability|"
               r"vulnerabilities|actively|widely|successful|successfully)){0,7}\s*$")
# "No evidence", "none of": reaches the phrase only within one thought. A comma
# or "because" ends it, except around an aside: "no evidence, as of today, that".
_SAME_THOUGHT = (r"(?:(?!\b(?:because|since|although|though|while)\b)[^,;:])*"
                 r"(?:,[^,;:]*, (?:that|of)\b[^,;:]*)?$")
# Words just before the phrase that turn it into a denial or a possibility.
_DENIED_BEFORE = re.compile(
    r"(?:\b(?:not|never|cannot|can|no)|n't)" + _DENIAL_GAP
    + r"|\b(?:if|once|whether|could|might|may|would|unlikely|(?:risk|likelihood|chance|possibility) of|prevent|avoid)"
      r"(?:\s+[\w-]+){0,3}\s*$"
    r"|\b(?:none|neither)\b" + _SAME_THOUGHT
    + r"|\b(?:no|without|any) (?:[\w-]+ ){0,3}(?:evidence|reports?|indications?|signs?|knowledge|confirmation|cases?|"
      r"instances?)\b" + _SAME_THOUGHT
    + r"|\bno (?:[\w-]+ ){0,2}customers" + _DENIAL_GAP, re.IGNORECASE)
# "Two of them", "some of these vulnerabilities": attacks on part of an
# advisory, without saying which part.
_ONLY_SOME = re.compile(
    r"\b(?:one|two|three|four|five|six|seven|eight|nine|ten|some|several|\d+) "
    r"(?:of (?:them|the|these|those)|vulnerabilit(?:y|ies) that belongs? to)\b", re.IGNORECASE)


def _clauses(text):
    """Sentences, also split at "but", so a denial in one half does not hide a
    report in the other. Feed text sometimes joins sentences without a space
    ("administrator.This")."""
    return re.split(r"(?<=[.!?])\s+|(?<=[a-z)][.!?])(?=[A-Z])|,?\s+but\s+", text or "")


def _exploited_clauses(text):
    """The clauses that say the vendor knows of exploitation. A denial or a
    possibility just before the phrase does not count; another phrase in the
    same clause still can."""
    return [clause for clause in _clauses(text) if not _NOT_AWARE.search(clause)
            and any(not _DENIED_BEFORE.search(clause[:match.start()])
                    for match in _EXPLOITED_TEXT.finditer(clause))]


def _says_exploited(text):
    """True when advisory text says the vendor knows of exploitation."""
    return bool(_exploited_clauses(text))


def exploited_cves(text, cves):
    """(which of an advisory's CVEs its text reports as exploited, unclear).

    A clause that names CVEs applies to those only. One that speaks of "two of
    them" without saying which marks none, and sets unclear, unless the
    advisory has a single CVE. Any other applies to the whole advisory."""
    cves, found, unclear = set(cves), set(), False
    for clause in _exploited_clauses(text):
        named = set(_CVE.findall(clause))
        if named and (named & cves or not re.search(r"\b(this|these) (vulnerabilit|issue|flaw)", clause, re.I)):
            found |= named & cves
        elif _ONLY_SOME.search(clause) and len(cves) > 1:
            unclear = True
        else:
            found |= cves
    return found, unclear


def _exploitation_notes(document):
    """The parts of a CSAF advisory that speak about attacks."""
    return " ".join(
        _clean(n.get("text")) for n in document.get("document", {}).get("notes", [])
        if "exploit" in (n.get("title") or "").lower() or n.get("category") in ("description", "summary"))


def attacks_unclear(document):
    """True when the advisory reports attacks on some of its CVEs without
    saying which. None is marked as exploited; the run's note names it."""
    cves = [v.get("cve") for v in document.get("vulnerabilities") or [] if v.get("cve")]
    return exploited_cves(_exploitation_notes(document), cves)[1]


def parse_csaf(document, source, vendor, url=""):
    """One CSAF 2.0 advisory (parsed JSON) to records, one per CVE."""
    doc = document.get("document", {})
    tracking = doc.get("tracking", {})
    advisory_id = tracking.get("id", "")
    title = _clean(doc.get("title"))
    published = (tracking.get("initial_release_date") or tracking.get("current_release_date") or "")[:10]
    notes = doc.get("notes", [])
    summary = next((_clean(n.get("text")) for n in notes if n.get("category") == "summary"), "")
    revised = _revised_note(tracking.get("current_release_date"), published)
    if not url:
        url = next((r.get("url") for r in doc.get("references", [])
                    if r.get("category") == "self" or "Advisory" in (r.get("url") or "")), "")
    product = re.sub(r"\s+(Vulnerabilit(y|ies))$", "", title)

    records = []
    vulnerabilities = document.get("vulnerabilities", []) or [{}]
    exploited_here, _ = exploited_cves(
        _exploitation_notes(document), [vuln.get("cve") or advisory_id for vuln in vulnerabilities])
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
        exploited = cve in exploited_here or _says_exploited(threats)
        records.append(_record(
            source=source, cve_id=cve, title=_clean(vuln.get("title")) or title,
            vendor=vendor, product=product, description=vuln_notes or summary,
            severity=severity, exploited="1" if exploited else "0",
            date_published=published, cvss_base=best, source_url=url,
            source_release=advisory_id, reference_notes=revised,
        ))
    return records


def _reach_note(dates, cutoff):
    """Says so when a source's list, which holds only its newest entries, does
    not go back to the cutoff. Not a feed problem: a limit of the source."""
    oldest = min((d for d in dates if d), default="")
    if not cutoff or not oldest or oldest <= cutoff:
        return ""
    return f"; the source's list goes back only to {oldest}, not to {cutoff}"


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
    """Returns (records, note, complete). The index carries each advisory's
    latest revision date, so an older advisory revised inside the window is
    read too; the screening decides whether it counts."""
    entries = parse_cisco_index(fetch_text(CISCO_INDEX_URL))
    recent, skipped = _limited([e for e in entries if _recent(e[2], cutoff)])
    records, failures, unclear = [], 0, []
    for number, (advisory_id, link, _) in enumerate(recent, start=1):
        if number % 5 == 0:
            print(f"    {number}/{len(recent)} Cisco advisories read", flush=True)
        page = ("https://sec.cloudapps.cisco.com/security/center/content/"
                f"CiscoSecurityAdvisory/{advisory_id}")
        try:
            document = fetch_json(link)
            records.extend(parse_csaf(document, SOURCE_CISCO, "Cisco", page))
            if attacks_unclear(document):
                unclear.append(advisory_id)
        except Exception:
            failures += 1
        time.sleep(PAUSE_SECONDS[SOURCE_CISCO])
    note = f"{len(entries)} in index, {len(recent)} recent read{_skipped_note(skipped)}"
    note += _reach_note([e[2] for e in entries], cutoff)
    if unclear:
        note += f"; attacks reported without naming the CVE: {', '.join(unclear)}"
    if failures:
        note += f", {failures} could not be read"
    return records, note, not skipped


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
        revised = re.search(r"Revised on (\d{4}-\d{2}-\d{2})", body)
        published = _rss_date(_tag(block, "pubDate"))
        body = re.sub(r"\s*Revised on .*$", "", body)
        cves = sorted(set(_CVE.findall(body)))
        body = _CVE.sub("", body, count=1).strip() if cves else body
        products = sorted(set(re.findall(r"\bForti[A-Z][A-Za-z]*", body)))
        base = dict(
            source=SOURCE_FORTINET, title=title, vendor="Fortinet",
            product=", ".join(products) or title, description=body,
            severity=severity_from_score(score),
            exploited="1" if _says_exploited(body) else "0",
            date_published=published, cvss_base=score,
            source_url=link, source_release=advisory_id,
            reference_notes=_revised_note(revised.group(1) if revised else "", published),
        )
        for cve in cves or [advisory_id]:
            records.append(_record(cve_id=cve, **base))
        if not cves:
            csaf = _clean(_tag(block, "csaf:link"))
            if csaf:
                need_csaf.append((len(records) - 1, csaf))
    return records, need_csaf


def load_fortinet(cutoff=""):
    """Returns (records, note, complete). For recent items rated High or Critical whose
    feed text names no CVE, the linked CSAF file is read for the CVE numbers;
    if that fails the advisory number stands in for the CVE."""
    records, need_csaf = parse_fortinet_rss(fetch_text(FORTINET_URL))
    time.sleep(PAUSE_SECONDS[SOURCE_FORTINET])
    records_recent = []
    looked_up = failures = skipped = 0
    csaf_for = dict(need_csaf)
    for index, record in enumerate(records):
        revised = record["reference_notes"].replace("Revised: ", "")
        if not _recent(max(record["date_published"], revised), cutoff):
            continue
        url = csaf_for.get(index)
        wanted = bool(url) and record["severity"] in ("Critical", "High")
        if wanted and looked_up >= MAX_ADVISORY_FILES:
            skipped += 1
        elif wanted:
            looked_up += 1
            if looked_up % 5 == 0:
                print(f"    {looked_up} Fortinet CSAF files read", flush=True)
            try:
                found = parse_csaf(fetch_json(url), SOURCE_FORTINET, "Fortinet", record["source_url"])
                found = [r for r in found if _CVE.fullmatch(r["cve_id"])]
                if found:
                    for item in found:
                        # Keep the feed's own wording and score where CSAF lacks them.
                        for key in ("title", "product", "description", "date_published", "reference_notes"):
                            item[key] = record[key] or item[key]
                        if not item["cvss_base"]:
                            item["cvss_base"], item["severity"] = record["cvss_base"], record["severity"]
                        item["exploited"] = "1" if "1" in (item["exploited"], record["exploited"]) else "0"
                    records_recent.extend(found)
                    time.sleep(PAUSE_SECONDS[SOURCE_FORTINET])
                    continue
            except Exception:
                failures += 1
            time.sleep(PAUSE_SECONDS[SOURCE_FORTINET])
        records_recent.append(record)
    note = (f"{len(records)} items, {len(records_recent)} recent records, {looked_up} CSAF files read"
            f"{_skipped_note(skipped)}")
    # The feed is a list of the newest updates, so a revision date counts here.
    note += _reach_note([max(r["date_published"], r["reference_notes"].replace("Revised: ", ""))
                         for r in records], cutoff)
    if failures:
        note += f", {failures} could not be read"
    return records_recent, note, not skipped


# ---------------------------------------------------------------- Palo Alto Networks

def parse_paloalto_rss(xml):
    """Palo Alto Networks' RSS feed to records from the feed alone: title,
    rating, link and date. The feed's date is the latest update; it stands in
    for the publication date where nothing better is known."""
    records = []
    for block in _ITEM.findall(xml):
        link = _clean(_tag(block, "link"))
        advisory_id = link.rstrip("/").rsplit("/", 1)[-1] if link else ""
        if not advisory_id:
            continue
        title = _clean(_tag(block, "title"))
        rating = re.search(r"\(Severity:\s*(\w+)\)\s*$", title)
        title = re.sub(r"\s*\(Severity:\s*\w+\)\s*$", "", title)
        if title.startswith(advisory_id):
            title = title[len(advisory_id):].strip()
        records.append(_record(
            source=SOURCE_PALOALTO, cve_id=advisory_id, title=title, vendor="Palo Alto Networks", product=title,
            severity=_title_case(rating.group(1)) if rating else "", exploited="0",
            date_published=_rss_date(_tag(block, "pubDate")), source_url=link, source_release=advisory_id,
        ))
    return records


def parse_paloalto_cve(document, updated=""):
    """The official CVE record of a flaw that Palo Alto Networks assigned, or
    None when someone else assigned it. updated is the RSS feed's date."""
    meta = document.get("cveMetadata") or {}
    cve = meta.get("cveId") or ""
    cna = (document.get("containers") or {}).get("cna") or {}
    if meta.get("assignerShortName") != "palo_alto" or not cve or not cna:
        return None

    def text_of(name):
        values = cna.get(name) or []
        english = [v for v in values if (v.get("lang") or "en").lower().startswith("en")] or values
        return " ".join(_clean(v.get("value")) for v in english)

    scores = [data for metric in cna.get("metrics") or [] for key, data in metric.items()
              if key.startswith("cvssV") and isinstance(data, dict)
              and isinstance(data.get("baseScore"), (int, float))]
    best = max(scores, key=lambda s: s["baseScore"]) if scores else {}
    products, affected = [], []
    for item in cna.get("affected") or []:
        name = _clean(item.get("product"))
        if name and name not in products:
            products.append(name)
        statuses = {item.get("defaultStatus")} | {version.get("status") for version in item.get("versions") or []}
        if name and "affected" in statuses and name not in affected:
            affected.append(name)
    published = (cna.get("datePublic") or meta.get("datePublished") or "")[:10]
    exploited = (_says_exploited(text_of("exploits"))
                 or any(score.get("exploitMaturity") == "ATTACKED" for score in scores))
    revised = updated or (cna.get("providerMetadata") or {}).get("dateUpdated")
    return _record(
        source=SOURCE_PALOALTO, cve_id=cve, title=_clean(cna.get("title")) or cve, vendor="Palo Alto Networks",
        product=", ".join(affected or products), description=text_of("descriptions"),
        severity=_title_case(best.get("baseSeverity")) or severity_from_score(best.get("baseScore")),
        exploited="1" if exploited else "0", date_published=published, cvss_base=best.get("baseScore"),
        required_action=text_of("solutions")[:4000],
        source_url=f"https://security.paloaltonetworks.com/{cve}", source_release=cve,
        reference_notes=_revised_note(revised, published),
    )


def load_paloalto(cutoff="", also=()):
    """Returns (records, note, complete). also: Palo Alto Networks CVEs in the
    CISA catalog, read even when the feed (25 newest items) no longer lists
    them. When a CVE record cannot be read, the feed's own details are used."""
    feed = parse_paloalto_rss(fetch_text(PALOALTO_URL))
    listed = [r for r in feed if _recent(r["date_published"], cutoff)]
    by_id = {r["cve_id"]: r for r in listed}
    wanted, skipped = _limited([c for c in dict.fromkeys([*also, *by_id]) if _CVE.fullmatch(c)])
    details, read, failures = {}, 0, 0
    for number, cve in enumerate(wanted):
        if number:
            time.sleep(PAUSE_SECONDS[SOURCE_PALOALTO])
        if number and number % 10 == 0:
            print(f"    {number}/{len(wanted)} CVE records read", flush=True)
        try:
            found = parse_paloalto_cve(fetch_json(CVE_RECORD_URL.format(cve=cve)),
                                       by_id[cve]["date_published"] if cve in by_id else "")
            read += 1
        except Exception:
            found, failures = None, failures + 1
        if found:
            details[cve] = found
    records = [details.get(key) or record for key, record in by_id.items()]
    records += [record for cve, record in details.items() if cve not in by_id]
    note = (f"{len(listed)} recent items in the feed, {read} CVE records read, {len(details)} assigned by "
            f"Palo Alto Networks{_skipped_note(skipped)}")
    note += _reach_note([r["date_published"] for r in feed], cutoff)
    if failures:
        note += f", {failures} could not be read"
    return records, note, not skipped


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
    """Returns (records, note, complete)."""
    feed = parse_msisac_rss(fetch_text(MSISAC_URL))
    entries, skipped = _limited([e for e in feed if _recent(e["date"], cutoff)])
    records, failures = [], 0
    pause = PAUSE_SECONDS[SOURCE_MSISAC]
    print(f"    {len(entries)} MS-ISAC pages to read, {pause:.0f} s apart as the site asks: about "
          f"{max(1, round(len(entries) * (pause + 1) / 60))} min", flush=True)
    for number, entry in enumerate(entries, start=1):
        time.sleep(pause)
        if number % 3 == 0:
            print(f"    {number}/{len(entries)} MS-ISAC pages", flush=True)
        try:
            details = parse_msisac_page(fetch_text(entry["url"], accept="text/html"))
        except Exception:
            failures += 1
            details = {"cves": [], "risk_small": "", "risk_large": ""}
        records.extend(msisac_records(entry, details))
    note = f"{len(entries)} recent advisories read, {len(records)} records{_skipped_note(skipped)}"
    note += _reach_note([e["date"] for e in feed], cutoff)
    if failures:
        note += f", {failures} pages could not be read"
    return records, note, not skipped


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
