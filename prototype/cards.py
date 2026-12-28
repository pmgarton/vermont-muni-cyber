"""Write a plain-language card for each kept item, using the model in
Microsoft Foundry.

The model only rewrites what the sources say. Which items get a card, their
order and their urgency label are decided by the rules in screening.py, not
by the model.
"""
import hashlib
import json
import os
import re
import time

PROMPT_VERSION = "cards-v7 (2026-12-28)"
FOUNDRY_BASE_URL = os.getenv("FOUNDRY_BASE_URL", "")
MODEL_DEPLOYMENT = os.getenv("MODEL_DEPLOYMENT", "")
FOUNDRY_TOKEN_SCOPE = "https://ai.azure.com/.default"
MAX_OUTPUT_TOKENS = 2500
MAX_MEMBERS_IN_PROMPT = 12

RULE_TEXT = (
    "Keep rule: the item matches the device catalogue AND (it is in the CISA Known "
    "Exploited Vulnerabilities catalog OR Microsoft reports it exploited OR "
    "Microsoft rates it Critical OR Cisco, Fortinet or Palo Alto Networks rates it "
    "Critical or High or reports it exploited OR MS-ISAC rates the risk to small "
    "government entities High; the MS-ISAC rating does not apply to Microsoft's own "
    "fixes). NIST NVD scores are used only for ranking. Items published before the "
    "lookback window are not considered; flaws known to be used in attacks have a longer window. An item's date is "
    "the newest of its publication dates and the day CISA added it to the catalog; a vendor's revision date counts "
    "only when the vendor reports attacks and the flaw is not in the CISA catalog. Items Microsoft marks 'Customer Action "
    "Required: No' are set aside unless they are in the CISA catalog. Microsoft's "
    "fixes are combined into one card per update family (Windows, Office, Exchange, "
    "Edge, Hyper-V) and release; an older release is replaced by the newest one when the newer release covers "
    "the same products, and is kept when it holds a fix known to be exploited; Hyper-V releases are always kept "
    "separately; a vendor or MS-ISAC advisory "
    "covering several CVEs is one card, and so are flaws with no Microsoft or vendor record that CISA added on the "
    "same day under one product entry. Every card is ranked: known ransomware use or "
    "exploitation confirmed by Microsoft or the vendor first, then other items in the "
    "CISA catalog, then the rest; within each group newest first, then highest "
    "severity score. All cards are listed; AI-written text goes to the top cards, "
    "every card marked Act now, every other exploited card inside the normal window and the most urgent card for each category and maker, up to "
    "the AI budget. The urgency label follows the same three groups."
)

SYSTEM_PROMPT = """You write short security notices for small Vermont town offices.

You will be given SOURCE text taken from public advisories (the CISA Known Exploited Vulnerabilities catalog, Microsoft security updates, vendor security advisories from Cisco, Fortinet and Palo Alto Networks, MS-ISAC advisories, and severity scores from the NIST National Vulnerability Database). Rewrite it as one notice with two layers:
- a plain layer for town staff such as a town clerk, who are not technical;
- a technical layer for the town's IT vendor.

Rules you must follow:
1. Use only what the SOURCE says. Do not add facts, version numbers, dates, steps or product names that are not in the SOURCE. If the SOURCE does not say something, do not guess.
1a. Do not add advice, precautions or tips of your own (for example about browsing habits, passwords, backups or record keeping). The only actions you may give are: ask the IT vendor to check whether the town uses the product, carry out the action the SOURCE itself requires, and (only when the SOURCE has a "Newer release:" line) ask the IT vendor to confirm that the latest updates installed cover the fixes in this notice.
1b. Mention ransomware only if the SOURCE contains the line "Known use in ransomware campaigns: Known".
1c. Do not say who found, reported or studied a flaw (for example "security researchers found") unless the SOURCE says so.
2. You do not know what any particular town runs. Never say a town is or is not affected. Say what kind of product is involved and that the town or its IT vendor should check whether they use it. The notice will be shown to towns that chose this kind of equipment, so do not refer to a town profile.
3. Plain layer: everyday words, short sentences, no acronyms unless explained, no jargon. A reader with no technical background must understand it.
4. Do not use em dashes or en dashes as punctuation. Use commas, colons, semicolons, parentheses or separate sentences.
5. Do not exaggerate. Do not use alarming language beyond what the SOURCE supports, and do not add claims about how hidden or how damaging an attack would be.
6. Keep identifiers such as CVE numbers out of the plain layer; put them in the technical layer.
7. Write the headline in sentence case: capitalise only the first word and proper names. Always name the maker of the product in the headline, as the SOURCE gives it (for example Cisco, Microsoft or Palo Alto Networks). If the SOURCE names no maker, name the product.
7a. When the notice covers more than one flaw or fix, say how many in "what_happened", using the count the SOURCE gives for this notice. Do not write as if there were only one.
8. When the SOURCE is Microsoft's monthly security updates for one product family combined into one notice, write about that family's updates as a whole and name the family (for example Windows, or Office and Microsoft 365). Use the counts exactly as the SOURCE gives them; for example, do not call all the fixes Critical unless the Critical count equals the total. In the technical layer give the counts and the product families, and name at most three CVE identifiers, choosing those known to be exploited first. Do not list every fix.
9. If the SOURCE contains an "Older flaw:" line, say plainly in the plain layer that this is not a new flaw (its identifier dates from the year the line gives) and that the federal list of flaws used in attacks added it only in the month and year the line gives. Do not say when the flaw was discovered or first catalogued, and do not write as if it were new.
10. When the SOURCE is one vendor or MS-ISAC advisory covering several vulnerabilities, write about the advisory as a whole and name at most three CVE identifiers in the technical layer.
11. Say a flaw is being used in attacks only if the SOURCE says so (CISA catalog, Microsoft, or the vendor reports it exploited). A severity rating alone does not mean attacks are happening.
12. Do not use relative time words such as "this month", "last month", "this week" or "recently released" for a release or advisory. Name the month and year the SOURCE gives.
13. Name a severity rating (for example Critical or High) only when the SOURCE gives that rating for this notice, and give it with the name of who rated it. The CISA catalog does not rate severity: do not call a flaw that only the CISA catalog lists "critical". Do not say "most" or "all" fixes have a rating unless the counts in the SOURCE show it.
14. If the SOURCE contains a "Newer release:" line, the plain layer must tell the reader to ask the IT vendor to confirm that the fixes in this notice are installed, for example by checking that the latest updates for that product family are installed and cover them. Do not say that the newer updates certainly include these fixes, and do not tell the reader to install only the older month's updates.
15. Be brief. The whole reply must stay well under 600 words.

Reply with one JSON object and nothing else, with exactly these keys:
{
  "headline": "one line, at most 12 words, plain language",
  "what_happened": "2 to 3 sentences for town staff",
  "affects_us": "1 to 2 sentences on how to tell whether this matters to a town office",
  "what_to_do": "2 to 3 sentences of plain next steps, including who to ask",
  "technical": "3 to 6 sentences for the IT vendor: what is affected, the CVE identifiers given, the severity or exploitation status given, and the action the SOURCE requires"
}"""


OLDER_FLAW_YEARS = 2  # CVE year this many years or more before the CISA date


def _age_line(cve_id, kev_date):
    """A factual line, worked out by code from the CVE number, for flaws that
    were catalogued years before CISA added them. Empty otherwise."""
    match = re.match(r"CVE-(\d{4})-", cve_id or "")
    if not match or not kev_date or len(kev_date) < 4 or not kev_date[:4].isdigit():
        return ""
    cve_year, kev_year = int(match.group(1)), int(kev_date[:4])
    if kev_year - cve_year < OLDER_FLAW_YEARS:
        return ""
    return (f"Older flaw: this CVE identifier carries the year {cve_year}, so the flaw is not new; "
            f"CISA added it to the catalog of flaws used in attacks on {kev_date[:10]}.")


def _member_block(member):
    identifier = (f"CVE: {member['cve_id']}" if member["cve_id"].startswith("CVE-")
                  else f"Advisory number (the advisory gives no CVE): {member['cve_id']}")
    lines = [
        identifier,
        f"Vendor: {member['vendor']}",
        f"Product: {member['product']}",
        f"Title: {member['title']}",
    ]
    if member["in_kev"]:
        lines.append(f"In CISA Known Exploited Vulnerabilities catalog: yes (added {member['kev_date']})")
        if member["kev_description"]:
            lines.append(f"CISA description: {member['kev_description']}")
        if member["required_action"]:
            lines.append(f"CISA required action: {member['required_action']}")
        if member["kev_due_date"]:
            lines.append(f"CISA due date for federal agencies: {member['kev_due_date']}")
        if member["ransomware_use"] == "Known":
            lines.append(f"Known use in ransomware campaigns: {member['ransomware_use']}")
        age_line = _age_line(member["cve_id"], member["kev_date"])
        if age_line:
            lines.append(age_line)
    # One block per vendor advisory, each with its own rating, exploitation
    # status and wording, so no vendor is credited with another's statement.
    for advisory in member.get("vendor_advisories") or []:
        name = advisory["vendor"] or "Vendor"
        lines.append(f"{name} security advisory: {advisory['advisory_id']} "
                     f"({'published ' + advisory['date'] if advisory['date'] else 'no date given'})")
        if advisory["title"]:
            lines.append(f"{name} advisory title: {advisory['title']}")
        if advisory["product"] and advisory["product"] != advisory["title"]:
            lines.append(f"{name} products named: {advisory['product'][:300]}")
        if advisory["severity"]:
            lines.append(f"{name} severity rating: {advisory['severity']}")
        if advisory["score"]:
            lines.append(f"{name} CVSS base score: {advisory['score']}")
        lines.append(f"{name} reports exploited: {'yes' if advisory['exploited'] else 'no'}")
        if advisory["description"]:
            lines.append(f"{name} description: {advisory['description'][:1500]}")
        if advisory["action"]:
            lines.append(f"{name} solution: {advisory['action'][:800]}")
    if member.get("msisac"):
        info = member["msisac"]
        lines.append(f"MS-ISAC advisory: {info['title']} ({info['id']}, published {info['date']})")
        if info.get("risk_note"):
            lines.append(info["risk_note"])
        if info.get("summary") and not member.get("vendor_description"):
            lines.append(f"MS-ISAC summary: {info['summary'][:1200]}")
    if member.get("nvd_score") and not member.get("vendor_score") and "msrc" not in member["sources"]:
        lines.append(f"NIST NVD CVSS base score: {member['nvd_score']} ({member.get('nvd_severity', '')})")
    if "msrc" in member["sources"]:
        lines.append(f"Microsoft release: {member['ms_release']} (published {member['ms_date']})")
        if member["severity"]:
            lines.append(f"Microsoft severity rating: {member['severity']}")
        if member["cvss_base"]:
            lines.append(f"CVSS base score: {member['cvss_base']}")
        lines.append(f"Microsoft reports exploited: {'yes' if member['ms_exploited'] else 'no'}")
        if member["ms_description"]:
            lines.append(f"Microsoft description: {member['ms_description']}")
    return "\n".join(lines)


def build_source_text(card):
    """The exact text given to the model about this card. The last line is there
    only for equipment that someone other than the IT vendor looks after, so
    that the text, and the fingerprint, of every other card stays the same."""
    text = _advisory_text(card)
    if card.get("who"):
        text += (f"\n\nWho looks after this product: {card['who']}. Wherever your instructions say the IT vendor, "
                 "write this instead. Do not say how common this product is, for example that many towns or "
                 "websites use it.")
    return text


def _advisory_text(card):
    members = card["members"]
    if card["kind"] == "single":
        member = members[0]
        return (
            "Type of notice: a single vulnerability.\n"
            f"Kinds of equipment it concerns: {', '.join(card.get('categories') or [member['profile_item_name']])}\n"
            + _member_block(member)
        )

    if card["kind"] == "advisory":
        first = members[0]
        info = first.get("msisac") or {}
        source_name = (first.get("vendor_name") or "MS-ISAC") if first.get("vendor_sources") else "MS-ISAC"
        advisory_id = first.get("advisory_id") or info.get("id", "")
        shown = members[:MAX_MEMBERS_IN_PROMPT]
        parts = [
            f"Type of notice: one {source_name} advisory covering {len(members)} "
            f"{'vulnerability' if len(members) == 1 else 'vulnerabilities'} that passed the keep rule.",
            f"Advisory: {advisory_id}",
            f"Kinds of equipment it concerns: {', '.join(card.get('categories') or [first['profile_item_name']])}",
            f"Of these, known to be exploited: {sum(1 for m in members if m['in_kev'] or m['vendor_exploited'])}",
            "",
            f"Details of {len(shown)} of them (known exploited first, then highest score):",
        ]
        for member in shown:
            parts.extend(["", _member_block(member)])
        return "\n".join(parts)

    if card["kind"] == "kev_group":
        first = members[0]
        shown = members[:MAX_MEMBERS_IN_PROMPT]
        parts = [
            f"Type of notice: {len(members)} flaws under one CISA product entry, added to the CISA Known Exploited "
            "Vulnerabilities catalog on the same day, combined into one notice.",
            f"Vendor and product: {first['vendor']} {first['product']}",
            f"Kinds of equipment it concerns: {', '.join(card.get('categories') or [first['profile_item_name']])}",
            f"All {len(members)} are known to be exploited (CISA catalog, added {first['kev_date']}).",
            "",
            f"Details of {len(shown)} of them"
            + (" (highest score first):" if any(m["cvss_base"] for m in members) else ":"),
        ]
        for member in shown:
            parts.extend(["", _member_block(member)])
        return "\n".join(parts)

    release = members[0]["ms_release"]
    exploited = [m for m in members if m["in_kev"] or m["ms_exploited"]]
    critical = [m for m in members if m["severity"] == "Critical"]
    products = {}
    for member in members:
        products[member["product"]] = products.get(member["product"], 0) + 1
    product_lines = [
        f"- {name}: {count}"
        for name, count in sorted(products.items(), key=lambda pair: (-pair[1], pair[0]))
    ]
    shown = members[:MAX_MEMBERS_IN_PROMPT]
    parts = [
        "Type of notice: Microsoft's monthly security updates for one product family, combined into one notice.",
        f"Product family: {card.get('family_name') or ', '.join(card.get('categories') or [])}",
        f"Microsoft release: {release}",
        *([f"Newer release: Microsoft has also published its {card['newer_release']} updates for this family. "
           "This code cannot confirm that those updates include the fixes in this notice; the IT vendor "
           "should confirm that these fixes are installed."] if card.get("newer_release") else []),
        *(["Fixes left out: this release is partly older than the period this service covers. Its older fixes "
           "that are not known to be exploited are left out, so the counts below describe this notice, not "
           "the whole Microsoft release."] if card.get("older_fixes_left_out") else []),
        f"Fixes in this notice that passed the keep rule: {len(members)}",
        f"Of these, rated Critical by Microsoft: {len(critical)}",
        f"Of these, known to be exploited (CISA catalog or Microsoft): {len(exploited)}",
        "Fixes by product:",
        *product_lines,
        "",
        f"Details of the {len(shown)} highest-priority fixes (known exploited first, then highest score):",
    ]
    for member in shown:
        parts.extend(["", _member_block(member)])
    return "\n".join(parts)


def build_user_prompt(source_text):
    return f"SOURCE\n------\n{source_text}\n------\nWrite the notice as the JSON object described."


def source_hash(source_text):
    """Changes when the source, the prompt or the model changes, which is
    when a card must be written again."""
    material = "\n".join([PROMPT_VERSION, MODEL_DEPLOYMENT, SYSTEM_PROMPT, source_text])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def urgency_label(card):
    """Set by rule, not by the model.

    Act now:          known ransomware use, or Microsoft or the vendor confirms exploitation.
    Check this week:  in the CISA Known Exploited Vulnerabilities catalog.
    Otherwise:        rated serious; plan the update.
    """
    if card["tier"] == 2:
        return "Act now: attackers are already using this"
    if card["tier"] == 1:
        return "Check this week: this flaw has been used in attacks"
    return "Plan this update: rated serious"


def card_links(card):
    links = []
    for member in card["members"][:MAX_MEMBERS_IN_PROMPT]:
        for link in member["links"]:
            if link not in links:
                links.append(link)
        for link in re.findall(r"https?://[^\s;,]+", member.get("reference_notes") or ""):
            if link not in links:
                links.append(link)
    return links[:15]


_DASHES = re.compile(r"\s*[—–]\s*")
_KEYS = ["headline", "what_happened", "affects_us", "what_to_do", "technical"]


def parse_response(raw):
    """Read the model's JSON reply. Returns a dictionary with the five text
    fields, or raises ValueError."""
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("The reply did not contain a JSON object.")
    data = json.loads(raw[start:end + 1])
    fields = {}
    for key in _KEYS:
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"The reply is missing '{key}'.")
        # House style: no dash punctuation, whatever the model wrote.
        fields[key] = _DASHES.sub(", ", value.strip())
    return fields


def make_client():
    from anthropic import AnthropicFoundry
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider

    if not FOUNDRY_BASE_URL or not MODEL_DEPLOYMENT:
        raise RuntimeError("No model is configured (FOUNDRY_BASE_URL, MODEL_DEPLOYMENT).")
    provider = get_bearer_token_provider(DefaultAzureCredential(), FOUNDRY_TOKEN_SCOPE)
    return AnthropicFoundry(
        azure_ad_token_provider=provider, base_url=FOUNDRY_BASE_URL, timeout=120.0
    )


def generate(client, source_text):
    """Send one request. Returns a dictionary describing what happened, for
    the generation record. Never raises."""
    user_prompt = build_user_prompt(source_text)
    outcome = {
        "user_prompt": user_prompt, "status": "failed", "error": "",
        "raw_response": "", "model_reported": "", "input_tokens": 0,
        "output_tokens": 0, "fields": None,
    }
    started = time.monotonic()
    try:
        response = client.messages.create(
            model=MODEL_DEPLOYMENT,
            max_tokens=MAX_OUTPUT_TOKENS,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )
        outcome["raw_response"] = "".join(
            block.text for block in response.content if getattr(block, "type", "") == "text"
        )
        outcome["model_reported"] = str(response.model)
        outcome["input_tokens"] = int(response.usage.input_tokens)
        outcome["output_tokens"] = int(response.usage.output_tokens)
        if getattr(response, "stop_reason", "") == "max_tokens":
            raise ValueError(
                f"The reply was cut off at the length limit ({MAX_OUTPUT_TOKENS} tokens)."
            )
        outcome["fields"] = parse_response(outcome["raw_response"])
        outcome["status"] = "ok"
    except Exception as error:
        outcome["error"] = f"{type(error).__name__}: {error}"[:2000]
    outcome["duration_ms"] = int((time.monotonic() - started) * 1000)
    return outcome


MODEL_CHECK_PROMPT = (
    "In one sentence, tell a Vermont town clerk why installing software "
    "updates promptly matters."
)


def model_check(client=None):
    """One short test request, made by the refresh (never by the web page),
    to show the Foundry connection works. Returns a dictionary with short
    fields (safe to store as JSON in 2,000 characters); never raises."""
    started = time.monotonic()
    try:
        client = client or make_client()
        response = client.messages.create(
            model=MODEL_DEPLOYMENT, max_tokens=120,
            messages=[{"role": "user", "content": MODEL_CHECK_PROMPT}],
        )
        text = "".join(block.text for block in response.content
                       if getattr(block, "type", "") == "text").strip()
        return {"ok": True, "question": MODEL_CHECK_PROMPT, "answer": _DASHES.sub(", ", text)[:1000],
                "deployment": MODEL_DEPLOYMENT, "model_reported": str(response.model),
                "input_tokens": int(response.usage.input_tokens),
                "output_tokens": int(response.usage.output_tokens),
                "duration_ms": int((time.monotonic() - started) * 1000)}
    except Exception as error:
        return {"ok": False, "question": MODEL_CHECK_PROMPT, "answer": "",
                "deployment": MODEL_DEPLOYMENT, "error": f"{type(error).__name__}: {error}"[:400]}
