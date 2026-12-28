"""What kind of attack a bulletin describes, by fixed rules on the source text.

No AI, database or network. NOT USED by the refresh or the page yet: it was
written to measure what the public sources can honestly support.

A match says that the source itself describes this way in. It never says that
a town is affected, or that a pillar alone would stop the attack. A flaw that
skips the sign-in ("authentication bypass", "missing authentication") is never
"stolen sign-in": a second sign-in step does not stop it.
"""
import re

# Type -> the assessment pillar (pillars.json) that makes this way in harder.
PILLARS = {
    "stolen-sign-in": "mfa",
    "tricked-user": "training",
    "ransomware": "backups",
    "management-page": "perimeter",
}

_SECRET = r"(?:passwords?|credentials?|log-?in details|sign-?in details)"
_THING = r"(?:files?|documents?|attachments?|links?|e-?mails?|messages?|web ?pages?|web ?sites?|urls?)"
_ADMIN = r"(?:management|administrat(?:ive|ion|or)|admin)"

_PHRASES = {
    # How the attacker gets in, not what the attacker gains: "obtain that
    # agent's credentials" and "embedded credentials" are not matched.
    "stolen-sign-in": re.compile(
        r"\b(?:stolen|compromised|leaked|weak|default|guessed|guessable|reused|phished) (?:user |admin(?:istrator)? )?" + _SECRET + r"\b"
        r"|\bcredential[- ](?:theft|stuffing|harvesting|phishing)\b|\bpassword[- ](?:spraying|guessing)\b"
        r"|\bbrute[- ]?forc(?:e|es|ed|ing)\b"
        r"|\b(?:with|requires?|requiring|needs?|must have|has|have|using) (?:[\w-]+ ){0,2}valid (?:[\w-]+ ){0,2}(?:" + _SECRET + r"|accounts?)\b"
        r"|\bauthenticated,? (?:and )?(?:remote )?(?:attacker|user|administrator)\b", re.IGNORECASE),
    # A person at the town has to do something.
    "tricked-user": re.compile(
        r"\b(?:spear[- ]?)?phishing\b(?![- ]resistant)|\bsocial engineering\b"
        r"|\b(?:convinc|persuad|entic|trick|lur)(?:e|es|ed|ing)\b[^.;]{0,30}\b(?:user|victim|person|someone|target|recipient|administrator)s?\b"
        r"|\b(?:user|victim|person|recipient|target|administrator)s? (?:[\w-]+ ){0,3}(?:opens?|opening|clicks?|clicking|visits?|visiting|"
        r"views?|viewing|previews?) (?:on )?(?:[\w-]+ ){0,5}" + _THING + r"\b"
        r"|\b(?:opened|viewed|clicked|previewed) by (?:an? |the )?(?:[\w-]+ )?(?:user|victim|person|recipient)\b"
        r"|\b(?:requires?|requiring|needs?) (?:some )?user interaction\b|\buser interaction is (?:required|needed)\b", re.IGNORECASE),
    "management-page": re.compile(
        r"\b" + _ADMIN + r" (?:web |user )?(?:interfaces?|pages?|consoles?|portals?|GUI|UI)\b"
        r"|\bin (?:the )?GUI\b", re.IGNORECASE),
}
# Shortly before the phrase, these turn it round. The last group makes it a
# result of the attack ("could lead to credential theft"), not the way in.
_DENIED_BEFORE = re.compile(
    r"(?:\b(?:not|no|never|without|neither|nor|cannot)|n't)\b(?:(?!\b(?:because|but|although|though|while)\b)[^,;:]){0,60}$"
    r"|\b(?:lead(?:s|ing)? to|result(?:s|ing)? in|risk of|prevents?|against|protects?)\b[^,;:]{0,30}$", re.IGNORECASE)
_DENIED_AFTER = re.compile(r"^\s*(?:(?:is|are|was|were|does|do|has|have)(?: not|n't)\b|cannot\b)", re.IGNORECASE)
# Advice on limiting access is given for many flaws, and says nothing about
# where the flaw is.
_ADVICE = re.compile(r"\b(?:minimi[sz]ed?|best practices?|restrict(?:ing|ed)? access|secur(?:e|ing) access|"
                     r"limit(?:ing)? access|we recommend|recommended)\b", re.IGNORECASE)
# The flaw skips the sign-in or the second step, or the password is built in.
_SIGN_IN_SKIPPED = re.compile(
    r"\b(?:authentication|sign-?in|log-?in|MFA|SAML)\b[^.;]{0,30}\bbypass|\bbypass(?:es|ed|ing)?\b[^.;]{0,60}\b(?:authentication|sign-?in|log-?in|MFA)\b"
    r"|\b(?:missing|improper|weak|broken|incorrect) authentication\b|\bsingle-factor\b"
    r"|\b(?:hard-?coded|embedded|built-in) (?:[\w-]+ ){0,2}" + _SECRET + r"\b", re.IGNORECASE)
_TAGS = re.compile(r"<[^>]+>")


def _texts(member):
    """What the sources say about one flaw: titles and descriptions, not the
    recommended actions."""
    texts = [member.get("title"), member.get("kev_description"), member.get("ms_description")]
    for advisory in member.get("vendor_advisories") or []:
        texts += [advisory.get("title"), advisory.get("description")]
    info = member.get("msisac") or {}
    texts += [info.get("title"), info.get("summary")]
    return list(dict.fromkeys(_TAGS.sub(" ", t) for t in texts if t))


def _sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.;!?])\s+|\bbut\b", text) if s.strip()]


def _matches(kind, sentence):
    if kind == "management-page" and _ADVICE.search(sentence):
        return False
    return any(not _DENIED_BEFORE.search(sentence[:found.start()]) and not _DENIED_AFTER.search(sentence[found.end():])
               for found in _PHRASES[kind].finditer(sentence))


def attack_types(card):
    """{type: [(cve_id, evidence)]} for one bulletin, with the first sentence
    that matched for each flaw. Types without evidence are left out."""
    result = {}
    for member in card["members"]:
        texts = _texts(member)
        for kind in _PHRASES:
            if kind == "stolen-sign-in" and any(_SIGN_IN_SKIPPED.search(t) for t in texts):
                continue
            evidence = next((s for t in texts for s in _sentences(t) if _matches(kind, s)), None)
            if evidence:
                result.setdefault(kind, []).append((member["cve_id"], evidence))
        if member.get("ransomware_use") == "Known":
            result.setdefault("ransomware", []).append((member["cve_id"], "Known use in ransomware campaigns: Known"))
    return result
