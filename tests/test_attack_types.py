"""Which way in the source text describes. Real sentences where possible."""
import json
import os
import unittest

from tests.helpers import ROOT
from attack_types import PILLARS, attack_types


def types(text, **values):
    return set(attack_types({"members": [dict(cve_id="CVE-2026-1", title="", kev_description=text, **values)]}))


YES = {
    "stolen-sign-in": [
        "Attackers use stolen credentials to sign in to the VPN.",
        "The device can be reached with weak or default passwords.",
        "Threat actors are brute forcing VPN accounts.",
        "An attacker with valid administrator credentials could run commands.",
        "Exploitation requires a valid user account.",
        "A flaw in the software enables an authenticated attacker with network access to execute arbitrary code.",
        "This could allow an authenticated, remote attacker to read files.",
        "The attacker does not need physical access, but requires valid credentials.",
    ],
    "tricked-user": [
        "The campaign starts with a phishing message.",
        "An attacker must convince a user to open a malicious file.",
        "The flaw is used when a user opens a specially crafted document.",
        "An unauthenticated attacker can send a specially crafted email that, when viewed by a user in OWA, can execute script.",
        "Exploitation requires user interaction.",
    ],
    "management-page": [
        "PAN-OS: Authenticated Remote Code Execution (RCE) in the Management Interface",
        "Authentication bypass in administrative interface",
        "A vulnerability in the web-based management interface of Cisco ISE could allow a remote attack.",
        "A path traversal vulnerability in the GUI may allow a remote attack.",
    ],
}
NO = {
    "stolen-sign-in": [
        # Skips the sign-in: a second sign-in step does not stop it.
        "The product contains an authentication bypass vulnerability.",
        "Missing authentication for a critical function allows a remote attacker to run code.",
        "An unauthenticated attacker could execute arbitrary code.",
        "A flaw may allow a user with valid credentials for another method to bypass multi-factor authentication (MFA).",
        "SSLVPN contains a use of single-factor authentication vulnerability that may allow a user with valid credentials to sign in.",
        # A password built in by the maker is not the town's password.
        "The product contains a use of hard-coded credentials vulnerability.",
        # What the attacker gains, not the way in.
        "The flaw could allow an attacker to impersonate an agent and obtain that agent's credentials.",
        "Successful exploitation could lead to credential theft.",
        # Denials.
        "The flaw can be used without valid credentials.",
        "The attacker does not need valid credentials.",
        "Devices do not have default passwords.",
        # Someone who is already on the computer.
        "The flaw allows an authenticated local attacker to gain more rights.",
    ],
    "tricked-user": [
        "No user interaction is needed.",
        "The flaw can be used without a user opening a file.",
        "Exploitation does not require user interaction.",
        "Outlook contains a missing user interaction for potentially unsafe action vulnerability.",
        "An attacker can send a crafted email containing code in certain headers.",
        "Use phishing-resistant sign-in.",
    ],
    "management-page": [
        "The management interface is not affected.",
        "This does not affect the management interface.",
        "The risk is minimized by restricting access to the management interface.",
        "vCenter is a centralized management platform used to administer servers.",
        "A path traversal could allow an attacker to write files to the management server.",
    ],
}


class AttackTypes(unittest.TestCase):
    def test_yes(self):
        for kind, sentences in YES.items():
            for text in sentences:
                with self.subTest(kind=kind, text=text):
                    self.assertIn(kind, types(text))

    def test_no(self):
        for kind, sentences in NO.items():
            for text in sentences:
                with self.subTest(kind=kind, text=text):
                    self.assertNotIn(kind, types(text))

    def test_a_skipped_sign_in_anywhere_in_the_sources_rules_out_stolen_sign_in(self):
        self.assertNotIn("stolen-sign-in", types("An authenticated attacker could run code.",
                                                 msisac={"title": "Flaw Could Allow for Authentication Bypass", "summary": ""}))

    def test_ransomware_only_from_the_cisa_field(self):
        self.assertEqual(types("Used in ransomware campaigns."), set())
        self.assertEqual(types("", ransomware_use="Unknown"), set())
        self.assertEqual(types("", ransomware_use="Known"), {"ransomware"})

    def test_evidence_names_the_flaw_and_the_sentence(self):
        card = {"members": [dict(cve_id="CVE-2026-1", title="A flaw"),
                            dict(cve_id="CVE-2026-2", title="A flaw", ms_description="<p>First. A user opens a file.</p>")]}
        self.assertEqual(attack_types(card), {"tricked-user": [("CVE-2026-2", "A user opens a file.")]})

    def test_pillars_exist(self):
        with open(os.path.join(ROOT, "prototype", "pillars.json"), encoding="utf-8") as handle:
            known = {p["id"] for p in json.load(handle)["pillars"]}
        self.assertLessEqual(set(PILLARS.values()), known)


if __name__ == "__main__":
    unittest.main()
