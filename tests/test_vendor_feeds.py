"""Vendor feed parsing, file limits, revision dates and undated records."""
import unittest
from datetime import date
from unittest import mock

from tests.helpers import kev, record
import screening
import vendor_feeds as vf

TODAY = date(2026, 12, 28)
CATALOGUE = screening.load_catalogue()


def csaf(cves, text, published="2026-12-01", revised="2026-12-01", title="Summary", category="summary"):
    return {"document": {"title": "Cisco Secure Firewall Vulnerability",
                         "tracking": {"id": "cisco-sa-x", "initial_release_date": published + "T00:00:00Z",
                                      "current_release_date": revised + "T00:00:00Z"},
                         "notes": [{"category": category, "title": title, "text": text}]},
            "vulnerabilities": [{"cve": cve, "scores": [{"cvss_v3": {"baseScore": 9.8}}]} for cve in cves]}


def cve_record(cve, assigner="palo_alto", exploits="", maturity="UNREPORTED", published="2026-12-09"):
    return {"cveMetadata": {"cveId": cve, "assignerShortName": assigner},
            "containers": {"cna": {
                "title": "PAN-OS: A flaw", "datePublic": published + "T00:00:00Z",
                "affected": [{"product": "PAN-OS", "defaultStatus": "unaffected", "versions": [{"status": "affected"}]},
                             {"product": "Cloud NGFW", "defaultStatus": "unaffected",
                              "versions": [{"status": "unaffected"}]}],
                "descriptions": [{"lang": "en", "value": "A flaw in PAN-OS."}],
                "solutions": [{"lang": "en", "value": "Upgrade."}],
                "exploits": [{"lang": "en", "value": exploits}] if exploits else [],
                "metrics": [{"cvssV4_0": {"baseScore": 8.3, "baseSeverity": "HIGH", "exploitMaturity": maturity}}]}}}


def pan_rss(*items):
    return "".join(f"<item><title>{i} {t} (Severity: {s})</title><pubDate>{d}T00:00:00.000Z</pubDate>"
                   f"<link>https://security.paloaltonetworks.com/{i}</link></item>" for i, t, s, d in items)


class Csaf(unittest.TestCase):
    def test_summary_is_read(self):
        made = vf.parse_csaf(csaf(["CVE-2026-1001"], "This vulnerability is being actively exploited."), "cisco", "Cisco")
        self.assertEqual(made[0]["exploited"], "1")

    def test_two_of_them_marks_none(self):
        doc = csaf(["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"], "Two of them are known to be actively exploited.")
        self.assertEqual({r["exploited"] for r in vf.parse_csaf(doc, "cisco", "Cisco")}, {"0"})
        self.assertTrue(vf.attacks_unclear(doc))

    def test_revision_is_kept_apart_from_publication(self):
        made = vf.parse_csaf(csaf(["CVE-2026-1001"], "", "2026-09-14", "2026-10-14"), "cisco", "Cisco")[0]
        self.assertEqual((made["date_published"], screening.revised_date(made)), ("2026-09-14", "2026-10-14"))


class FileLimit(unittest.TestCase):
    def load(self, count):
        index = "".join(f"<item><title>cisco-sa-{n}</title><link>https://example.org/{n}.json</link>"
                        f"<pubDate>2026-12-20</pubDate></item>" for n in range(count))
        with mock.patch.object(vf, "fetch_text", lambda *a, **k: index), \
                mock.patch.object(vf, "fetch_json", lambda url, **k: csaf(["CVE-2026-1"], "")), \
                mock.patch.object(vf.time, "sleep", lambda s: None), mock.patch("builtins.print"):
            return vf.load_cisco("2026-09-29")

    def test_a_cut_is_reported(self):
        _, note, complete = self.load(vf.MAX_ADVISORY_FILES + 3)
        self.assertFalse(complete)
        self.assertIn("3 SKIPPED", note)

    def test_no_cut(self):
        _, note, complete = self.load(5)
        self.assertTrue(complete)
        self.assertNotIn("SKIPPED", note)


class Reach(unittest.TestCase):
    """A source lists only its newest entries; the note says when that is not enough."""
    ITEM = ("<item><title>{0}</title><link>https://example.org/{0}</link><pubDate>{1}</pubDate>"
            "<description>CVE-2026-1001</description></item>")

    def notes(self, oldest):
        item = self.ITEM.format
        feeds = {vf.CISCO_INDEX_URL: item("cisco-sa-1", oldest) + item("cisco-sa-2", "2026-12-20"),
                 vf.FORTINET_URL: item("A", oldest) + item("B", "2026-12-20"),
                 vf.PALOALTO_URL: pan_rss(("PAN-SA-1", "A", "HIGH", oldest), ("PAN-SA-2", "B", "HIGH", "2026-12-20")),
                 vf.MSISAC_URL: item("a_2026-100", oldest) + item("b_2026-101", "2026-12-20")}
        with mock.patch.object(vf, "fetch_text", lambda url, **k: feeds.get(url, "OVERVIEW")), \
                mock.patch.object(vf, "fetch_json", lambda url, **k: csaf(["CVE-2026-1001"], "")), \
                mock.patch.object(vf.time, "sleep", lambda s: None), mock.patch("builtins.print"):
            return [load("2026-09-29")[1:] for load in
                    (vf.load_cisco, vf.load_fortinet, vf.load_paloalto, vf.load_msisac)]

    def test_short_list_is_stated_but_is_not_a_problem(self):
        for note, complete in self.notes("2026-10-07"):
            self.assertIn("goes back only to 2026-10-07, not to 2026-09-29", note)
            self.assertTrue(complete)

    def test_long_enough_list(self):
        for note, _ in self.notes("2026-09-28") + self.notes("2026-09-29"):
            self.assertNotIn("goes back", note)


class Pauses(unittest.TestCase):
    def test_ms_isac_waits_as_its_site_asks(self):
        feed = "".join(f"<item><title>Flaws in A Could Allow B</title><pubDate>2026-12-20</pubDate>"
                       f"<link>https://example.org/a_2026-{n}</link></item>" for n in range(100, 104))
        waits = []
        with mock.patch.object(vf, "fetch_text", lambda url, **k: feed if url == vf.MSISAC_URL else "OVERVIEW"), \
                mock.patch.object(vf.time, "sleep", waits.append), mock.patch("builtins.print"):
            vf.load_msisac("2026-11-13")
        self.assertEqual(waits, [10.0] * 4)
        self.assertEqual(vf.PAUSE_SECONDS["fortinet"], 2.0)


class PaloAlto(unittest.TestCase):
    def test_attacks_from_text_or_score(self):
        self.assertEqual(vf.parse_paloalto_cve(cve_record("CVE-2026-1001"))["exploited"], "0")
        self.assertEqual(vf.parse_paloalto_cve(cve_record("CVE-2026-1001", maturity="ATTACKED"))["exploited"], "1")
        said = cve_record("CVE-2026-1001", exploits="Very limited exploitation has been observed targeting it.")
        self.assertEqual(vf.parse_paloalto_cve(said)["exploited"], "1")

    def test_only_affected_products_are_named(self):
        self.assertEqual(vf.parse_paloalto_cve(cve_record("CVE-2026-1001"))["product"], "PAN-OS")

    def load(self, feed, documents, also=()):
        def fetch_json(url, **_):
            return documents[url.rsplit("/", 1)[-1]]
        with mock.patch.object(vf, "fetch_text", lambda *a, **k: feed), \
                mock.patch.object(vf, "fetch_json", fetch_json), mock.patch.object(vf.time, "sleep", lambda s: None):
            records, note, complete = vf.load_paloalto("2026-09-29", also=also)
        return {r["cve_id"]: r for r in records}, note, complete

    def test_feed_and_cve_records_together(self):
        feed = pan_rss(("PAN-SA-2026-1", "Bulletin", "HIGH", "2026-12-20"),
                       ("CVE-2026-1001", "PAN-OS: A flaw", "HIGH", "2026-12-19"),
                       ("CVE-2026-1002", "Impact of a PHP flaw", "CRITICAL", "2026-12-23"),
                       ("CVE-2026-1003", "Unreadable", "HIGH", "2026-12-23"))
        made, note, _ = self.load(feed, {"CVE-2026-1001": cve_record("CVE-2026-1001"),
                                         "CVE-2026-1002": cve_record("CVE-2026-1002", assigner="php"),
                                         "CVE-2026-1009": cve_record("CVE-2026-1009", maturity="ATTACKED")},
                                  also=["CVE-2026-1009"])
        self.assertEqual(set(made), {"PAN-SA-2026-1", "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1009"})
        self.assertEqual(made["CVE-2026-1001"]["description"], "A flaw in PAN-OS.")
        self.assertEqual(made["CVE-2026-1002"]["title"], "Impact of a PHP flaw")
        self.assertEqual(made["CVE-2026-1009"]["exploited"], "1")
        self.assertIn("1 could not be read", note)


class LateReports(unittest.TestCase):
    def cards(self, **values):
        base = dict(title="FortiOS flaw", vendor="Fortinet", product="FortiOS", severity="Critical", exploited="1",
                    date_published="2026-08-01", source_release="FG-IR-1")
        base.update(values)
        return screening.screen([record("fortinet", "CVE-2026-9", **base)], CATALOGUE, today=TODAY)[1]

    def test_old_advisory_revised_to_report_attacks(self):
        self.assertEqual(self.cards(), [])
        found = self.cards(reference_notes="Revised: 2026-12-20")
        self.assertEqual([(c["tier"], c["newest_date"]) for c in found], [(2, "2026-12-20")])

    def test_revision_does_not_count_for_a_flaw_cisa_lists(self):
        edited = record("fortinet", "CVE-2026-9", title="FortiOS flaw", vendor="Fortinet", product="FortiOS",
                        severity="Critical", exploited="1", date_published="2026-08-01", source_release="FG-IR-1",
                        reference_notes="Revised: 2026-12-20")
        def listed(day):
            return screening.screen([edited, kev("CVE-2026-9", vendor="Fortinet", product="FortiOS", date=day)],
                                    CATALOGUE, today=TODAY)[1]
        self.assertEqual(listed("2026-08-02"), [])
        self.assertEqual([c["newest_date"] for c in listed("2026-10-05")], ["2026-10-05"])

    def test_revision_counts_only_for_attacked_and_not_very_old(self):
        self.assertEqual(self.cards(reference_notes="Revised: 2026-12-20", exploited="0"), [])
        self.assertEqual(self.cards(reference_notes="Revised: 2026-12-20", date_published="2025-12-01"), [])

    def test_undated_attacked_flaw_is_kept(self):
        self.assertEqual(len(self.cards(date_published="")), 1)
        self.assertEqual(self.cards(date_published="", exploited="0"), [])

    def test_cisa_items_are_unchanged(self):
        self.assertEqual(screening.screen([kev("CVE-2026-1", date="2026-09-01")], CATALOGUE, today=TODAY)[1], [])


if __name__ == "__main__":
    unittest.main()
