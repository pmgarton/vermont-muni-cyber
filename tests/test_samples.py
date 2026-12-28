"""The same rules on saved real feeds, when data/samples/ is present."""
import json
import unittest
from datetime import date

from tests.helpers import have_samples, sample
import feeds
import screening
import vendor_feeds

FILES = ("kev.json", "msrc_2026-Nov.json", "fortinet_psirt.xml", "cisco_advisory.json")


def _json(name):
    with open(sample(name), encoding="utf-8") as handle:
        return json.load(handle)


@unittest.skipUnless(have_samples(*FILES), "data/samples/ is not in the repository")
class RealSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = feeds.parse_kev(_json("kev.json")) + feeds.parse_msrc(_json("msrc_2026-Nov.json"))
        with open(sample("fortinet_psirt.xml"), encoding="utf-8") as handle:
            cls.records += vendor_feeds.parse_fortinet_rss(handle.read())[0]
        cls.records += vendor_feeds.parse_csaf(_json("cisco_advisory.json"), "cisco", "Cisco", "https://example.org/")
        cls.results, cls.cards, cls.counts = screening.screen(
            cls.records, screening.load_catalogue(), today=date(2026, 12, 28))

    def test_windows(self):
        old = [r for r in self.results if r["newest_date"] and r["newest_date"] < self.counts["cutoff"]]
        self.assertTrue(old)
        self.assertTrue(all(screening.is_exploited(r) for r in old))
        self.assertTrue(all(r["newest_date"] >= self.counts["exploited_cutoff"] for r in old))

    def test_each_kept_flaw_is_in_one_card_or_superseded(self):
        in_cards = [m["cve_id"] for c in self.cards for m in c["members"]]
        superseded = [r for r in self.results if r["passed_rule"] and not r["card_key"]]
        self.assertEqual(len(in_cards), len(set(in_cards)))
        self.assertEqual(len(in_cards) + len(superseded), self.counts["passed_rule"])

    def test_keys(self):
        keys = [c["card_key"] for c in self.cards]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertLessEqual(max(map(len, keys)), 60)


if __name__ == "__main__":
    unittest.main()
