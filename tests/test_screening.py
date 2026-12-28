"""Time windows, grouping, ranking and titles, on made-up records."""
import unittest
from datetime import date
from unittest import mock

from tests.helpers import kev, msrc, record
import cards
import feeds
import refresh
import screening

TODAY = date(2026, 12, 28)
CATALOGUE = screening.load_catalogue()


def screen(records, today=TODAY):
    return screening.screen(records, CATALOGUE, today=today)


class FakeCursor:
    """Keeps the rows refresh.py would save."""

    def __init__(self):
        self.rows = {}

    def executemany(self, query, rows):
        self.rows.setdefault(query, []).extend(rows)

    def execute(self, query, values=()):
        self.last = (query, values)


def saved_titles(records, today=TODAY):
    """{card_key: title} as refresh.py saves them."""
    class FixedDate(date):
        @classmethod
        def today(cls):
            return cls(today.year, today.month, today.day)

    cursor = FakeCursor()
    with mock.patch.object(refresh, "read_stored", lambda c: records), \
            mock.patch.object(screening, "date", FixedDate):
        refresh.screen_and_save(cursor, 99)
    return {row[1]: row[6] for row in cursor.rows.get(refresh._INSERT_RUN_CARD, [])}


class Windows(unittest.TestCase):
    def test_release_ids(self):
        ids = feeds.msrc_release_ids
        self.assertEqual(ids(TODAY), ["2026-Dec", "2026-Nov"])
        self.assertEqual(ids(TODAY, since="2026-09-29"), ["2026-Dec", "2026-Nov", "2026-Oct", "2026-Sep"])
        self.assertEqual(ids(date(2027, 1, 5), since="2026-10-07"),
                         ["2027-Jan", "2026-Dec", "2026-Nov", "2026-Oct"])

    def test_cutoffs(self):
        self.assertEqual(screening.window_cutoffs(CATALOGUE, TODAY), ("2026-11-13", "2026-09-29"))

    def test_only_attacked_flaws_stay_past_the_normal_window(self):
        records = [msrc("CVE-2026-1", "Windows Kernel flaw", date="2026-10-13", release="2026-Oct"),
                   msrc("CVE-2026-2", "Windows Shell flaw", date="2026-10-13", release="2026-Oct", exploited="1"),
                   kev("CVE-2026-3", date="2026-10-01"), kev("CVE-2026-4", date="2026-09-01")]
        results, _, _ = screen(records)
        self.assertEqual({r["cve_id"] for r in results}, {"CVE-2026-2", "CVE-2026-3"})


class Grouping(unittest.TestCase):
    def setUp(self):
        self.mitel = [kev(f"CVE-2026-{n}") for n in range(1000, 1007)]
        self.mitel += [kev("CVE-2026-2000", date="2026-12-21"), kev("CVE-2026-2001", product="MiVoice Connect")]

    def test_same_day_same_product_is_one_card(self):
        _, found, _ = screen(self.mitel)
        self.assertEqual(sorted((c["kind"], len(c["members"])) for c in found),
                         [("kev_group", 7), ("single", 1), ("single", 1)])

    def test_group_text(self):
        _, found, _ = screen(self.mitel)
        text = cards.build_source_text(next(c for c in found if c["kind"] == "kev_group"))
        self.assertTrue(text.startswith("Type of notice: 7 flaws in one"))
        self.assertNotIn("Microsoft", text)

    def test_keys_are_unique_and_fit_the_column(self):
        long_name = [kev(f"CVE-2026-{n}", vendor="Mitel", product="MiCollab " + "Very Long Name " * 8)
                     for n in range(3000, 3002)]
        _, found, _ = screen(self.mitel + long_name)
        keys = [c["card_key"] for c in found]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertLessEqual(max(map(len, keys)), 60)

    def test_hyper_v_is_one_card_per_month(self):
        records = [msrc(f"CVE-2026-{n}", "Windows Hyper-V flaw") for n in (1, 2)]
        records += [msrc("CVE-2026-3", "Windows Hyper-V flaw", date="2026-11-14", release="2026-Nov")]
        _, found, _ = screen(records)
        self.assertEqual(sorted((c["card_key"], len(c["members"])) for c in found),
                         [("microsoft-hyperv-2026-Dec", 2), ("microsoft-hyperv-2026-Nov", 1)])

    def test_order_of_records_does_not_matter(self):
        keys = [c["card_key"] for c in screen(self.mitel)[1]]
        self.assertEqual(keys, [c["card_key"] for c in screen(self.mitel[::-1])[1]])


class Urgency(unittest.TestCase):
    def test_vendor_report_beats_the_cisa_catalog(self):
        records = [kev("CVE-2026-5", vendor="Fortinet", product="FortiWeb", date="2026-12-16"),
                   record("fortinet", "CVE-2026-5", title="Path confusion", vendor="Fortinet", product="FortiWeb",
                          severity="Critical", exploited="1", date_published="2026-12-09",
                          source_release="FG-IR-26-280")]
        _, found, _ = screen(records)
        self.assertEqual([c["tier"] for c in found], [2])
        self.assertTrue(cards.urgency_label(found[0]).startswith("Act now"))

    def test_old_attacked_flaws_do_not_crowd_out_other_equipment(self):
        old = [kev(f"CVE-2026-{n}", vendor="Mitel", product=f"MiCollab {n}", date="2026-10-01")
               for n in range(100, 160)]
        fresh = record("cisco", "CVE-2026-7", title="Cisco Wi-Fi access point flaw", vendor="Cisco",
                       product="Cisco Catalyst access point", severity="High", date_published="2026-12-15",
                       source_release="cisco-sa-x")
        _, found, _ = screen(old + [fresh])
        self.assertTrue(next(c for c in found if c["members"][0]["cve_id"] == "CVE-2026-7")["in_ai_budget"])


class SavedRows(unittest.TestCase):
    def test_titles(self):
        records = [msrc("CVE-2026-1", "Windows Kernel flaw"), msrc("CVE-2026-2", "Windows DNS Server flaw"),
                   kev("CVE-2026-8"), kev("CVE-2026-9")]
        titles = saved_titles(records)
        self.assertEqual(titles["microsoft-windows-2026-Dec"],
                         "Microsoft Windows updates, 2026-Dec: 2 fixes combined")
        self.assertIn("Mitel MiCollab: 2 flaws used in attacks", titles.values())


if __name__ == "__main__":
    unittest.main()
