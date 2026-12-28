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


class Catalogue(unittest.TestCase):
    """Products added on 28 December 2026, from flaws used in attacks that matched nothing."""

    def pairs(self, *records):
        return {pair for bulletin in screen(list(records))[1] for pair in bulletin["tags"]}

    def test_net_framework_is_part_of_windows(self):
        net = msrc("CVE-2026-1", ".NET Framework Remote Code Execution Vulnerability", ".NET Framework", exploited="1")
        catalog = kev("CVE-2026-1", "Microsoft", ".NET Framework", ransomware_use="Known")
        monthly = msrc("CVE-2026-2", "Windows Kernel Elevation of Privilege Vulnerability")
        bulletins = [b for b in screen([net, catalog, monthly])[1] if b["members"][0]["cve_id"] == "CVE-2026-1"]
        self.assertEqual([(b["tier"], b["kind"], len(b["members"])) for b in bulletins], [(2, "single", 1)])
        self.assertEqual(set(bulletins[0]["tags"]), {("windows", "microsoft-windows")})
        text = cards.build_source_text(bulletins[0])
        self.assertNotIn("monthly security updates", text)       # Microsoft does not say Windows updates cover it
        self.assertNotIn("Newer release:", text)

    def test_developer_runtimes_are_not_windows(self):
        for name in (".NET", ".NET 8", ".NET Core", "ASP.NET Core"):
            self.assertEqual(self.pairs(msrc("CVE-2026-1", f"{name} Denial of Service Vulnerability", name)), set())

    def test_other_added_products(self):
        listed = "Barracuda Networks Email Security Gateway (ESG), Load Balancer and Message Archiver contain a flaw."
        for vendor, product, text, pair in (
                ("MikroTik", "RouterOS", "A flaw.", ("routers", "mikrotik")),
                ("Cisco", "Expressway Series", "A flaw.", ("phone_system", "cisco-voice")),
                ("Barracuda Networks", "Multiple Products", listed, ("email_security", "barracuda-email"))):
            self.assertEqual(self.pairs(kev("CVE-2026-1", vendor, product, description=text)), {pair})
        self.assertEqual(self.pairs(kev("CVE-2026-1", "Barracuda Networks", "Load Balancer")), set())

    def test_town_website(self):
        for vendor, product, maker in (("WordPress", "Core", "wordpress"), ("WordPress", "File Manager Plugin", "wordpress"),
                                       ("Drupal", "Core", "drupal"), ("Joomla!", "Joomla!", "joomla")):
            self.assertEqual(self.pairs(kev("CVE-2026-1", vendor, product)), {("website", maker)})
        # Add-ons and hosting tools that only mention one of the three.
        for vendor, product in (("Joomlack", "Page Builder"), ("Widget Factory", "Joomla Content Editor"),
                                ("WebPros", "cPanel & WHM and WP2 (WordPress Squared)")):
            self.assertEqual(self.pairs(kev("CVE-2026-1", vendor, product)), set())
        self.assertTrue(all("website" in preset["categories"] for preset in CATALOGUE["presets"]))

    def test_the_model_is_told_who_looks_after_a_website(self):
        records = [kev("CVE-2026-1", "Drupal", "Core"), kev("CVE-2026-2", "Cisco", "Expressway Series")]
        found = {b["members"][0]["cve_id"]: b for b in screen(records)[1]}
        text = cards.build_source_text(found["CVE-2026-1"])
        self.assertTrue(text.endswith("Who looks after this product: whoever runs the town website. Wherever your "
                                      "instructions say the IT vendor, write this instead. Do not say how common "
                                      "this product is, for example that many towns or websites use it."))
        self.assertNotIn("Who looks after", cards.build_source_text(found["CVE-2026-2"]))
        for tags in ([("website", "drupal"), ("windows", "microsoft-windows")], [("gone", "x")], []):
            self.assertEqual(screening.own_reader(tags, CATALOGUE), "")


class Gaps(unittest.TestCase):
    """Flaws used in attacks that match no equipment are counted and, for ransomware, named."""

    def test_counted_and_named(self):
        counts = screen([kev("CVE-2026-1", "TYPO3", "Core"), kev("CVE-2026-2", "Liferay", "Portal", ransomware_use="Known"),
                         kev("CVE-2026-3"), msrc("CVE-2026-4", "Azure flaw", "Azure Thing"),
                         kev("CVE-2026-5", "TYPO3", "Core", date="2026-01-05")])[2]
        self.assertEqual((counts["unmatched_exploited"], counts["unmatched_ransomware"]),
                         (2, ["Liferay Portal (CVE-2026-2)"]))

    def test_the_note_fits_its_column(self):
        names = [f"{'Maker ' * 10} (CVE-2026-{n})" for n in range(30)]
        counts = {"unmatched_exploited": 99, "unmatched_ransomware": names}
        for room in (1000, 400, 150, 20):
            self.assertLessEqual(len(refresh.gap_note(counts, room)), room)
        self.assertRegex(refresh.gap_note(counts, 400), r"CVE-2026-0\).*, \d+ more\.$")
        self.assertIn("30 of them", refresh.gap_note(counts, 150))
        counts["unmatched_ransomware"] = []
        self.assertTrue(refresh.gap_note(counts, 400).endswith("known ransomware use: none."))

    def test_stored_with_the_run(self):
        cursor = FakeCursor()
        with mock.patch.object(refresh, "read_stored", lambda c: [kev("CVE-2026-1", "TYPO3", "Core", date=date.today().isoformat())]):
            note = refresh.screen_and_save(cursor, 99)[0]
        self.assertIn("match no equipment in the catalogue: 1;", note)
        self.assertLessEqual(len(note), 1000)
        self.assertEqual(cursor.last[1][1], note)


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
        self.assertTrue(text.startswith("Type of notice: 7 flaws under one CISA product entry"))
        self.assertNotIn("highest score first", text)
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

    def test_attacked_hyper_v_flaw_is_also_windows(self):
        quiet = msrc("CVE-2026-1", "Windows Hyper-V flaw")
        self.assertEqual(screen([quiet])[1][0]["tags"], [("virtualisation", "microsoft-hyperv")])
        self.assertIn(("windows", "microsoft-windows"), screen([dict(quiet, exploited="1")])[1][0]["tags"])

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


    def test_act_now_gets_ai_text_however_old(self):
        old = [kev(f"CVE-2026-{n}", product=f"MiCollab {n}", date="2026-12-20") for n in range(100, 160)]
        old.append(kev("CVE-2026-999", vendor="Fortinet", product="FortiOS", date="2026-10-01", ransomware_use="Known"))
        old += [kev(f"CVE-2026-{n}", vendor="Cisco", product=f"IOS XE {n}", date="2026-12-01", ransomware_use="Known")
                for n in range(200, 215)]
        chosen = {c["members"][0]["cve_id"]: c["in_ai_budget"] for c in screen(old)[1]}
        self.assertTrue(chosen["CVE-2026-999"])
        self.assertEqual(sum(chosen.values()), CATALOGUE["ai_budget"])


class SavedRows(unittest.TestCase):
    def test_titles(self):
        records = [msrc("CVE-2026-1", "Windows Kernel flaw"), msrc("CVE-2026-2", "Windows DNS Server flaw"),
                   kev("CVE-2026-8"), kev("CVE-2026-9")]
        titles = saved_titles(records)
        self.assertEqual(titles["microsoft-windows-2026-Dec"],
                         "Microsoft Windows updates, 2026-Dec: 2 fixes combined")
        self.assertIn("Mitel MiCollab: 2 flaws used in attacks", titles.values())

    def test_older_release_with_only_attacked_fixes(self):
        records = [msrc("CVE-2026-1", "Windows Shell flaw", date="2026-10-13", release="2026-Oct", exploited="1"),
                   msrc("CVE-2026-2", "Windows Kernel flaw", date="2026-10-13", release="2026-Oct"),
                   msrc("CVE-2026-3", "Windows Kernel flaw")]
        self.assertEqual(saved_titles(records)["microsoft-windows-2026-Oct"],
                         "Microsoft Windows updates, 2026-Oct: 1 fix used in attacks")
        texts = {c["card_key"]: cards.build_source_text(c) for c in screen(records)[1]}
        self.assertIn("Fixes left out:", texts["microsoft-windows-2026-Oct"])
        self.assertNotIn("Fixes left out:", texts["microsoft-windows-2026-Dec"])


class OlderMicrosoftMonths(unittest.TestCase):
    def test_a_failed_month_does_not_stop_the_run(self):
        def load(months):
            if months == ["2026-Oct"]:
                raise OSError("no answer")
            return [msrc("CVE-2026-1", "A", exploited="1"), msrc("CVE-2026-2", "B"),
                    msrc("CVE-2026-3", "C", exploited="1")], months
        with mock.patch.object(feeds, "load_msrc", load), mock.patch("builtins.print"), \
                mock.patch.object(feeds, "msrc_release_ids", lambda since="": ["2026-Dec", "2026-Nov"]
                                  + (["2026-Oct", "2026-Sep"] if since else [])):
            found, read, failed = refresh.load_older_msrc("2026-09-29", {"CVE-2026-3"})
        self.assertEqual(([r["cve_id"] for r in found], read, failed), (["CVE-2026-1"], ["2026-Sep"], ["2026-Oct"]))


if __name__ == "__main__":
    unittest.main()
