"""The page, with the database replaced. Skipped when Flask is not installed."""
import json
import os
import re
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from tests.helpers import ROOT, kev, msrc
import refresh
import screening
import vendor_feeds

try:
    import app
except ImportError:
    app = None


def catalogue():
    with open(os.path.join(ROOT, "prototype", "device_catalogue.json"), encoding="utf-8") as handle:
        return json.load(handle)


@unittest.skipIf(app is None, "Flask is not installed")
class NoActionList(unittest.TestCase):
    """The "No action needed" list, with its real queries run on SQLite."""

    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("ATTACH ':memory:' AS dbo")
        self.db.execute("CREATE TABLE dbo.refresh_runs (id, status, kept_count)")
        self.db.execute("CREATE TABLE dbo.advisories (source, cve_id, title, product, severity, date_published, "
                        "source_url, customer_action)")
        columns = re.search(r"\((.*?)\) VALUES", refresh._INSERT_RESULT).group(1)
        self.db.execute(f"CREATE TABLE dbo.screening_results ({columns})")
        self.insert = f"INSERT INTO dbo.screening_results ({columns}) VALUES ({', '.join('?' * 20)})"

    def store(self, *records):
        self.db.execute("DELETE FROM dbo.advisories")
        self.db.executemany("INSERT INTO dbo.advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [
            (r["source"], r["cve_id"], r["title"], r["product"], r["severity"], r["date_published"],
             "https://msrc.microsoft.com/update-guide/vulnerability/" + r["cve_id"], r["customer_action"])
            for r in records])

    def finish(self, run_id, *records):
        self.store(*records)
        self.db.executemany(self.insert, refresh.no_action_rows(records, run_id))
        self.db.execute("INSERT INTO dbo.refresh_runs VALUES (?, 'ok', 1)", (run_id,))

    def listed(self, run_id):
        class Cursor:
            def __init__(self, db):
                self.cursor = db.cursor()

            def execute(self, statement, values):
                self.cursor.execute(statement.replace("' + a.cve_id", "' || a.cve_id"), values)

            def fetchall(self):
                return self.cursor.fetchall()
        module = mock.Mock(connect=lambda text: mock.Mock(cursor=lambda: Cursor(self.db)))
        with mock.patch.dict("sys.modules", mssql_python=module), mock.patch.object(app, "CONNECTION_STRING", "x"):
            ok, rows = app.read_ms_handled(("run", run_id))
        self.assertTrue(ok)
        return rows

    def test_a_later_refresh_does_not_change_the_published_list(self):
        first = msrc("CVE-2026-1", "Entra flaw", "Entra ID", customer_action="No")
        self.finish(17, first, msrc("CVE-2026-2", "Word flaw"))
        before = self.listed(17)
        self.assertEqual([row[1] for row in before], ["CVE-2026-1"])
        self.store(dict(first, title="Changed"), msrc("CVE-2026-3", "New", customer_action="No"))
        self.assertEqual(self.listed(17), before)

    def test_a_run_without_its_own_copy_uses_the_stored_advisories(self):
        self.store(msrc("CVE-2026-1", "Entra flaw", customer_action="No"))
        self.assertEqual([row[1] for row in self.listed(16)], ["CVE-2026-1"])

    def test_both_ways_give_the_same_rows(self):
        self.finish(17, *(msrc(f"CVE-2026-{n}", "Flaw", severity=severity, customer_action="No")
                          for n, severity in enumerate(("Important", "Critical", "Low", "Critical"))))
        aside = [17, "CVE-2026-2"] + [""] * 17 + [screening.SERVICE_SIDE_NOTE]
        self.db.execute(self.insert, aside)
        kept = self.listed(17)
        self.assertEqual([(row[1][-1], row[6]) for row in kept], [("2", 1), ("1", 0), ("3", 0), ("0", 0)])
        self.db.execute("DELETE FROM dbo.screening_results WHERE note LIKE 'no action%'")
        self.assertEqual(self.listed(17), kept)

    def test_a_flaw_in_the_cisa_catalog_is_not_listed(self):
        self.assertEqual(refresh.no_action_rows([msrc("CVE-2026-1", "x", customer_action="No"), kev("CVE-2026-1")], 17), [])


@unittest.skipIf(app is None, "Flask is not installed")
class Page(unittest.TestCase):
    def test_pages_load_without_a_database(self):
        with mock.patch.object(app, "CONNECTION_STRING", ""):
            for path in ("/", "/how-it-works"):
                reply = app.app.test_client().get(path)
                self.assertEqual(reply.status_code, 200)
                self.assertNotIn("\u2014", reply.get_data(as_text=True))

    def test_accessibility_basics(self):
        with mock.patch.object(app, "CONNECTION_STRING", ""):
            pages = [app.app.test_client().get(path).get_data(as_text=True) for path in ("/", "/how-it-works", "/record/1")]
        for html in pages:
            self.assertIn('<html lang="en">', html)
            self.assertRegex(html, r"<title>[^<]+</title>")
            self.assertEqual((html.count("<main>"), html.count("</main>")), (1, 1))
            self.assertNotIn("http-equiv", html)       # no timed reload
        table = app._table(["A", "B"], [(1, 2)]) + app._handled_html(True, [("2026-12-01", "CVE-2026-1", "x", "y", "Low", "", 0)])
        self.assertNotRegex(table, r"<th(?! scope)[ >]")
        for text in app.SCRIPTS:
            self.assertNotIn("aria-checked", text)     # the browser reports native check boxes itself

    def test_signin_note(self):
        note = app.PILLARS["signin_note"]
        self.assertIn(note["pillar"], [p["id"] for p in app.PILLARS["pillars"]])
        self.assertTrue(note["url"].startswith("https://www.cisa.gov/"))
        self.assertIn("not about a bulletin", note["text"])
        with mock.patch.object(app, "CONNECTION_STRING", ""):
            client = app.app.test_client()
            self.assertIn('<div id="signin-note" class="note" hidden></div>', client.get("/").get_data(as_text=True))
            self.assertIn("outside the equipment list are not shown", client.get("/how-it-works").get_data(as_text=True))

    def test_nothing_reloads_by_itself(self):
        with mock.patch.object(app, "read_database", lambda: (False, "asleep", [])), \
                mock.patch.object(app, "CONNECTION_STRING", "x"):
            html = app.app.test_client().get("/").get_data(as_text=True)
        self.assertIn('<span id="waking-ready" role="status"></span>', html)
        self.assertNotIn("http-equiv", html)
        script = "".join(app.SCRIPTS)
        self.assertEqual(script.count("location.reload"), 1)      # only behind the button
        self.assertIn('reload.addEventListener("click", function () { window.location.reload(); });', script)

    def test_the_budget_shown_is_the_one_used(self):
        with mock.patch.object(app, "CONNECTION_STRING", ""):
            html = app.app.test_client().get("/how-it-works").get_data(as_text=True)
        self.assertIn(f"budget of {catalogue()['ai_budget']} per run", html)

    def test_nothing_on_the_page_accepts_a_post(self):
        for rule in app.app.url_map.iter_rules():
            self.assertLessEqual(rule.methods, {"GET", "HEAD", "OPTIONS"})

    def test_makers_lists_may_be_short(self):
        with mock.patch.object(app, "CONNECTION_STRING", ""):
            html = app.app.test_client().get("/how-it-works").get_data(as_text=True)
        self.assertIn("may not go back that far", html)
        self.assertNotIn("Limits of the sources", html)

    def feeds_page(self, feed_counts):
        """The page with a database that holds only a run and its feed_counts."""
        class Cursor:
            def execute(self, statement, *values):
                self.statement = statement

            def fetchone(self):
                if "feed_counts" in self.statement:
                    return (json.dumps(feed_counts),) if feed_counts else None
                if "kev_count, " in self.statement:
                    return (16, datetime(2026, 12, 28, 10, 56), "test", "ok", 1, 1, 0)
                return (0,)

            def fetchall(self):
                return []
        connection = mock.Mock(cursor=Cursor)
        module = mock.Mock(connect=lambda text: connection)
        with mock.patch.dict("sys.modules", mssql_python=module), mock.patch.object(app, "CONNECTION_STRING", "x"):
            result = app.read_feeds()
        with mock.patch.object(app, "CONNECTION_STRING", ""), mock.patch.object(app, "read_feeds", lambda: result):
            return result, app.app.test_client().get("/how-it-works").get_data(as_text=True)

    def test_short_list_is_shown_as_a_limit(self):
        note = "50 in index, 50 recent read" + vendor_feeds._reach_note(["2026-10-07"], "2026-09-29")
        result, html = self.feeds_page({"cisco": {"name": "Cisco", "count": 114, "ok": True, "note": note}})
        self.assertTrue(result[0])
        self.assertNotIn("PROBLEM", result[1])
        self.assertIn('<p class="small">Limits of the sources&#x27; own lists in that run: Cisco goes back only to '
                      '2026-10-07 (2026-09-29 was wanted).</p>', html.replace("&#39;", "&#x27;"))

    def test_runs_without_such_notes(self):
        for counts in ({"cisco": {"name": "Cisco", "count": 114, "ok": True, "note": "50 in index, 50 recent read"},
                        "nvd": {"name": "NVD", "count": 0, "ok": True}}, None):
            result, html = self.feeds_page(counts)
            self.assertTrue(result[0])
            self.assertEqual(result[4], "")
            self.assertNotIn("Limits of the sources", html)

    def test_update_date(self):
        started = datetime(2026, 12, 1, 15)
        now = started.replace(tzinfo=timezone.utc)
        self.assertNotIn("warn", app._updated_html(started, now + timedelta(days=14)))
        self.assertIn("warn", app._updated_html(started, now + timedelta(days=14, minutes=1)))
        self.assertEqual(app._updated_html(None), "")
        self.assertIn("27 December 2026", app._updated_html(datetime(2026, 12, 28, 2, 30), now))

    def test_who_each_kind_is_for(self):
        kinds = {c["id"]: c["wording"] for c in json.loads(app._panel_data())["categories"]}
        self.assertEqual(kinds["windows"], app.DEFAULT_WORDING)
        self.assertEqual(kinds["website"]["who"], "whoever runs the town website")
        for wording in kinds.values():
            for key in ("question", "question_known"):
                self.assertEqual(sorted(re.findall(r"{(\w+)}", wording[key])), ["ask", "bulletins"])
        self.assertEqual(app._reader([("website", "drupal")]), "whoever runs the town website")
        for tags in ([("windows", "microsoft-windows")], [("website", "drupal"), ("windows", "microsoft-windows")], [("gone", "x")], []):
            self.assertEqual(app._reader(tags), "your IT vendor")
        pillars = {p["id"] for p in app.PILLARS["pillars"]}
        self.assertEqual(set(kinds) - set(app.PILLARS["category_pillars"]), set())
        self.assertLessEqual(set(app.PILLARS["category_pillars"].values()), pillars)

    def test_number_of_questions(self):
        main = len(app.PILLARS["about"]) + sum(len(p["questions"]) for p in app.PILLARS["pillars"])
        extra = sum(1 for p in app.PILLARS["pillars"] if p.get("extra"))
        self.assertEqual((main, extra), (19, 1))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            self.assertIn(f"{main} plain-language questions, and one follow-up,", handle.read())
        with mock.patch.object(app, "CONNECTION_STRING", ""):
            html = app.app.test_client().get("/").get_data(as_text=True)
        step = html.split('<section id="step-1">')[1].split("</section>")[0]
        self.assertNotRegex(step, r"\d+ questions")
        self.assertIn("whoever looks after your computers", step)

    def test_questions(self):
        phrases = {(c["id"], m["id"]): app._ask_phrase(c, m) for c in catalogue()["categories"] for m in c["makers"]}
        self.assertEqual(phrases["identity", "cisco-duo"], "Cisco Duo or another Cisco sign-in tool")
        self.assertEqual(phrases["nas", "zyxel-nas"], "Zyxel network storage")
        for phrase in phrases.values():
            self.assertFalse(re.search(r"[({]|^any\b", phrase), phrase)


if __name__ == "__main__":
    unittest.main()
