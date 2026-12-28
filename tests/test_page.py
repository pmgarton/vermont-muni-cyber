"""The page, with the database replaced. Skipped when Flask is not installed."""
import json
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from tests.helpers import ROOT
import vendor_feeds

try:
    import app
except ImportError:
    app = None


def catalogue():
    with open(os.path.join(ROOT, "prototype", "device_catalogue.json"), encoding="utf-8") as handle:
        return json.load(handle)


@unittest.skipIf(app is None, "Flask is not installed")
class Page(unittest.TestCase):
    def test_pages_load_without_a_database(self):
        with mock.patch.object(app, "CONNECTION_STRING", ""):
            for path in ("/", "/how-it-works"):
                reply = app.app.test_client().get(path)
                self.assertEqual(reply.status_code, 200)
                self.assertNotIn("\u2014", reply.get_data(as_text=True))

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

    def test_questions(self):
        phrases = {(c["id"], m["id"]): app._ask_phrase(c, m) for c in catalogue()["categories"] for m in c["makers"]}
        self.assertEqual(phrases["identity", "cisco-duo"], "Cisco Duo or another Cisco sign-in tool")
        self.assertEqual(phrases["nas", "zyxel-nas"], "Zyxel network storage")
        for phrase in phrases.values():
            self.assertFalse(re.search(r"[({]|^any\b", phrase), phrase)


if __name__ == "__main__":
    unittest.main()
