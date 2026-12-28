"""The page, with the database replaced. Skipped when Flask is not installed."""
import json
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from tests.helpers import ROOT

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
