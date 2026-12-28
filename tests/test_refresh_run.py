"""One refresh run with the feeds and the database replaced."""
import contextlib
import os
import tempfile
import time
import unittest
from unittest import mock

from tests.helpers import kev
import feeds
import refresh


class Connection:
    """Counts as dropped once the downloads have started, if it is the first."""
    made = []

    def __init__(self):
        self.autocommit, self.dropped, self.statements = False, False, []
        Connection.made.append(self)

    def setautocommit(self, on):
        self.autocommit = on

    def cursor(self):
        return self

    def execute(self, statement, values=()):
        if self.dropped:
            raise OSError("connection dropped")
        self.statements.append(statement)

    def fetchone(self):
        return (1,)

    def close(self):
        if self.dropped:
            raise OSError("connection dropped")


def fakes(connection, **extra):
    """Patches for one run without feeds, model or database."""
    values = {"CONNECTION_STRING": "x", "connect_with_retry": connection, "VENDOR_LOADERS": [],
              "save_records": lambda cursor, run, rows: len(rows), "read_stored": lambda cursor: [],
              "nvd_candidates": lambda rows, profile: [], "screen_and_write": lambda *a: 2}
    values.update(extra)
    stack = contextlib.ExitStack()
    stack.enter_context(mock.patch("builtins.print"))
    stack.enter_context(mock.patch("traceback.print_exc"))
    stack.enter_context(mock.patch.object(feeds, "load_kev", lambda: [kev("CVE-2026-1")]))
    stack.enter_context(mock.patch.object(feeds, "load_msrc", lambda months=None: ([], ["2026-Dec"])))
    for name, value in values.items():
        stack.enter_context(mock.patch.object(refresh, name, value))
    return stack


class Endings(unittest.TestCase):
    def go(self, connection=Connection, with_cards=True, screen_only=False, **extra):
        Connection.made = []
        with fakes(connection, **extra):
            code = refresh.run("test", screen_only=screen_only, with_cards=with_cards)
        return code, [s for c in Connection.made for s in c.statements]

    def test_zero_only_when_published(self):
        for screen_only in (False, True):
            code, said = self.go(screen_only=screen_only)
            self.assertEqual(code, 0)
            self.assertEqual([("published_at" in s, "status = 'ok'" in s) for s in said if "'ok'" in s], [(True, True)])

    def test_without_notices_it_is_not_published(self):
        code, said = self.go(with_cards=False, screen_and_write=lambda *a: None)
        self.assertEqual(code, refresh.EXIT_NOT_PUBLISHED)
        self.assertFalse(any("published_at" in s for s in said))

    def test_still_marked_running_while_the_notices_are_written(self):
        seen = []

        def write(cursor, *rest):
            seen.extend(s for c in Connection.made for s in c.statements if "status = 'ok'" in s)
            return 1
        self.assertEqual(self.go(screen_and_write=write)[0], 0)
        self.assertEqual(seen, [])

    def test_failure(self):
        def broken(*a):
            raise ValueError("no")
        code, said = self.go(screen_and_write=broken)
        self.assertEqual(code, 1)
        self.assertTrue(any("status = 'failed'" in s for s in said))
        self.assertFalse(any("published_at" in s for s in said))

    def test_stopped_by_azure_during_a_feed_ends_the_run(self):
        def stopped(*a, **k):
            refresh._stop(15, None)
        code, said = self.go(VENDOR_LOADERS=[("cisco", "Cisco", stopped)])
        self.assertEqual(code, 1)
        self.assertTrue(any("status = 'failed'" in s for s in said))

    def test_refused_while_another_is_in_progress(self):
        class Busy(Connection):
            def fetchone(self):
                return None
        code, said = self.go(connection=Busy)
        self.assertEqual(code, refresh.EXIT_ALREADY_RUNNING)
        self.assertEqual(len(said), 1)

    def test_start_checks_and_records_in_one_locked_statement(self):
        cursor = mock.Mock()
        cursor.fetchone.return_value = (17,)
        self.assertEqual(refresh.start_run(cursor, "x" * 300), 17)
        (statement, values), = [call.args for call in cursor.execute.call_args_list]
        self.assertIn("TABLOCKX, HOLDLOCK", statement)
        self.assertEqual(values, ("x" * 200, -90))

    def test_no_database_setting(self):
        self.assertEqual(self.go(CONNECTION_STRING="")[0], 1)


class Detached(unittest.TestCase):
    def start(self, log, age=0):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "refresh.log")
            if log is not None:
                with open(path, "w") as handle:
                    handle.write(log)
                os.utime(path, (time.time() - age,) * 2)
            with mock.patch.object(refresh, "LOG_PATH", path), mock.patch("builtins.print"), \
                    mock.patch("subprocess.Popen") as popen:
                code = refresh.start_detached(mock.Mock(by="test", screen_only=False, no_cards=False))
            return code, popen.called

    def test_a_running_log_is_not_wiped(self):
        self.assertEqual(self.start("Run 17 started by x.\nDownloading\n"), (refresh.EXIT_ALREADY_RUNNING, False))

    def test_otherwise_it_starts(self):
        for log, age in ((None, 0), ("Run 17 finished.\n", 0), ("Not started: another\n", 0), ("Downloading\n", 900)):
            self.assertEqual(self.start(log, age), (0, True))


class LongDownload(unittest.TestCase):
    def test_a_connection_dropped_during_the_downloads_does_not_fail_the_run(self):
        Connection.made = []

        def slow_feed():
            Connection.made[0].dropped = True
            return [kev("CVE-2026-1")]
        with mock.patch.object(refresh, "CONNECTION_STRING", "x"), mock.patch("builtins.print"), \
                mock.patch.object(refresh, "connect_with_retry", Connection), \
                mock.patch.object(feeds, "load_kev", slow_feed), \
                mock.patch.object(feeds, "load_msrc", lambda months=None: ([], ["2026-Dec"])), \
                mock.patch.object(refresh, "VENDOR_LOADERS", []), \
                mock.patch.object(refresh, "save_records", lambda cursor, run, rows: len(rows)), \
                mock.patch.object(refresh, "read_stored", lambda cursor: []), \
                mock.patch.object(refresh, "nvd_candidates", lambda rows, profile: []), \
                mock.patch.object(refresh, "screen_and_write", lambda *a: 0):
            self.assertEqual(refresh.run("test"), 0)
        self.assertEqual([c.autocommit for c in Connection.made], [True, True])
        self.assertTrue(any("status = 'ok'" in s for s in Connection.made[1].statements))


if __name__ == "__main__":
    unittest.main()
