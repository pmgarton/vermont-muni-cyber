"""One refresh run with the feeds and the database replaced."""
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
                mock.patch.object(refresh, "screen_and_write", lambda *a: None):
            self.assertEqual(refresh.run("test"), 0)
        self.assertEqual([c.autocommit for c in Connection.made], [True, True])
        self.assertTrue(any("status = 'ok'" in s for s in Connection.made[1].statements))


if __name__ == "__main__":
    unittest.main()
