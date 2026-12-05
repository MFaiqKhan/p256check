"""The top-sites survey's compact rows and tallies (no network)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scoreboard import top  # noqa: E402


def fake(chrome, edge, windows, ca=None, pq=True):
    return {"status": chrome, "p256_ca": [ca] if ca else [], "leaf": {"not_after": "2027-05-01"},
            "key_exchange": {"pq": pq},
            "microsoft": {"edge": {"status": edge, "p256_ca": [ca] if ca else []}, "windows": {"status": windows}}}


class TestSurveyRows(unittest.TestCase):
    def test_compact_row(self):
        r = top.compact(5, "example.com", "www.example.com", fake("blocked", "blocked", "ok", "WE1"))
        self.assertEqual(r, [5, "example.com", "www.example.com", "B", "B", "O", "WE1", "2027-05-01", True])
        self.assertIsNone(top.compact(6, "a.com", "a.com", fake("ok", "ok", "ok"))[2])

    def test_no_answer_row(self):
        self.assertEqual(top.compact(7, "cdn.net", None, "cannot resolve")[3:6], ["X", "X", "X"])

    def test_microsoft_no_root_counted_separately(self):
        rows = [top.compact(1, "a", "a", fake("no-chrome-root", "no-root", "no-root")),
                top.compact(2, "b", "b", fake("ok", "ok", "ok"))]
        self.assertEqual(top.tally(rows, 3), {"no-chrome-root": 1, "ok": 1})
        self.assertEqual(top.tally(rows, 5), {"no-microsoft-root": 1, "ok": 1})

    def test_pinned_list_is_read(self):
        meta, rows = top.read_list()
        self.assertIn("Tranco", meta)
        self.assertEqual(rows[0][0], 1)
        self.assertGreaterEqual(len(rows), 1000)


if __name__ == "__main__":
    unittest.main()
