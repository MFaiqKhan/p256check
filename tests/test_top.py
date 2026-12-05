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



class TestCard(unittest.TestCase):
    def top(self):
        return {"generated": "2026-12-05T21:27:57Z", "cutoff": "2027-03-15", "windows_cutoff": "2027-02-23",
                "summary": {"answered": 8247, "p256_ca": 2042, "chrome": {"blocked": 26}, "windows_p256_root": 17,
                            "by_p256_ca": {"WE1 (Google Trust Services)": 1806, "WE2 (Google Trust Services)": 163,
                                           "Amazon ECDSA 256 M04": 9}}}

    def test_numbers_and_valid_svg(self):
        import xml.etree.ElementTree as ET
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scoreboard"))
        import card
        svg = card.build(self.top(), [])
        ET.fromstring(svg)
        for s in ("in 100 days", "2,042", "of 8,247", "(24.8%)", ">26<", ">17<", "23 February", "96% issued by Google",
                  "Updated 2026-12-05"):
            self.assertIn(s, svg)
        self.assertNotIn("<path", svg)                     # one day of history: no trend line yet
        two = [{"date": "2026-12-05", "answered": 8247, "p256_ca": 2042},
               {"date": "2026-12-06", "answered": 8240, "p256_ca": 1990}]
        self.assertIn("share since 5 Dec", card.build(self.top(), two))


if __name__ == "__main__":
    unittest.main()
