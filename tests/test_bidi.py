"""Arabic lines are shown right to left, but the text itself never changes."""
import os
import sys
import unittest
from pathlib import Path

os.environ["KITMAN_BIDI"] = "1"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kitman_bidi as bidi  # noqa: E402


class VisualOrder(unittest.TestCase):
    def check(self, line, expected):
        vis, fmap = bidi.visual_line(line)
        self.assertEqual(vis, expected)
        # every character is still there, once, and the map points at it
        self.assertEqual(sorted(fmap[:-1]), list(range(len(line))))
        self.assertTrue(all(vis[fmap[i]] == line[i] for i in range(len(line))))

    def test_arabic_sentence(self):
        self.check("بلاغ أمني: رصد المحلل فهد العتيبي من الجهاز SRV-DB-02",
                   "SRV-DB-02 الجهاز من العتيبي فهد المحلل رصد :أمني بلاغ")

    def test_numbers_stay_apart(self):
        self.check("رقم الهوية: 1012345678 - جوال 0551234567 - IBAN SA03",
                   "IBAN SA03 - 0551234567 جوال - 1012345678 :الهوية رقم")

    def test_arabic_name_inside_english(self):
        self.check("reviewed by فهد العتيبي today", "reviewed by العتيبي فهد today")

    def test_english_untouched(self):
        self.assertEqual(bidi.visual_line("Failed login for j.doe from 10.0.0.5"),
                         ("Failed login for j.doe from 10.0.0.5", None))


if __name__ == "__main__":
    unittest.main()
