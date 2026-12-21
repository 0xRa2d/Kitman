"""Masking round-trips and doesn't leak. Run:  python -m unittest discover tests"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _stub_tk  # noqa: E402,F401
import Kitman  # noqa: E402


def masker():
    cfg = dict(Kitman.DEFAULT_CONFIG)
    cfg.update(json.loads((ROOT / "docs" / "demo_config.json").read_text(encoding="utf-8")))
    return Kitman.Masker(cfg)


class MaskingTest(unittest.TestCase):

    def setUp(self):
        self.text = (ROOT / "docs" / "demo.txt").read_text(encoding="utf-8")
        self.m = masker()
        self.out, _stats = self.m.mask(self.text)

    def test_sensitive_values_are_gone(self):
        for real in ("10.20.30.15", "j.doe", "k.ahmed", "SRV-DB-02", "portal.acme.example",
                     "00:1a:2b:3c:4d:5e", "Winter2026!", "Mike Brown", "فهد العتيبي",
                     "1012345678", "0551234567", "SA0380000000608010167519", "Springfield"):
            self.assertNotIn(real, self.out, real)

    def test_harmless_values_stay(self):
        for kept in ("198.51.100.25", "51544", "INC-20419", "2026-03-04 09:12:44"):
            self.assertIn(kept, self.out, kept)

    def test_round_trip(self):
        back, _n, _warns = self.m.unmask(self.out)
        for src, got in zip(self.text.splitlines(), back.splitlines()):
            if "[REDACTED]" in got:          # secrets are removed on purpose, never stored
                continue
            self.assertEqual(src, got)

    def test_same_value_same_placeholder(self):
        out, _ = self.m.mask("host SRV-DB-02 and again SRV-DB-02")
        tokens = [w for w in out.split() if w.startswith("HOST")]
        self.assertEqual(len(set(tokens)), 1)


if __name__ == "__main__":
    unittest.main()
