"""Interface language: Arabic Windows -> Arabic, anything else -> English, saved choice wins."""
import ctypes
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import kitman_lang as L  # noqa: E402


def windows_in(langid):
    k32 = types.SimpleNamespace(GetUserDefaultUILanguage=lambda: langid)
    return mock.patch.multiple(sys, platform="win32"), mock.patch.object(
        ctypes, "windll", types.SimpleNamespace(kernel32=k32), create=True)


class LanguageTest(unittest.TestCase):

    def resolve_on(self, langid, cfg=None):
        p1, p2 = windows_in(langid)
        with p1, p2:
            return L.resolve(cfg or {})

    def test_arabic_windows(self):
        for langid in (0x0401, 0x0C01, 0x1401, 0x3801):      # Saudi, Egypt, Algeria, UAE
            self.assertEqual(self.resolve_on(langid), "ar")

    def test_other_languages_get_english(self):
        for langid in (0x0409, 0x0809, 0x040C, 0x0407, 0x0421, 0x0420):   # EN-US, EN-GB, FR, DE, ID, UR
            self.assertEqual(self.resolve_on(langid), "en")

    def test_saved_choice_wins(self):
        self.assertEqual(self.resolve_on(0x0409, {"ui_lang": "ar"}), "ar")
        self.assertEqual(self.resolve_on(0x0401, {"ui_lang": "en"}), "en")

    def test_empty_choice_means_follow_windows(self):
        self.assertEqual(self.resolve_on(0x0401, {"ui_lang": ""}), "ar")


if __name__ == "__main__":
    unittest.main()
