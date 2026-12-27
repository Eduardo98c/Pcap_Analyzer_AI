"""Cache su disco: stessa chiave → stesso risultato senza ricalcolo; chiave diversa o file rovinato → si ricalcola; oggetti non JSON non si salvano."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import diskcache


class Disk(unittest.TestCase):
    def test_roundtrip_key_change_and_corruption(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t)
            self.assertIsNone(diskcache.load(f, "x", [1, "a"]))
            self.assertTrue(diskcache.save(f, "x", [1, ("a", None)], {"items": [1, 2], "n": 3}))
            self.assertEqual(diskcache.load(f, "x", [1, ["a", None]]), {"items": [1, 2], "n": 3})  # tuple e liste sono la stessa chiave
            self.assertIsNone(diskcache.load(f, "x", [2, ["a", None]]))
            diskcache.path_of(f, "x").write_text("{rotto", encoding="utf-8")
            self.assertIsNone(diskcache.load(f, "x", [1, ["a", None]]))

    def test_non_json_is_not_saved(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertFalse(diskcache.save(Path(t), "y", ["k"], {"insieme": {1, 2}}))
            self.assertFalse(diskcache.path_of(Path(t), "y").exists())


if __name__ == "__main__":
    unittest.main()
