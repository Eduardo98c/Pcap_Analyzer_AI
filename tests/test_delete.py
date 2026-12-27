"""Eliminazione di un'analisi: anche con file bloccati (Windows) la cartella sparisce dall'elenco."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app


class Delete(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.real = app.DATA
        app.DATA = Path(self.tmp.name)

    def tearDown(self):
        app.DATA = self.real
        self.tmp.cleanup()

    def folder(self):
        f = app.DATA / "abc"
        (f / "sub").mkdir(parents=True)
        (f / "job.json").write_text("{}")
        (f / "sub" / "ro.bin").write_bytes(b"x")
        (f / "sub" / "ro.bin").chmod(0o400)
        return f

    def test_normal(self):
        f = self.folder()
        app.remove_tree(f)
        self.assertFalse(f.exists())

    def test_locked_goes_to_trash_and_is_purged(self):
        f = self.folder()
        with mock.patch.object(app.shutil, "rmtree", lambda *a, **k: None), mock.patch.object(app.time, "sleep", lambda s: None):
            app.remove_tree(f)
        self.assertFalse(f.exists())
        trash = list(app.DATA.glob("_cestino_*"))
        self.assertEqual(len(trash), 1)
        self.assertFalse((trash[0] / "job.json").exists())
        app.purge_trash()
        self.assertEqual(list(app.DATA.glob("_cestino_*")), [])


if __name__ == "__main__":
    unittest.main()
