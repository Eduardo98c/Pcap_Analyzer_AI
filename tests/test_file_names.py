"""Il nome di un file trasferito: se Zeek non lo scrive in files.log si ricava dall'indirizzo richiesto (http.log)."""
import sys
import tempfile
import unittest
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402


class Names(unittest.TestCase):
    def test_name_from_http_uri(self):
        tmp = Path(tempfile.mkdtemp())
        old = app.DATA
        app.DATA = tmp
        try:
            jid, digest = "j1", "a" * 64
            folder = tmp / jid / digest[:16]
            folder.mkdir(parents=True)
            with duckdb.connect(str(folder / "zeek.duckdb")) as db:
                db.execute("CREATE TABLE zeek_files (ts DOUBLE, fuid VARCHAR, mime_type VARCHAR, filename VARCHAR, total_bytes BIGINT, conn_uids VARCHAR)")
                db.execute("INSERT INTO zeek_files VALUES (1, 'F1', 'application/x-dosexec', NULL, 10, 'CabcdefGHIJ123'), (2, 'F2', 'text/plain', 'nota.txt', 5, 'CzzzzzzGHIJ456')")
                db.execute("CREATE TABLE zeek_http (uid VARCHAR, uri VARCHAR)")
                db.execute("INSERT INTO zeek_http VALUES ('CabcdefGHIJ123', '/download/setup.exe?x=1')")
            app.jobs[jid] = {"zeek": "pronto", "sha256": digest}
            names = {f["fuid"]: f["filename"] for f in app.transferred_files(jid)}
            self.assertEqual(names, {"F1": "setup.exe", "F2": "nota.txt"})
        finally:
            app.DATA = old
            app.jobs.pop("j1", None)


if __name__ == "__main__":
    unittest.main()
