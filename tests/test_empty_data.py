"""Senza livelli caricati niente di ciò che deriva dal traffico (riscontri YARA salvati, mappa d'attacco, anomalie) deve comparire."""
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
try:
    import scapy.all as sc
except ImportError:  # pragma: no cover
    sc = None

import app
import settings
import yarascan
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}


def _wait(c, jid):
    import time
    for _ in range(300):
        if (c.get(f"/api/jobs/{jid}/layers").json()["running"] or {}).get("status") != "in corso":
            return
        time.sleep(0.1)


@unittest.skipIf(sc is None, "scapy non installato")
class SenzaDati(unittest.TestCase):
    @staticmethod
    def load(c, jid, levels):
        assert c.post(f"/api/jobs/{jid}/layers/load", json={"levels": levels}, headers=H).status_code == 200
        _wait(c, jid)

    def test_saved_yara_and_map_hidden_until_levels_loaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = (app.DATA, settings.PATH)
            app.DATA = Path(tmp) / "analisi"
            app.DATA.mkdir()
            app.jobs.clear()
            app.cache.clear()
            settings.PATH = Path(tmp) / "settings.json"
            settings._cache.clear()
            patch = mock.patch.object(app, "yara_cfg", lambda: {**yarascan.DEFAULTS, "enabled": True})
            patch.start()
            try:
                pcap = Path(tmp) / "a.pcap"
                sc.wrpcap(str(pcap), [sc.Ether() / sc.IP(src="10.0.0.1", dst="10.0.0.2") / sc.UDP() for _ in range(5)])
                c = TestClient(app.app, base_url="http://127.0.0.1")
                jid = c.post("/api/jobs?name=a.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
                data = yarascan.load_results(app.job_dir(jid))
                data["flows"]["CAAA"] = {"src": "10.0.0.1", "dst": "10.0.0.2", "first": 1.0, "notes": [], "files": [{
                    "name": "x.exe", "size": 10, "sha256": "a" * 64, "protocol": "http",
                    "matches": [{"rule": "Test", "severity": "alta", "namespace": "t", "description": "", "strings": []}]}]}
                yarascan.save_results(app.job_dir(jid), data)
                titles = [f["title"] for f in c.get(f"/api/jobs/{jid}/findings").json()["items"]]
                self.assertFalse([t for t in titles if "YARA" in t], titles)  # nessun livello: il riscontro salvato non compare
                m = c.get(f"/api/jobs/{jid}/attack-map").json()
                self.assertTrue(m["empty"])
                self.assertEqual(m["nodes"], [])
                # solo livello 2: i riscontri YARA (servono 3+4+7 o Zeek) restano nascosti e la mappa lo dice
                self.load(c, jid, ["L2"])
                self.assertFalse([f for f in c.get(f"/api/jobs/{jid}/findings").json()["items"] if "YARA" in f["title"]])
                m = c.get(f"/api/jobs/{jid}/attack-map").json()
                self.assertFalse(m.get("empty"))
                self.assertTrue(any("YARA" in h for h in m["hidden"]), m["hidden"])
                self.load(c, jid, ["L3", "L4"])
                self.assertFalse([f for f in c.get(f"/api/jobs/{jid}/findings").json()["items"] if "YARA" in f["title"]])
            finally:
                patch.stop()
                app.DATA, settings.PATH = real
                app.jobs.clear()


if __name__ == "__main__":
    unittest.main()
