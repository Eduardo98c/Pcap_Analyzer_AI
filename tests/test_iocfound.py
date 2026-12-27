"""Indicatori trovati nella cattura: ordine per criticità, traffico con i tuoi host, filtri, pagine, CSV e cache su disco."""
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
try:
    import scapy.all as sc
except ImportError:  # pragma: no cover
    sc = None

import app
import intel
import iocfound
import settings
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}
HOST, C2, C2B, IN = "192.168.71.5", "45.33.32.156", "45.33.32.157", "185.220.101.5"


class Pure(unittest.TestCase):
    def test_score_and_levels(self):
        feodo = [{"feed": "feodo", "name": "Feodo", "label": "botnet C2"}]
        tor = [{"feed": "tor", "name": "Tor", "label": "uscita"}]
        s1, _ = iocfound.score(feodo, 12, False, [])
        s2, _ = iocfound.score(tor, 0, False, [])
        self.assertEqual(iocfound.level_of(s1), "critico")
        self.assertEqual(iocfound.level_of(s2), "basso")
        more, why = iocfound.score(feodo + tor, 0, True, ["alta"])
        self.assertGreater(more, iocfound.score(feodo, 0, False, [])[0])
        self.assertTrue(any("reputazione" in w for w in why))
        self.assertLessEqual(iocfound.score(feodo * 5, 12, True, ["critica"])[0], 100)

    def test_traffic_wording(self):
        peer = lambda **k: {"ip": "192.168.0.1", "packets": 3, "mine": True, "sent": False, "recv": False, **k}  # noqa: E731
        self.assertEqual(iocfound.traffic({"peers": [peer(sent=True, recv=True)]})[1], 12)
        self.assertEqual(iocfound.traffic({"peers": [peer(recv=True)]})[1], 4)
        self.assertEqual(iocfound.traffic({"peers": [peer(sent=True)]})[1], -12)
        self.assertEqual(iocfound.traffic({"peers": [peer(mine=False, sent=True)]})[1], -5)


@unittest.skipIf(sc is None, "scapy non installato")
class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        cls.real = (app.DATA, settings.PATH, intel.DIR, intel.CONFIG)
        app.DATA = tmp / "analisi"
        app.DATA.mkdir()
        app.jobs.clear()
        app.cache.clear()
        app.memo.clear()
        settings.PATH = tmp / "settings.json"
        settings._cache.clear()
        intel.DIR, intel.CONFIG = tmp / "intel", tmp / "intel_config.json"
        intel._index.clear()
        pk, t = [], [1_700_000_000.0]
        eth = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

        def add(p):
            t[0] += 0.01
            p = eth / p
            p.time = t[0]
            pk.append(p)
        add(sc.IP(src=HOST, dst=C2) / sc.TCP(sport=40000, dport=443, flags="S"))
        add(sc.IP(src=C2, dst=HOST) / sc.TCP(sport=443, dport=40000, flags="SA"))
        add(sc.IP(src=HOST, dst=C2) / sc.TCP(sport=40000, dport=443, flags="PA") / sc.Raw(b"beacon"))
        add(sc.IP(src=HOST, dst=C2B) / sc.TCP(sport=40001, dport=8080, flags="S"))      # il tuo host prova, nessuna risposta
        add(sc.IP(src=IN, dst=HOST) / sc.TCP(sport=5555, dport=22, flags="S"))          # l'IP segnalato prova, nessuna risposta
        add(sc.IP(src=HOST, dst="8.8.8.8") / sc.UDP(sport=5000, dport=53) / sc.Raw(b"x"))
        pcap = tmp / "f.pcap"
        sc.wrpcap(str(pcap), pk)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        cls.jid = cls.c.post("/api/jobs?name=f.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
        cls.c.post(f"/api/jobs/{cls.jid}/layers/load", json={"levels": ["L2", "L3", "L4"]}, headers=H)
        for _ in range(300):
            if (cls.c.get(f"/api/jobs/{cls.jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)
        cls.c.put("/api/settings", json={"perimeter": [{"net": "192.168.71.0/24", "name": ""}]}, headers=H)

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH, intel.DIR, intel.CONFIG = cls.real
        intel._index.clear()
        app.jobs.clear()
        app.memo.clear()
        cls.tmp.cleanup()

    def found(self, **q):
        return self.c.get(f"/api/jobs/{self.jid}/intel/found", params=q).json()

    def test_1_no_feed(self):
        r = self.found()
        self.assertTrue(r["available"])
        self.assertEqual((r["total"], r["feeds_loaded"]), (0, 0))

    def test_2_ranking_and_details(self):
        self.assertEqual(self.c.post("/api/intel/import", json={"name": "SOC", "text": f"{C2}  C2 Emotet\n{C2B}  C2 secondario\n{IN}  scanner\n"}, headers=H).status_code, 200)
        r = self.found()
        self.assertEqual([x["ip"] for x in r["items"]], [C2, C2B, IN])          # comunicazione avvenuta > tentativo del tuo host > tentativo dell'IP
        top = r["items"][0]
        self.assertIn("entrambe le direzioni", top["traffic"])
        self.assertEqual(top["peers"][0]["ip"], HOST)
        self.assertTrue(r["links_pending"] and not top["linked"])               # problemi non ancora calcolati: la scheda non li aspetta
        r = self.found(links=1)                                                 # calcolo richiesto esplicitamente
        top = r["items"][0]
        self.assertFalse(r["links_pending"])
        self.assertTrue(top["linked"])                                          # il problema «Indicatori di compromissione» è collegato
        self.assertGreater(top["score"], r["items"][1]["score"])
        self.assertGreater(r["items"][1]["score"], r["items"][2]["score"])
        self.assertEqual(sum(r["counts"].values()), 3)
        self.assertNotIn("8.8.8.8", [x["ip"] for x in r["items"]])

    def test_3_filters_pages_csv(self):
        self.assertEqual([x["ip"] for x in self.found(q="secondario")["items"]], [C2B])
        self.assertEqual(self.found(feed="custom_soc")["total"], 3)
        self.assertEqual(self.found(feed="feodo")["total"], 0)
        r = self.found(size=5, page=9)                                          # pagina oltre la fine → ultima
        self.assertEqual((r["page"], r["pages"]), (0, 1))
        lvl = self.found()["items"][0]["level"]
        self.assertTrue(all(x["level"] == lvl for x in self.found(level=lvl)["items"]))
        csv = self.c.get(f"/api/jobs/{self.jid}/intel/found", params={"fmt": "csv"})
        self.assertIn("text/csv", csv.headers["content-type"])
        self.assertIn(C2, csv.text)

    def test_4_disk_cache_and_feed_change(self):
        self.assertTrue(list((app.DATA / self.jid).rglob("cache_ioc_found.json")))
        self.assertEqual(self.c.post("/api/intel/remove", json={"feed": "custom_soc"}, headers=H).status_code, 200)
        self.assertEqual(self.found()["total"], 0)                              # cambiano i feed → si ricalcola


if __name__ == "__main__":
    unittest.main()
