"""Punteggio di anomalia statistico: senza Zeek, host che escono dalla propria base o dalla popolazione compaiono anche nella mappa d'attacco."""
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
import settings
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}
T0 = 1_700_000_000.0


def build(path: Path) -> None:
    pk = []
    eth = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    def add(t, p):
        p = eth / p
        p.time = t
        pk.append(p)
    for s in range(0, 600, 10):  # traffico regolare: 10 host verso 2 server, 3 pacchetti ogni 10 s
        for h in range(1, 11):
            for k in range(3):
                add(T0 + s + k * 0.1 + h * 0.01, sc.IP(src=f"10.0.0.{h}", dst=f"10.0.1.{1 + h % 2}") / sc.UDP(sport=4000 + h, dport=53) / sc.Raw(b"q" * 40))
    for k in range(60):  # host «silenzioso»: dopo 400 s contatta 60 host nuovi con un solo pacchetto
        add(T0 + 400 + k * 0.2, sc.IP(src="10.0.0.5", dst=f"10.0.9.{k + 1}") / sc.UDP(sport=5000, dport=445) / sc.Raw(b"x"))
    for k in range(400):  # picco di volume per un altro host
        add(T0 + 300 + k * 0.05, sc.IP(src="10.0.0.7", dst="10.0.1.1") / sc.UDP(sport=4007, dport=53) / sc.Raw(b"y" * 900))
    sc.wrpcap(str(path), pk)


@unittest.skipIf(sc is None, "scapy non installato")
class Anomalie(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        cls.real = (app.DATA, settings.PATH)
        app.DATA = tmp / "analisi"
        app.DATA.mkdir()
        app.jobs.clear()
        app.cache.clear()
        settings.PATH = tmp / "settings.json"
        settings._cache.clear()
        pcap = tmp / "a.pcap"
        build(pcap)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        cls.jid = cls.c.post("/api/jobs?name=a.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH = cls.real
        app.jobs.clear()
        cls.tmp.cleanup()

    def load(self, levels):
        self.assertEqual(self.c.post(f"/api/jobs/{self.jid}/layers/load", json={"levels": levels}, headers=H).status_code, 200)
        for _ in range(300):
            if (self.c.get(f"/api/jobs/{self.jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)

    def test_a_not_available_without_l3(self):
        self.load(["L2"])
        self.assertFalse(self.c.get(f"/api/jobs/{self.jid}/anomalies").json()["available"])

    def test_b_with_l3_only(self):
        self.load(["L3"])
        d = self.c.get(f"/api/jobs/{self.jid}/anomalies").json()
        self.assertTrue(d["available"], d)
        ips = {h["ip"]: h for h in d["hosts"]}
        self.assertIn("10.0.0.5", ips)
        self.assertIn("10.0.0.7", ips)
        self.assertFalse({"10.0.0.1", "10.0.0.2", "10.0.0.3"} & set(ips), ips.keys())
        self.assertTrue(d["limits"])  # senza L4 niente porte/SYN
        self.assertIn("10.0.0.5", d["series"])
        s = d["series"]["10.0.0.5"]
        self.assertEqual(len(s["pk"]), d["buckets"])
        self.assertEqual(len(s["pk_z"]), d["buckets"])
        self.assertGreater(max(s["pk_z"]), 4)
        self.assertEqual(len(d["timeline"]["pk"]), d["buckets"])
        c = d["clusters"]
        self.assertGreaterEqual(c["k"], 1)
        self.assertTrue({p["ip"] for p in c["points"]} >= {"10.0.0.5", "10.0.0.7", "10.0.0.1"})
        self.assertEqual(sum(g["size"] for g in c["groups"]), len(c["points"]))
        ev = d["evolution"]
        self.assertTrue(ev["edges"] and len(ev["first"]) == len(ev["hosts"]) == len(ev["cluster"]))
        self.assertTrue(any(e["kind"] == "contatti" and e["ip"] == "10.0.0.5" for e in ev["events"]), ev["events"][:5])
        self.assertTrue(any(e[5] == 1 for e in ev["edges"]))  # primi contatti segnati

    def test_c_attack_map_has_anomaly_edges(self):
        self.load(["L3", "L4"])
        m = self.c.get(f"/api/jobs/{self.jid}/attack-map").json()
        self.assertTrue(m["anomalies"]["available"])
        edges = [e for e in m["edges"] if e["origin"] == "anomalia"]
        self.assertTrue(any(e["source"] == "10.0.0.5" for e in edges), edges[:3])
        node = {n["id"]: n for n in m["nodes"]}["10.0.0.5"]
        self.assertTrue(node["anomaly"]["score"] > 0)
        refs = [r for e in edges for r in e["refs"]]
        self.assertTrue(all(m["evidence"][r]["kind"] == "anomalia" for r in refs))


if __name__ == "__main__":
    unittest.main()
