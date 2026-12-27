"""Riconoscimento del TIPO di scansione (NULL, FIN, Xmas, Maimon, ACK, SYN half-open/connect, UDP, protocolli IP, orizzontale)."""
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
T = "10.0.0.9"


def build(path: Path) -> None:
    pk, t = [], [1_700_000_000.0]
    eth = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    def add(p):
        t[0] += 0.01
        p = eth / p
        p.time = t[0]
        pk.append(p)
    for i, (flag, src) in enumerate((("", "10.1.0.1"), ("F", "10.1.0.2"), ("FPU", "10.1.0.3"), ("FA", "10.1.0.4"), ("A", "10.1.0.5"))):
        for port in range(1000, 1040):
            add(sc.IP(src=src, dst=T) / sc.TCP(sport=50000, dport=port, flags=flag))
            add(sc.IP(src=T, dst=src) / sc.TCP(sport=port, dport=50000, flags="RA"))
    for port in range(2000, 2040):  # SYN half-open: SYN, SYN/ACK su 3 porte, RST dello scanner
        add(sc.IP(src="10.1.0.6", dst=T) / sc.TCP(sport=51000, dport=port, flags="S"))
        if port < 2003:
            add(sc.IP(src=T, dst="10.1.0.6") / sc.TCP(sport=port, dport=51000, flags="SA"))
            add(sc.IP(src="10.1.0.6", dst=T) / sc.TCP(sport=51000, dport=port, flags="R"))
        else:
            add(sc.IP(src=T, dst="10.1.0.6") / sc.TCP(sport=port, dport=51000, flags="RA"))
    for port in range(3000, 3040):  # connect: handshake completo poi RST
        add(sc.IP(src="10.1.0.7", dst=T) / sc.TCP(sport=52000, dport=port, flags="S"))
        if port < 3003:
            add(sc.IP(src=T, dst="10.1.0.7") / sc.TCP(sport=port, dport=52000, flags="SA"))
            add(sc.IP(src="10.1.0.7", dst=T) / sc.TCP(sport=52000, dport=port, flags="A"))
            add(sc.IP(src="10.1.0.7", dst=T) / sc.TCP(sport=52000, dport=port, flags="RA"))
        else:
            add(sc.IP(src=T, dst="10.1.0.7") / sc.TCP(sport=port, dport=52000, flags="RA"))
    for port in range(4000, 4040):  # UDP con «porta irraggiungibile»
        add(sc.IP(src="10.1.0.8", dst=T) / sc.UDP(sport=53000, dport=port) / sc.Raw(b"x"))
        add(sc.IP(src=T, dst="10.1.0.8") / sc.ICMP(type=3, code=3))
    for proto in range(100, 125):  # protocolli IP diversi
        add(sc.IP(src="10.1.0.10", dst=T, proto=proto) / sc.Raw(b"zz"))
    for k in range(40):  # orizzontale: porta 445 su 40 host
        add(sc.IP(src="10.1.0.11", dst=f"10.2.0.{k + 1}") / sc.TCP(sport=54000 + k, dport=445, flags="S"))
    sc.wrpcap(str(path), pk)


@unittest.skipIf(sc is None, "scapy non installato")
class TipiDiScansione(unittest.TestCase):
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
        pcap = tmp / "s.pcap"
        build(pcap)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        cls.jid = cls.c.post("/api/jobs?name=s.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
        assert cls.c.post(f"/api/jobs/{cls.jid}/layers/load", json={"levels": ["L2", "L3", "L4"]}, headers=H).status_code == 200
        for _ in range(300):
            if (cls.c.get(f"/api/jobs/{cls.jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH = cls.real
        app.jobs.clear()
        cls.tmp.cleanup()

    def titles(self):
        return [f["title"] for f in self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"]]

    def test_each_scan_type_is_named(self):
        titles = " | ".join(self.titles())
        for expected in ("Scansione TCP NULL", "Scansione TCP FIN", "Scansione TCP Xmas", "Scansione TCP Maimon", "Scansione TCP ACK / Window",
                         "Scansione TCP SYN half-open", "Scansione TCP connect", "Scansione UDP", "Possibile scansione dei protocolli IP", "Scansione orizzontale della porta 445"):
            self.assertIn(expected, titles)

    def test_sources_are_right(self):
        items = {f["title"].split(":")[0]: f for f in self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"]}
        self.assertEqual(items["Scansione TCP NULL"]["src"], "10.1.0.1")
        self.assertEqual(items["Scansione TCP Xmas"]["src"], "10.1.0.3")
        self.assertIn("3 aperte", [f["title"] for f in items.values() if "half-open" in f["title"]][0])

    def test_behavior_rules_exist(self):
        r = self.c.get(f"/api/jobs/{self.jid}/behaviors")
        self.assertEqual(r.status_code, 200, r.text)
        ids = {e.get("pattern") for e in r.json().get("episodes", [])}
        self.assertTrue({"scan_null", "scan_fin", "scan_xmas", "scan_ack", "scan_udp"} <= ids, ids)

    def test_attack_map_model(self):
        r = self.c.get(f"/api/jobs/{self.jid}/attack-map")
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertTrue(d["l2"]["available"])
        self.assertTrue(all("vlans" in n and "macs" in n for n in d["nodes"]))
        ids = {n["id"] for n in d["nodes"]}
        self.assertTrue({"10.1.0.1", "10.1.0.3", T} <= ids, ids)
        self.assertTrue(any(e["source"] == "10.1.0.1" and e["target"] == T for e in d["edges"]), d["edges"][:3])
        for e in d["edges"]:
            self.assertIn(e["source"], ids)
            self.assertIn(e["target"], ids)
            self.assertIn("hypothesis", e)


if __name__ == "__main__":
    unittest.main()
