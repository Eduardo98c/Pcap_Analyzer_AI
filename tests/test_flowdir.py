"""Verso delle sessioni (client/server) dai pacchetti: sessioni a metà, DNS da porta alta, host in uscita, server esposti suggeriti."""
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
import flowdir
import settings
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}
ME, DNS, EXT = "192.168.50.10", "8.8.8.8", "203.0.113.7"


class Orient(unittest.TestCase):
    def test_priority_of_evidence(self):
        self.assertEqual(flowdir.orient(49980, 443), (True, "porta"))      # porta effimera verso 443: la sorgente è il client
        self.assertEqual(flowdir.orient(443, 49980), (False, "porta"))     # risposta del server vista senza handshake
        self.assertEqual(flowdir.orient(48909, 53), (True, "porta"))
        self.assertEqual(flowdir.orient(443, 49980, syn="src"), (True, "syn"))  # l'handshake vince sulle porte
        self.assertEqual(flowdir.orient(50000, 50001, first_is_src=False), (False, "primo"))
        self.assertEqual(flowdir.orient(443, 49980, src_client_hint=True), (True, "hint"))  # host in uscita: sempre client
        self.assertEqual(flowdir.orient(40000, 8080, dst_client_hint=False)[0], True)


def build(path: Path) -> None:
    pk, t = [], [1_700_000_000.0]
    eth = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    def add(p):
        t[0] += 0.01
        p = eth / p
        p.time = t[0]
        pk.append(p)
    for k in range(30):  # DNS: il mio host interroga 8.8.8.8:53 da 30 porte alte, il server risponde
        add(sc.IP(src=ME, dst=DNS) / sc.UDP(sport=48909 + k, dport=53) / sc.Raw(b"q"))
        add(sc.IP(src=DNS, dst=ME) / sc.UDP(sport=53, dport=48909 + k) / sc.Raw(b"r"))
    for k in range(40):  # sessioni viste a metà (nessun SYN): ci sono solo dati/ACK, anche tante porte distinte
        add(sc.IP(src="10.9.9.9", dst=ME) / sc.TCP(sport=443, dport=49000 + k, flags="A") / sc.Raw(b"x"))
        add(sc.IP(src=ME, dst="10.9.9.9") / sc.TCP(sport=49000 + k, dport=443, flags="A"))
    for k in range(40):  # ACK-only in risposta da un server web a molte porte del client: NON è una scansione
        add(sc.IP(src="10.9.9.10", dst=ME) / sc.TCP(sport=80, dport=50000 + k, flags="A"))
    for k in range(40):  # host in uscita (192.168.50.20) che prova la 445 su 40 esterni senza risposta
        add(sc.IP(src="192.168.50.20", dst=f"198.51.100.{k + 1}") / sc.TCP(sport=51000 + k, dport=445, flags="S"))
    for k in range(40):  # stessa cosa da un altro IP mio non elencato
        add(sc.IP(src="192.168.50.21", dst=f"198.51.101.{k + 1}") / sc.TCP(sport=52000 + k, dport=445, flags="S"))
    for k in range(3):  # sessioni da un esterno verso un mio server su 8443: handshake completo
        add(sc.IP(src=EXT, dst="192.168.50.30") / sc.TCP(sport=40000 + k, dport=8443, flags="S"))
        add(sc.IP(src="192.168.50.30", dst=EXT) / sc.TCP(sport=8443, dport=40000 + k, flags="SA"))
        add(sc.IP(src=EXT, dst="192.168.50.30") / sc.TCP(sport=40000 + k, dport=8443, flags="A"))
    add(sc.IP(src=EXT, dst="192.168.50.31") / sc.TCP(sport=41000, dport=23, flags="S"))  # porta chiusa: RST, non è un servizio
    add(sc.IP(src="192.168.50.31", dst=EXT) / sc.TCP(sport=23, dport=41000, flags="RA"))
    sc.wrpcap(str(path), pk)


@unittest.skipIf(sc is None, "scapy non installato")
class Sessions(unittest.TestCase):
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
        pcap = tmp / "f.pcap"
        build(pcap)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        cls.jid = cls.c.post("/api/jobs?name=f.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
        assert cls.c.post(f"/api/jobs/{cls.jid}/layers/load", json={"levels": ["L2", "L3", "L4"]}, headers=H).status_code == 200
        for _ in range(300):
            if (cls.c.get(f"/api/jobs/{cls.jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)
        cls.put({"perimeter": [{"net": "192.168.50.0/24", "name": ""}], "outbound": [{"net": "192.168.50.20", "note": "postazione"}]})

    @classmethod
    def put(cls, body):
        r = cls.c.put("/api/settings", json=body, headers=H)
        assert r.status_code == 200, r.text
        app.memo.clear()

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH = cls.real
        app.jobs.clear()
        cls.tmp.cleanup()

    def items(self):
        return self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"]

    def test_replies_and_mid_session_flows_are_not_scans(self):
        for f in self.items():
            if f["category"] == "Ricognizione":
                self.assertNotIn(f["src"], (DNS, "10.9.9.9", "10.9.9.10"), f["title"])
        self.assertFalse([f for f in self.items() if "UDP" in f["title"] and f["src"] == DNS])

    def test_outbound_host_is_not_a_scanner_but_other_mine_is(self):
        srcs = {f["src"] for f in self.items() if "orizzontale" in f["title"]}
        self.assertNotIn("192.168.50.20", srcs)
        self.assertIn("192.168.50.21", srcs)

    def test_quality_card_and_directions(self):
        q = self.c.get(f"/api/jobs/{self.jid}/direction-quality").json()
        self.assertTrue(q["flows"] > 100, q)
        ev = {e["id"]: e["flows"] for e in q["evidence"]}
        self.assertTrue(ev["syn"] >= 3 and ev["porta"] > 50, ev)

    def test_bulk_exposed_suggestions_only_real_services(self):
        s = self.c.get(f"/api/jobs/{self.jid}/perimeter-suggestions").json()
        found = {(r["ip"], r["port"]) for r in s["exposed"]}
        self.assertIn(("192.168.50.30", 8443), found)
        self.assertNotIn(("192.168.50.31", 23), found)  # risposta RST: porta chiusa
        self.assertNotIn((ME, 49000), found)


if __name__ == "__main__":
    unittest.main()
