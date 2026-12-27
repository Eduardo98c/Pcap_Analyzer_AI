"""Pattern di comportamento per ogni tipo di scansione e per i casi UDP (backdoor, amplificazione, sweep di servizi)."""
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
import behaviors
import settings
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}
T = "10.0.0.9"


def build(path: Path) -> None:
    pk, t = [], [1_700_000_000.0]
    eth = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    def add(p, dt=0.01):
        t[0] += dt
        p = eth / p
        p.time = t[0]
        pk.append(p)
    for src, flags in (("10.1.0.1", "SF"), ("10.1.0.2", "SR"), ("10.1.0.3", "FSRPU"), ("10.1.0.4", "PU")):
        for port in range(1000, 1012):
            add(sc.IP(src=src, dst=T) / sc.TCP(sport=50000, dport=port, flags=flags))
    for k in range(40):  # scansione lenta: una porta ogni 10 s
        add(sc.IP(src="10.1.0.5", dst=T) / sc.TCP(sport=51000, dport=2000 + k, flags="S"), 10)
    for k in range(15):  # ricerca di SMB su 15 host
        add(sc.IP(src="10.1.0.6", dst=f"10.2.0.{k + 1}") / sc.TCP(sport=52000 + k, dport=445, flags="S"))
    for k in range(25):  # UDP verso molti host (con SNMP)
        add(sc.IP(src="10.1.0.7", dst=f"10.3.0.{k + 1}") / sc.UDP(sport=53000, dport=161) / sc.Raw(b"x" * 20))
    for k in range(25):  # molti host contro un solo bersaglio UDP
        add(sc.IP(src=f"10.4.0.{k + 1}", dst=T) / sc.UDP(sport=40000, dport=9999) / sc.Raw(b"x" * 20))
    for k in range(80):  # risposte NTP grandi non richieste
        add(sc.IP(src="203.0.113.7", dst="10.0.0.50") / sc.UDP(sport=123, dport=4000 + k) / sc.Raw(b"n" * 400))
    for k in range(40):  # come udp-tunneling.pcap: UDP periodico a senso unico verso 12345
        add(sc.IP(src="192.168.10.5", dst="192.168.10.7") / sc.UDP(sport=46678, dport=12345) / sc.Raw(b"x" * 18), 0.45)
    sc.wrpcap(str(path), pk)


@unittest.skipIf(sc is None, "scapy non installato")
class UdpPatterns(unittest.TestCase):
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
        pcap = tmp / "u.pcap"
        build(pcap)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        cls.jid = cls.c.post("/api/jobs?name=u.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
        assert cls.c.post(f"/api/jobs/{cls.jid}/layers/load", json={"levels": ["L2", "L3", "L4"]}, headers=H).status_code == 200
        for _ in range(300):
            if (cls.c.get(f"/api/jobs/{cls.jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)
        cls.res = cls.c.get(f"/api/jobs/{cls.jid}/behaviors").json()

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH = cls.real
        app.jobs.clear()
        cls.tmp.cleanup()

    def actors(self, pattern):
        return {e["actor"] for e in self.res["episodes"] if e["pattern"] == pattern}

    def test_scan_type_patterns(self):
        self.assertIn("10.1.0.1", self.actors("scan_synfin"))
        self.assertIn("10.1.0.2", self.actors("scan_synrst"))
        self.assertIn("10.1.0.3", self.actors("scan_allflags"))
        self.assertIn("10.1.0.4", self.actors("scan_pshurg"))
        self.assertIn("10.1.0.5", self.actors("scan_slow"))
        self.assertNotIn("10.1.0.5", self.actors("port_scan"))  # troppo lenta per la regola veloce

    def test_sweeps(self):
        self.assertIn("10.1.0.6", self.actors("sweep_smb"))
        self.assertIn("10.1.0.7", self.actors("udp_sweep"))
        self.assertIn("10.1.0.7", self.actors("udp_snmp_sweep"))
        self.assertIn(T, self.actors("udp_target"))

    def test_udp_cases(self):
        self.assertIn("10.0.0.50", self.actors("udp_amp"))
        self.assertIn("192.168.10.5", self.actors("udp_backdoor"))

    def test_codes_are_unique(self):
        codes = behaviors._codes([{"id": r["id"]} for r in behaviors.BUILTIN] + [{"id": "mio1"}, {"id": "mio2"}])
        self.assertEqual(len(set(codes.values())), len(codes))


if __name__ == "__main__":
    unittest.main()
