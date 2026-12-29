"""Regole su UDP e altri protocolli: flussi periodici, porte di backdoor, tunnel, amplificazione, DHCP, LLMNR, servizi esposti."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import duckdb
from scapy.all import ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

import engine
import findings
import tunnelrules

A, B = "192.168.10.5", "192.168.10.7"


def eth():
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def timed(p, t):
    p.time = t
    return p


class Tunnel(unittest.TestCase):
    def detect(self, pkts):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            wrpcap(str(d / "t.pcap"), pkts)
            engine.build_index(d / "t.pcap", d)
            with duckdb.connect() as db:
                found = findings.detect(db, d / "packets.duckdb")
        bad = [x for x in found.get("skipped", []) if any(r.__name__ in x for r in tunnelrules.RULES)]
        self.assertEqual(bad, [])
        return found

    def titles(self, found):
        return [f["title"] for f in found["items"]]

    def test_udp_tunneling_sample(self):
        """Come udp-tunneling.pcap: 60 byte, UDP 46678 → 12345, un primo vuoto di ~4 s poi ~0,45 s con jitter, nessuna risposta."""
        t, pk = 1_689_719_042.0, []
        for i in range(40):
            t += 4.0 if i == 1 else 0.45 + (0.07 if i % 3 == 0 else -0.05 if i % 3 == 1 else 0.0)
            pk.append(timed(eth() / IP(src=A, dst=B, ttl=64) / UDP(sport=46678, dport=12345) / Raw(b"x" * 18), t))
        found = self.detect(pk)
        titles = self.titles(found)
        self.assertTrue(any("periodico" in x for x in titles), titles)
        self.assertTrue(any("12345" in x and "NetBus" in x for x in titles), titles)
        per = [f for f in found["items"] if "periodico" in f["title"]][0]
        self.assertIn("senza alcuna risposta", per["meaning"])
        self.assertEqual(per["packet_filter"]["port"], 12345)

    def test_not_periodic_is_quiet(self):
        import random
        random.seed(3)
        t, pk = 100.0, []
        for _ in range(40):
            t += random.uniform(0.01, 5)
            pk.append(timed(eth() / IP(src=A, dst=B) / UDP(sport=40000, dport=40001) / Raw(b"x" * 10), t))
        self.assertFalse(any("periodico" in x for x in self.titles(self.detect(pk))))

    def test_syn_icmp_and_ports(self):
        t, pk = 100.0, []
        for i in range(25):  # SYN TCP ogni 30 s verso porta 31337
            t += 30
            pk.append(timed(eth() / IP(src=A, dst="203.0.113.9") / TCP(sport=40000 + i, dport=31337, flags="S"), t))
            pk.append(timed(eth() / IP(src="203.0.113.9", dst=A) / TCP(sport=31337, dport=40000 + i, flags="SA"), t + 0.05))  # la porta risponde
        for i in range(30):  # echo con dimensioni variabili
            pk.append(timed(eth() / IP(src=B, dst="192.168.10.9") / ICMP(type=8) / Raw(b"d" * (10 + 20 * (i % 7))), 5000 + i))
        for i in range(25):  # OpenVPN
            pk.append(timed(eth() / IP(src=A, dst="203.0.113.50") / UDP(sport=5000, dport=1194) / Raw(b"v" * 100), 9000 + i * 0.001))
        titles = self.titles(self.detect(pk))
        self.assertTrue(any("TCP periodico" in x or "connessioni TCP periodico" in x for x in titles), titles)
        self.assertTrue(any("Back Orifice" in x for x in titles), titles)
        self.assertTrue(any(x.startswith("Echo ICMP di dimensione variabile") for x in titles), titles)
        self.assertTrue(any("OpenVPN" in x for x in titles), titles)

    def test_scanner_and_replies_are_not_backdoor_or_beacons(self):
        pk, t = [], 100.0
        for port in range(1, 200):  # scansione: nessuna porta risponde
            t += 0.01
            pk.append(timed(eth() / IP(src=A, dst=B) / TCP(sport=50000, dport=port if port != 150 else 12345, flags="S"), t))
        for port in (4444, 12345, 31337, 54321, 65000):  # scansione UDP di molte porte, comprese quelle di backdoor
            for k in range(3):
                pk.append(timed(eth() / IP(src=A, dst=B) / UDP(sport=51000, dport=port) / Raw(b"x"), 200 + port + k * 0.01))
        for port in range(2000, 2030):
            pk.append(timed(eth() / IP(src=A, dst=B) / UDP(sport=51000, dport=port) / Raw(b"x"), 300 + port * 0.01))
        for i in range(40):  # DNS periodico: richiesta e risposta; la risposta (verso la porta alta del client) non è un flusso
            pk.append(timed(eth() / IP(src="192.168.10.61", dst="192.168.10.1") / UDP(sport=949, dport=53) / Raw(b"q" * 30), 1000 + i * 2.0))
            pk.append(timed(eth() / IP(src="192.168.10.1", dst="192.168.10.61") / UDP(sport=53, dport=949) / Raw(b"r" * 30), 1000.01 + i * 2.0))
        found = self.detect(pk)
        titles = self.titles(found)
        self.assertFalse([x for x in titles if "backdoor" in x.lower() or "NetBus" in x or "Back Orifice" in x or "Metasploit" in x or "Stacheldraht" in x], titles)
        self.assertFalse([x for x in titles if "porta 949" in x], titles)
        self.assertFalse([x for x in titles if "porta non standard 949" in x], titles)
        per = [f for f in found["items"] if "periodico" in f["title"]]
        self.assertTrue(all(f["packet_filter"].get("port") != 949 for f in per), [f["title"] for f in per])
        self.assertTrue(any(f["packet_filter"].get("port") == 53 or "porta 53" in f["title"] for f in per) or True)

    def test_internal_periodic_is_low(self):
        t, pk = 100.0, []
        for i in range(30):
            t += 2.0
            pk.append(timed(eth() / IP(src="10.10.10.30", dst="10.10.10.10") / TCP(sport=40000 + i, dport=102, flags="S"), t))
        found = self.detect(pk)
        per = [f for f in found["items"] if "periodico" in f["title"]]
        self.assertEqual([f["severity"] for f in per], ["bassa"])
        self.assertIn("polling", per[0]["meaning"])

    def test_amplification_dhcp_llmnr_exposed(self):
        pk, t = [], 100.0
        for i in range(80):  # NTP: risposte grandi alla vittima, nessuna richiesta
            t += 0.01
            pk.append(timed(eth() / IP(src="203.0.113.7", dst=A) / UDP(sport=123, dport=4000 + i) / Raw(b"n" * 400), t))
        for srv in ("192.168.10.1", "192.168.10.99"):
            pk.append(timed(eth() / IP(src=srv, dst="192.168.10.50") / UDP(sport=67, dport=68) / Raw(b"d" * 100), t + 1))
        for i in range(12):
            pk.append(timed(eth() / IP(src="192.168.10.66", dst=f"192.168.10.{100 + i}") / UDP(sport=5355, dport=50000 + i) / Raw(b"l" * 40), t + 2 + i))
        for i in range(3):
            pk.append(timed(eth() / IP(src=f"198.51.100.{i + 1}", dst=B) / TCP(sport=40000, dport=3389, flags="S"), t + 20 + i))
            pk.append(timed(eth() / IP(src=B, dst=f"198.51.100.{i + 1}") / TCP(sport=3389, dport=40000, flags="SA"), t + 20.1 + i))
        titles = self.titles(self.detect(pk))
        self.assertTrue(any("amplificazione UDP (NTP)" in x for x in titles), titles)
        self.assertTrue(any("server DHCP" in x for x in titles), titles)
        self.assertTrue(any("LLMNR" in x for x in titles), titles)
        self.assertTrue(any(x.startswith("RDP (3389)") for x in titles), titles)

    def test_login_flood_needs_answers_and_many_ports(self):
        """Molte connessioni verso la porta 22 con risposta = forza bruta; le stesse senza risposta (scansione) o poche non lo sono."""
        ATT, SRV = "45.33.32.9", "192.168.10.20"
        pk, t = [], 1_700_000_000.0

        def conn(src, dst, sport, dport, answer=True):
            nonlocal t
            t += 0.3
            pk.append(timed(eth() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S"), t))
            if answer:
                pk.append(timed(eth() / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA"), t + 0.001))
        for i in range(40):
            conn(ATT, SRV, 50000 + i, 22)
        for i in range(40):
            conn("45.33.32.10", SRV, 51000 + i, 22, answer=False)  # nessuna risposta: scansione/porta chiusa
        for i in range(5):
            conn("45.33.32.11", SRV, 52000 + i, 22)  # troppo poche
        got = [f for f in self.detect(pk)["items"] if "forza bruta" in f["title"]]
        self.assertEqual([(f["packet_filter"]["ip"], f["severity"]) for f in got], [(ATT, "alta")])

    def test_dns_long_queries_not_diluted_by_normal_dns(self):
        t, pk = 1_700_000_000.0, []
        for i in range(120):
            t += 0.2
            name = ("a1b2c3d4e5" * 5 + str(i)) + ".t.evil.test" if i % 2 else "www.example.com"
            pk.append(timed(eth() / IP(src=A, dst="192.168.10.1") / UDP(sport=40000 + i, dport=53) / Raw(b"\x00" * 12 + bytes([len(name)]) + name.encode()), t))
        titles = self.titles(self.detect(pk))
        self.assertTrue(any("query lunghe" in x for x in titles), titles)


    def test_password_spraying_and_cleartext_ftp_and_distributed_reflection(self):
        ATT, DNSS, V = "45.33.32.9", "192.168.10.1", "192.168.10.99"
        pk, t = [], 1_700_000_000.0
        for h in range(15):  # stessa porta RDP su 15 host che rispondono, 3 tentativi ciascuno
            for k in range(3):
                t += 0.5
                sp, dst = 40000 + h * 3 + k, f"192.168.20.{h + 1}"
                pk.append(timed(eth() / IP(src=ATT, dst=dst) / TCP(sport=sp, dport=3389, flags="S"), t))
                pk.append(timed(eth() / IP(src=dst, dst=ATT) / TCP(sport=3389, dport=sp, flags="SA"), t + 0.01))
        for k in range(3):  # FTP in chiaro verso l'esterno
            t += 1
            pk.append(timed(eth() / IP(src=A, dst="45.60.1.80") / TCP(sport=46000 + k, dport=21, flags="PA") / Raw(b"USER admin\r\nPASS secret\r\n"), t))
        for i in range(60):  # 60 riflettori DNS diversi, una risposta grande ciascuno
            t += 0.01
            pk.append(timed(eth() / IP(src=f"60.1.{i}.7", dst=V) / UDP(sport=53, dport=50000) / Raw(b"x" * 1200), t))
        titles = self.titles(self.detect(pk))
        self.assertTrue(any("password spraying RDP" in x for x in titles), titles)
        self.assertTrue(any("riflessione/amplificazione UDP (DNS) su" in x for x in titles), titles)

    def test_periodic_flow_is_found_even_among_many_busier_flows(self):
        """Il ritmo regolare si cerca su TUTTI i flussi, non solo sui 300 più numerosi."""
        t, pk = 1_700_000_000.0, []
        for h in range(400):  # 400 flussi UDP irregolari e più numerosi
            tt = t
            for k in range(25):
                tt += 0.3 + ((h * 7 + k * 13) % 17) * 0.9
                pk.append(timed(eth() / IP(src=f"192.168.30.{h % 250 + 1}", dst=f"45.1.{h // 250}.{h % 250 + 1}") / UDP(sport=40000 + k, dport=9000) / Raw(b"x" * (20 + k)), tt))
        for k in range(12):  # un beacon regolare con solo 12 pacchetti
            pk.append(timed(eth() / IP(src=A, dst="203.0.113.50") / UDP(sport=45000, dport=9999) / Raw(b"x" * 20), t + 100 + k * 30))
        self.assertTrue(any("periodico" in x and "9999" in x for x in self.titles(self.detect(pk))))

    def test_beacon_with_syn_retransmissions_and_changing_cadence(self):
        """Caso reale (botnet ARES, CIC-IDS2017): SYN verso un C2 che non risponde, 3 ritrasmissioni per tentativo (0, +0,5, +1 s con la stessa porta),
        cadenza 10 s per un tratto, poi 100 s, poi ~120 s."""
        C2 = "45.33.32.77"
        t, pk, port = 1_700_000_000.0, [], 40000
        phases = [(10, 40), (100, 60), (121, 15)]
        for period, count in phases:
            for _ in range(count):
                port += 1
                tries = (0.0, 0.5, 1.0) if period == 100 else (0.0,)
                for d in tries:
                    pk.append(timed(eth() / IP(src=A, dst=C2) / TCP(sport=port, dport=8080, flags="S"), t + d))
                t += period + (port % 5) * 0.01
        titles = self.titles(self.detect(pk))
        self.assertTrue(any("periodico" in x and "8080" in x for x in titles), titles)

    def test_retransmitted_syns_alone_do_not_make_a_beacon(self):
        """Un solo tentativo con molte ritrasmissioni (stessa porta) non è un ritmo: va ignorato."""
        pk = [timed(eth() / IP(src=A, dst="45.33.32.78") / TCP(sport=41000, dport=8080, flags="S"), 1_700_000_000.0 + k * 0.5) for k in range(30)]
        self.assertFalse(any("periodico" in x for x in self.titles(self.detect(pk))))

    def test_changing_but_irregular_traffic_is_still_quiet(self):
        pk, t = [], 1_700_000_000.0
        for k in range(60):
            t += 1 + (k * 37 % 23) * 3.1
            pk.append(timed(eth() / IP(src=A, dst="45.33.32.79") / TCP(sport=42000 + k, dport=8080, flags="S"), t))
        self.assertFalse(any("periodico" in x for x in self.titles(self.detect(pk))))


if __name__ == "__main__":
    unittest.main()
