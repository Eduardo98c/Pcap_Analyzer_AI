"""Ruoli dichiarati (host in uscita, server esposti, IP sospetti): nomi nei problemi, contatti con IP sospetti, grafici di comportamento che evidenziano chi attacca."""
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
PROXY, SRV, ATT, BAD = "192.168.60.20", "192.168.60.30", "203.0.113.99", "198.51.100.99"


def session(add, c, s, cport, sport, data=b"x"):
    add(sc.IP(src=c, dst=s) / sc.TCP(sport=cport, dport=sport, flags="S"))
    add(sc.IP(src=s, dst=c) / sc.TCP(sport=sport, dport=cport, flags="SA"))
    add(sc.IP(src=c, dst=s) / sc.TCP(sport=cport, dport=sport, flags="A"))
    add(sc.IP(src=c, dst=s) / sc.TCP(sport=cport, dport=sport, flags="PA") / sc.Raw(data))


def build(path: Path) -> None:
    pk, t = [], [1_700_000_000.0]
    eth = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    def add(p):
        t[0] += 0.01
        p = eth / p
        p.time = t[0]
        pk.append(p)
    for port in range(1000, 1060):  # l'esterno ATT scansiona 60 porte del server: risponde RST, tranne la 8443 (SYN/ACK)
        add(sc.IP(src=ATT, dst=SRV) / sc.TCP(sport=40000, dport=port, flags="S"))
        add(sc.IP(src=SRV, dst=ATT) / sc.TCP(sport=port, dport=40000, flags="RA"))
    session(add, ATT, SRV, 40001, 8443, b"A" * 200)
    for k in range(60):  # il proxy apre sessioni verso 60 siti esterni (nessuna risposta): normale per un proxy
        add(sc.IP(src=PROXY, dst=f"198.18.0.{k + 1}") / sc.TCP(sport=50000 + k, dport=443, flags="S"))
    session(add, PROXY, ATT, 41000, 443)   # il proxy contatta anche lo scanner (sospetto per l'analisi)
    session(add, PROXY, BAD, 41001, 443)   # e un IP dell'elenco «IP sospetti»
    sc.wrpcap(str(path), pk)


@unittest.skipIf(sc is None, "scapy non installato")
class Roles(unittest.TestCase):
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
        pcap = tmp / "r.pcap"
        build(pcap)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        cls.jid = cls.c.post("/api/jobs?name=r.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
        assert cls.c.post(f"/api/jobs/{cls.jid}/layers/load", json={"levels": ["L2", "L3", "L4"]}, headers=H).status_code == 200
        for _ in range(300):
            if (cls.c.get(f"/api/jobs/{cls.jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)
        r = cls.c.put("/api/settings", json={"perimeter": [{"net": "192.168.60.0/24", "name": ""}], "outbound": [{"net": PROXY, "note": "proxy"}],
                                             "exposed": [{"net": SRV, "ports": "8443", "note": "web"}], "watch": [{"net": BAD, "note": "C2 noto"}]}, headers=H)
        assert r.status_code == 200, r.text
        app.memo.clear()

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH = cls.real
        app.jobs.clear()
        cls.tmp.cleanup()

    def items(self):
        return self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"]

    def test_roles(self):
        st = settings.state()
        self.assertEqual((st.role(PROXY), st.role(SRV), st.role(BAD), st.role(ATT)), ("uscita", "server", "sospetto", ""))
        self.assertEqual(self.c.get("/api/settings").json()["watch"], [{"net": BAD + "/32", "note": "C2 noto"}])

    def test_problems_name_the_roles(self):
        tagged = [f for f in self.items() if f.get("src_role") or f.get("dst_role")]
        self.assertTrue(any(f["dst"] == SRV and f["dst_role"] == "server" for f in tagged), [f["title"] for f in tagged])

    def test_proxy_is_not_a_scanner_but_contacts_with_suspects_are_reported(self):
        items = self.items()
        self.assertFalse([f for f in items if f["src"] == PROXY and f["category"] == "Ricognizione"])
        contacts = [f for f in items if f["category"] == "Contatto con IP sospetto"]
        titles = " | ".join(f["title"] for f in contacts)
        self.assertIn(f"Host in uscita {PROXY} ha contattato un IP sospetto: {BAD}", titles)       # dall'elenco dell'utente
        self.assertIn(f"Host in uscita {PROXY} ha contattato un IP sospetto: {ATT}", titles)       # scoperto dall'analisi
        self.assertIn(f"Server esposto {SRV} ha risposto a un IP sospetto: {ATT}", titles)
        self.assertEqual({f["severity"] for f in contacts if BAD in f["title"]}, {"alta"})
        self.assertFalse([f for f in contacts if "198.18.0." in f["title"]])                          # i siti che non hanno risposto non sono contatti

    def test_behaviors_highlight_attackers_and_dim_expected(self):
        res = self.c.get(f"/api/jobs/{self.jid}/behaviors").json()
        self.assertTrue(res["oriented"])
        by = {}
        for e in res["episodes"]:
            by.setdefault((e["pattern"], e["actor"]), e)
        scan = [e for e in res["episodes"] if e["actor"] == ATT and e["pattern"] in ("port_scan", "syn_burst", "syn_rst")]
        self.assertTrue(scan and all(e["level"] == "alert" and e["direction"] == "inbound" for e in scan), scan)
        proxy = [e for e in res["episodes"] if e["actor"] == PROXY and e["level"]]
        self.assertTrue(proxy and {e["level"] for e in proxy} <= {"expected", "alert"}, proxy)
        self.assertEqual(res["hosts"][PROXY]["role"], "uscita")
        self.assertEqual(res["hosts"][ATT]["zone"], "esterno")
        self.assertEqual(res["hosts"][ATT]["level"], "alert")

    def test_server_replies_are_not_attackers_in_behaviors(self):
        res = self.c.get(f"/api/jobs/{self.jid}/behaviors").json()
        self.assertFalse([e for e in res["episodes"] if e["actor"] == SRV and e["pattern"] in ("port_scan", "scan_ack", "scan_udp")])

    def test_anomaly_views_know_who_is_who(self):
        an = self.c.get(f"/api/jobs/{self.jid}/anomalies").json()
        if not an.get("available"):
            self.skipTest("troppo pochi dati per le anomalie statistiche")
        who = an["who"]
        self.assertTrue(who[ATT]["attacker"] and who[ATT]["zone"] == "esterno")
        self.assertEqual(who[PROXY]["role"], "uscita")
        self.assertFalse(who[PROXY]["attacker"])

    def test_charts_and_attack_map_carry_roles(self):
        nodes = {n["id"]: n for n in self.c.get(f"/api/jobs/{self.jid}/attack-map").json()["nodes"]}
        if PROXY in nodes:
            self.assertIn("host in uscita", nodes[PROXY]["where"])
        self.assertIn("esterno", nodes[ATT]["where"])

    def test_host_card_says_zone_and_role(self):
        c = self.c.get(f"/api/jobs/{self.jid}/host-card", params={"ip": PROXY}).json()
        self.assertEqual(c["zone"], "mio")
        self.assertIn("host in uscita", c["where"])

    def test_story_has_session_outcomes_and_net_roles(self):
        st = self.c.get(f"/api/jobs/{self.jid}/story").json()
        sess = [s for inc in st["incidents"] for s in inc.get("sessions", [])]
        self.assertTrue(sess, "gli incidenti devono riportare l'esito delle sessioni")
        scan = [s for s in sess if s["client"] == ATT and s["server"] == SRV]
        self.assertTrue(scan)
        self.assertTrue(any(s["established"] and (s["bytes_up"] or s["bytes_down"]) for s in scan), "la 8443 è stata stabilita con dati")
        self.assertTrue(any(s["refused"] for s in scan), "le altre porte sono state respinte")
        nets = {ip: r for inc in st["incidents"] for ip, r in inc.get("net_roles", {}).items()}
        self.assertEqual(nets.get(PROXY), "uscita")
        case = self.c.get(f"/api/jobs/{self.jid}/case").json()
        proxy = [a for a in case["actors"] if a["ip"] == PROXY]
        self.assertTrue(not proxy or proxy[0]["role"] != "sospetto")

    def test_pdf_report_renders_sessions(self):
        r = self.c.get(f"/api/jobs/{self.jid}/report")
        self.assertEqual(r.status_code, 200, r.text[:200])
        self.assertTrue(r.content.startswith(b"%PDF"))

    def test_behavior_story_covers_time_and_hosts(self):
        st = self.c.get(f"/api/jobs/{self.jid}/story").json()
        b = st["behavior"]
        self.assertIn(ATT, b["hosts"])
        self.assertNotIn(PROXY, b["hosts"])          # comportamento atteso del proxy: non è un attaccante
        h = b["hosts"][ATT]
        self.assertTrue(h["sentence"] and h["lines"] and h["episodes"] >= 1)
        self.assertIn(SRV, h["targets"])
        text = app.behavior_text(self.jid, ATT)
        self.assertIn("COMPORTAMENTI DI " + ATT, text)
        self.assertIn("Nessun comportamento rilevante", app.behavior_text(self.jid, PROXY))
        self.assertIn("COMPORTAMENTI NEL TEMPO", app.behavior_text(self.jid, ""))

    def test_payload_by_ip_only_picks_conversations(self):
        seen = []
        real, need = app.flow_payload, app.need_l7
        app.need_l7 = lambda job_id: None
        app.flow_payload = lambda job_id, ip, peer, proto="", port=None: (seen.append((ip, peer, proto, port)) or [{"uid": "x", "notes": [], "streams": [], "industrial": []}])
        try:
            out = app.read_payload(self.jid, {"ip": ATT})
            out2 = app.read_payload(self.jid, ATT)
        finally:
            app.flow_payload, app.need_l7 = real, need
        self.assertTrue(out and out2 and seen)
        self.assertTrue(all(ip == ATT for ip, *_ in seen))
        self.assertIn(SRV, {peer for _, peer, *_ in seen})

    def test_chat_dossier_has_sessions_and_behaviors(self):
        text = app.chat_dossier(self.jid, ATT)
        self.assertIn("COMPORTAMENTI DI " + ATT, text)
        self.assertIn("Sessione:", text)

    def test_pdf_has_behavior_section_without_generic_steps(self):
        import subprocess
        pdf = self.c.get(f"/api/jobs/{self.jid}/report").content
        open("/tmp/roles_report.pdf", "wb").write(pdf)
        try:
            txt = subprocess.run(["pdftotext", "-layout", "/tmp/roles_report.pdf", "-"], capture_output=True, text=True, timeout=30).stdout
        except OSError:
            self.skipTest("pdftotext non disponibile")
        self.assertIn("Comportamenti nel tempo", txt)
        self.assertNotIn("Passi ancora da verificare", txt)


if __name__ == "__main__":
    unittest.main()


class Clusters(unittest.TestCase):
    def test_similar_hosts_group_even_with_different_kinds(self):
        import fascicolo
        act = lambda ip, role, kinds, score: {"ip": ip, "role": role, "kinds": kinds, "score": score}
        actors = [act("1.1.1.1", "attaccante", {"Scansione di porte": 3, "Scansione TCP SYN": 2}, 9), act("1.1.1.2", "attaccante", {"Scansione di porte": 5, "Scansione TCP connect": 1}, 8),
                  act("1.1.1.3", "attaccante", {"Scansione di porte": 1, "Scansione TCP SYN": 1, "Strumento di attacco web": 4}, 7),
                  act("1.1.1.4", "attaccante", {"Credenziali in chiaro via FTP": 1}, 3),
                  act("9.9.9.1", "bersaglio", {"Scansione di porte": 2}, 2), act("9.9.9.2", "bersaglio", {"Scansione di porte": 4}, 2), act("9.9.9.3", "normale", {"x": 1}, 0)]
        found = fascicolo.clusters(actors)
        by_role = {c["role"]: c for c in found}
        self.assertEqual(sorted(by_role["attaccante"]["ips"]), ["1.1.1.1", "1.1.1.2", "1.1.1.3"])
        self.assertIn("Scansione di porte", by_role["attaccante"]["kinds"])
        self.assertEqual(sorted(by_role["bersaglio"]["ips"]), ["9.9.9.1", "9.9.9.2"])
