"""Indicatori di compromissione: feed locali, liste importate, chiavi e quote delle verifiche, problemi generati."""
import json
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
import settings
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}
HOST, PROXY, C2, C2B, NET_IP = "192.168.70.5", "192.168.70.9", "45.33.32.156", "45.33.32.157", "198.51.100.77"

FEODO = "# Feodo\n45.33.32.156\n45.33.32.157\nnon un ip\n"
THREATFOX = ('# ThreatFox\n"first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"\n'
             '"2026-12-01 10:00:00","1","198.51.100.77:443","ip:port","botnet_cc","win.qakbot","","QakBot","","75","","","0","x"\n'
             '"2026-12-01 10:00:00","2","evil.example","domain","payload_delivery","x","","Other","","50","","","0","x"\n')


class Fresh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.real = (intel.DIR, intel.CONFIG, intel.fetch)
        intel.DIR, intel.CONFIG = Path(self.tmp.name) / "intel", Path(self.tmp.name) / "intel_config.json"
        intel._index.clear()

    def tearDown(self):
        intel.DIR, intel.CONFIG, intel.fetch = self.real
        intel._index.clear()
        self.tmp.cleanup()


class Feeds(Fresh):
    def test_parsers(self):
        ips, nets = intel.parse_lines("# c\n203.0.113.9  C2 del SOC\n198.51.100.0/24; rete\n2001:db8::1\nfoo\n10.0.0.1/32\n")
        self.assertEqual(ips["203.0.113.9"], "C2 del SOC")
        self.assertIn("198.51.100.0/24", nets)
        self.assertIn("2001:db8::1", ips)
        self.assertIn("10.0.0.1", ips)  # /32 = IP singolo
        self.assertEqual(intel.parse_threatfox(THREATFOX)[0], {"198.51.100.77": "QakBot"})

    def test_update_import_hits_and_remove(self):
        intel.fetch = lambda url, headers=None, timeout=30: FEODO.encode() if "feodo" in url else THREATFOX.encode()
        self.assertEqual(intel.update("feodo"), 2)
        self.assertEqual(intel.update("threatfox"), 1)
        fid, n = intel.import_text("Rete SOC", "192.0.2.0/24  segnalata\n")
        self.assertEqual((fid, n), ("custom_rete-soc", 1))
        h = intel.hits(["45.33.32.156", "198.51.100.77", "192.0.2.50", "8.8.8.8"])
        self.assertEqual(set(h), {"45.33.32.156", "198.51.100.77", "192.0.2.50"})
        self.assertIn("Feodo", intel.describe(h["45.33.32.156"]))
        self.assertIn("QakBot", intel.describe(h["198.51.100.77"]))
        self.assertEqual([f["count"] for f in intel.status() if f["id"] == "feodo"], [2])
        intel.remove(fid)
        self.assertNotIn("192.0.2.50", intel.hits(["192.0.2.50"]))
        with self.assertRaises(ValueError):
            intel.import_text("x", "niente di valido")

    def test_download_failure_is_explained(self):
        def boom(*a, **k):
            raise OSError("offline")
        intel.fetch = boom
        with self.assertRaises(ValueError) as cm:
            intel.update("feodo")
        self.assertIn("Importa da file", str(cm.exception))


class Checks(Fresh):
    def setUp(self):
        super().setUp()
        self.calls = []

        def fake(url, headers=None, timeout=30):
            self.calls.append(url)
            if "abuseipdb" in url:
                return json.dumps({"data": {"abuseConfidenceScore": 91, "totalReports": 40, "countryCode": "RU", "isp": "Evil ISP"}}).encode()
            return json.dumps({"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 50}, "as_owner": "AS-X"}}}).encode()
        intel.fetch = fake

    def test_keys_are_validated_and_not_exposed(self):
        with self.assertRaises(ValueError):
            intel.set_keys({"abuseipdb": "corta"})
        intel.set_keys({"abuseipdb": "a" * 40})
        self.assertEqual(oct(intel.CONFIG.stat().st_mode & 0o777), "0o600")
        self.assertTrue(intel.keys()["abuseipdb"])
        intel.set_keys({"abuseipdb": ""})
        self.assertFalse(intel.keys()["abuseipdb"])

    def test_cache_quota_and_private_ips(self):
        intel.set_keys({"abuseipdb": "a" * 40, "virustotal": "v" * 64})
        rows = intel.check([C2, "192.168.1.1", C2], sleep=lambda s: None)
        self.assertEqual([r["ip"] for r in rows], [C2])               # privati e doppioni esclusi
        self.assertEqual(len(self.calls), 2)                           # una richiesta per servizio
        self.assertTrue(all(c["bad"] for c in rows[0]["checks"]))
        self.assertIn("91/100", rows[0]["checks"][0]["text"])
        intel.check([C2], sleep=lambda s: None)
        self.assertEqual(len(self.calls), 2)                           # seconda volta: tutto dalla cache
        self.assertEqual(intel.usage()["virustotal"]["used"], 1)
        self.assertTrue(intel.notes(C2))                               # la reputazione in cache finisce nei problemi
        pauses = []
        intel.check([C2B], sleep=pauses.append)
        self.assertIn(15.5, pauses)                                    # VirusTotal: 4 richieste al minuto

    def test_daily_quota_stops_requests(self):
        intel.set_keys({"virustotal": "v" * 64})
        intel._write(intel.DIR / "usage.json", {"virustotal": {"date": time.strftime("%Y-%m-%d", time.gmtime()), "used": 497}})
        rows = intel.check([C2], ["virustotal"], sleep=lambda s: None)
        self.assertTrue(rows[0]["checks"][0].get("skipped"))
        self.assertEqual(self.calls, [])

    def test_no_keys_is_a_clear_message(self):
        intel.check([C2])
        self.assertIn("nessuna chiave", intel.RUN["message"])


def build(path: Path) -> None:
    pk, t = [], [1_700_000_000.0]
    eth = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    def add(p):
        t[0] += 0.01
        p = eth / p
        p.time = t[0]
        pk.append(p)

    def talk(c, s, cport, sport, answered=True):
        add(sc.IP(src=c, dst=s) / sc.TCP(sport=cport, dport=sport, flags="S"))
        if answered:
            add(sc.IP(src=s, dst=c) / sc.TCP(sport=sport, dport=cport, flags="SA"))
            add(sc.IP(src=c, dst=s) / sc.TCP(sport=cport, dport=sport, flags="PA") / sc.Raw(b"beacon"))
        else:
            add(sc.IP(src=s, dst=c) / sc.TCP(sport=sport, dport=cport, flags="RA"))
    talk(HOST, C2, 40000, 443)                  # comunicazione avvenuta con un C2 noto
    talk(HOST, C2B, 40001, 8080, answered=False)  # tentativo senza risposta
    talk(PROXY, C2, 40002, 443)                 # host con ruolo: lo tratta «contatto con IP sospetto»
    talk(HOST, "8.8.8.8", 40003, 53)            # traffico normale
    sc.wrpcap(str(path), pk)


@unittest.skipIf(sc is None, "scapy non installato")
class Findings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        cls.real = (app.DATA, settings.PATH, intel.DIR, intel.CONFIG, intel.fetch)
        app.DATA = tmp / "analisi"
        app.DATA.mkdir()
        app.jobs.clear()
        app.cache.clear()
        settings.PATH = tmp / "settings.json"
        settings._cache.clear()
        intel.DIR, intel.CONFIG = tmp / "intel", tmp / "intel_config.json"
        intel._index.clear()
        pcap = tmp / "i.pcap"
        build(pcap)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        cls.jid = cls.c.post("/api/jobs?name=i.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
        assert cls.c.post(f"/api/jobs/{cls.jid}/layers/load", json={"levels": ["L2", "L3", "L4"]}, headers=H).status_code == 200
        for _ in range(300):
            if (cls.c.get(f"/api/jobs/{cls.jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)
        assert cls.c.put("/api/settings", json={"perimeter": [{"net": "192.168.70.0/24", "name": ""}], "outbound": [{"net": PROXY, "note": "proxy"}]}, headers=H).status_code == 200

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH, intel.DIR, intel.CONFIG, intel.fetch = cls.real
        intel._index.clear()
        app.jobs.clear()
        cls.tmp.cleanup()

    def items(self):
        return self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"]

    def test_01_no_feed_no_ioc_findings(self):
        self.assertFalse([f for f in self.items() if f["category"] in ("Indicatori di compromissione", "Contatto con IP sospetto")])

    def test_02_import_creates_findings(self):
        r = self.c.post("/api/intel/import", json={"name": "SOC", "text": f"{C2}  C2 Emotet\n{C2B}  C2 secondario\n"}, headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        items = self.items()
        ioc = {f["dst"]: f for f in items if f["category"] == "Indicatori di compromissione"}
        self.assertEqual(ioc[C2]["severity"], "alta")
        self.assertIn("Comunicazione con un IP in lista IOC", ioc[C2]["title"])
        self.assertIn("C2 Emotet", ioc[C2]["meaning"])
        self.assertEqual(ioc[C2B]["severity"], "media")
        self.assertIn("Tentativo", ioc[C2B]["title"])
        self.assertEqual({f["src"] for f in ioc.values()}, {HOST})            # il proxy NON compare qui
        role = [f for f in items if f["category"] == "Contatto con IP sospetto" and f["src"] == PROXY]
        self.assertTrue(role and role[0]["severity"] == "alta", [f["title"] for f in items])
        self.assertTrue(any(n["bad"] for n in ioc[C2].get("intel", [])))      # la scheda mostra il feed
        self.assertFalse([f for f in items if "8.8.8.8" in f["title"] and f["category"] == "Indicatori di compromissione"])

    def test_03_api_never_returns_keys_and_checks_in_background(self):
        def fake(url, headers=None, timeout=30):
            return json.dumps({"data": {"abuseConfidenceScore": 88, "totalReports": 9, "countryCode": "XX", "isp": "x"}}).encode()
        intel.fetch = fake
        self.assertEqual(self.c.put("/api/intel/keys", json={"abuseipdb": "k" * 40}, headers=H).json(), {"abuseipdb": True, "virustotal": False, "abusech": False})
        self.assertNotIn("k" * 40, self.c.get("/api/intel").text)
        self.assertEqual(self.c.put("/api/intel/keys", json={"abuseipdb": "x"}, headers=H).status_code, 400)
        self.assertEqual(self.c.post(f"/api/jobs/{self.jid}/intel/check", json={}).status_code, 403)
        r = self.c.post(f"/api/jobs/{self.jid}/intel/check", json={"providers": ["abuseipdb"]}, headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["started"], 2)                                 # i due C2 esterni dei problemi
        for _ in range(100):
            d = self.c.get(f"/api/intel?job_id={self.jid}").json()
            if not d["run"]["running"] and d["run"]["done"] == 2:
                break
            time.sleep(0.1)
        self.assertEqual({x["ip"] for x in d["run"]["results"]}, {C2, C2B})
        self.assertTrue(any(n["bad"] and "88/100" in n["text"] for f in self.items() for n in f.get("intel", [])))  # la reputazione compare nei problemi

    def test_04_removing_the_list_removes_the_findings(self):
        self.c.post("/api/intel/remove", json={"feed": "custom_soc"}, headers=H)
        self.assertFalse([f for f in self.items() if f["category"] == "Indicatori di compromissione"])


if __name__ == "__main__":
    unittest.main()


class Auto(Fresh):
    def test_parsers_new_feeds(self):
        self.assertEqual(intel.parse_sslbl("# x\nFirstseen,DstIP,DstPort\n2026-01-01,203.0.113.5,443\n")[0].get("203.0.113.5"), "C2 con certificato SSL malevolo")
        ips, nets = intel.parse_spamhaus("; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n203.0.113.0/24 ; SBL1\n")
        self.assertEqual(set(nets), {"1.10.16.0/20", "203.0.113.0/24"})
        self.assertEqual(nets["1.10.16.0/20"], "SBL256894")

    def test_update_fills_default_label_and_key_header(self):
        seen = {}
        intel.fetch = lambda url, headers=None, timeout=30: (seen.update(h=headers), b"198.51.100.1\n")[1]
        intel.set_keys({"abusech": "k" * 20})
        self.assertEqual(intel.update("tor"), 1)
        self.assertEqual(intel.hits(["198.51.100.1"])["198.51.100.1"][0]["label"], "nodo di uscita Tor")
        intel.update("feodo")
        self.assertEqual(seen["h"], {"Auth-Key": "k" * 20})

    def test_errors_are_reported_per_feed(self):
        def boom(*a, **k):
            raise OSError("offline")
        intel.fetch = boom
        with self.assertRaises(ValueError):
            intel.update("feodo")
        self.assertIn("offline", [f for f in intel.status() if f["id"] == "feodo"][0]["error"])

    def test_auto_update_only_stale_feeds_and_can_be_off(self):
        calls = []
        intel.fetch = lambda url, headers=None, timeout=30: (calls.append(url), b"198.51.100.1\n")[1]
        self.assertEqual(intel.auto_hours(), 24)
        r = intel.auto_update(sleep=lambda s: None)
        self.assertEqual(set(r), set(intel.FEEDS))  # mai scaricati: tutti scaduti (threatfox e sslbl falliscono: formato diverso)
        calls.clear()
        again = intel.auto_update(sleep=lambda s: None)  # appena scaricati: si riprovano solo i due che con questo testo non leggono nulla
        self.assertEqual(set(again), {"threatfox", "sslbl"})
        self.assertEqual(len(calls), 2)
        intel.set_auto_hours(0)
        self.assertEqual(intel.due(now=time.time() + 10 * 86400), [])
        intel.set_auto_hours(6)
        self.assertEqual(set(intel.due(now=time.time() + 7 * 3600)), set(intel.FEEDS))

    def test_keys_and_auto_survive_each_other(self):
        intel.set_auto_hours(72)
        intel.set_keys({"abuseipdb": "a" * 20})
        self.assertEqual(intel.auto_hours(), 72)
        intel.set_auto_hours(12)
        self.assertEqual(intel.keys()["abuseipdb"], "a" * 20)

    def test_lookup_and_api(self):
        intel.import_text("Mia", "45.33.32.50  C2 mio\n")
        r = intel.lookup("45.33.32.50")
        self.assertTrue(r["feeds"] and r["public"] and r["links"])
        self.assertFalse(intel.lookup("10.0.0.1")["links"])
        c = TestClient(app.app, base_url="http://127.0.0.1")
        self.assertEqual(c.get("/api/intel/lookup?ip=45.33.32.50").json()["feeds"][0]["label"], "C2 mio")
        self.assertEqual(c.get("/api/intel/lookup?ip=non-un-ip").status_code, 400)
        self.assertEqual(c.post("/api/intel/lookup", json={"ip": "45.33.32.50"}).status_code, 403)
        self.assertEqual(c.post("/api/intel/lookup", json={"ip": "45.33.32.50"}, headers=H).status_code, 400)  # nessuna chiave
        self.assertEqual(c.put("/api/intel/auto", json={"hours": 6}, headers=H).json()["auto_hours"], 6)
        self.assertIn("45.33.32.50", c.post("/api/intel/hits", json={"ips": ["45.33.32.50", "8.8.8.8"]}).json())
        d = c.get("/api/intel").json()
        self.assertEqual(d["auto_hours"], 6)
        self.assertFalse(d["abusech"])
