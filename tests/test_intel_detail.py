import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import intel  # noqa: E402

FEODO_CSV = '# first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"2026-12-01 10:00:00","45.33.32.10","443","online","2026-12-20","Dridex"\n'
TFOX = '"2026-12-02 01:02:03","1","45.33.32.11:8080","ip:port","botnet_cc","win.x","","Cobalt Strike","2026-12-10 00:00:00","75","https://x.example/r","t","0","r"\n'


class Detail(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.real = intel.DIR, intel.CONFIG, intel.fetch
        intel.DIR, intel.CONFIG = Path(self.tmp.name) / "intel", Path(self.tmp.name) / "c.json"
        intel._index.clear()

    def tearDown(self):
        intel.DIR, intel.CONFIG, intel.fetch = self.real
        intel._index.clear()
        self.tmp.cleanup()

    def test_feodo_csv_and_plain(self):
        ips, _ = intel.parse_feodo(FEODO_CSV)
        self.assertEqual(ips, {"45.33.32.10": "Dridex"})
        m = intel._meta_feodo(FEODO_CSV)["45.33.32.10"]
        self.assertEqual((m["malware"], m["port"], m["status"], m["first_seen"]), ("Dridex", "443", "online", "2026-12-01 10:00:00"))
        self.assertEqual(intel.parse_feodo("45.33.32.12\n")[0], {"45.33.32.12": ""})

    def test_update_saves_meta_and_hits_detail(self):
        intel.fetch = lambda url, headers=None, timeout=30: (FEODO_CSV if "feodo" in url else TFOX).encode()
        intel.update("feodo"); intel.update("threatfox")
        h = intel.hits(["45.33.32.10", "45.33.32.11"], detail=True)
        f = h["45.33.32.10"][0]
        self.assertEqual((f["malware"], f["kind"], f["port"]), ("Dridex", "C2 di botnet", "443"))
        self.assertIn("45.33.32.10", f["link"])
        t = h["45.33.32.11"][0]
        self.assertEqual((t["malware"], t["port"], t["confidence"]), ("Cobalt Strike", "8080", "75"))
        self.assertNotIn("about", intel.hits(["45.33.32.10"])["45.33.32.10"][0])  # senza detail resta com'era

    def test_nets_by_prefix(self):
        intel.import_text("reti", "203.0.113.0/24 a\n10.0.0.0/8 b\n2001:db8::/32 v6\n198.51.100.7 host\n")
        h = intel.hits(["203.0.113.9", "203.0.114.9", "10.1.2.3", "2001:db8::5", "2001:dc8::5", "198.51.100.7", "not-an-ip"])
        self.assertEqual(sorted(h), ["10.1.2.3", "198.51.100.7", "2001:db8::5", "203.0.113.9"])

    def test_virustotal_and_abuse_details(self):
        vt = {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 60, "undetected": 20}, "as_owner": "Akamai", "asn": 63949, "country": "US",
              "last_analysis_date": 1766000000, "reputation": 5, "tags": ["x"], "last_analysis_results": {"CINS Army": {"category": "malicious", "result": "malicious"},
              "Fortinet": {"category": "malicious", "result": "Malware"}, "AlphaSOC": {"category": "suspicious", "result": "suspicious"}, "Abusix": {"category": "harmless", "result": "clean"}}}}}
        ab = {"data": {"abuseConfidenceScore": 80, "totalReports": 3, "numDistinctUsers": 2, "lastReportedAt": "2026-12-01T10:00:00+00:00", "isTor": False,
              "reports": [{"categories": [14, 18]}, {"categories": [14]}]}}
        real = intel._json
        try:
            intel._json = lambda url, headers: vt if "virustotal" in url else ab
            d = intel.query("virustotal", "45.33.32.10", "k")
            self.assertEqual([e[0] for e in d["engines"]], ["CINS Army", "Fortinet", "AlphaSOC"])
            self.assertEqual((d["asn"], d["reputation"], d["undetected"]), (63949, 5, 20))
            a = intel.query("abuseipdb", "45.33.32.10", "k")
            self.assertEqual(a["categories"][0], ["Scansione di porte", 2])
            self.assertEqual(a["users"], 2)
            json.dumps(d), json.dumps(a)
        finally:
            intel._json = real

    def test_public_providers_cache_and_keys(self):
        real = intel._json
        calls = []
        otx = {"pulse_info": {"count": 4, "pulses": [{"name": "Campagna X", "created": "2026-12-01T00:00:00", "tags": ["c2"], "malware_families": [{"display_name": "Emotet"}]}]}, "asn": "AS63949", "country_name": "United States"}

        def fake(url, headers):
            calls.append(url)
            if "greynoise" in url:
                raise ValueError("errore HTTP 404")
            return otx
        try:
            intel._json = fake
            r = intel.check_public("45.33.32.10", "otx")
            o = next(x for x in r["reputation"] if x["provider"] == "otx")
            self.assertTrue(o["bad"])
            self.assertEqual((o["detail"]["pulses"], o["detail"]["families"]), (4, ["Emotet"]))
            intel.check_public("45.33.32.10", "otx")
            self.assertEqual(len(calls), 1)  # la seconda volta è in cache
            g = next(x for x in intel.check_public("45.33.32.10", "greynoise")["reputation"] if x["provider"] == "greynoise")
            self.assertFalse(g["bad"])
            self.assertFalse(g["detail"]["seen"])
            with self.assertRaises(ValueError):
                intel.check_public("45.33.32.10", "virustotal")  # nessuna chiave
            with self.assertRaises(ValueError):
                intel.check_public("192.168.1.1", "otx")  # non pubblico
        finally:
            intel._json = real


if __name__ == "__main__":
    unittest.main()
