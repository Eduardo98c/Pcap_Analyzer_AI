"""Perimetro: lettura delle reti (/23, maschere, intervalli) e problemi, direzioni e grafici che lo seguono davvero."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import findings
import settings
import test_scan_types as T


class NetForms(unittest.TestCase):
    def nets(self, net, rest=""):
        found, name, _ = settings.parse_entry(net, rest)
        return [str(n) for n in found], name

    def test_prefix_forms_are_not_turned_into_hosts(self):
        for typed in (("192.168.88.0/23", ""), ("192.168.88.0", "/23"), ("192.168.88.0", "23"), ("192.168.88.0", "255.255.254.0"),
                      ("192.168.88.0", "0.0.1.255"), ("192.168.88.77/23", "")):
            self.assertEqual(self.nets(*typed), (["192.168.88.0/23"], ""), typed)
        self.assertEqual(self.nets("192.168.88.0", "/24 uffici"), (["192.168.88.0/24"], "uffici"))
        self.assertEqual(self.nets("fd00::", "/8 ula"), (["fd00::/8"], "ula"))

    def test_single_hosts_and_names_stay_as_they_are(self):
        self.assertEqual(self.nets("10.0.0.5", "server web"), (["10.0.0.5/32"], "server web"))
        self.assertEqual(self.nets("10.0.0.5", "24 ore su 24"), (["10.0.0.5/32"], "24 ore su 24"))
        self.assertEqual(self.nets("10.0.0.1", "10.0.0.2"), (["10.0.0.1/32"], "10.0.0.2"))

    def test_ranges_and_lists(self):
        found, _ = self.nets("192.168.88.0-192.168.89.255")
        self.assertEqual(found, ["192.168.88.0/23"])
        found, name = self.nets("10.0.0.0", "- 10.0.0.255 lab")
        self.assertEqual((found, name), (["10.0.0.0/24"], "lab"))
        self.assertEqual(self.nets("10.0.0.0/8,172.16.0.0/12")[0], ["10.0.0.0/8", "172.16.0.0/12"])
        with self.assertRaises(ValueError):
            settings.parse_entry("10.0.0.9-10.0.0.1")
        with self.assertRaises(ValueError):
            settings.parse_entry("boh")

    def test_explanations(self):
        _, _, notes = settings.parse_entry("192.168.88.0", "/23 uffici")
        self.assertTrue(notes and "192.168.88.0/23" in notes[0])
        _, _, notes = settings.parse_entry("192.168.88.15/23")
        self.assertIn("bit dell'host", notes[0])
        self.assertEqual(settings.parse_entry("192.168.88.0/23")[2], [])

    def test_exposed_ports_after_a_mask(self):
        out = settings.clean_exposed([{"net": "10.0.0.0", "note": "/24 80,443 sito"}])
        self.assertEqual(out, [{"net": "10.0.0.0/24", "ports": "80,443", "note": "sito"}])


class ArpScan(unittest.TestCase):
    def test_arp_scan_inside_the_perimeter_is_explained_not_changed(self):
        st = settings.State({"perimeter": [{"net": "192.168.88.0/24", "name": ""}], "trusted": [{"net": "192.168.88.30", "note": "inventario"}]})
        findings.use_settings(st)
        try:
            item = {"severity": "media", "category": "Ricognizione", "title": "Scansione ARP: 79 indirizzi interrogati", "meaning": "Mappatura.", "src": "192.168.88.30",
                    "dst": None, "table": "packets", "rule": "arp_scan"}
            out = findings.apply_perimeter([item])[0]
            self.assertEqual((out["severity"], out["src_zone"], out["direction"]), ("media", "mio", ""))
            self.assertIn("Host fidati", out["meaning"])
            self.assertTrue(st.is_trusted("192.168.88.30"))  # l'elenco degli host fidati è ciò che mette da parte il problema
        finally:
            findings.use_settings(None)


@unittest.skipIf(T.sc is None, "scapy non installato")
class PerimeterFollowsData(T.TipiDiScansione):
    def put(self, **body):
        r = self.c.put("/api/settings", json=body, headers=T.H)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def items(self):
        return {f["title"].split(":")[0]: f for f in self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"]}

    def tearDown(self):
        self.put(perimeter=[], trusted=[], scan_out="lower")
        findings.use_settings(settings.state())

    def test_save_reads_forms_and_explains(self):
        r = self.put(perimeter=[{"net": "10.1.0.0", "name": "/24 scanner"}, {"net": "10.9.0.0", "name": "255.255.255.0"}])
        self.assertEqual([e["net"] for e in r["perimeter"]], ["10.1.0.0/24", "10.9.0.0/24"])
        self.assertEqual(r["perimeter"][0]["name"], "scanner")
        self.assertTrue(any("10.1.0.0/24" in n for n in r["notes"]))

    def test_packet_scans_follow_the_perimeter(self):
        base = self.items()["Scansione TCP NULL"]
        self.assertEqual((base["severity"], base["direction"]), ("media", "interna"))  # nessun perimetro: reti private = mie
        # gli scanner sono miei, il bersaglio 10.0.0.9 no: scansione in uscita verso l'esterno → gravità ridotta di un livello
        self.put(perimeter=[{"net": "10.1.0.0/24"}])
        out = self.items()["Scansione TCP NULL"]
        self.assertEqual((out["direction"], out["src_zone"], out["dst_zone"], out["severity"]), ("outbound", "mio", "esterno", "bassa"))
        self.assertIn("tuo IP", out["meaning"])
        # «non segnalarle»: spariscono quelle con bersaglio esterno noto
        self.put(perimeter=[{"net": "10.1.0.0/24"}], scan_out="ignore")
        self.assertNotIn("Scansione TCP NULL", self.items())
        # un host dichiarato «in uscita» non è uno scanner
        self.put(perimeter=[{"net": "10.1.0.0/24"}], scan_out="normal", outbound=[{"net": "10.1.0.1", "note": "postazione"}])
        items = self.items()
        self.assertNotIn("Scansione TCP NULL", items)
        self.assertIn("Scansione TCP FIN", items)
        # scanner esterni verso un bersaglio mio: inbound, la gravità non cambia
        self.put(perimeter=[{"net": "10.0.0.0/24"}], outbound=[])
        inbound = self.items()["Scansione TCP NULL"]
        self.assertEqual((inbound["direction"], inbound["severity"]), ("inbound", "media"))

    def test_charts_and_directions_follow_the_perimeter(self):
        c = self.c.get(f"/api/jobs/{self.jid}/charts").json()
        counts = {r["label"]: r["conns"] for r in c["directions"]["items"]}
        self.assertGreater(counts["interna"], 0)
        self.assertEqual(counts["inbound"] + counts["outbound"], 0)
        self.assertEqual(c["directions"]["unit"], "pacchetti")
        self.put(perimeter=[{"net": "10.1.0.0/24"}])
        c = self.c.get(f"/api/jobs/{self.jid}/charts").json()  # stessa analisi, cache diversa: il perimetro è parte della chiave
        counts = {r["label"]: r["conns"] for r in c["directions"]["items"]}
        self.assertGreater(counts["outbound"], 0)
        self.assertGreater(counts["inbound"], 0)
        self.assertEqual(counts["interna"], 0)
        self.assertTrue(c["directions"]["custom"])
        zones = {h["host"]: h["zone"] for h in c.get("hosts", [])}
        self.assertEqual(zones.get("10.0.0.9"), "esterno")
        d = self.c.get(f"/api/jobs/{self.jid}/directions").json()
        self.assertEqual(d["unit"], "pacchetti")
        self.assertGreater(d["counts"]["outbound"], 0)


if __name__ == "__main__":
    unittest.main()
