"""Gestione delle regole: fonti e eliminazione per Suricata, set scaricabili per YARA (download simulato: niente rete, niente Docker)."""
import io
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

import app
import layers
import suricata_rules as sr
import yararules
import yarascan
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}
RULES = ('alert tcp any any -> any 22 (msg:"ET SCAN SSH BruteForce"; classtype:attempted-admin; sid:2001219; rev:1;)\n'
         'alert http any any -> any any (msg:"ET WEB probe"; classtype:web-application-attack; sid:2002000;)\n'
         '# alert tcp any any -> any any (msg:"commentata"; sid:2999999;)\n'
         'drop dns any any -> any any (msg:"ET DNS evil"; classtype:trojan-activity; sid:2003000;)\n')
LIST_SOURCES = """Date: 2026-01-01
Name: et/open
  Vendor: Proofpoint
  Summary: Emerging Threats Open Ruleset
  License: MIT
Name: et/pro
  Vendor: Proofpoint
  Summary: Pro
  License: Commercial
  Parameters: secret-code
  Subscription: https://example
Name: tgreen/hunting
  Vendor: tgreen
  Summary: Threat hunting rules
  License: GPLv3
"""


class SuricataRules(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old = layers.SURI_RULES_DIR
        layers.SURI_RULES_DIR = self.tmp
        layers._rules_cache.clear()
        sr._parse_cache.clear()
        (self.tmp / "rules").mkdir()
        (self.tmp / "rules" / "suricata.rules").write_text(RULES, encoding="utf-8")
        self.calls = []
        self.real_run = sr.cancel.run

        def fake(cmd, **k):
            self.calls.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, LIST_SOURCES if "list-sources" in cmd[-1] else "ok", "")
        sr.cancel.run = fake

    def tearDown(self):
        sr.cancel.run = self.real_run
        layers.SURI_RULES_DIR = self.old
        layers._rules_cache.clear()
        sr._parse_cache.clear()

    def test_parse_fonti_scarta_quelle_a_pagamento(self):
        items = sr.parse_sources(LIST_SOURCES)
        self.assertEqual([i["id"] for i in items], ["et/open", "tgreen/hunting"])
        self.assertEqual(items[1]["license"], "GPLv3")

    def test_elenco_filtri_ed_eliminazione(self):
        b = sr.browse()
        self.assertEqual((b["total"], b["deleted"]), (3, 0))  # la regola commentata non conta
        self.assertEqual([r["sid"] for r in sr.browse(q="ssh")["items"]], [2001219])
        self.assertEqual(sr.browse(classtype="trojan-activity")["filtered"], 1)
        self.assertEqual(sr.browse(action="drop")["items"][0]["sid"], 2003000)
        self.assertEqual(sr.delete_rules(sids=[2001219]), 1)
        self.assertEqual(sr.browse()["total"], 2)
        self.assertEqual(sr.disabled_sids(), [2001219])
        self.assertNotIn("2001219", (self.tmp / "rules" / "suricata.rules").read_text())
        self.assertEqual(sr.delete_rules(q="et", everything_matching=True), 2)  # per filtro
        self.assertEqual(sr.disabled_sids(), [2001219, 2002000, 2003000])
        self.assertEqual(layers.suri_rules_info()["n"], 0)

    def test_applica_fonti_disattiva_le_altre_e_passa_disable_conf(self):
        sr._write_json("catalog.json", {"items": sr.parse_sources(LIST_SOURCES), "at": 1})
        sr.delete_rules(sids=[2001219])
        sr.apply_sources(["tgreen/hunting"], [{"name": "mia", "url": "https://example.org/a.rules"}])
        sh = self.calls[-1]
        self.assertIn("disable-source 'et/open'", sh)
        self.assertIn("enable-source 'tgreen/hunting'", sh)
        self.assertIn("add-source 'mia' 'https://example.org/a.rules'", sh)
        self.assertIn("--disable-conf $D/disable.conf", sh)
        self.assertNotIn("--offline", sh)
        st = sr.load_state()
        self.assertEqual((st["enabled"], st["custom"][0]["name"]), (["tgreen/hunting"], "mia"))
        sr.apply_sources(["et/open"], [], offline=True)
        self.assertIn("--offline", self.calls[-1])
        self.assertIn("remove-source 'mia'", self.calls[-1])  # la fonte personalizzata tolta si rimuove
        with self.assertRaises(ValueError):
            sr.apply_sources([], [])

    def test_ripristina_svuota_disable_conf(self):
        sr.delete_rules(sids=[2001219])
        sr.restore_deleted()
        self.assertEqual(sr.disabled_sids(), [])
        self.assertIn("--offline", self.calls[-1])

    def test_api(self):
        real_ok = layers.docker_ok
        layers.docker_ok = lambda: True
        try:
            c = TestClient(app.app, base_url="http://127.0.0.1")
            d = c.get("/api/suricata/sources").json()
            self.assertEqual(d["catalog_source"].split(" ")[0], "elenco")
            self.assertTrue(any(x["id"] == "et/open" and x["enabled"] for x in d["items"]))
            self.assertEqual(c.get("/api/suricata/rules?q=dns").json()["filtered"], 1)
            self.assertEqual(c.post("/api/suricata/rules/delete", json={"sids": [1]}).status_code, 403)  # serve l'intestazione
            self.assertEqual(c.post("/api/suricata/rules/delete", json={"filter": {}}, headers=H).status_code, 400)  # filtro vuoto = tutte: rifiutato
            self.assertEqual(c.post("/api/suricata/rules/delete", json={"sids": [2003000]}, headers=H).json()["removed"], 1)
            self.assertEqual(c.post("/api/suricata/sources/apply", json={"enabled": ["x; rm -rf /"]}, headers=H).status_code, 400)
            self.assertEqual(c.post("/api/suricata/sources/apply", json={"enabled": ["et/open"], "custom": [{"name": "a", "url": "file:///etc/passwd"}]}, headers=H).status_code, 400)
            self.assertEqual(c.post("/api/suricata/sources/apply", json={"enabled": []}, headers=H).status_code, 400)
        finally:
            layers.docker_ok = real_ok


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


GOOD = 'rule Buona { strings: $a = "abc" condition: $a }'
BAD = "rule Rotta { condition: modulo_inesistente.x > 1 }"


@unittest.skipUnless(yarascan.available(), "yara-python non installato")
class YaraSets(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old = (yarascan.RULES_DIR, yararules.SETS_FILE, app.YARA_CONFIG)
        yarascan.RULES_DIR, yararules.SETS_FILE, app.YARA_CONFIG = self.tmp / "yara_rules", self.tmp / "yara_rules" / "sets.json", self.tmp / "yara_config.json"
        yarascan.RULES_DIR.mkdir()
        yarascan._cache["sig"] = None
        self.zip = make_zip({"signature-base-master/yara/a.yar": GOOD, "signature-base-master/yara/sub/b.yar": GOOD.replace("Buona", "Buona2"),
                             "signature-base-master/yara/rotta.yar": BAD, "signature-base-master/altro/c.yar": GOOD, "signature-base-master/yara/note.txt": "x",
                             "signature-base-master/yara/../../evil.yar": GOOD})
        self.real_fetch = yararules._fetch
        yararules._fetch = lambda url: self.zip

    def tearDown(self):
        yararules._fetch = self.real_fetch
        yarascan.RULES_DIR, yararules.SETS_FILE, app.YARA_CONFIG = self.old
        yarascan._cache["sig"] = None

    def test_installa_scarta_i_file_che_non_compilano_e_ignora_il_resto(self):
        r = yararules.install_set("signature-base")
        self.assertEqual((r["files"], r["skipped"]), (2, 1))
        self.assertTrue((yarascan.RULES_DIR / "set-signature-base" / "sub" / "b.yar").is_file())
        self.assertFalse((self.tmp / "evil.yar").exists() or (yarascan.RULES_DIR / "evil.yar").exists())
        self.assertFalse((yarascan.RULES_DIR / "set-signature-base" / "c.yar").exists())  # fuori dalla cartella del set
        st = yarascan.status(yarascan.load_config(app.YARA_CONFIG))
        self.assertEqual({f["set"] for f in st["files"] if f["file"].startswith("set-")}, {"signature-base"})
        self.assertEqual([x["installed"]["files"] for x in yararules.listing() if x["id"] == "signature-base"], [2])

    def test_elimina_file_annidato_e_set(self):
        yararules.install_set("signature-base")
        yarascan.delete_rule_file("set-signature-base/sub/b.yar")
        self.assertFalse((yarascan.RULES_DIR / "set-signature-base" / "sub" / "b.yar").exists())
        for bad in ("../x.yar", "set-x/../a.yar", "cartella/a.yar"):
            with self.assertRaises(ValueError):
                yarascan.delete_rule_file(bad)
        yararules.delete_set("signature-base")
        self.assertFalse((yarascan.RULES_DIR / "set-signature-base").exists())
        self.assertEqual(yararules.load_sets(), {})

    def test_set_senza_file_utilizzabili_non_lascia_nulla(self):
        self.zip = make_zip({"x-master/yara/solo.yar": BAD})
        with self.assertRaises(RuntimeError):
            yararules.install_set("signature-base")
        self.assertFalse((yarascan.RULES_DIR / "set-signature-base").exists())
        self.assertFalse((yarascan.RULES_DIR / "set-signature-base.tmp").exists())

    def test_api_installa_in_background_ed_elimina(self):
        import time
        c = TestClient(app.app, base_url="http://127.0.0.1")
        self.assertEqual(c.post("/api/yara/sets/signature-base/install").status_code, 403)
        self.assertEqual(c.post("/api/yara/sets/inesistente/install", headers=H).status_code, 404)
        self.assertEqual(c.post("/api/yara/sets/signature-base/install", headers=H).status_code, 200)
        for _ in range(100):
            o = c.get("/api/yara/op").json()
            if o["status"] != "in corso":
                break
            time.sleep(0.1)
        self.assertEqual(o["status"], "pronto", o)
        d = c.get("/api/yara/sets").json()
        self.assertEqual(d["yara"]["rules_total"] >= 2, True)
        r = c.delete("/api/yara/sets/signature-base", headers=H).json()
        self.assertFalse(any(f["set"] for f in r["yara"]["files"]))


if __name__ == "__main__":
    unittest.main()
