import json, shutil, struct, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ai
import app
import yarascan

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class Config(unittest.TestCase):
    def test_defaults_off_and_clamped(self):
        self.assertFalse(yarascan.clean_config({})["enabled"])
        c = yarascan.clean_config({"enabled": 1, "max_mb": 99999, "total_mb": "x"})
        self.assertEqual((c["enabled"], c["max_mb"], c["total_mb"]), (True, 512, 1024))
        self.assertEqual(yarascan.DEFAULTS["max_mb"], 64)

    def test_ai_tools_registered(self):
        self.assertEqual(ai.TOOL_KEY["file_trasferiti"], "file")
        self.assertEqual(ai.TOOL_KEY["scansiona_file"], "yara")
        names = {t["function"]["name"] for t in ai.TOOLS}
        self.assertLessEqual({"file_trasferiti", "scansiona_file"}, names)

    def test_risk_and_uids(self):
        self.assertEqual(yarascan.risk_kind("application/x-dosexec"), "eseguibile")
        self.assertEqual(yarascan.risk_kind("text/plain", "a.ps1.js"), "")
        self.assertEqual(yarascan.uids_of("CAbc123XYZ9,CdefGHI456k"), ["CAbc123XYZ9", "CdefGHI456k"])


@unittest.skipUnless(yarascan.available(), "yara-python non installato")
class Scan(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cfg = dict(yarascan.DEFAULTS, enabled=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_example_rules_compile_without_errors(self):
        st = yarascan.status(self.cfg)
        # nella cartella possono esserci regole di terzi (es. Yara-Rules) che la tua versione di yara-python non compila: contano solo quelle fornite con l'app
        self.assertEqual([e for e in st["errors"] if e.startswith("esempi.yar")], [])
        self.assertGreaterEqual(st["rules_ok"], 1)

    def test_match_hash_and_no_match(self):
        r = yarascan.scan_bytes(EICAR, "t.txt", self.cfg)  # in memoria: su Windows l'antivirus bloccherebbe un file EICAR su disco
        self.assertEqual([m["rule"] for m in r["matches"]], ["EICAR_test"])
        self.assertEqual(len(r["sha256"]), 64)
        self.assertFalse(r["partial"])
        g = self.tmp / "ok.txt"
        g.write_bytes(b"ciao mondo")
        self.assertEqual(yarascan.scan_data(g, self.cfg)["matches"], [])

    def test_pe_with_wrong_extension(self):
        f = self.tmp / "foto.jpg"
        f.write_bytes(b"MZ" + b"\x00" * 100)
        self.assertIn("Eseguibile_Windows_in_non_eseguibile", [m["rule"] for m in yarascan.scan_data(f, self.cfg)["matches"]])

    def test_big_file_is_partial_not_skipped_and_hash_is_full(self):
        import hashlib
        data = EICAR + b"\x00" * (3 * 1024 * 1024)  # in memoria: su Windows l'antivirus bloccherebbe il file EICAR
        r = yarascan.scan_bytes(data, "big.bin", dict(self.cfg, max_mb=1))
        self.assertTrue(r["partial"])
        self.assertEqual(r["scanned"], 1024 * 1024)
        self.assertEqual(r["sha256"], hashlib.sha256(data).hexdigest())
        self.assertTrue(r["matches"])  # l'inizio del file è stato scansionato

    def test_unreadable_file_is_reported_as_blocked(self):
        d = self.tmp / "bloccato.exe"
        d.mkdir()  # aprirlo come file dà un OSError, come quando Windows Defender blocca la lettura
        r = yarascan.scan_data(d, self.cfg)
        self.assertTrue(r["blocked"])
        self.assertEqual([m["rule"] for m in r["matches"]], ["Bloccato_dal_sistema"])
        self.assertEqual(r["sha256"], "")

    def test_total_budget_limits_reading(self):
        f = self.tmp / "a.bin"
        f.write_bytes(b"\x00" * 5000)
        budget = [1000]
        r = yarascan.scan_data(f, self.cfg, budget)
        self.assertTrue(r["partial"])
        self.assertEqual(budget[0], 0)

    def test_broken_rule_does_not_block_others(self):
        bad = yarascan.RULES_DIR / "zz_rotta.yar"
        bad.write_text("rule rotta { condition: nonesiste }")
        try:
            st = yarascan.status(self.cfg)
            self.assertTrue(any("zz_rotta.yar" in e for e in st["errors"]))
            self.assertGreaterEqual(st["rules_ok"], 1)
        finally:
            bad.unlink()
            yarascan.compile_rules()

    def test_disable_rule_and_file(self):
        cfg = yarascan.clean_config({"enabled": True, "off_rules": ["esempi.yar::EICAR_test"]})
        self.assertEqual(yarascan.scan_bytes(EICAR, "t.txt", cfg)["matches"], [])
        st = yarascan.status(cfg)
        self.assertEqual(st["rules_active"], st["rules_total"] - 1)
        self.assertFalse(next(r for r in st["files"][0]["rules"] if r["name"] == "EICAR_test")["on"])
        cfg2 = yarascan.clean_config({"enabled": True, "off_files": ["esempi.yar"]})
        self.assertEqual(yarascan.scan_bytes(EICAR, "t.txt", cfg2)["matches"], [])
        self.assertEqual(yarascan.status(cfg2)["rules_active"] if False else yarascan.status(cfg2)["rules_ok"], 0)
        self.assertTrue(yarascan.scan_bytes(EICAR, "t.txt", self.cfg)["matches"])  # riattivando tornano

    def test_upload_validates_and_delete(self):
        with self.assertRaises(ValueError):
            yarascan.add_rule_file("../x.yar", b"rule a { condition: true }")
        with self.assertRaises(ValueError):
            yarascan.add_rule_file("rotta.yar", b"rule a { condition: nope }")
        r = yarascan.add_rule_file("zz_prova.yar", b"rule Prova_zz { meta: severity = \"alta\" strings: $a = \"qqqzzz\" condition: $a }")
        try:
            self.assertEqual(r["rules"], 1)
            f = self.tmp / "t.txt"
            f.write_bytes(b"xx qqqzzz xx")
            mine = lambda cfg: [m["rule"] for m in yarascan.scan_data(f, cfg)["matches"] if m["rule"] == "Prova_zz"]  # altre regole dell'utente non c'entrano
            self.assertEqual(mine(self.cfg), ["Prova_zz"])
            off = dict(self.cfg, off_rules=["zz_prova.yar::Prova_zz"])
            self.assertEqual(mine(off), [])
        finally:
            yarascan.delete_rule_file("zz_prova.yar")
        self.assertFalse((yarascan.RULES_DIR / "zz_prova.yar").exists())

    def test_problems_from_results(self):
        folder = self.tmp
        yarascan.save_results(folder, {"flows": {"CAbc123XYZ9": {"src": "10.0.0.5", "dst": "10.0.0.9", "first": 5.0, "files": [
            {"name": "x.exe", "size": 10, "sha256": "a" * 64, "protocol": "http", "partial": False,
             "matches": [{"rule": "Mimikatz_stringhe", "severity": "critica", "description": "d", "strings": ["$a: 'x'"], "tags": [], "namespace": "n"}]}]}}})
        items = yarascan.problems(folder)
        self.assertEqual((items[0]["id"], items[0]["severity"], items[0]["uids"]), ("Y1", "critica", ["CAbc123XYZ9"]))
        self.assertIn("Mimikatz_stringhe", items[0]["title"])

    def test_one_problem_per_file_with_all_rules(self):
        def m(rule, sev):
            return {"rule": rule, "severity": sev, "description": "", "strings": ["$a: 'x'"], "tags": [], "namespace": "n"}
        yarascan.save_results(self.tmp, {"flows": {"CAbc123XYZ9": {"src": "10.0.0.5", "dst": "8.8.8.8", "first": 5.0, "files": [
            {"name": "a.cab", "size": 10, "sha256": "a" * 64, "protocol": "http", "partial": False, "matches": [m("domain", "media"), m("IP", "media"), m("Big_Numbers1", "bassa"), m("Mimikatz", "critica")]},
            {"name": "b.ini", "size": 5, "sha256": "b" * 64, "protocol": "http", "partial": False, "matches": [m("domain", "media")]}]}}})
        items = yarascan.problems(self.tmp)
        self.assertEqual(len(items), 2)  # uno per file, non uno per regola
        a, b = items
        self.assertEqual((a["severity"], a["count"], a["rules"][0]), ("critica", 4, "Mimikatz"))  # gravità massima, regole dalla più grave
        self.assertIn("4 regole YARA sul file a.cab", a["title"])
        self.assertTrue(all(r in a["meaning"] for r in ("domain", "IP", "Big_Numbers1", "Mimikatz")))
        self.assertEqual(b["title"], "Regola YARA «domain» sul file b.ini")
        self.assertNotEqual(a["key"], b["key"])

    def test_extraction_with_tshark_deletes_files(self):
        import subprocess, glob, tempfile as tf
        try:
            tshark = app.engine.find_tshark()
        except RuntimeError:
            self.skipTest("tshark assente")
        try:
            from scapy.all import IP, TCP, Ether, Raw, wrpcap  # type: ignore
        except Exception:
            self.skipTest("scapy assente")
        body = EICAR
        http = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        pk = [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=80, dport=50000, flags="PA", seq=1, ack=1) / Raw(
            b"x")]
        pk = [Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="PA", seq=1, ack=1) / Raw(b"GET /a.txt HTTP/1.1\r\nHost: h\r\n\r\n"),
              Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=80, dport=50000, flags="PA", seq=1, ack=37) / Raw(http)]
        p = self.tmp / "f.pcap"
        wrpcap(str(p), pk)
        before = set(glob.glob(tf.gettempdir() + "/pcapyara_*"))
        res = yarascan.extract_and_scan(p, tshark, self.cfg)
        self.assertEqual(set(glob.glob(tf.gettempdir() + "/pcapyara_*")), before)  # cartella temporanea cancellata
        if any(f.get("blocked") for f in res["files"]):  # Windows Defender ha bloccato il file EICAR estratto: il riscontro è «Bloccato_dal_sistema»
            self.assertTrue(any(m["rule"] == "Bloccato_dal_sistema" for f in res["files"] for m in f["matches"]), res)
        else:
            self.assertTrue(any(m["rule"] == "EICAR_test" for f in res["files"] for m in f["matches"]), res)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(yarascan.available(), "yara-python non installato")
class Endpoints(unittest.TestCase):
    def test_flow_scan_end_to_end(self):
        import duckdb
        try:
            from scapy.all import IP, TCP, Ether, Raw, wrpcap  # type: ignore
            app.engine.find_tshark()
        except Exception:
            self.skipTest("scapy o tshark assenti")
        from fastapi.testclient import TestClient
        tmp = Path(tempfile.mkdtemp())
        real = (app.DATA, app.YARA_CONFIG, dict(app.jobs))
        try:
            app.DATA, app.YARA_CONFIG = tmp, tmp / "yara_config.json"
            job = tmp / "j1"
            (job / ("h" * 16)).mkdir(parents=True)
            http = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(EICAR) + EICAR
            wrpcap(str(job / "capture.pcap"), [
                Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="PA", seq=1, ack=1) / Raw(b"GET /a.txt HTTP/1.1\r\nHost: h\r\n\r\n"),
                Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=80, dport=50000, flags="PA", seq=1, ack=37) / Raw(http)])
            app.engine.build_index(job / "capture.pcap", job / ("h" * 16))
            z = duckdb.connect(str(job / ("h" * 16) / "zeek.duckdb"))
            z.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.orig_p" INTEGER, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR)')
            z.execute("INSERT INTO zeek_conn VALUES (1.0, 'CAbc123XYZ9', '10.0.0.2', 50000, '10.0.0.1', 80, 'tcp')")
            z.execute("CREATE TABLE zeek_files (ts DOUBLE, fuid VARCHAR, mime_type VARCHAR, filename VARCHAR, total_bytes BIGINT, sha256 VARCHAR, conn_uids VARCHAR)")
            z.execute("INSERT INTO zeek_files VALUES (1.0, 'F1', 'text/plain', 'a.txt', 68, 'ab', 'CAbc123XYZ9')")
            z.close()
            app.jobs["j1"] = {"index": "pronto", "zeek": "pronto", "sha256": "h" * 16}
            c = TestClient(app.app, base_url="http://127.0.0.1")
            h = {"x-pcap-analyzer": "1"}
            self.assertFalse(c.get("/api/yara").json()["enabled"])  # il vecchio interruttore globale non serve più: la scansione parte solo quando la chiedi
            self.assertEqual(c.get("/api/jobs/j1/files").json()["files"][0]["uids"], ["CAbc123XYZ9"])
            r = c.post("/api/jobs/j1/files/scan/CAbc123XYZ9", headers=h)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["files"][0]["matches"][0]["rule"], "EICAR_test")
            self.assertEqual(c.get("/api/jobs/j1/files").json()["files"][0]["scanned"], True)
            self.assertIn("EICAR_test", app.files_text("j1"))
            self.assertIn("EICAR_test", app.yara_text("j1", "CAbc123XYZ9"))
            self.assertEqual([p["id"] for p in yarascan.problems(job)], ["Y1"])
            self.assertEqual(c.put("/api/yara", json={"enabled": False}).status_code, 403)  # serve l'intestazione
            st = c.put("/api/yara", json={"off_rules": ["esempi.yar::Mimikatz_stringhe"]}, headers=h).json()
            self.assertEqual(st["rules_active"], st["rules_total"] - 1)
            self.assertEqual(c.post("/api/yara/rules?name=a.txt", content=b"x", headers=h).status_code, 400)
        finally:
            app.DATA, app.YARA_CONFIG = real[0], real[1]
            app.jobs.clear(); app.jobs.update(real[2])
            shutil.rmtree(tmp, ignore_errors=True)
