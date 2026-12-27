"""Test della modalità a livelli: caricamento/scarico, completezza, query in sola lettura, pattern, persistenza."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

try:
    import scapy.all as sc
except ImportError:  # pragma: no cover
    sc = None

import app
import layers
import patterns
import settings
from fastapi.testclient import TestClient

H = {"x-pcap-analyzer": "1"}


def make_pcap(path: Path) -> int:
    pk = []
    t = 1_700_000_000.0
    base = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    for i in range(40):
        p = base / sc.IP(src="10.0.0.5", dst="10.0.0.9", ttl=64) / sc.TCP(sport=40000 + i, dport=80, flags="S")
        p.time = t + i
        pk.append(p)
    for i in range(10):  # beacon regolare con payload
        p = base / sc.IP(src="10.0.0.5", dst="10.0.0.77", ttl=63) / sc.TCP(sport=50000, dport=8080, flags="PA") / sc.Raw(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n")
        p.time = t + 100 + i * 30
        pk.append(p)
    p = sc.Ether(src="02:00:00:00:00:03", dst="ff:ff:ff:ff:ff:ff") / sc.ARP(op=1, psrc="10.0.0.3", pdst="10.0.0.1")
    p.time = t + 5
    pk.append(p)
    sc.wrpcap(str(path), pk)
    return len(pk)


@unittest.skipIf(sc is None, "scapy non installato")
class Livelli(unittest.TestCase):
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
        cls.pcap = tmp / "t.pcap"
        cls.n = make_pcap(cls.pcap)
        cls.c = TestClient(app.app, base_url="http://127.0.0.1")
        r = cls.c.post("/api/jobs?name=t.pcap&mode=livelli", content=cls.pcap.read_bytes(), headers=H)
        assert r.status_code == 200, r.text
        cls.jid = r.json()["id"]

    @classmethod
    def tearDownClass(cls):
        app.DATA, settings.PATH = cls.real
        app.jobs.clear()
        cls.tmp.cleanup()

    def wait(self):
        for _ in range(300):
            o = self.c.get(f"/api/jobs/{self.jid}/layers").json()
            if (o["running"] or {}).get("status") != "in corso":
                self.assertNotEqual((o["running"] or {}).get("status"), "errore", o["running"])
                return o
            time.sleep(0.2)
        self.fail("operazione non terminata")

    def load(self, *levels):
        r = self.c.post(f"/api/jobs/{self.jid}/layers/load", json={"levels": list(levels)}, headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        return self.wait()

    def test_flow(self):
        o = self.c.get(f"/api/jobs/{self.jid}/layers").json()
        self.assertFalse(any(lv["loaded"] for lv in o["levels"]))  # all'apertura non è caricato nulla
        self.assertTrue(o["not_run"])
        # senza il livello nessun dato
        self.assertIn("message", self.c.get(f"/api/jobs/{self.jid}/charts/L3").json())
        o = self.load("L3")
        self.assertEqual([lv["rows"] for lv in o["levels"] if lv["id"] == "L3"], [self.n])  # tutti i pacchetti, nessun campionamento
        o = self.load("L4")
        fp = lambda: self.c.get(f"/api/jobs/{self.jid}/flow-payload", params={"ip": "10.0.0.1", "peer": "10.0.0.2"})  # noqa: E731
        r = fp()
        self.assertEqual(r.status_code, 409, "senza L7 il payload non deve leggersi")
        self.assertIn("livello 7", r.json()["detail"])
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/payload", params={"ref": "P1"}).status_code, 409)
        o = self.load("L2", "L7")  # ordine qualsiasi
        for lv in o["levels"]:
            self.assertEqual(lv["rows"], self.n, lv)
        self.assertNotEqual(fp().status_code, 409)  # con L7 caricato si legge
        # query in sola lettura
        ok = self.c.post(f"/api/jobs/{self.jid}/query", json={"sql": "select count(*) n from packets"}, headers=H)
        self.assertEqual(ok.status_code, 200, ok.text)
        for bad in ("drop table packets", "select * from read_csv('/etc/passwd')", "select 1; select 2", "attach 'x.db'",
                    "copy packets to 'x.csv'", "select * from packets where 1=1 /* */; delete from packets"):
            self.assertEqual(self.c.post(f"/api/jobs/{self.jid}/query", json={"sql": bad}, headers=H).status_code, 400, bad)
        self.assertEqual(self.c.post(f"/api/jobs/{self.jid}/query", json={"sql": "select 1"}).status_code, 403)  # serve l'header
        # payload su richiesta
        found = layers.search_payload(app.job_dir(self.jid) / app.jobs[self.jid]["sha256"][:16], app.job_dir(self.jid) / "capture.pcap", "GET /x")
        self.assertTrue(found)
        pk = self.c.get(f"/api/jobs/{self.jid}/packet/{found[0]['frame']}/content")
        self.assertEqual(pk.status_code, 200, pk.text)
        # regole e grafici
        f = self.c.get(f"/api/jobs/{self.jid}/findings").json()
        self.assertIn("not_run", f)
        for lv in layers.LEVELS:
            ch = self.c.get(f"/api/jobs/{self.jid}/charts/{lv}").json()
            self.assertTrue(ch["charts"] or ch["message"], lv)
        p = self.c.get(f"/api/jobs/{self.jid}/patterns").json()
        beacon = [x for x in p["patterns"] if x["id"] == "beacon"]
        self.assertTrue(beacon and beacon[0]["hits"], "beacon regolare non trovato")
        # regola personalizzata valida e non valida
        good = {"title": "x", "source": "flussi", "key": "porta di destinazione", "mode": "regolare", "min_events": 3}
        self.assertEqual(self.c.put(f"/api/jobs/{self.jid}/patterns/rules", json={"rules": [good]}, headers=H).status_code, 200)
        self.assertEqual(self.c.put(f"/api/jobs/{self.jid}/patterns/rules", json={"rules": [{**good, "source": "x; drop"}]}, headers=H).status_code, 400)
        # scaricare un livello libera davvero lo spazio su disco
        size = lambda: self.c.get(f"/api/jobs/{self.jid}/layers").json()["memory"]["data_bytes"]  # noqa: E731
        before = size()
        self.c.post(f"/api/jobs/{self.jid}/layers/unload", json={"levels": ["L7", "L4"]}, headers=H)
        self.assertLess(size(), before)
        self.assertEqual([lv["id"] for lv in self.c.get(f"/api/jobs/{self.jid}/layers").json()["levels"] if lv["loaded"]], ["L2", "L3"])
        self.load("L4", "L7")
        # scarico
        self.c.post(f"/api/jobs/{self.jid}/layers/unload", json={"levels": ["L7", "L4", "L2", "L3"]}, headers=H)
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}").json()["index"], "non caricato")

    def test_zy_findings_follow_levels_and_filters(self):
        """I problemi si ricalcolano a ogni livello (anche se un calcolo vecchio finisce dopo); filtro per servizio; stato di Zeek reale."""
        self.c.post(f"/api/jobs/{self.jid}/layers/unload", json={"levels": list(layers.LEVELS)}, headers=H)
        count = lambda: len(self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"])  # noqa: E731
        self.load("L2")
        self.load("L3", "L4")
        # un risultato vecchio rimasto in cache (calcolo finito dopo il cambio dei dati) non deve sopravvivere
        fake = {"severity": "alta", "key": "k", "id": "P1", "title": "vecchio", "src": None, "dst": None, "count": 1, "category": "x", "meaning": "", "action": "", "uids": []}
        old_sig = ((1, 1), (1, 1))
        app.get_findings(self.jid)
        key = app.cache[self.jid]
        app.cache[self.jid] = (key[0], key[1], {"items": [fake], "skipped": [], "counts": {"critica": 0, "alta": 1, "media": 0, "bassa": 0}}, old_sig)
        self.assertNotIn("vecchio", [f["title"] for f in self.c.get(f"/api/jobs/{self.jid}/findings").json()["items"]])
        # filtro per servizio (porta) e «con payload» solo con L7
        r = self.c.get(f"/api/jobs/{self.jid}/packets", params={"service": "http"}).json()
        self.assertEqual(r["total"], 50)  # 40 SYN verso la porta 80 + 10 richieste verso la 8080
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets", params={"service": "boh"}).status_code, 400)
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets", params={"service": "payload"}).status_code, 409)
        self.load("L7")
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets", params={"service": "payload"}).json()["total"], 10)
        # grafici in cache finché i dati non cambiano
        c1 = self.c.get(f"/api/jobs/{self.jid}/charts/L3").json()
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/charts/L3").json(), c1)
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/layers/loaded").json()["loaded"], ["L2", "L3", "L4", "L7"])
        # Zeek: lo stato del job segue il contenuto di zeek.duckdb
        work = app.job_dir(self.jid) / app.jobs[self.jid]["sha256"][:16]
        app.jobs[self.jid].update(zeek="pronto", zeek_tables={"zeek_conn": 5})
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}").json()["zeek"], "non eseguito")  # il file è vuoto
        import duckdb
        with duckdb.connect(str(work / "zeek.duckdb")) as db:
            db.execute("CREATE TABLE zeek_conn AS SELECT 1 AS x")
        j = self.c.get(f"/api/jobs/{self.jid}").json()
        self.assertEqual((j["zeek"], j["zeek_tables"]), ("pronto", {"zeek_conn": 1}))
        with duckdb.connect(str(work / "zeek.duckdb")) as db:
            db.execute("DROP TABLE zeek_conn")
        app.jobs[self.jid].update(zeek="non eseguito", zeek_tables={})

    def test_zz_persistence(self):
        self.load("L3")
        work = app.job_dir(self.jid) / app.jobs[self.jid]["sha256"][:16]
        layers.set_persistent(work, ["L3"], True)
        app.jobs.clear()
        app.load_jobs()
        self.assertEqual(layers.loaded(work), ["L3"])
        layers.set_persistent(work, ["L3"], False)
        app.jobs.clear()
        app.load_jobs()
        self.assertEqual(layers.loaded(work), [])  # non persistente: scartato al riavvio

    def test_pattern_validation(self):
        with self.assertRaises((ValueError, TypeError)):
            patterns.clean_rule({"title": "x", "source": "inesistente", "key": "a", "mode": "regolare"})

    def test_zzz_singular_patterns_and_ttl_follow_levels(self):
        """TTL nella pagina Pacchetti solo con L3 caricato; i pattern «singolari» girano senza errori."""
        self.load("L2", "L3", "L4", "L7")
        ids = {p["id"]: p for p in self.c.get(f"/api/jobs/{self.jid}/patterns").json()["patterns"]}
        for k in ("sport_fixed", "port_odd_multi", "flow_shape", "icmp_odd_multi", "icmp_periodic", "web_same_string", "payload_head_multi"):
            self.assertEqual(ids[k]["status"], "eseguito", ids[k])
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets").json()["rows"][0]["ttl"], 64)
        self.c.post(f"/api/jobs/{self.jid}/layers/unload", json={"levels": ["L7", "L4", "L3"]}, headers=H)
        self.assertIsNone(self.c.get(f"/api/jobs/{self.jid}/packets").json()["rows"][0]["ttl"])

    def test_estimate_uses_exact_packet_count(self):
        import reader
        pcap = app.job_dir(self.jid) / "capture.pcap"
        with pcap.open("rb") as f:
            exact = sum(1 for _ in reader.records(f))
        self.assertEqual(reader.count_packets(pcap), exact)
        est = self.c.post(f"/api/jobs/{self.jid}/layers/estimate", json={"levels": ["L2", "L3"]}, headers=H).json()
        self.assertEqual(est["packets"], exact)

    def test_parallel_scan_is_identical_to_serial(self):
        import hashlib
        import tempfile
        pcap = app.job_dir(self.jid) / "capture.pcap"
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            serial = layers.scan(pcap, ["L2", "L3", "L4", "L7"], tmp / "s")
            os.environ["PCAP_WORKERS"] = "2"
            try:
                par = layers.scan_parallel(pcap, ["L2", "L3", "L4", "L7"], tmp / "p")
            finally:
                os.environ.pop("PCAP_WORKERS", None)
            self.assertEqual(serial["packets"], par["packets"])
            for f in (tmp / "s").iterdir():
                self.assertEqual(hashlib.md5(f.read_bytes()).hexdigest(), hashlib.md5((tmp / "p" / f.name).read_bytes()).hexdigest(), f.name)


    def test_zzz_payload_without_zeek(self):
        """Con L7 caricato e senza Zeek il payload TCP si legge dai pacchetti; il filtro «http dal contenuto» funziona."""
        self.load("L2", "L3", "L4", "L7")
        self.assertNotEqual(self.c.get(f"/api/jobs/{self.jid}").json()["zeek"], "pronto")
        r = self.c.get(f"/api/jobs/{self.jid}/flow-payload", params={"ip": "10.0.0.5", "peer": "10.0.0.77", "proto": "tcp"})
        self.assertEqual(r.status_code, 200, r.text)
        text = " ".join(s["text"] for item in r.json() for s in item["streams"])
        self.assertIn("GET /x HTTP/1.1", text)
        r = self.c.get(f"/api/jobs/{self.jid}/packets", params={"service": "payload:http"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["total"], 10)
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets", params={"service": "payload:ssh"}).json()["total"], 0)
        found = self.c.get(f"/api/jobs/{self.jid}/services-found").json()
        self.assertIsNone(found["zeek"])  # senza Zeek non c'è l'elenco di Zeek
        self.assertIn("payload:http", [x["value"] for x in found["scan"]])
        rows = self.c.get(f"/api/jobs/{self.jid}/packets", params={"service": "payload:http"}).json()["rows"]
        self.assertTrue(all(r["l7"] == "http" for r in rows))
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets", params={"zeek_service": "http"}).status_code, 409)
        import duckdb  # Zeek finto: un solo registro conn con service http, per provare l'elenco separato e il filtro
        work = app.job_dir(self.jid) / app.jobs[self.jid]["sha256"][:16]
        z = duckdb.connect(str(work / "zeek.duckdb"))
        z.execute('CREATE TABLE zeek_conn (uid VARCHAR, ts DOUBLE, "id.orig_h" VARCHAR, "id.orig_p" INTEGER, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, service VARCHAR)')
        z.execute("INSERT INTO zeek_conn VALUES ('C1', 1.0, '10.0.0.5', 50000, '10.0.0.77', 8080, 'tcp', 'http,ssl')")
        z.close()
        try:
            self.assertEqual([x["value"] for x in self.c.get(f"/api/jobs/{self.jid}/services-found").json()["zeek"]], ["http", "ssl"])
            self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets", params={"zeek_service": "http"}).json()["total"], 10)
            self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/packets", params={"zeek_service": "dns"}).json()["total"], 0)
        finally:
            (work / "zeek.duckdb").unlink()


    def test_zzz_yara_finding_payload_without_zeek(self):
        """Riscontro YARA salvato + Zeek senza conn.log: «Analizza payload» non dà errori interni e legge dai pacchetti."""
        import duckdb, yarascan
        self.load("L2", "L3", "L4", "L7")
        work = app.job_dir(self.jid) / app.jobs[self.jid]["sha256"][:16]
        duckdb.connect(str(work / "zeek.duckdb")).close()  # file di Zeek presente ma vuoto (nessuna tabella)
        try:
            data = yarascan.load_results(app.job_dir(self.jid))
            data["flows"]["CABCDEF123456"] = {"files": [], "notes": [], "src": "10.0.0.5", "dst": "10.0.0.77", "first": 1.0,
                                              "conn": {"orig_h": "10.0.0.5", "orig_p": 50000, "resp_h": "10.0.0.77", "resp_p": 8080, "proto": "tcp"}}
            yarascan.save_results(app.job_dir(self.jid), data)
            r = self.c.get(f"/api/jobs/{self.jid}/payload", params={"ref": "CABCDEF123456"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertIn("GET /x HTTP/1.1", " ".join(s["text"] for item in r.json() for s in item["streams"]))
            self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/flow/CABCDEF123456").status_code, 404)
        finally:
            (work / "zeek.duckdb").unlink()
            data = yarascan.load_results(app.job_dir(self.jid))
            data["flows"].pop("CABCDEF123456", None)
            yarascan.save_results(app.job_dir(self.jid), data)


    def test_zzz_summary_without_zeek(self):
        """Il riepilogo (panoramica e grafici) si calcola dai pacchetti anche senza Zeek; la timeline passa ai pacchetti."""
        self.load("L2", "L3", "L4")
        o = self.c.get(f"/api/jobs/{self.jid}/overview").json()
        self.assertEqual(o["unit"], "pacchetti")
        self.assertEqual(sum(o["timeline"]["values"]), self.n)
        self.assertEqual(o["sources"][0]["value"], "10.0.0.5")
        c = self.c.get(f"/api/jobs/{self.jid}/charts").json()
        self.assertEqual(c["unit"], "pacchetti")
        self.assertEqual(c["hosts"][0]["host"], "10.0.0.5")
        self.assertIn("tcp", [r["label"] for r in c["protocols"]])
        self.assertFalse(self.c.get(f"/api/jobs/{self.jid}/timeline", params={"metric": "conns"}).json()["available"])
        self.assertTrue(self.c.get(f"/api/jobs/{self.jid}/timeline", params={"metric": "packets"}).json()["available"])


    def test_zzz_files_and_host_without_zeek(self):
        """Senza Zeek: file riconosciuti dalla firma del payload (L7) e riepilogo host dai pacchetti."""
        tmp = Path(self.tmp.name)
        pk = []
        base = sc.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        for i, body in enumerate((b"MZ\x90\x00\x03\x00" + b"A" * 40, b"%PDF-1.4 abc", b"hello")):
            p = base / sc.IP(src="10.9.0.1", dst="10.9.0.2") / sc.TCP(sport=80, dport=40000 + i, flags="PA") / sc.Raw(body)
            p.time = 1_700_000_000.0 + i
            pk.append(p)
        path = tmp / "f.pcap"
        sc.wrpcap(str(path), pk)
        jid = self.c.post("/api/jobs?name=f.pcap&mode=livelli", content=path.read_bytes(), headers=H).json()["id"]
        self.assertEqual(self.c.post(f"/api/jobs/{jid}/layers/load", json={"levels": ["L2", "L3", "L4", "L7"]}, headers=H).status_code, 200)
        for _ in range(300):
            if (self.c.get(f"/api/jobs/{jid}/layers").json()["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)
        d = self.c.get(f"/api/jobs/{jid}/files").json()
        self.assertEqual(d["files"], [])
        self.assertEqual({r["kind"] for r in d["from_packets"]}, {"eseguibile Windows (MZ)", "PDF"})
        h = self.c.get(f"/api/jobs/{jid}/host/10.9.0.1").json()["summary"]["connections"]
        self.assertEqual((h["unit"], h["outgoing"], h["incoming"]), ("pacchetti", 3, 0))
        self.assertEqual(self.c.get(f"/api/jobs/{jid}/overview").json()["unit"], "pacchetti")


    def test_zzz_all_mode_is_layered_load_all(self):
        """mode=tutto = modalità a livelli con L2-L7 caricati da soli (e Zeek se c'è): nessuna pipeline separata."""
        jid = self.c.post("/api/jobs?name=all.pcap&mode=tutto", content=self.pcap.read_bytes(), headers=H).json()["id"]
        self.assertEqual(self.c.get(f"/api/jobs/{jid}").json()["mode"], "livelli")
        for _ in range(300):
            o = self.c.get(f"/api/jobs/{jid}/layers").json()
            if all(lv["loaded"] for lv in o["levels"]) and (o["running"] or {}).get("status") != "in corso":
                break
            time.sleep(0.2)
        self.assertEqual([lv["id"] for lv in o["levels"] if lv["loaded"]], ["L2", "L3", "L4", "L7"])
        self.assertEqual(self.c.post(f"/api/jobs/{jid}/layers/load-all", headers=H).status_code in (200, 409), True)


    def test_zzz_cancel_loading(self):
        """«Annulla» ferma un caricamento in corso, scarta i dati parziali e lascia l'analisi com'era."""
        import threading
        real = layers.scan_parallel
        started = threading.Event()

        def slow(pcap, levels, dest, progress=lambda f: None, merge=True):
            dest.mkdir(parents=True, exist_ok=True)
            started.set()
            for _ in range(200):  # finto passaggio lungo: ogni avanzamento controlla l'annullamento
                time.sleep(0.05)
                progress(0.1)
            return real(pcap, levels, dest, progress, merge)
        layers.scan_parallel = slow
        try:
            jid = self.c.post("/api/jobs?name=c.pcap&mode=livelli", content=self.pcap.read_bytes(), headers=H).json()["id"]
            self.assertEqual(self.c.post(f"/api/jobs/{jid}/layers/load", json={"levels": ["L2", "L3"]}, headers=H).status_code, 200)
            self.assertTrue(started.wait(10))
            self.assertEqual(self.c.post(f"/api/jobs/{jid}/cancel", headers=H).json(), {"cancelled": True})
            for _ in range(100):
                o = self.c.get(f"/api/jobs/{jid}/layers").json()
                if (o["running"] or {}).get("status") != "in corso":
                    break
                time.sleep(0.1)
            self.assertEqual(o["running"]["status"], "annullata")
            self.assertFalse(any(lv["loaded"] for lv in o["levels"]))
            self.assertFalse((app.job_dir(jid) / app.jobs[jid]["sha256"][:16] / "lv_scan").exists())
            self.assertEqual(self.c.post(f"/api/jobs/{jid}/cancel", headers=H).json(), {"cancelled": False})
        finally:
            layers.scan_parallel = real


if __name__ == "__main__":
    unittest.main()
