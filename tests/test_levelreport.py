"""Analisi per livello: dati con e senza livelli caricati, correlazione, archivio, IA (finta), esportazione e API."""
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import random

import scapy.all as sc
from fastapi.testclient import TestClient

import ai
import app
import layers
import levelai
import levelexport
import levelreport as lr
import levelreport_api
import settings

H = {"x-pcap-analyzer": "1"}


def make_pcap(path: Path) -> None:
    random.seed(3)
    pk, t = [], 1.7e9
    gw, h1, ev = "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02", "cc:cc:cc:cc:cc:03"

    def add(p):
        nonlocal t
        t += 0.02
        p.time = t
        pk.append(p)
    for _ in range(40):
        add(sc.Ether(src=ev, dst=h1) / sc.ARP(op=2, hwsrc=ev, psrc="192.168.1.1", pdst="192.168.1.20"))
    add(sc.Ether(src=gw, dst=h1) / sc.ARP(op=2, hwsrc=gw, psrc="192.168.1.1", pdst="192.168.1.20"))
    for i in range(60):
        add(sc.Ether(src=ev, dst="ff:ff:ff:ff:ff:ff") / sc.ARP(op=1, hwsrc=ev, psrc="192.168.1.66", pdst=f"192.168.1.{i + 1}"))
    for port in range(1, 150):
        add(sc.Ether(src=ev, dst=gw) / sc.IP(src="192.168.1.66", dst="192.168.1.10") / sc.TCP(sport=40000, dport=port, flags="S"))
    for _ in range(40):
        add(sc.Ether(src=h1, dst=gw) / sc.IP(src="192.168.1.20", dst="45.33.32.156") / sc.TCP(sport=50001, dport=80, flags="PA")
            / sc.Raw(b"POST /x.php HTTP/1.1\r\n\r\n<?php eval(base64_decode($_POST['z'])); ?>" + bytes([255, 254, 128])))
    sc.wrpcap(str(path), pk)


class Levels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pcap = Path(cls.tmp.name) / "c.pcap"
        make_pcap(cls.pcap)
        cls.st = settings.state()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def analyse(self, levels, work=None):
        out = {}
        with lr.open_data(Path(self.tmp.name), work, self.pcap, levels, self.st) as c:
            for lv in levels:
                out[lv] = lr.analyze(c, lv)
            return out, lr.correlate(out, c), c.source

    def test_each_level_without_loading_anything(self):
        res, cor, source = self.analyse(["L2", "L3", "L4", "L7"])
        self.assertIn("temporanea", source)
        self.assertFalse(list(Path(self.tmp.name).glob("_lvl_*")))  # la cartella temporanea sparisce
        t2 = [f["title"] for f in res["L2"]["findings"]]
        self.assertIn("Un IP annunciato da più MAC", t2)
        self.assertIn("Scansione ARP", t2)
        self.assertIn("Scansione di porte", [f["title"] for f in res["L4"]["findings"]])
        self.assertTrue(any("webshell" in f["title"] for f in res["L7"]["findings"]))
        for r in res.values():
            self.assertTrue(r["digest"] and r["stats"] and r["sections"])
            self.assertFalse(r.get("warnings"), r.get("warnings"))
        self.assertTrue(any("192.168.1.66" in i["hosts"] and len(i["levels"]) >= 2 for i in cor["items"]), cor["text"])

    def test_loaded_levels_are_used_without_rescanning(self):
        work = Path(self.tmp.name) / "w"
        work.mkdir(exist_ok=True)
        layers.load(work, self.pcap, ["L2", "L3", "L4", "L7"])
        self.assertTrue(lr.loaded_ok(work, "L7"))
        res, _, source = self.analyse(["L2", "L4"], work)
        self.assertEqual(source, "livelli già caricati")
        self.assertTrue(res["L4"]["findings"])

    def test_partial_loading_falls_back_to_scan(self):
        work = Path(self.tmp.name) / "w2"
        work.mkdir(exist_ok=True)
        layers.load(work, self.pcap, ["L4"])  # senza L3 le porte non hanno host: si rilegge il pcap
        self.assertFalse(lr.loaded_ok(work, "L4"))
        _, _, source = self.analyse(["L4"], work)
        self.assertIn("temporanea", source)

    def test_store_chat_text_and_export(self):
        res, cor, _ = self.analyse(["L2", "L4"])
        folder = Path(self.tmp.name) / "case"
        folder.mkdir(exist_ok=True)
        for lv, r in res.items():
            lr.put(folder, lv, r)
        lr.put(folder, "_correlation", cor)
        self.assertIn("ANALISI L2", lr.chat_text(folder))
        data = lr.load(folder)
        data["_report"] = {"at": time.time(), "model": "x", "deep": True, "summary": "Sintesi di prova.", "correlation_ai": "Correlazione di prova.", "narratives": {"L2": "Lettura L2."}}
        md = levelexport.to_markdown({"name": "c.pcap"}, data)
        self.assertIn("## Sintesi", md)
        self.assertIn("Scansione ARP", md)
        pdf = levelexport.to_pdf({"name": "c.pcap"}, data)
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_ai_report_runs_with_fake_model_and_checks_answers(self):
        res, cor, _ = self.analyse(["L2", "L3", "L4", "L7"])
        real = (ai.complete, ai.model)
        prompts = []

        def fake(name, messages, **extra):
            prompts.append(messages[-1]["content"])
            return {"content": "Panoramica. 10.99.99.99 è un host sconosciuto nei dati. 192.168.1.66 ha scansionato le porte."}
        ai.complete, ai.model = fake, lambda preferred="": "fake"
        try:
            out = levelai.run_report(res, cor, "", True, lambda *a: None)
        finally:
            ai.complete, ai.model = real
        self.assertEqual(len(prompts), 4 + 2)  # 4 livelli + correlazione + sintesi
        self.assertTrue(all(t.strip() for t in out["narratives"].values()))
        self.assertNotIn("10.99.99.99", out["narratives"]["L4"])  # frase con un IP che non sta nei dati: tolta dalla verifica
        self.assertTrue(out["summary"])


class Api(unittest.TestCase):
    def test_full_flow(self):
        c = TestClient(app.app, base_url="http://127.0.0.1")
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "c.pcap"
            make_pcap(pcap)
            jid = c.post("/api/jobs?name=c.pcap&mode=livelli", content=pcap.read_bytes(), headers=H).json()["id"]
            self.assertEqual(c.post(f"/api/jobs/{jid}/levels-analysis/run", json={"levels": ["L2", "L3"]}).status_code, 403)
            self.assertEqual(c.post(f"/api/jobs/{jid}/levels-analysis/run", json={"levels": ["L9"]}, headers=H).status_code, 400)
            self.assertEqual(c.post(f"/api/jobs/{jid}/levels-analysis/run", json={"levels": ["L2", "L3"]}, headers=H).status_code, 200)
            for _ in range(100):
                d = c.get(f"/api/jobs/{jid}/levels-analysis").json()
                if d["state"]["status"] != "in corso":
                    break
                time.sleep(0.2)
            self.assertEqual(d["state"]["status"], "pronto", d["state"])
            self.assertTrue(d["data"]["L2"]["findings"])
            self.assertIn("_correlation", d["data"])
            self.assertEqual([x["id"] for x in d["levels"]], ["L2", "L3", "L4", "L7", "ZEEK"])
            self.assertFalse([x for x in d["levels"] if x["loaded"]])  # nulla è rimasto caricato
            r = c.get(f"/api/jobs/{jid}/levels-report/export?format=md")
            self.assertEqual(r.status_code, 200)
            self.assertIn("Livello 2", r.text)
            self.assertTrue(c.get(f"/api/jobs/{jid}/levels-report/export").content.startswith(b"%PDF"))
            self.assertEqual(c.delete(f"/api/jobs/{jid}/levels-analysis", headers=H).json(), {"cleared": True})
            self.assertEqual(c.get(f"/api/jobs/{jid}/levels-report/export").status_code, 409)


if __name__ == "__main__":
    unittest.main()
