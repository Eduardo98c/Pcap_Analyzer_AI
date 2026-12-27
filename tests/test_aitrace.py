"""Traccia dell'IA su file, controllo anti-invenzioni e nuovo report PDF."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import ai
import aitrace
import guard
import report
import test_scan_types as T


class Guard(unittest.TestCase):
    def test_unknown_refs(self):
        src = "host 10.0.0.1 e 10.0.0.2, problema P3"
        found = guard.unknown_refs("10.0.0.1 attacca 10.9.9.9 (rete 10.9.9.0, P3 e P77)", src, {"P3"})
        self.assertEqual(found["ip"], ["10.9.9.9"])  # .0 è una rete, non un host
        self.assertEqual(found["id"], ["P77"])
        self.assertIn("10.9.9.9", guard.warning(found))
        self.assertEqual(guard.warning({"ip": [], "id": []}), "")
        self.assertEqual(guard.unknown_refs("P5", "", None)["id"], [])  # senza elenco di ID non si giudica


class Trace(unittest.TestCase):
    def test_redaction_and_clip(self):
        text = aitrace.redact("POST /login password=hunter22&user=bob Authorization: Basic QWxhZGRpbjpvcGVuc2VzYW1l cookie: SESSID=abcd1234")
        self.assertNotIn("hunter22", text)
        self.assertNotIn("QWxhZGRpbjpvcGVuc2VzYW1l", text)
        self.assertNotIn("abcd1234", text)
        self.assertIn("user=bob", text)
        self.assertLessEqual(len(aitrace.clip("x" * 5000, 100)), 140)

    def test_run_roundtrip_and_markdown(self):
        with tempfile.TemporaryDirectory() as d:
            aitrace.begin(Path(d), "chat", "domanda", modello="m")
            aitrace.step("domanda", testo="cosa è successo?")
            aitrace.model_call("m", [{"role": "system", "content": "s" * 100}, {"role": "user", "content": "u" * 50}], {"max_tokens": 10, "tools": [1]},
                               {"content": "ok", "finish_reason": "length", "tool_calls": [{"function": {"name": "cronologia", "arguments": "{}"}}]}, 2.5)
            aitrace.step("strumento", nome="cronologia", args="{}", dur=0.1, car=5, vuoto=True, risultato="nessun_risultato")
            aitrace.step("risposta", testo="fine", tempi={"totale": 3})
            aitrace.end()
            runs = aitrace.read_runs(Path(d))
            self.assertEqual(len(runs), 1)
            md = aitrace.render_md(Path(d), "ultima", "caso")
            for needle in ("DOMANDA", "Chiamata al modello", "Strumento `cronologia`", "VUOTO", "RISPOSTA FINALE", "Diagnosi automatica", "finish_reason=length"):
                self.assertIn(needle, md)
            self.assertFalse(aitrace.active())
            aitrace.clear(Path(d))
            self.assertIn("Nessuna traccia", aitrace.render_md(Path(d)))

    def test_no_run_is_silent(self):
        aitrace.step("nota", testo="nessuno la legge")  # nessuna esecuzione attiva: non deve fallire
        aitrace.model_call("m", [], {}, None, 0.1)


@unittest.skipIf(T.sc is None, "scapy non installato")
class ChatTrace(T.TipiDiScansione):
    def ask(self, question, content):
        def fake_call(path, payload=None, timeout=None):
            return {"choices": [{"message": {"content": content}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
        with mock.patch.object(ai, "models", lambda: [{"id": "m", "loaded": True}]), mock.patch.object(ai, "call", fake_call):
            r = self.c.post(f"/api/jobs/{self.jid}/chat", json={"engine": "locale", "messages": [{"role": "user", "content": question}]}, headers=T.H)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_trace_file_and_endpoints(self):
        reply = self.ask("Ricostruisci in ordine cronologico cosa è successo, password=segreto99", "Alle 22:13 10.1.0.1 ha scansionato 10.0.0.9.")
        self.assertNotIn("Verifica automatica", reply["answer"])
        t = self.c.get(f"/api/jobs/{self.jid}/ai-trace")
        self.assertEqual(t.status_code, 200)
        self.assertIn("attachment", t.headers["content-disposition"])
        md = t.text
        for needle in ("DOMANDA", "Intenti riconosciuti", "Dati già raccolti dall'app", "Contesto di sistema", "Chiamata al modello", "RISPOSTA FINALE", "Diagnosi automatica", "usage="):
            self.assertIn(needle, md)
        self.assertNotIn("segreto99", md)
        runs = self.c.get(f"/api/jobs/{self.jid}/ai-trace/runs").json()["runs"]
        self.assertEqual(runs[-1]["tipo"], "chat")
        self.assertIsNotNone(runs[-1]["durata"])
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/ai-trace?run=../x").status_code, 400)
        self.assertEqual(self.c.delete(f"/api/jobs/{self.jid}/ai-trace").status_code, 403)  # serve l'intestazione di sicurezza
        self.assertEqual(self.c.delete(f"/api/jobs/{self.jid}/ai-trace", headers=T.H).status_code, 200)
        self.assertEqual(self.c.get(f"/api/jobs/{self.jid}/ai-trace/runs").json()["runs"], [])

    def test_invented_ip_is_flagged(self):
        reply = self.ask("Cosa ha fatto 10.1.0.1?", "10.1.0.1 ha attaccato 172.31.77.7.")
        self.assertIn("Verifica automatica", reply["answer"])
        self.assertIn("172.31.77.7", reply["answer"])
        self.assertIn("IP non presenti nei dati: 172.31.77.7", self.c.get(f"/api/jobs/{self.jid}/ai-trace").text)


    def test_timeout_is_not_retried_and_lean_context(self):
        seen = []

        def boom(path, payload=None, timeout=None):
            seen.append(payload)
            raise ai.AITimeout("Il modello non ha risposto entro 600 s")
        with mock.patch.object(ai, "models", lambda: [{"id": "m", "loaded": True}]), mock.patch.object(ai, "call", boom):
            r = self.c.post(f"/api/jobs/{self.jid}/chat", json={"engine": "locale", "messages": [{"role": "user", "content": "Ricostruisci in ordine cronologico cosa è successo"}]}, headers=T.H)
        self.assertEqual(r.status_code, 503)
        self.assertIn("non ha risposto", r.json()["detail"])
        self.assertEqual(len(seen), 1)  # niente secondo invio «senza strumenti»: raddoppiava l'attesa
        names = {t["function"]["name"] for t in seen[0]["tools"]}
        self.assertIn("dossier_host", names)
        self.assertNotIn("analizza_ttl", names)  # con i dati già raccolti si offrono solo gli strumenti utili alla domanda
        self.assertLess(len(json.dumps(seen[0]["tools"])), 7000)  # lo schema completo supera i 10.000 caratteri
        md = self.c.get(f"/api/jobs/{self.jid}/ai-trace").text
        self.assertIn("TIMEOUT", md)
        self.assertIn("Lo schema degli strumenti pesa", md)


    def test_prompt_over_budget_is_reduced_before_sending(self):
        seen = []

        def fake_call(path, payload=None, timeout=None):
            seen.append(payload)
            return {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
        with mock.patch.object(ai, "models", lambda: [{"id": "m", "loaded": True}]), mock.patch.object(ai, "call", fake_call), mock.patch.object(ai, "PROMPT_TOKENS", 3000):
            r = self.c.post(f"/api/jobs/{self.jid}/chat", json={"engine": "locale", "messages": [{"role": "user", "content": "Ricostruisci in ordine cronologico cosa è successo"}]}, headers=T.H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(seen), 1)  # la riduzione avviene prima dell'invio: nessuna chiamata sprecata
        md = self.c.get(f"/api/jobs/{self.jid}/ai-trace").text
        self.assertIn("Prompt stimato", md)
        self.assertIn("nuovo tentativo con il", md)


class LeanTools(unittest.TestCase):
    def test_topic_tools(self):
        base = ai.lean_tools("Ricostruisci in ordine cronologico cosa è successo")
        self.assertIn("cronologia", base)
        self.assertNotIn("file_trasferiti", base)
        files = ai.lean_tools("Sono stati trasferiti file o credenziali?")
        self.assertTrue({"file_trasferiti", "scansiona_file", "cerca_nei_payload"} <= files)
        self.assertIn("analizza_arp", ai.lean_tools("c'è stato ARP spoofing?"))
        self.assertIn("analizza_ttl", ai.lean_tools("che sistema operativo ha 10.0.0.1?"))
        self.assertLess(len(json.dumps([t for t in ai.TOOLS if t["function"]["name"] in base])), 6500)


class ReportLayout(unittest.TestCase):
    def test_markdown_and_echo_are_cleaned(self):
        self.assertEqual(report.rich("**Attaccanti**: a<b"), "<b>Attaccanti</b>: a&lt;b")
        self.assertNotIn("max 250", report.ai_clean("**Sintesi per il responsabile (max 250 parole)**\n\nTesto"))
        self.assertNotIn("⚠", report.ai_clean("⚠ Verifica automatica"))

    def test_redundant_note_is_dropped(self):
        meaning = "Un host ha provato molte porte diverse su un altro host in poco tempo"
        self.assertTrue(report.redundant("Un host ha provato molte porte diverse su un altro host in poco tempo", meaning))
        self.assertFalse(report.redundant("La sequenza mostra prima la scansione e poi un accesso SSH riuscito dalla stessa sorgente verso il server di backup", meaning))

    def test_big_report_is_short(self):
        items = [{"id": f"P{i}", "severity": ["critica", "alta", "media", "bassa"][i % 4], "category": f"cat{i % 7}", "title": f"Problema tipo {i % 30} numero {i}",
                  "meaning": "Spiegazione della regola " * 6, "action": "Controlla " * 5, "src": f"10.0.{i % 5}.{i % 200}", "dst": "10.1.1.1", "count": 10, "key": str(i),
                  "first": 1_700_000_000 + i, "last": 1_700_000_100 + i, "uids": ["C1"], "triage": None, "trusted": False} for i in range(1, 301)]
        found = {"items": items, "counts": {"critica": 75, "alta": 75, "media": 75, "bassa": 75}, "skipped": []}
        inc = {"n": 1, "severity": "critica", "title": "Scansione", "count": 300, "problems": [f"P{i}" for i in range(1, 301)], "start": 1_700_000_000, "end": 1_700_000_900,
               "ips": [f"10.0.0.{i}" for i in range(1, 12)], "roles": {"10.0.0.1": "attaccante"}, "facts": ["fatto uno", "fatto uno", "fatto due"],
               "events": [{"ts": 1_700_000_000 + i, "type": "conn", "text": "evento " * 20} for i in range(40)], "kinds": [("Scansione", 200)], "sequence": "S → P", "actions": ["a", "a", "b"]}
        ai_res = {"model": "m", "summary": "**Sintesi per il responsabile (max 250 parole)**\n\n**Attaccanti**: 10.0.0.1", "incidents": [{"n": 1, "text": "Dopo la scansione dalle 07:18 l'host 10.0.0.1 apre una sessione SSH verso il server di backup e scarica un archivio"}],
                  "details": [], "analyzed": 0, "total": 300, "kinds": 30}
        case = {"roles": {"attaccante": "Attaccante probabile", "normale": "Normale"}, "actors": [{"ip": "10.0.0.1", "role": "attaccante", "manual": False, "why": ["origina scansioni"], "steps": [], "phases": [], "problems": ["P1"]}], "evidence": []}
        pdf = report.build({"name": "t.pcap", "sha256": "x", "packets": 9, "zeek_tables": {}}, found, {}, ai_res, case, {"incidents": [inc], "links": [], "overview_text": "Cattura di 10 s: 5 pacchetti. Servizi: dns 3."})
        self.assertTrue(pdf.startswith(b"%PDF"))
        pages = pdf.count(b"/Type /Page\n") or pdf.count(b"/Type /Page")
        self.assertLess(pages, 25)  # 300 problemi e un incidente da 300: prima erano decine di pagine


if __name__ == "__main__":
    unittest.main()
