"""Chat: i fatti pertinenti (cronologia con orari, host, servizi) sono allegati prima della chiamata al modello; rifiuti ingiustificati e risposte troncate sono gestiti."""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import ai
import briefing
import test_scan_types as T


@unittest.skipIf(T.sc is None, "scapy non installato")
class ChatPack(T.TipiDiScansione):
    def ask(self, question, replies):
        seen = []
        queue = list(replies)

        def fake(name, messages, **extra):
            seen.append(messages)
            return queue.pop(0) if len(queue) > 1 else queue[0]
        with mock.patch.object(ai, "models", lambda: [{"id": "m", "loaded": True}]), mock.patch.object(ai, "complete", fake):
            r = self.c.post(f"/api/jobs/{self.jid}/chat", json={"engine": "locale", "messages": [{"role": "user", "content": question}]}, headers=T.H)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json(), seen

    def test_timeline_with_times(self):
        reply, seen = self.ask("Ricostruisci in ordine cronologico cosa è successo", [{"content": "Ricostruzione con orari."}])
        last = seen[0][-1]["content"]
        self.assertIn("DATI GIÀ RACCOLTI", last)
        self.assertRegex(last, r"\d\d:\d\d:\d\d P\d+ \[")  # problemi con orario UTC
        self.assertIn("timings", reply)
        self.assertEqual(len(seen), 1)  # una sola chiamata al modello
        self.assertIn("EVOLUZIONE NEL TEMPO", last)
        self.assertTrue(any(q.startswith("già raccolti") for q in reply["queries"]))
        self.assertRegex(seen[0][0]["content"], r"\(\d\d:\d\d:\d\d UTC\)")  # anche l'elenco dei problemi nel contesto ha l'orario

    def test_host_question_gets_dossier(self):
        _, seen = self.ask("Cosa ha fatto 10.1.0.1?", [{"content": "ok"}])
        self.assertIn("DOSSIER 10.1.0.1", seen[0][-1]["content"])

    def test_refusal_is_retried_once(self):
        reply, seen = self.ask("Ricostruisci in ordine cronologico cosa è successo",
                               [{"content": "I dati forniti non permettono di ricostruire gli eventi."}, {"content": "Alle 22:13 10.1.0.1 ha scansionato 10.0.0.9."}])
        self.assertIn("22:13", reply["answer"])
        self.assertEqual(len(seen), 2)

    def test_truncated_answer_continues(self):
        reply, seen = self.ask("Cosa ha fatto 10.1.0.1?", [{"content": "Prima parte", "finish_reason": "length"}, {"content": "seconda parte"}])
        self.assertEqual(reply["answer"], "Prima parte seconda parte")

    def test_briefing_intents(self):
        self.assertEqual(briefing.IP_RE.findall("da 10.0.0.1 a 10.0.0.2"), ["10.0.0.1", "10.0.0.2"])
        self.assertTrue(briefing.LOGIN_RE.search("ci sono tentativi di forza bruta?"))


if __name__ == "__main__":
    unittest.main()
