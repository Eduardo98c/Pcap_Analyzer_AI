"""Verifica frase per frase delle risposte dell'IA (guard.sanitize / guard.dedupe) e uso in ai._checked."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ai
import guard

SRC = """ESITO: 192.168.88.49 ha sessioni (porte 21, 80)
Ruolo di 192.168.88.60: subisce «Comandi di scrittura Modbus» (P50)
HOST 192.168.89.2
a 192.168.89.2 b
c 192.168.89.2 d
e 192.168.89.2 f
Problema: P54 192.168.88.1 -> 192.168.88.61 porta 949"""


class Verify(unittest.TestCase):
    def test_wrong_service_ip_pair_is_removed(self):
        text, removed = guard.sanitize("Isolare 192.168.88.60: comandi Modbus e accessi FTP/HTTP. Verificare 192.168.88.49 con FTP sulla porta 21.", SRC, {"P50", "P54"})
        self.assertNotIn("88.60", text)
        self.assertIn("88.49", text)
        self.assertTrue(any("ftp" in r.lower() or "http" in r.lower() for r in removed))

    def test_true_claims_survive(self):
        text, removed = guard.sanitize("192.168.88.60 subisce scritture Modbus (P50) sulla porta 502.", SRC, {"P50"})
        self.assertEqual(removed, [])
        self.assertIn("Modbus", text)

    def test_missing_claim_about_present_data(self):
        text, removed = guard.sanitize("Dati mancanti: log di 192.168.89.2. Altro.", SRC, set())
        self.assertNotIn("mancanti", text)
        self.assertEqual(len(removed), 1)

    def test_unknown_ip_and_id(self):
        text, removed = guard.sanitize("Attacca 10.9.9.9. Vedi P999. Vedi P50 su 192.168.88.60.", SRC, {"P50"})
        self.assertEqual(text, "Vedi P50 su 192.168.88.60.")
        self.assertEqual(len(removed), 2)

    def test_id_must_belong_to_the_ip(self):
        text, removed = guard.sanitize("192.168.88.49 è colpito da P50.", SRC, {"P50"})
        self.assertEqual(text, "")
        self.assertEqual(len(removed), 1)

    def test_dedupe_across_texts(self):
        seen = []
        first = guard.dedupe("Il traffico verso il server è periodico e regolare ogni due secondi senza risposta. Altro.", seen)
        second = guard.dedupe("Il traffico verso il server è periodico e regolare ogni due secondi senza risposta. Nuova informazione utile qui.", seen)
        self.assertIn("periodico", first)
        self.assertNotIn("periodico", second)
        self.assertIn("Nuova informazione", second)

    def test_checked_adds_note(self):
        out = ai._checked("Isolare 192.168.88.60: accessi FTP. Fine dei fatti verificati qui.", SRC, {"P50"}, "prova", [])
        self.assertIn("Verifica automatica: 1 affermazione tolta", out)
        self.assertNotIn("Isolare", out)


if __name__ == "__main__":
    unittest.main()
