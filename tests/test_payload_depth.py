import base64
import unittest

import payloads


class Base64EProfondita(unittest.TestCase):
    def test_base64_decodificato_e_oscurato(self):
        testo = b"comando: scarica http://example.test/a.sh ed esegui"
        raw = b"GET / HTTP/1.1\r\nX-Dati: " + base64.b64encode(testo) + b"\r\nAuthorization: Basic " + base64.b64encode(b"mario:segretissima") + b"\r\n"
        blocks = payloads.b64_blocks(raw)
        kinds = {b["kind"] for b in blocks}
        self.assertIn("scarica http://example.test/a.sh", " ".join(b["text"] for b in blocks))
        self.assertEqual(kinds, {"testo"})
        self.assertNotIn("segretissima", " ".join(b["text"] for b in blocks))  # credenziali mai in chiaro
        self.assertTrue(any("oscurato" in b["text"] for b in blocks))

    def test_binario_e_ripetizioni(self):
        blob = base64.b64encode(bytes(range(256)) * 2)
        blocks = payloads.b64_blocks(b"\n" + blob + b"\n y \n" + blob)
        self.assertEqual(len(blocks), 1)
        self.assertEqual((blocks[0]["kind"], blocks[0]["repeat"]), ("binario", 2))
        self.assertTrue(blocks[0]["hex"].startswith("00 01 02"))

    def test_profondita(self):
        tok = payloads.depth_var.set(0)
        try:
            self.assertEqual(payloads.limits()[2], 1500)
            payloads.depth_var.set(99)
            self.assertEqual(payloads.limits(), payloads.DEPTHS[-1])
            payloads.depth_var.set(-3)
            self.assertEqual(payloads.limits(), payloads.DEPTHS[0])
        finally:
            payloads.depth_var.reset(tok)
        self.assertTrue(all(a[0] < b[0] and a[1] < b[1] and a[2] < b[2] for a, b in zip(payloads.DEPTHS, payloads.DEPTHS[1:])))


if __name__ == "__main__":
    unittest.main()
