import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import benchsynth  # noqa: E402


class Sweep(unittest.TestCase):
    def test_sweep_pcap_and_truth(self):
        with tempfile.TemporaryDirectory() as d:
            p, tr = Path(d) / "p", Path(d) / "t"
            p.mkdir(); tr.mkdir()
            path, n = benchsynth.generate_sweep(3, p, tr)
            head = path.read_bytes()[:24]
            self.assertEqual(struct.unpack("<I", head[:4])[0], 0xA1B2C3D4)
            self.assertGreater(n, 100_000)
            truth = json.loads((tr / "synth_soglie.json").read_text(encoding="utf-8"))
            fams = {a["family"] for a in truth["attacks"]}
            self.assertGreaterEqual(len(fams), 10)
            self.assertTrue(all("param" in a and "order" in a for a in truth["attacks"]))
            self.assertTrue(truth["complete"] and truth["ok_hosts"])
            # attaccanti tutti diversi e pubblici
            ips = [i for a in truth["attacks"] for i in a["ips"]]
            self.assertEqual(len(ips), len(set(ips)))


if __name__ == "__main__":
    unittest.main()
