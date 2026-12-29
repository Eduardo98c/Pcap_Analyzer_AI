import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import benchmark  # noqa: E402

HEAD = "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Label\n"
MORNING = HEAD + ("192.168.10.5-104.16.207.165-54865-443-6,104.16.207.165,443,192.168.10.5,54865,6,7/7/2017 3:30,5,BENIGN\n"
                  "192.168.10.8-205.174.165.73-4979-8080-6,192.168.10.8,4979,205.174.165.73,8080,6,7/7/2017 12:58,9,Bot\n"
                  "192.168.10.8-205.174.165.73-4980-8080-6,205.174.165.73,8080,192.168.10.8,4980,6,7/7/2017 12:59,9,Bot\n")
SCAN = HEAD + "172.16.0.1-192.168.10.50-40620-80-6,172.16.0.1,40620,192.168.10.50,80,6,7/7/2017 1:05,3,PortScan\n" * 3
DDOS = HEAD + ("172.16.0.1-192.168.10.50-52516-80-6,172.16.0.1,52516,192.168.10.50,80,6,7/7/2017 4:07,3,DDoS\n" * 5 +
               "192.168.10.5-104.16.207.165-1-443-6,192.168.10.5,1,104.16.207.165,443,6,7/7/2017 4:08,3,BENIGN\n")


class Cic(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.files = []
        for n, t in (("Morning", MORNING), ("PortScan", SCAN), ("DDos", DDOS)):
            p = Path(self.d.name) / f"Friday-{n}.pcap_ISCX.csv"
            p.write_text(t, encoding="utf-8")
            self.files.append(p)

    def tearDown(self):
        self.d.cleanup()

    def test_merge_three_files_skip_benign_and_unify_direction(self):
        ev = benchmark.import_labels(self.files, {"BENIGN"})
        got = {(e["name"], frozenset((e["src"], e["dst"]))): e["n"] for e in ev}
        self.assertEqual(got[("Bot", frozenset(("192.168.10.8", "205.174.165.73")))], 2)  # direzione invertita = stessa voce
        self.assertEqual(got[("PortScan", frozenset(("172.16.0.1", "192.168.10.50")))], 3)
        self.assertEqual(got[("DDoS", frozenset(("172.16.0.1", "192.168.10.50")))], 5)
        self.assertEqual(len(ev), 3)
        self.assertFalse(any("BENIGN" in e["name"] for e in ev))

    def test_single_path_still_works(self):
        self.assertEqual(len(benchmark.import_labels(self.files[0], {"BENIGN"})), 1)

    def test_label_types_distinguish_ddos_and_portscan_on_same_pair(self):
        ev = benchmark.import_labels(self.files, {"BENIGN"})
        truth = {"events": ev}
        items = [{"title": "Scansione di porte da 172.16.0.1", "src": "172.16.0.1", "dst": "192.168.10.50"}]
        blobs = {"comportamenti": "", "livelli": ""}
        out, _ = benchmark.eval_events(items, blobs, truth)
        by = {e["name"]: e for e in out}
        self.assertTrue(by["PortScan"]["tipo_coerente"])
        self.assertFalse(by["DDoS"]["tipo_coerente"])  # stessa coppia, ma il problema trovato non è un DoS
        self.assertEqual(by["Bot"]["stato"], "mancato")

    def test_save_once_not_overwritten(self):
        old = benchmark.TRUTH
        try:
            benchmark.TRUTH = Path(self.d.name) / "truth"
            benchmark.save_events("Friday-WorkingHours", benchmark.import_labels(self.files, {"BENIGN"}), "etichetta")
            import json
            t = json.loads((benchmark.TRUTH / "Friday-WorkingHours.json").read_text(encoding="utf-8"))
            self.assertEqual(len(t["events"]), 3)
            self.assertFalse(t["complete"])
        finally:
            benchmark.TRUTH = old


if __name__ == "__main__":
    unittest.main()


class BotPair(unittest.TestCase):
    EV = [{"source": "etichetta", "name": "Bot", "src": "192.168.10.15", "dst": "205.174.165.73", "n": 580}]
    B = {"comportamenti": "", "livelli": ""}

    def test_webshell_on_exact_pair_is_coherent_for_bot(self):
        f = {"title": "Codice server / webshell: 1 richieste da 192.168.10.15 verso 205.174.165.73:8080"}
        out, expl = benchmark.eval_events([f], self.B, {"events": self.EV})
        self.assertEqual(out[0]["stato"], "coppia")
        self.assertTrue(out[0]["tipo_coerente"])
        self.assertIn(id(f), expl)

    def test_same_type_on_host_only_is_not_accepted(self):
        f = {"title": "Command injection: 3 richieste da 192.168.10.15 verso 8.8.4.4:80"}
        out, expl = benchmark.eval_events([f], self.B, {"events": self.EV})
        self.assertEqual(out[0]["stato"], "host")
        self.assertFalse(out[0]["tipo_coerente"])
        self.assertNotIn(id(f), expl)

    def test_portscan_does_not_get_extra_types(self):
        ev = [{"source": "etichetta", "name": "PortScan", "src": "172.16.0.1", "dst": "192.168.10.50", "n": 3}]
        f = {"title": "Command injection: da 172.16.0.1 verso 192.168.10.50:80"}
        out, _ = benchmark.eval_events([f], self.B, {"events": ev})
        self.assertFalse(out[0]["tipo_coerente"])
