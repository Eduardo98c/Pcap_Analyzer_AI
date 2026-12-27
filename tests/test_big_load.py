"""Caricamento dei livelli: payload con byte non UTF-8 (webshell), lettura a blocchi senza riunire i file, compattazione solo se serve."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import scapy.all as sc

import duckdb
import layers
import webattacks


def make_pcap(path: Path) -> None:
    pk = []
    for i in range(120):
        body = b"POST /up.php HTTP/1.1\r\nHost: x\r\n\r\n<?php eval(base64_decode($_POST['z'])); ?>" + bytes([0xFF, 0xFE, 0x80, 0x81, 0x00, 0xC3]) * 5 + b"\xe9\xe8"
        pk.append(sc.Ether() / sc.IP(src="192.168.10.15", dst="205.174.165.73") / sc.TCP(sport=40000 + i, dport=8080, flags="PA") / sc.Raw(body))
        pk.append(sc.Ether() / sc.IP(src="10.0.0.1", dst="10.0.0.2") / sc.UDP(sport=5000, dport=53) / sc.Raw(b"x" * (i % 7)))
    sc.wrpcap(str(path), pk)


class BigLoad(unittest.TestCase):
    def test_tsv_line_is_ascii(self):
        line = webattacks.tsv_line(1, 1.0, "a", "b", 80, "webshell", "r1\xff\xe9\x00\x1f ok\tx")
        line.encode("ascii")
        self.assertNotIn("\x00", line)
        self.assertEqual(line.count("\t"), 6)

    def test_load_with_binary_payload_and_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pcap = tmp / "c.pcap"
            make_pcap(pcap)
            work = tmp / "w"
            work.mkdir()
            os.environ["PCAP_WORKERS"] = "3"
            try:
                r = layers.load(work, pcap, ["L2", "L3", "L4", "L7"])
            finally:
                os.environ.pop("PCAP_WORKERS", None)
            self.assertEqual(r["packets"], 240)
            with duckdb.connect(str(work / "packets.duckdb"), read_only=True) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM webhits WHERE kind = 'webshell'").fetchone()[0], 120)
                frames = [x[0] for x in db.execute("SELECT frame FROM base ORDER BY rowid").fetchall()]
                self.assertEqual(frames, list(range(1, 241)))  # l'ordine dei blocchi è quello del pcap
            self.assertFalse((work / "lv_scan").exists())

    def test_entropy_and_printable_match_reference(self):
        import math
        from collections import Counter
        for data in (bytes(range(256)) * 2, b"A" * 100, b"hello world, hello!" * 5):
            ref = round(-sum(c / len(data) * math.log2(c / len(data)) for c in Counter(data).values()), 2)
            self.assertAlmostEqual(layers._entropy(data), ref, places=1)
        self.assertEqual(layers._head(b"ab\x00\xffc"), "ab..c")


if __name__ == "__main__":
    unittest.main()
