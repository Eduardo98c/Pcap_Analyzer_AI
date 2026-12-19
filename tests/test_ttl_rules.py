"""Regole del livello 3: TTL (traceroute, incoerenze) e ICMP insolito."""
import sys
import tempfile
import unittest
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import findings  # noqa: E402


class Ttl(unittest.TestCase):
    def test_rules(self):
        tmp = Path(tempfile.mkdtemp())
        with duckdb.connect(str(tmp / "p.duckdb")) as pk:
            pk.execute("CREATE TABLE base (frame BIGINT, ts DOUBLE)")
            pk.execute("CREATE TABLE l3 (frame BIGINT, src_ip VARCHAR, dst_ip VARCHAR, transport VARCHAR, ttl INTEGER, icmp_type INTEGER, icmp_code INTEGER)")
            rows, f = [], 0

            def add(src, dst, ttl, t=None, tr="icmp"):
                nonlocal f
                f += 1
                rows.append((f, src, dst, tr, ttl, t, 0))
            for i in range(24):  # traceroute: TTL 1..4 ripetuti
                add("10.0.0.5", "8.8.8.8", 1 + i % 4, 8)
            for i in range(50):  # host con TTL 64 e ogni tanto 255
                add("10.0.0.7", "10.0.0.1", 64, None, "tcp")
            add("10.0.0.7", "10.0.0.1", 255, None, "tcp")
            add("10.0.0.2", "10.0.0.9", 64, 5)  # redirect
            for i in range(120):
                add("10.0.0.1", f"10.0.1.{i % 100}", 64, 3)
            pk.executemany("INSERT INTO l3 VALUES (?,?,?,?,?,?,?)", rows)
            pk.executemany("INSERT INTO base VALUES (?, ?)", [(r[0], 1000.0 + r[0]) for r in rows])
        db = duckdb.connect(":memory:")
        db.execute(f"ATTACH '{tmp / 'p.duckdb'}' AS pk (READ_ONLY)")
        titles = [x["title"] for rule in (findings.ttl_anomaly, findings.icmp_unusual) for x in rule(db)]
        self.assertTrue(any("TTL molto bassi da 10.0.0.5" in t for t in titles), titles)
        self.assertTrue(any("TTL incoerenti da 10.0.0.7" in t for t in titles), titles)
        self.assertTrue(any("redirect da 10.0.0.2" in t for t in titles), titles)
        self.assertTrue(any("irraggiungibile" in t and "10.0.0.1" in t for t in titles), titles)

    def test_silent_without_l3(self):
        db = duckdb.connect(":memory:")
        self.assertEqual(list(findings.ttl_anomaly(db)) + list(findings.icmp_unusual(db)), [])


if __name__ == "__main__":
    unittest.main()
