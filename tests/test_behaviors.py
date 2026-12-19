import tempfile
import unittest
from pathlib import Path

import duckdb

import behaviors


def make_db(rows):
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE packets (frame BIGINT, ts DOUBLE, length INTEGER, src_ip VARCHAR, dst_ip VARCHAR, src_port INTEGER, dst_port INTEGER, transport VARCHAR, tcp_flags INTEGER, icmp_type INTEGER, arp_op INTEGER)")
    db.executemany("INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
    return db


class Comportamenti(unittest.TestCase):
    def test_syn_poi_rst_e_ripetizione(self):
        rows, n = [], 0
        for start in (100.0, 1000.0):  # lo stesso comportamento due volte nel tempo
            for i in range(30):
                n += 1
                rows.append((n, start + i * 0.1, 60, "10.0.0.5", "10.0.0.9", 40000 + i, 80 + i, "tcp", 2, None, None))
            for i in range(15):
                n += 1
                rows.append((n, start + 3 + i * 0.1, 60, "10.0.0.9", "10.0.0.5", 80, 40000 + i, "tcp", 4, None, None))
        out = behaviors.run(make_db(rows), {"L2", "L3", "L4", "L7"}, Path(tempfile.mkdtemp()))
        p = {x["id"]: x for x in out["patterns"]}
        self.assertEqual(p["syn_rst"]["episodes"], 2)  # due episodi separati, un solo host
        self.assertEqual(p["syn_rst"]["actors"], 1)
        self.assertEqual(p["port_scan"]["episodes"], 2)
        self.assertEqual(p["icmp_flood"]["episodes"], 0)
        self.assertEqual({e["actor"] for e in out["episodes"] if e["pattern"] == "syn_rst"}, {"10.0.0.5"})

    def test_senza_livelli_non_eseguito(self):
        out = behaviors.run(make_db([(1, 1.0, 60, "1.1.1.1", "2.2.2.2", 1, 2, "icmp", None, 8, None)]), {"L3"}, Path(tempfile.mkdtemp()))
        p = {x["id"]: x for x in out["patterns"]}
        self.assertEqual(p["syn_burst"]["status"], "non_eseguito")  # mancano L4: mai un falso «nessun episodio»
        self.assertEqual(p["syn_burst"]["missing"], ["L4"])
        self.assertEqual(p["icmp_flood"]["status"], "eseguito")

    def test_regole_personali_validate(self):
        d = Path(tempfile.mkdtemp())
        ok = behaviors.save_rules(d, [{"title": "mia", "kind": "burst", "filter": "udp", "group": "dst", "metric": "count", "min": 10, "window": 5}])
        self.assertEqual(ok[0]["filter"], "udp")
        for bad in ({"filter": "drop table"}, {"filter": "udp", "kind": "x"}, {"filter": "udp", "window": 0}, {"filter": "udp", "group": "x; --"}, {"filter": "syn", "kind": "sequence"}):
            with self.assertRaises(ValueError, msg=str(bad)):
                behaviors.save_rules(d, [bad])

    def test_api_in_entrambe_le_modalita(self):
        import app
        from fastapi.testclient import TestClient
        c = TestClient(app.app, base_url="http://127.0.0.1")
        self.assertEqual(c.get("/api/jobs/inesistente/behaviors").status_code, 404)
        self.assertEqual(c.put("/api/jobs/inesistente/behaviors/rules", json={"rules": []}).status_code, 403)  # serve l'header


if __name__ == "__main__":
    unittest.main()
