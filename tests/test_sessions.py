"""Esito delle sessioni: lettura della history di Zeek, ricostruzione dai pacchetti, ruoli di rete nel fascicolo e incidenti."""
import sys
import tempfile
import unittest
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fascicolo
import sessions

SYN, SYNACK, ACK, PSHACK, RST, RSTACK, FIN = 2, 18, 16, 24, 4, 20, 17


def packets_db(rows):
    """DuckDB con un database allegato `pk` che contiene la tabella packets (come nell'app)."""
    tmp = tempfile.mkdtemp()
    path = Path(tmp) / "pk.duckdb"
    con = duckdb.connect(str(path))
    con.execute("CREATE TABLE packets (frame BIGINT, ts DOUBLE, length INTEGER, src_ip VARCHAR, dst_ip VARCHAR, src_port INTEGER, dst_port INTEGER, transport VARCHAR, tcp_flags INTEGER)")
    con.executemany("INSERT INTO packets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [(i, 1.0 + i, *r) for i, r in enumerate(rows)])
    con.close()
    db = duckdb.connect()
    db.execute(f"ATTACH '{path}' AS pk (READ_ONLY)")
    return db


class History(unittest.TestCase):
    def test_who_closed(self):
        h = sessions.explain_history("ShADadFf")
        self.assertTrue(h["handshake"] and h["data"] and h["fin_client"] and h["fin_server"])
        self.assertTrue(sessions.explain_history("DdAa")["midstream"])
        self.assertTrue(sessions.explain_history("S")["syn_only"])
        self.assertTrue(sessions.explain_history("ShAr")["rst_server"])


class FromPackets(unittest.TestCase):
    def test_outcomes_and_volume(self):
        c, s = "10.0.0.5", "10.0.0.9"
        rows = [(74, c, s, 50000, 22, "tcp", SYN)]                          # porta 22 senza risposta
        rows += [(74, c, s, 50001, 23, "tcp", SYN), (60, s, c, 23, 50001, "tcp", RSTACK)]   # porta 23 respinta
        rows += [(74, c, s, 50002, 443, "tcp", SYN), (74, s, c, 443, 50002, "tcp", SYNACK), (66, c, s, 50002, 443, "tcp", ACK),  # 443 stabilita con dati
                 (1500, c, s, 50002, 443, "tcp", PSHACK), (1500, s, c, 443, 50002, "tcp", PSHACK), (66, c, s, 50002, 443, "tcp", FIN | ACK),
                 (66, s, c, 443, 50002, "tcp", FIN | ACK)]
        db = packets_db(rows)
        groups = {g["port"]: g for g in sessions.from_packets(db, c, s) if g["client"] == c}
        self.assertEqual(groups[22]["noreply"], 1)
        self.assertEqual(groups[23]["refused"], 1)
        g = groups[443]
        self.assertEqual(g["established"], 1)
        self.assertGreater(g["bytes_up"], 1000)
        self.assertEqual(g["close"]["fin_both"], 1)
        self.assertIn("ha avuto successo", sessions.verdict(g))
        self.assertIn("senza risposta", sessions.verdict(groups[22]))
        self.assertIn("respinta", sessions.verdict(groups[23]))
        self.assertIn("cifrata", sessions.describe(g))

    def test_midstream_session_is_not_a_scan(self):
        c, s = "10.0.0.5", "10.0.0.9"
        rows = [(900, c, s, 49980, 443, "tcp", PSHACK), (900, s, c, 443, 49980, "tcp", PSHACK), (66, c, s, 49980, 443, "tcp", ACK), (66, s, c, 443, 49980, "tcp", ACK)]
        g = [g for g in sessions.from_packets(packets_db(rows), c, s) if g["port"] == 443][0]
        self.assertEqual((g["client"], g["midstream"], g["noreply"]), (c, 1, 0))
        self.assertIn("già in corso", sessions.verdict(g))

    def test_many_ports_are_merged(self):
        c, s = "10.0.0.5", "10.0.0.9"
        rows = []
        for p in range(1000, 1040):
            rows += [(74, c, s, 40000, p, "tcp", SYN), (60, s, c, p, 40000, "tcp", RSTACK)]
        out = sessions.summarize(packets_db(rows), c, s, set(), limit=3)
        self.assertEqual(len(out), 3)
        self.assertEqual(out[-1]["ports_n"], 38)
        self.assertIn("38 porte diverse", out[-1]["text"])


class FromZeek(unittest.TestCase):
    def test_zeek_rows(self):
        rows = [(443, "tcp", "SF", "ShADadFf", 500, 40000, 1.0, "ssl"), (443, "tcp", "S0", "S", 0, 0, 0.0, None), (80, "tcp", "REJ", "Sr", 0, 0, 0.0, None)]
        ssl = {443: {"n": 1, "established": 1, "version": "TLSv13", "server_name": "example.org", "validation": ""}}
        g = {x["port"]: x for x in sessions.from_zeek(rows, ssl, "a", "b")}
        self.assertEqual((g[443]["established"], g[443]["noreply"], g[80]["refused"]), (1, 1, 1))
        text = sessions.describe(g[443])
        self.assertIn("TLSv13", text)
        self.assertIn("example.org", text)
        self.assertIn("FIN da entrambi", text)


class Roles(unittest.TestCase):
    def test_outbound_host_that_contacted_something_is_not_a_suspect(self):
        item = {"id": "P1", "severity": "alta", "title": "Contatto con IP sospetto", "category": "Possibile C2", "src": "192.168.60.20", "dst": "198.51.100.99",
                "first": 1.0, "last": 2.0, "uids": [], "action": "x", "meaning": "y"}
        stored = {"roles": {}, "evidence": [], "done": [], "qa": []}
        plain = fascicolo.build([item], stored)["actors"]
        self.assertEqual({a["ip"]: a["role"] for a in plain}["192.168.60.20"], "sospetto")
        out = fascicolo.build([item], stored, lambda ip: "uscita" if ip == "192.168.60.20" else "")["actors"]
        proxy = [a for a in out if a["ip"] == "192.168.60.20"][0]
        self.assertEqual((proxy["role"], proxy["net_role"]), ("coinvolto", "uscita"))
        self.assertIn("proxy", proxy["net_role_text"])


class AiInputs(unittest.TestCase):
    """Cosa riceve il modello: flag con il nome, esito calcolato dall'app, payload letto o motivo dell'assenza."""

    def test_flags_have_names_and_noise_is_dropped(self):
        import ai
        self.assertEqual((ai.flag_names(2), ai.flag_names(18), ai.flag_names(16), ai.flag_names(20), ai.flag_names(17)), ("SYN", "SYN+ACK", "ACK", "RST+ACK", "FIN+ACK"))
        self.assertIn("NULL", ai.flag_names(0))
        row = ai.safe_rows([{"riepilogo_pacchetti": [{"transport": "tcp", "tcp_flags": 18, "pacchetti": 5}],
                             "pacchetti_di_esempio": [{"frame": 1, "ts": 1.0, "tcp_flags": 2, "eth_src": "aa", "eth_dst": "bb", "l7": "", "ttl": 62}]}])[0]
        self.assertEqual(row["riepilogo_pacchetti"][0]["flags_tcp"], "SYN+ACK")
        sample = row["pacchetti_di_esempio"][0]
        self.assertEqual(sample["flags_tcp"], "SYN")
        self.assertFalse({"ts", "eth_src", "eth_dst", "l7", "tcp_flags"} & set(sample))

    def test_modbus_function_names(self):
        import payloads
        self.assertIn("lettura", payloads.MODBUS_FUNC["4"])
        self.assertIn("SCRITTURA", payloads.MODBUS_FUNC["16"])

    def test_host_digest_separates_open_ports_from_data(self):
        db = duckdb.connect()
        db.execute('CREATE TABLE zeek_conn ("id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, conn_state VARCHAR, orig_bytes BIGINT, resp_bytes BIGINT)')
        rows = [("1.1.1.1", "9.9.9.9", 22, "tcp", "SF", 500, 900)] * 3 + [("1.1.1.1", f"9.9.9.{i}", 80, "tcp", "SF", 0, 0) for i in range(5)] \
            + [("1.1.1.1", "9.9.9.9", 23, "tcp", "REJ", 0, 0)] * 4 + [("1.1.1.1", "9.9.9.9", 25, "tcp", "S0", 0, 0)] * 2
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        d = sessions.host_digest(db, "1.1.1.1", {"zeek_conn"})
        self.assertEqual((d["with_data"], d["open_no_data"], d["refused"], d["noreply"]), (3, 5, 4, 2))
        self.assertEqual(d["data_ports"][0][0], 22)
        self.assertEqual(d["open_ports"][0][0], 80)
        self.assertIn("CON scambio di dati", d["text"])
        import correlate
        out = correlate.outcome_text([d], [])
        self.assertIn("ESITO", out)
        self.assertIn("1.1.1.1", out)
        scan_only = correlate.outcome_text([{**d, "with_data": 0}], [])
        self.assertIn("porte aperte", scan_only)
        none = correlate.outcome_text([{**d, "with_data": 0, "open_no_data": 0}], [])
        self.assertIn("nessuna sessione stabilita", none)

    def test_payload_digest_says_why(self):
        import ai
        sess = {"established": 1, "bytes_up": 10, "bytes_down": 10, "port": 80, "client": "a", "server": "b", "proto": "tcp", "tls": None}
        self.assertIn("non c'è contenuto", ai.payload_digest({"sessions": []}, None))
        self.assertIn("NON letto", ai.payload_digest({"sessions": [sess]}, None))
        enc = ai.payload_digest({"sessions": [{**sess, "port": 22}]}, lambda ref: [])
        self.assertIn("cifrati", enc)
        self.assertIn("non è un dato mancante", enc)

        def boom(ref):
            raise RuntimeError("livello 7 non caricato")
        self.assertIn("livello 7 non caricato", ai.payload_digest({"sessions": [sess]}, boom))
        ok = ai.payload_digest({"sessions": [sess]}, lambda ref: [{"uid": "x", "client": "a", "server": "b", "proto": "tcp", "industrial": [], "notes": [],
                                                                   "streams": [{"direction": "client", "bytes": 5, "frames": [1], "indicators": [], "text": "GET /"}]}])
        self.assertIn("GET /", ok)

    def test_pivot_links_ignore_replies_and_ttl(self):
        import correlate
        a = {"id": "P1", "title": "Scansione di porte", "category": "Ricognizione", "src": "9.9.9.9", "dst": "5.5.5.5", "first": 1.0, "severity": "alta"}
        ttl = {"id": "P2", "title": "TTL incoerenti da 5.5.5.5: TTL 64 e 255", "category": "Anomalie", "src": "5.5.5.5", "dst": None, "first": 5.0, "severity": "bassa"}
        icmp = {"id": "P3", "title": "ICMP risposta timestamp da 5.5.5.5 verso 9.9.9.9", "category": "Ricognizione", "src": "5.5.5.5", "dst": "9.9.9.9", "first": 6.0, "severity": "bassa"}
        self.assertFalse([x for x in correlate.links([a, ttl, icmp]) if "pivot" in x])


if __name__ == "__main__":
    unittest.main()
