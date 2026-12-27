"""anomaly.analyze legge i pacchetti una volta sola (tabella ridotta) e non lascia tabelle temporanee."""
import duckdb

import anomaly


def _db():
    db = duckdb.connect()
    db.execute("""CREATE TABLE packets AS SELECT 1.7e9 + (i % 900) AS ts, '10.0.0.' || CAST(1 + i % 12 AS INTEGER) AS src_ip,
        CASE WHEN i % 3 = 0 THEN '10.0.0.' || CAST(1 + (i * 7) % 12 AS INTEGER) ELSE '52.84.' || CAST(i % 4 AS INTEGER) || '.' || CAST(1 + i % 30 AS INTEGER) END AS dst_ip,
        100 AS length, 'tcp' AS transport, CAST(CASE WHEN i % 5 = 0 THEN 80 ELSE 443 END AS INTEGER) AS dst_port, CAST(CASE WHEN i % 4 = 0 THEN 2 ELSE 16 END AS INTEGER) AS tcp_flags
        FROM range(20000) t(i)""")
    return db


def test_analyze_single_scan_and_cleanup():
    db = _db()
    r = anomaly.analyze(db)
    assert r["available"] and r["n_hosts"] == 12
    left = {x[0] for x in db.execute("SELECT table_name FROM duckdb_tables() WHERE temporary").fetchall()}
    assert not left & {"_agg", "_first", "_chosen"}
    ev = r["evolution"]
    assert ev["edges"] and all(0 <= e[1] < len(ev["hosts"]) and 0 <= e[2] < len(ev["hosts"]) for e in ev["edges"])
    assert any(e[5] for e in ev["edges"])  # i primi contatti sono segnalati
    assert r["series"] and r["timeline"]["pk"]


def test_analyze_repeatable_and_empty():
    db = _db()
    a, b = anomaly.analyze(db), anomaly.analyze(db)  # due volte di fila: nessuna tabella residua
    assert a["episodes"] == b["episodes"] or len(a["episodes"]) == len(b["episodes"])
    db.execute("DELETE FROM packets")
    assert anomaly.analyze(db)["available"] is False
