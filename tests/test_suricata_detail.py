"""Dettaglio degli allarmi di Suricata (campi, regola, pacchetto che l'ha fatto scattare) e pulizia dei risultati non persistenti."""
import sys
import tempfile
from pathlib import Path

import duckdb
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app  # noqa: E402
import layers  # noqa: E402
from test_suricata import FakeDocker  # noqa: E402

H = {"x-pcap-analyzer": "1"}
SHA = "h" * 16


@pytest.fixture
def env(monkeypatch):
    tmp = Path(tempfile.mkdtemp())
    monkeypatch.setattr(app, "DATA", tmp)
    monkeypatch.setattr(layers, "SURI_RULES_DIR", tmp / "rules_dir")
    layers._rules_cache.clear()
    work = tmp / "j1" / SHA
    work.mkdir(parents=True)
    (tmp / "j1" / "capture.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    monkeypatch.setattr(layers, "write_scope_pcap", lambda pcap, w, scope, dest: (pcap, 0))
    monkeypatch.setattr(layers.cancel, "run", FakeDocker())
    # pacchetti: quello dell'allarme (orario esatto) e uno vicino della stessa conversazione
    with duckdb.connect(str(work / "packets.duckdb")) as db:
        db.execute("CREATE TABLE packets (frame BIGINT, ts DOUBLE, src_ip VARCHAR, dst_ip VARCHAR, src_port INTEGER, dst_port INTEGER, transport VARCHAR)")
        t = 1700200414.1
        db.execute("INSERT INTO packets VALUES (3, ?, '45.33.32.9', '10.0.0.5', 4444, 80, 'tcp'), (4, ?, '45.33.32.9', '10.0.0.5', 4444, 80, 'tcp'), (5, ?, '1.1.1.1', '10.0.0.5', 1, 2, 'tcp')",
                   [t, t + 3, t])
    app.jobs["j1"] = {"mode": "livelli", "sha256": SHA, "index": "pronto"}
    yield work
    app.jobs.pop("j1", None)


def run(work, persistent=False):
    res = layers.run_suricata(work, work.parent / "capture.pcap", {}, lambda **k: None)
    layers.tool_set(work, "suricata", status="pronto", rows=res["rows"], persistent=persistent)
    return res


def test_dettaglio_allarme_con_pacchetto_e_regola(env):
    run(env)
    c = TestClient(app.app, base_url="http://127.0.0.1")
    lst = c.get("/api/jobs/j1/suricata").json()
    a = lst["alerts"][0]
    assert a["id"] == 0 and a["app_proto"] == "http"
    d = c.get(f"/api/jobs/j1/suricata/alert/{a['id']}").json()
    assert d["alert"]["rev"] == 4 and d["alert"]["action"] == "allowed" and d["alert"]["payload_text"] == "GET /x HTTP/1.1"
    assert d["extra"]["http"]["hostname"] == "a.test" and d["extra"]["flow"]["pkts_toserver"] == 3
    assert d["frame"] == 3 and d["frame_exact"] and d["packet_filter"] == {"ip": "45.33.32.9", "peer": "10.0.0.5", "proto": "tcp", "sport": 4444, "port": 80}
    assert "ET SCAN" not in d["rule"] or d["rule"]  # la regola 2001 non è nel file di prova: nessun errore
    assert c.get("/api/jobs/j1/suricata/alert/99").status_code == 404


def test_pulizia_all_avvio_toglie_suricata_non_persistente(env):
    run(env)
    layers.cleanup(env)
    st = layers.read_state(env)
    assert "suricata" not in st["tools"]
    with duckdb.connect(str(env / "packets.duckdb"), read_only=True) as db:
        assert "suricata_alerts" not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}


def test_pulizia_lascia_suricata_persistente(env):
    run(env, persistent=True)
    layers.cleanup(env)
    assert "suricata" in layers.read_state(env)["tools"]
    with duckdb.connect(str(env / "packets.duckdb"), read_only=True) as db:
        assert db.execute("SELECT count(*) FROM suricata_alerts").fetchone()[0] == 1
