"""Suricata: regole ET Open scaricate e verificate (senza regole non scatta mai nessun allarme), conteggio regole, tabella degli allarmi.
Docker è simulato: qui si prova la logica dell'app, non Suricata."""
import json
import subprocess
from pathlib import Path

import duckdb
import pytest

import layers


def _mount(cmd, target):
    for a in cmd:
        if isinstance(a, str) and a.startswith("type=bind,source=") and f"target={target}" in a:
            return Path(a.split("source=")[1].split(",")[0])


class FakeDocker:
    """cancel.run finto: «suricata-update» crea il file delle regole, «suricata» scrive eve.json e un log con il numero di regole."""
    def __init__(self, rules_loaded=3):
        self.calls, self.rules_loaded = [], rules_loaded

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        inner = cmd[-1]
        if "suricata-update" in inner:
            d = _mount(cmd, "/var/lib/suricata") / "rules"
            d.mkdir(parents=True, exist_ok=True)
            (d / "suricata.rules").write_text("# commento\nalert tcp any any -> any any (msg:\"a\"; sid:1;)\nalert tcp any any -> any any (msg:\"b\"; sid:2;)\n\n")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")
        assert "--network" in cmd and cmd[cmd.index("--network") + 1] == "none"  # l'analisi non ha rete
        assert "-S /var/lib/suricata/rules/suricata.rules" in inner
        out = _mount(cmd, "/out")
        ev = [{"event_type": "alert", "timestamp": "2023-11-17T05:53:34.100000+0000", "src_ip": "45.33.32.9", "dest_ip": "10.0.0.5", "src_port": 4444, "dest_port": 80, "proto": "TCP",
               "flow_id": 99, "pcap_cnt": 7, "app_proto": "http", "payload_printable": "GET /x HTTP/1.1", "http": {"hostname": "a.test", "url": "/x"}, "flow": {"pkts_toserver": 3},
               "alert": {"signature": "ET SCAN test", "category": "Attempted Information Leak", "severity": 2, "signature_id": 2001, "rev": 4, "action": "allowed"}},
              {"event_type": "dns", "timestamp": "2023-11-17T05:53:35.000000+0000"}]
        (out / "eve.json").write_text("\n".join(json.dumps(e) for e in ev), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, f"<Info> - {self.rules_loaded} rules successfully loaded, 0 rules failed\n", "")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(layers, "SURI_RULES_DIR", tmp_path / "rules_dir")
    layers._rules_cache.clear()
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setattr(layers, "write_scope_pcap", lambda pcap, work, scope, dest: (pcap, 0))
    return work, pcap


def test_parse_regole():
    assert layers.parse_suri_rules("x 47000 rules successfully loaded, 12 rules failed y") == (47000, 12)
    assert layers.parse_suri_rules("nessuna riga utile") == (None, 0)


def test_senza_regole_le_scarica_prima_e_conta_gli_allarmi(env, monkeypatch):
    work, pcap = env
    fake = FakeDocker()
    monkeypatch.setattr(layers.cancel, "run", fake)
    assert layers.suri_rules_info()["present"] is False
    res = layers.run_suricata(work, pcap, {}, lambda **k: None)
    assert any("suricata-update" in c[-1] for c in fake.calls)  # scaricate perché mancavano
    assert res["rows"] == 1 and res["rules"] == 3  # solo l'evento «alert», regole dal log di Suricata
    assert layers.suri_rules_info()["n"] == 2
    with duckdb.connect(str(work / "packets.duckdb")) as db:
        assert db.execute("SELECT signature, severity, sid FROM suricata_alerts").fetchall() == [("ET SCAN test", 2, 2001)]


def test_regole_gia_presenti_non_si_riscaricano_salvo_richiesta(env, monkeypatch):
    work, pcap = env
    fake = FakeDocker()
    monkeypatch.setattr(layers.cancel, "run", fake)
    layers.run_suricata(work, pcap, {}, lambda **k: None)
    fake.calls.clear()
    layers.run_suricata(work, pcap, {}, lambda **k: None)
    assert not any("suricata-update" in c[-1] for c in fake.calls)
    layers.run_suricata(work, pcap, {"update_rules": True}, lambda **k: None)
    assert any("suricata-update" in c[-1] for c in fake.calls)


def test_zero_regole_caricate_e_un_errore_chiaro(env, monkeypatch):
    work, pcap = env
    monkeypatch.setattr(layers.cancel, "run", FakeDocker(rules_loaded=0))
    with pytest.raises(RuntimeError, match="nessuna regola"):
        layers.run_suricata(work, pcap, {}, lambda **k: None)


def test_download_regole_fallito_dice_che_serve_internet(env, monkeypatch):
    work, pcap = env
    monkeypatch.setattr(layers.cancel, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 1, "Failed to fetch", ""))
    with pytest.raises(RuntimeError, match="serve internet"):
        layers.run_suricata(work, pcap, {}, lambda **k: None)
