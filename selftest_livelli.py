#!/usr/bin/env python3
"""Autotest della MODALITÀ A LIVELLI di Pcap_Analyzer_AI (da eseguire sul tuo PC; riusa gli strumenti di selftest.py).

Gruppi: Modalità, Livelli (completezza contro tshark), Memoria, Strumenti, Catalogo, Regole non eseguite, IA (solo dati caricati,
payload, anonimizzazione), Equivalenza (modalità completa contro a livelli), Grafici, Pattern, Persistenza e Parquet, Sicurezza,
Interfaccia (Playwright), «Cosa si perde» e «Cosa non trova» sul tuo pcap.

Esempi:
  python selftest_livelli.py                                   # solo pcap sintetico, Zeek simulato se non c'è Docker (--simulate-zeek)
  python selftest_livelli.py --pcap .\\4SICS-GeekLounge-151022.pcap --tests --keep
  python selftest_livelli.py --pcap a.pcap --suricata --crawl-buttons 40 --probe-timeout 3600
Invia a Claude il file selftest_livelli_report/report.md (e la cartella screens/ se esiste).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import selftest as st  # noqa: E402
from selftest import Failed, STATE, api, check, clip, jget  # noqa: E402

LEVELS = ["L2", "L3", "L4", "L7"]
H = {"x-pcap-analyzer": "1"}


# --------------------------------------------------------------------------- utilità
def create(client, pcap: Path, mode: str) -> str:
    q = f"/api/jobs?name={pcap.name}" + ("&mode=livelli" if mode == "livelli" else "")
    return api(client, "POST", q, content=pcap.read_bytes()).json()["id"]


def lv_wait(client, jid, timeout):
    t0 = time.time()
    while time.time() - t0 < timeout:
        o = jget(client, f"/api/jobs/{jid}/layers")
        run = o.get("running") or {}
        if run.get("status") != "in corso":
            if run.get("status") == "errore":
                raise Failed(f"operazione in errore: {run.get('error')}")
            return o
        time.sleep(0.5)
    raise Failed(f"operazione non finita dopo {timeout} s")


def lv_load(client, jid, levels, timeout, force=False):
    api(client, "POST", f"/api/jobs/{jid}/layers/load", json={"levels": levels, "force": force})
    return lv_wait(client, jid, timeout)


def lv_unload(client, jid, levels):
    return api(client, "POST", f"/api/jobs/{jid}/layers/unload", json={"levels": levels}).json()


def rows_of(o, level):
    return next(lv["rows"] for lv in o["levels"] if lv["id"] == level)


def loaded_of(o):
    return [lv["id"] for lv in o["levels"] if lv["loaded"]]


def pdb(jid):
    import app
    return app.database(jid, "packets")


def work_dir(jid):
    import app
    return app.job_dir(jid) / app.jobs[jid]["sha256"][:16]


def total_packets(pcap: Path, timeout: int) -> tuple[int, dict]:
    """Totale indipendente (tshark); senza tshark si ripiega sul lettore interno."""
    try:
        facts = st.capture_facts(pcap, timeout)
        if facts["count"].get("total"):
            return facts["count"]["total"], facts
    except Exception:
        pass
    import reader
    return sum(1 for _ in reader.records(pcap)), {}


def tshark_ok():
    try:
        import engine
        engine.find_tshark()
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- gruppi
def ensure_zeek(client, jid, args):
    """«Cosa non trova» giudica anche le regole sui log di Zeek: dopo la prova di persistenza lo strumento non c'è più, quindi lo si riapplica
    (altrimenti telnet, SNMP, Modbus ecc. risulterebbero «non trovati» solo perché Zeek non è stato eseguito)."""
    import layers
    o = jget(client, f"/api/jobs/{jid}/layers")
    if any(t["id"] == "zeek" and t["status"] == "pronto" for t in o["tools"]):
        return
    if not layers.docker_ok():
        print("  ATTENZIONE: Docker non risponde, Zeek non applicato: le regole sui log di Zeek non vengono giudicate")
        return
    print("  Applico Zeek (completo) prima di «Cosa non trova»…")
    api(client, "POST", f"/api/jobs/{jid}/tools/zeek/run", json={"preset": "completo"})
    lv_wait(client, jid, args.timeout)


def mode_checks(client, args, pcap):
    def selector(ctx):
        html = client.get("/").text
        ctx.require('id="mode"' in html and "livelli" in html, "selettore di modalità assente nella pagina")
        ctx.require("layers.js" in html, "layers.js non incluso")
    check("Modalità", "Selettore e script presenti", selector)

    def layered(ctx):
        jid = create(client, pcap, "livelli")
        STATE["lid"] = jid
        j = jget(client, f"/api/jobs/{jid}")
        ctx.require(j.get("mode") == "livelli", f"modalità: {j.get('mode')}")
        ctx.require(j.get("status") == "completato", f"stato: {j.get('status')}")
        ctx.require(j.get("index") == "non caricato", f"all'apertura non deve essere caricato nulla (indice: {j.get('index')})")
        ctx.require(not j.get("packets"), f"pacchetti già caricati: {j.get('packets')}")
        o = jget(client, f"/api/jobs/{jid}/layers")
        ctx.require(not loaded_of(o), f"livelli già caricati: {loaded_of(o)}")
        r = client.get(f"/api/jobs/{jid}/overview")
        ctx.require(r.status_code != 500, "Riepilogo senza dati: errore interno invece di un messaggio")
        ctx.note(f"Riepilogo senza dati: HTTP {r.status_code} {clip(r.text, 120)}")
    check("Modalità", "Apertura a livelli: nulla caricato, nessun errore", layered)

    def complete_unchanged(ctx):
        jid = create(client, pcap, "completa")
        STATE["cid_probe"] = jid
        j = st.wait_ready(client, jid, args.timeout)
        ctx.require(j.get("mode") in (None, "", "completa"), f"modalità: {j.get('mode')}")
        r = client.get(f"/api/jobs/{jid}/layers")
        ctx.require(r.status_code in (400, 404), f"le API dei livelli devono rifiutare un'analisi completa (HTTP {r.status_code})")
        STATE["cid"] = jid
    check("Modalità", "Modalità completa invariata (e API dei livelli rifiutate)", complete_unchanged)


def levels_checks(client, args, pcap):
    jid = STATE.get("lid")
    if not jid:
        return
    total, facts = total_packets(pcap, args.probe_timeout)
    STATE["total"], STATE["facts"] = total, facts
    print(f"  pacchetti nel pcap (tshark): {total:,}")

    def est(ctx):
        e = api(client, "POST", f"/api/jobs/{jid}/layers/estimate", json={"levels": ["L3", "L7"]}).json()
        ctx.note(f"stima: {e}")
        ctx.require(e["packets"] > 0 and e["bytes"] > 0, f"stima vuota: {e}")
        ctx.expect(e.get("sampled") or abs(e["packets"] - total) <= total * 0.02, f"stima pacchetti {e['packets']} lontana dal reale {total}")
        api(client, "POST", f"/api/jobs/{jid}/layers/estimate", expect=(400,), json={"levels": []})
    check("Livelli", "Stima di tempo e dimensione prima del caricamento", est)

    for lvl in ["L7", "L2", "L4", "L3"]:  # ordine volutamente sparso
        def one(ctx, lvl=lvl):
            try:
                one_body(ctx, lvl)
            finally:  # un errore non deve lasciare livelli caricati ai controlli successivi
                with contextlib.suppress(Exception):
                    lv_unload(client, jid, LEVELS)

        def one_body(ctx, lvl):
            t0 = time.time()
            o = lv_load(client, jid, [lvl], args.timeout)
            ctx.note(f"{lvl} caricato da solo in {time.time() - t0:.1f} s, {rows_of(o, lvl):,} righe")
            ctx.require(loaded_of(o) == [lvl], f"livelli caricati: {loaded_of(o)}")
            ctx.require(rows_of(o, lvl) == total, f"COMPLETEZZA: {lvl} ha {rows_of(o, lvl):,} righe, il pcap {total:,} pacchetti")
            ctx.require(o["memory"]["data_bytes"] > 0, "nessun dato su disco")
            with pdb(jid) as db:
                n = db.execute("SELECT count(*) FROM packets").fetchone()[0]
                ctx.require(n == total, f"tabella packets: {n:,} righe invece di {total:,}")
            if lvl == "L3" and facts:
                ttls = facts["ttl"]
                bad = []
                with pdb(jid) as db:
                    for ip in list(ttls)[:60]:
                        got = {t: c for t, c in db.execute("SELECT ttl, count(*) FROM l3 WHERE src_ip=? AND ttl IS NOT NULL GROUP BY 1", [ip]).fetchall()}
                        if got != dict(ttls[ip]):
                            bad.append(f"{ip}: app {dict(list(got.items())[:4])} / tshark {dict(list(ttls[ip].items())[:4])}")
                ctx.require(not bad, "TTL diversi da tshark: " + "; ".join(bad[:3]))
                ctx.note(f"TTL identici a tshark su {min(len(ttls), 60)} host")
            if lvl == "L7":
                with pdb(jid) as db:
                    with_payload = db.execute("SELECT count(*) FROM l7 WHERE payload_len > 0").fetchone()[0]
                    entropy = db.execute("SELECT count(*) FROM l7 WHERE payload_len > 0 AND entropy IS NOT NULL").fetchone()[0]
                ctx.expect(not with_payload or entropy == with_payload, f"entropia mancante su {with_payload - entropy:,} pacchetti con payload")
            lv_unload(client, jid, [lvl])
            o = jget(client, f"/api/jobs/{jid}/layers")
            ctx.require(not loaded_of(o), f"scarico non riuscito: {loaded_of(o)}")
            ctx.require(jget(client, f"/api/jobs/{jid}")["index"] == "non caricato", "dopo lo scarico l'indice deve risultare non caricato")
        check("Livelli", f"{lvl} da solo: tutti i pacchetti, dati corretti, scarico", one)

    def together(ctx):
        t0 = time.time()
        o = lv_load(client, jid, LEVELS, args.timeout)
        ctx.note(f"tutti i livelli in {time.time() - t0:.1f} s")
        ctx.require(loaded_of(o) == LEVELS, f"caricati: {loaded_of(o)}")
        ctx.require(all(rows_of(o, lv) == total for lv in LEVELS), f"righe: {[rows_of(o, lv) for lv in LEVELS]} contro {total}")
        STATE["all_loaded"] = True
    check("Livelli", "Tutti e quattro i livelli insieme", together)

    def incremental(ctx):
        lv_unload(client, jid, ["L7", "L4"])
        o = jget(client, f"/api/jobs/{jid}/layers")
        ctx.require(loaded_of(o) == ["L2", "L3"], f"rimasti: {loaded_of(o)}")
        o = lv_load(client, jid, ["L4"], args.timeout)
        ctx.require(loaded_of(o) == ["L2", "L3", "L4"], f"dopo L4: {loaded_of(o)} · operazione: {json.dumps(o.get('running'), default=str)[:400]} · righe: {[(lv['id'], lv['rows']) for lv in o['levels']]}")
        o = lv_load(client, jid, ["L7"], args.timeout)
        ctx.require(loaded_of(o) == LEVELS and all(rows_of(o, lv) == total for lv in LEVELS), "caricamento a strati incompleto")
    check("Livelli", "Aggiunta e rimozione a strati senza perdere gli altri", incremental)


def memory_checks(client, args, pcap):
    jid = STATE.get("lid")
    if not jid or not STATE.get("all_loaded"):
        return

    def meter(ctx):
        m = jget(client, f"/api/jobs/{jid}/layers")["memory"]
        ctx.note(f"memoria: {m}")
        ctx.require(m["rss"] > 0, "misura della memoria non disponibile")
        ctx.expect(m["limit"] > 0, "tetto di memoria sconosciuto")
        ctx.require(m["data_bytes"] > 0, "dimensione dei dati non riportata")
    check("Memoria", "Misuratore: memoria usata, tetto, dati su disco", meter)

    def limit(ctx):
        old = os.environ.get("LAYERS_MEM_LIMIT_MB")
        os.environ["LAYERS_MEM_LIMIT_MB"] = "1"
        try:
            lv_unload(client, jid, ["L7"])
            r = api(client, "POST", f"/api/jobs/{jid}/layers/load", expect=(409,), json={"levels": ["L7"]})
            ctx.require("Memoria" in r.text, f"messaggio inatteso: {r.text[:160]}")
            lv_load(client, jid, ["L7"], args.timeout, force=True)  # confermando si procede
        finally:
            if old is None:
                os.environ.pop("LAYERS_MEM_LIMIT_MB", None)
            else:
                os.environ["LAYERS_MEM_LIMIT_MB"] = old
        ctx.require("L7" in loaded_of(jget(client, f"/api/jobs/{jid}/layers")), "forzando, L7 non è stato caricato")
    check("Memoria", "Tetto superato: avviso (409) e caricamento forzato", limit)

    def shrink(ctx):
        before = jget(client, f"/api/jobs/{jid}/layers")["memory"]["data_bytes"]
        lv_unload(client, jid, ["L7", "L4"])
        after = jget(client, f"/api/jobs/{jid}/layers")["memory"]["data_bytes"]
        lv_load(client, jid, ["L4", "L7"], args.timeout)  # ripristino prima di giudicare, così un errore non lascia i livelli scaricati
        ctx.note(f"dati su disco: {before:,} -> {after:,} byte")
        ctx.require(after < before, "scaricando i livelli i dati non diminuiscono")
    check("Memoria", "Scaricando i livelli i dati diminuiscono", shrink)


def catalog_checks(client, args):
    jid = STATE.get("lid")
    if not jid or not STATE.get("all_loaded"):
        return

    def cat(ctx):
        tabs = {t["table"]: t for t in jget(client, f"/api/jobs/{jid}/catalog")["tables"]}
        for t in ("base", "l2", "l3", "l4", "l7", "packets", "flows"):
            ctx.require(t in tabs, f"tabella {t} assente dal catalogo: {sorted(tabs)}")
        ctx.require(tabs["packets"]["rows"] == STATE["total"], "righe di packets diverse dal totale")
        ctx.require(all(t["columns"] for t in tabs.values()), "tabella senza colonne descritte")
    check("Catalogo", "Elenca le tabelle dei livelli caricati con righe e colonne", cat)

    def query(ctx):
        ok = api(client, "POST", f"/api/jobs/{jid}/query", json={"sql": "SELECT transport, count(*) n FROM packets GROUP BY 1 ORDER BY 2 DESC"}).json()
        ctx.require(ok["rows"], "query senza righe")
        ctx.note(f"query: {clip(json.dumps(ok['rows'][:5]), 200)}")
    check("Catalogo", "Interrogazione SQL in sola lettura", query)


def not_run_checks(client, args):
    jid = STATE.get("lid")
    if not jid:
        return

    def none(ctx):
        lv_unload(client, jid, LEVELS)
        f = jget(client, f"/api/jobs/{jid}/findings")
        ctx.require(f.get("not_run"), "senza dati caricati l'app non elenca le regole non eseguite (rischio di un falso «nessun problema»)")
        ctx.require(not f["items"], f"problemi segnalati senza dati: {[i['title'] for i in f['items']][:3]}")
        ctx.note(f"{len(f['not_run'])} voci non eseguite, es. {f['not_run'][0]}")
    check("Regole non eseguite", "Senza livelli: nessun problema inventato, regole elencate come non eseguite", none)

    def partial(ctx):
        lv_load(client, jid, ["L3"], args.timeout)
        f = jget(client, f"/api/jobs/{jid}/findings")
        needs3 = [n for n in f["not_run"] if n.get("kind") == "livello"]
        ctx.require(all("L3" not in n["needs"] or "L2" in n["needs"] or "L4" in n["needs"] or "L7" in n["needs"] for n in needs3),
                    "una regola che richiede solo L3 risulta non eseguita con L3 caricato")
        ctx.require(any(n["kind"] == "strumento" for n in f["not_run"]), "le regole di Zeek devono risultare non eseguite")
        ctx.note("non eseguite con solo L3: " + ", ".join(n["rule"] for n in f["not_run"])[:300])
    check("Regole non eseguite", "Solo L3: le regole di L2/L4/L7 e di Zeek restano elencate", partial)

    def full(ctx):
        lv_load(client, jid, ["L2", "L4", "L7"], args.timeout)
        f = jget(client, f"/api/jobs/{jid}/findings")
        left = [n for n in f["not_run"] if n["kind"] == "livello"]
        ctx.require(not left, f"con tutti i livelli restano regole non eseguite per livello: {left}")
        STATE["layered_findings"] = f
    check("Regole non eseguite", "Tutti i livelli: restano solo le regole degli strumenti", full)


def tools_checks(client, args, pcap, info):
    jid = STATE.get("lid")
    if not jid or not STATE.get("all_loaded"):
        return
    import engine
    import layers

    def tools(ctx):
        o = jget(client, f"/api/jobs/{jid}/layers")
        names = {t["id"]: t for t in o["tools"]}
        ctx.require({"zeek", "tshark", "suricata"} <= set(names), f"strumenti: {sorted(names)}")
        for n, t in names.items():
            ctx.note(f"{n}: disponibile={t['available']} livelli={t['levels']} richiede={t['requires']} {t['why']}")
            ctx.require(t["available"] or t["why"], f"{n} disattivo senza spiegazione")
        STATE["tools"] = names
    check("Strumenti", "Elenco: livelli di riferimento, requisiti, motivo se disattivo", tools)

    def tshark_scope(ctx):
        ctx.require(STATE["tools"]["tshark"]["available"], "tshark non disponibile: " + STATE["tools"]["tshark"]["why"])
        with pdb(jid) as db:
            host = db.execute("SELECT src_ip FROM packets WHERE src_ip IS NOT NULL AND src_ip NOT LIKE '%:%' GROUP BY 1 ORDER BY count(*) DESC LIMIT 1").fetchone()[0]
            expected = db.execute("SELECT count(*) FROM packets WHERE src_ip=? OR dst_ip=?", [host, host]).fetchone()[0]
        api(client, "POST", f"/api/jobs/{jid}/tools/tshark/run", json={"scope": {"host": host}, "limit": 200000})
        o = lv_wait(client, jid, args.timeout)
        with pdb(jid) as db:
            n = db.execute("SELECT count(*) FROM tshark_pkts").fetchone()[0]
            foreign = db.execute("SELECT count(*) FROM tshark_pkts WHERE coalesce(ip_src,'') <> ? AND coalesce(ip_dst,'') <> ?", [host, host]).fetchone()[0] \
                if "ip_src" in {r[0] for r in db.execute("DESCRIBE tshark_pkts").fetchall()} else 0
        ctx.note(f"tshark su {host}: {n:,} righe (il livello 3 ne conta {expected:,})")
        ctx.require(n > 0, "tshark non ha prodotto righe")
        ctx.expect(n <= expected, f"tshark ha più righe del sottoinsieme ({n} contro {expected})")
        ctx.require(foreign == 0, f"{foreign} righe di tshark fuori dall'host richiesto")
        ctx.require(any(t["id"] == "tshark" and t["status"] == "pronto" for t in o["tools"]), "stato dello strumento non aggiornato")
    check("Strumenti", "tshark su un solo host: solo i pacchetti di quell'host", tshark_scope)

    def tshark_without_l3(ctx):
        lv_unload(client, jid, ["L3", "L2"])
        try:
            r = api(client, "POST", f"/api/jobs/{jid}/tools/tshark/run", expect=(409,), json={"scope": {"host": "10.0.0.1"}})
            ctx.require("livello" in r.text.lower(), f"motivo poco chiaro: {r.text[:160]}")
        finally:
            lv_load(client, jid, ["L2", "L3"], args.timeout)
    check("Strumenti", "tshark per host senza livello 3: rifiutato con il motivo", tshark_without_l3)

    def remove_tshark(ctx):
        o = api(client, "DELETE", f"/api/jobs/{jid}/tools/tshark").json()
        ctx.require(all(t["status"] != "pronto" for t in o["tools"] if t["id"] == "tshark"), "tshark risulta ancora applicato")
        api(client, "DELETE", f"/api/jobs/{jid}/tools/inesistente", expect=(404,))
    check("Strumenti", "Rimozione di uno strumento", remove_tshark)

    docker = layers.docker_ok()

    def zeek(ctx):
        sim = args.simulate_zeek or not docker
        if sim and not args.pcaps:
            def fake(pcap_file, log_dir):
                st.write_sim_logs(info["sim"], log_dir)
                return 0.0
            engine.run_zeek = fake
            ctx.note("Zeek SIMULATO (log finti): verifica l'integrazione, non Zeek")
        else:
            ctx.require(docker, "Docker non risponde: Zeek non applicabile (usa --simulate-zeek con il pcap sintetico)")
        presets = ["completo"] if sim else ["flussi", "completo"]
        for preset in presets:
            t0 = time.time()
            api(client, "POST", f"/api/jobs/{jid}/tools/zeek/run", json={"preset": preset})
            o = lv_wait(client, jid, args.timeout)
            z = next(t for t in o["tools"] if t["id"] == "zeek")
            ctx.note(f"Zeek «{preset}» in {time.time() - t0:.0f} s: stato {z['status']}, righe {z['rows']}")
            ctx.require(z["status"] == "pronto", f"Zeek «{preset}»: {z['status']} {z['error']}")
            j = jget(client, f"/api/jobs/{jid}")
            ctx.require(j["zeek"] == "pronto" and "zeek_conn" in (j.get("zeek_tables") or {}), f"tabelle Zeek: {list((j.get('zeek_tables') or {}))}")
        f = jget(client, f"/api/jobs/{jid}/findings")
        ctx.require(not any(n["kind"] == "strumento" for n in f["not_run"]), "dopo Zeek le regole degli strumenti risultano ancora non eseguite")
        STATE["zeek_on"] = True
        STATE["zeek_sim"] = sim
    check("Strumenti", "Zeek opzionale sopra i livelli (preset «flussi» e «completo»)", zeek)

    def suricata(ctx):
        if not args.suricata:
            ctx.note("saltato: usa --suricata (scarica jasonish/suricata, non verificato dagli autori)")
            return
        ctx.require(docker, "Docker non risponde")
        api(client, "POST", f"/api/jobs/{jid}/tools/suricata/run", json={})
        o = lv_wait(client, jid, args.timeout)
        s = next(t for t in o["tools"] if t["id"] == "suricata")
        ctx.note(f"Suricata: {s['status']} righe {s['rows']} {s['error']}")
        ctx.require(s["status"] == "pronto", f"Suricata: {s['status']} {s['error']}")
    check("Strumenti", "Suricata (solo con --suricata)", suricata)


def ai_checks(client, args, info, extra_pcap):
    import app
    import ai
    import cloud
    jid = STATE.get("lid")
    if not jid or not STATE.get("all_loaded"):
        return
    fake = st.start_fake_lm()
    real = ai.ENDPOINT
    ai.ENDPOINT = f"http://127.0.0.1:{fake.server_address[1]}"
    try:
        def offered(ctx):
            lv_unload(client, jid, LEVELS)
            have = sorted(app.correlation_tools(jid))
            ctx.note(f"strumenti IA senza dati: {have}")
            ctx.require("payload_l7" not in have and "cerca_payload" not in have and "ttl" not in have and "arp" not in have,
                        f"l'IA ha strumenti senza i dati caricati: {have}")
            ctx.require("catalogo" in have, "manca il catalogo")
            txt = app.correlation_tools(jid)["catalogo"]()
            ctx.require("NON caricati" in txt and "L7" in txt, f"il catalogo non dice cosa manca: {txt[:200]}")
            lv_load(client, jid, ["L3"], args.timeout)
            have = sorted(app.correlation_tools(jid))
            ctx.require("ttl" in have and "payload_l7" not in have, f"con solo L3: {have}")
            lv_load(client, jid, ["L2", "L4", "L7"], args.timeout)
            have = sorted(app.correlation_tools(jid))
            ctx.require({"ttl", "arp", "payload_l7", "cerca_payload", "query"} <= set(have), f"con tutti i livelli: {have}")
        check("IA", "Strumenti offerti = solo quelli con i dati caricati", offered)

        def via_chat(ctx):
            n = len(st.LOCAL_CALLS)
            r = st.chat(client, jid, "Che dati hai a disposizione?", "local")
            ctx.require(r.status_code == 200, f"chat: {r.text[:200]}")
            names = {t["function"]["name"] for call in st.LOCAL_CALLS[n:] for t in call.get("tools", [])}
            ctx.note(f"strumenti passati al modello: {sorted(names)}")
            ctx.require({"catalogo_dati", "interroga_dati", "leggi_pacchetto", "cerca_nei_payload", "cerca_nei_livelli", "riassunto_livello"} <= names, f"strumenti nuovi non esposti: {sorted(names)}")
        check("IA", "La chat riceve catalogo, interrogazione, lettura e ricerca payload", via_chat)

        def sql_safe(ctx):
            q = app.correlation_tools(jid)["query"]
            for bad in ("drop table packets", "select * from read_csv('/etc/passwd')", "select 1; select 2", "attach 'a.db'"):
                try:
                    out = q(bad)
                except Exception:
                    continue
                ctx.require(False, f"l'IA ha potuto eseguire «{bad}»: {clip(out, 120)}")
            ctx.require(json.loads(q("select count(*) n from packets"))[0]["n"] == STATE["total"], "query dell'IA con risultato errato")
        check("IA", "Interrogazione dell'IA: solo SELECT, nessun file", sql_safe)

        def search_tools(ctx):
            tools = app.correlation_tools(jid)
            with pdb(jid) as db:
                ip = db.execute("SELECT src_ip FROM packets WHERE src_ip IS NOT NULL AND src_ip NOT LIKE '%:%' GROUP BY 1 ORDER BY count(*) DESC LIMIT 1").fetchone()[0]
                mac = db.execute("SELECT eth_src FROM packets WHERE eth_src IS NOT NULL GROUP BY 1 ORDER BY count(*) DESC LIMIT 1").fetchone()
                port = db.execute("SELECT dst_port FROM packets WHERE dst_port IS NOT NULL GROUP BY 1 ORDER BY count(*) DESC LIMIT 1").fetchone()
            found = json.loads(tools["cerca_livelli"](ip))
            ctx.require(found["tipo"] == "ip" and found["risultati"].get("L3", {}).get("pacchetti", 0) > 0, f"IP non trovato in L3: {clip(json.dumps(found), 300)}")
            ctx.require("L2" in found["risultati"] and "L4" in found["risultati"] and "L7" in found["risultati"], f"l'IP non è cercato in tutti i livelli: {list(found['risultati'])}")
            if mac:
                m = json.loads(tools["cerca_livelli"](mac[0]))
                ctx.require(m["tipo"] == "mac" and m["risultati"].get("L2", {}).get("pacchetti", 0) > 0, f"MAC non trovato: {clip(json.dumps(m), 200)}")
            if port:
                p = json.loads(tools["cerca_livelli"](str(port[0])))
                ctx.require(p["risultati"].get("L4", {}).get("pacchetti_con_questa_porta", 0) > 0, f"porta non trovata: {clip(json.dumps(p), 200)}")
            sy = json.loads(tools["cerca_livelli"]("syn"))
            ctx.require(sy["tipo"] == "flag" and "L4" in sy["risultati"], f"flag non cercato: {clip(json.dumps(sy), 200)}")
            none = json.loads(tools["cerca_livelli"]("10.254.254.254"))
            ctx.require("esito" in none, "un IP assente deve dare un esito «non compare», non righe inventate")
            one = json.loads(tools["cerca_livelli"](ip, "L3"))
            ctx.require(set(one["risultati"]) == {"L3"} or all(k == "L3" or isinstance(v, str) for k, v in one["risultati"].items()), "il filtro per livello non funziona")
            for lv in LEVELS:
                txt = tools["riassunto_livello"](lv)
                ctx.require(txt and len(txt) > 20, f"riassunto {lv} vuoto")
            ctx.note("esempio L3: " + clip(tools["riassunto_livello"]("L3"), 400))
        check("IA", "Ricerca nei livelli caricati (IP, MAC, porta, flag) e riassunti senza SQL", search_tools)

        def payload_tools(ctx):
            tools = app.correlation_tools(jid)
            with pdb(jid) as db:
                row = db.execute("SELECT frame FROM l7 WHERE payload_len > 0 ORDER BY frame LIMIT 1").fetchone()
            ctx.require(row, "nessun pacchetto con payload nel pcap")
            out = json.loads(tools["payload_l7"](row[0]))
            ctx.require(out, "payload vuoto")
            ctx.note(f"leggi_pacchetto({row[0]}): {clip(json.dumps(out), 160)}")
            ctx.require(isinstance(json.loads(tools["cerca_payload"]("HTTP")), list), "risposta di ricerca non valida")
        check("IA", "Lettura e ricerca del payload (livello 7)", payload_tools)

        def cloud_anon(ctx):
            xid = create(client, extra_pcap, "livelli")
            try:
                lv_load(client, xid, LEVELS, args.timeout)
                cloud.update({"key": st.API_KEY, "consent": True, "enabled": True, "provider": "openai", "confirm": False, "custom": st.CUSTOM})
                cloud.CALLERS["openai"] = st.fake_cloud
                n = len(st.CLOUD_SENT)
                st.CLOUD_MODE["tool"] = {"name": "cerca_nei_payload", "args": {"testo": "password"}}
                try:
                    r = st.chat(client, xid, "Cerca le password nel traffico", "cloud")
                finally:
                    st.CLOUD_MODE["tool"] = None
                    cloud.update({"enabled": False})
                ctx.require(r.status_code == 200, f"chat cloud: {r.text[:200]}")
                sent = st.sent_since(n)
                ctx.require(len(st.CLOUD_SENT) - n >= 2, "lo strumento cerca_nei_payload non è stato eseguito")
                ctx.require(not st.leaked(sent, st.SECRETS), f"DATI VERI USCITI verso il cloud dal risultato dei nuovi strumenti: {st.leaked(sent, st.SECRETS)}")
            finally:
                with contextlib.suppress(Exception):
                    api(client, "DELETE", f"/api/jobs/{xid}")
        check("IA", "Cloud: il risultato dei nuovi strumenti è anonimizzato", cloud_anon)

        if args.real_ai:
            ai.ENDPOINT = real

            def real_answer(ctx):
                r = st.chat(client, jid, "Quali livelli e quali tabelle ho caricato? Rispondi in breve.", "local")
                ctx.require(r.status_code == 200, f"LM Studio: {r.text[:200]}")
                ans = r.json()["answer"]
                ctx.note(clip(ans, 500))
                ctx.expect(re.search(r"L[2347]|livell", ans, re.I), "la risposta non cita i livelli caricati")
                STATE.setdefault("ai_answers", []).append(("Quali livelli ho caricato?", ans))
            check("IA", "LM Studio vero: sa cosa è caricato", real_answer)
    finally:
        ai.ENDPOINT = real
        fake.shutdown()


def equivalence_checks(client, args, pcap):
    import duckdb
    cid, lid = STATE.get("cid"), STATE.get("lid")
    if not cid or not lid or not STATE.get("all_loaded"):
        return

    def rows(ctx):
        lv_unload(client, lid, ["L2"])  # riparte da un caricamento completo in un'unica passata
        lv_load(client, lid, LEVELS, args.timeout)
        a, b = work_dir(cid) / "packets.duckdb", work_dir(lid) / "packets.duckdb"
        with duckdb.connect(":memory:") as db:
            db.execute(f"ATTACH '{a}' AS c (READ_ONLY)")
            db.execute(f"ATTACH '{b}' AS l (READ_ONLY)")
            ca = [r[0] for r in db.execute("DESCRIBE c.packets").fetchall()]
            cb = [r[0] for r in db.execute("DESCRIBE l.packets").fetchall()]
            common = [c for c in ca if c in cb]
            ctx.note(f"colonne comuni {len(common)} su {len(ca)} (completa) e {len(cb)} (livelli)")
            ctx.require(len(common) >= len(ca) - 2, f"colonne della modalità completa assenti nei livelli: {sorted(set(ca) - set(cb))}")
            cols = ", ".join(f'"{c}"' for c in common)
            na, nb = (db.execute(f"SELECT count(*) FROM {x}.packets").fetchone()[0] for x in "cl")
            ctx.require(na == nb, f"pacchetti: completa {na:,}, livelli {nb:,}")
            diff1 = db.execute(f"SELECT count(*) FROM (SELECT {cols} FROM c.packets EXCEPT SELECT {cols} FROM l.packets)").fetchone()[0]
            diff2 = db.execute(f"SELECT count(*) FROM (SELECT {cols} FROM l.packets EXCEPT SELECT {cols} FROM c.packets)").fetchone()[0]
            ctx.require(diff1 == 0 and diff2 == 0, f"RIGHE DIVERSE tra le due modalità: {diff1:,} solo nella completa, {diff2:,} solo nei livelli (su {na:,})")
    check("Equivalenza", "Tabella dei pacchetti identica riga per riga nelle due modalità", rows)

    def findings(ctx):
        c = jget(client, f"/api/jobs/{cid}/findings")["items"]
        f = jget(client, f"/api/jobs/{lid}/findings")["items"]
        key = lambda i: (i["title"], i.get("src"), i.get("dst"), i["count"])  # noqa: E731
        c_pk = {key(i) for i in c if not str(i.get("table", "")).startswith("zeek")}
        l_pk = {key(i) for i in f if not str(i.get("table", "")).startswith("zeek")}
        ctx.note(f"problemi dai pacchetti: completa {len(c_pk)}, livelli {len(l_pk)}")
        ctx.require(c_pk == l_pk, f"PROBLEMI DIVERSI. Solo completa: {sorted(c_pk - l_pk)[:3]} · solo livelli: {sorted(l_pk - c_pk)[:3]}")
        if STATE.get("zeek_on") and not STATE.get("zeek_sim"):
            kc, kl = {key(i) for i in c}, {key(i) for i in f}
            ctx.expect(kc == kl, f"con Zeek i problemi differiscono. Solo completa: {sorted(kc - kl)[:3]} · solo livelli: {sorted(kl - kc)[:3]}")
        elif STATE.get("zeek_on"):
            kc, kl = {i["title"] for i in c}, {i["title"] for i in f}
            ctx.require(kc == kl, f"con Zeek (simulato) i titoli differiscono: {sorted(kc ^ kl)[:4]}")
    check("Equivalenza", "Gli stessi problemi nelle due modalità", findings)

    def counts(ctx):
        for path in ("/api/jobs/{}/hosts", "/api/jobs/{}/triage"):
            ra, rb = client.get(path.format(cid)), client.get(path.format(lid))
            if ra.status_code != 200:
                continue
            ctx.expect(rb.status_code == 200, f"{path}: nei livelli HTTP {rb.status_code} (completa 200)")
    check("Equivalenza", "Le stesse pagine rispondono nelle due modalità", counts)


def charts_checks(client, args):
    jid = STATE.get("lid")
    if not jid or not STATE.get("all_loaded"):
        return
    for lvl in LEVELS:
        def one(ctx, lvl=lvl):
            ch = jget(client, f"/api/jobs/{jid}/charts/{lvl}")
            ctx.require(ch["charts"] or ch["message"], f"{lvl}: né grafici né messaggio")
            ctx.require(ch["charts"], f"{lvl}: nessun grafico con il livello caricato ({ch['message']})")
            empty = [c["title"] for c in ch["charts"] if not c.get("data") and not c.get("note")]
            ctx.expect(not empty, f"grafici vuoti senza spiegazione: {empty}")
            ctx.note(f"{lvl}: {len(ch['charts'])} grafici: " + ", ".join(c["title"][:28] for c in ch["charts"]))
            for c in ch["charts"]:
                ctx.require(c["kind"] in ("bars", "donut", "columns", "line", "heat", "table"), f"tipo sconosciuto {c['kind']}")
        check("Grafici", f"Sezione {lvl}: ogni grafico c'è o spiega perché manca", one)

    def missing(ctx):
        lv_unload(client, jid, ["L7"])
        ch = jget(client, f"/api/jobs/{jid}/charts/L7")
        titles = " ".join(c["title"].lower() for c in ch["charts"])
        # con Zeek applicato restano i grafici dei suoi log (sono dati del livello 7 dello strumento); quelli del payload devono sparire
        ctx.require(not ch["charts"] or ch["missing"] or (STATE.get("zeek_on") and "payload" not in titles and "servizi (pacchetti" not in titles),
                    f"L7 scaricato ma restano i grafici del payload: {titles[:160]}")
        ctx.require(ch["message"] or ch["charts"], "nessun messaggio di livello mancante")
        lv_load(client, jid, ["L7"], args.timeout)
        api(client, "GET", f"/api/jobs/{jid}/charts/L9", expect=(404,))
    check("Grafici", "Livello non caricato: messaggio chiaro, non un grafico vuoto", missing)


def pattern_checks(client, args):
    jid = STATE.get("lid")
    if not jid or not STATE.get("all_loaded"):
        return

    def builtin(ctx):
        p = jget(client, f"/api/jobs/{jid}/patterns")
        ids = {x["id"]: x for x in p["patterns"]}
        ctx.require({"beacon", "scan_repeat", "payload_multi"} <= set(ids), f"pattern: {sorted(ids)}")
        for k, x in ids.items():
            ctx.note(f"{k}: {x['status']} ({len(x['hits'])} casi)")
            ctx.require(x["status"] in ("eseguito", "non_eseguito", "ok", "trovato", "nessuno") or x["status"], "stato mancante")
        ctx.require("series" in p and "heat" in p, "mancano i dati del grafico a sovrapposizione / della mappa")
        if STATE.get("zeek_on"):
            ctx.expect(ids["dns_periodic"]["status"] != "non_eseguito", "con Zeek il pattern DNS periodico dovrebbe essere eseguito")
        else:
            ctx.require(ids["dns_periodic"]["status"] == "non_eseguito", "senza Zeek il pattern DNS non deve risultare eseguito")
    check("Pattern", "Pattern predefiniti; senza i dati risultano «non eseguiti»", builtin)

    def behaviors_timeline(ctx):
        b = jget(client, f"/api/jobs/{jid}/behaviors")
        ids = {x["id"]: x for x in b["patterns"]}
        ran = [x for x in b["patterns"] if x["status"] == "eseguito"]
        ctx.note(f"{len(ran)} regole eseguite su {len(ids)}; episodi: {len(b['episodes'])}; " + ", ".join(f"{x['id']}={x['episodes']}" for x in ran if x["episodes"]))
        ctx.require(ids["syn_burst"]["status"] == "eseguito", "con L3+L4 la regola dei SYN deve essere eseguita")
        ctx.require(b["span"] and b["span"]["end"] >= b["span"]["start"], "durata del traffico mancante")
        for e in b["episodes"]:
            ctx.require(e["end"] >= e["start"] and e["packets"] > 0 and e["actor"], f"episodio incoerente: {e}")
        if not STATE.get("user_pcap"):
            ctx.require(any(e["pattern"] in ("port_scan", "syn_burst", "syn_rst", "icmp_flood") for e in b["episodes"]), "nel pcap sintetico non risulta nessuna scansione/raffica")
        lv_unload(client, jid, ["L4"])
        try:
            b2 = {x["id"]: x for x in jget(client, f"/api/jobs/{jid}/behaviors")["patterns"]}
            ctx.require(b2["syn_burst"]["status"] == "non_eseguito" and b2["syn_burst"]["missing"] == ["L4"], "senza L4 la regola dei SYN deve risultare non eseguita")
            ctx.require(b2["icmp_flood"]["status"] == "eseguito", "l'ICMP dipende solo da L3")
        finally:
            lv_load(client, jid, ["L4"], args.timeout)
        bad = client.put(f"/api/jobs/{jid}/behaviors/rules", json={"rules": [{"title": "x", "filter": "drop table"}]}, headers=H)
        ctx.require(bad.status_code == 400, f"regola non valida accettata ({bad.status_code})")
    check("Pattern", "Pattern comportamentali sulla linea del tempo (episodi, livelli mancanti, regole non valide)", behaviors_timeline)

    def payload_needs_l7(ctx):
        lv_unload(client, jid, ["L7"])
        try:
            r = client.get(f"/api/jobs/{jid}/payload", params={"ref": "P1"})
            ctx.require(r.status_code == 409 and "livello 7" in r.text, f"senza L7 il payload non deve leggersi ({r.status_code}: {r.text[:120]})")
            r = client.get(f"/api/jobs/{jid}/flow-payload", params={"ip": "10.0.0.1", "peer": "10.0.0.2"})
            ctx.require(r.status_code == 409, f"flow-payload senza L7: {r.status_code}")
        finally:
            lv_load(client, jid, ["L7"], args.timeout)
    check("Pattern", "Il payload si legge solo con il livello 7 caricato", payload_needs_l7)

    def synthetic_beacon(ctx):
        p = jget(client, f"/api/jobs/{jid}/patterns")
        beacon = [x for x in p["patterns"] if x["id"] in ("beacon", "scan_repeat")]
        ctx.expect(any(x["hits"] for x in beacon), "nessun beacon né scansione ripetuta nel pcap sintetico (nel tuo pcap può essere normale)")
    if not STATE.get("user_pcap"):
        check("Pattern", "Beaconing/scansioni ripetute del pcap sintetico riconosciuti", synthetic_beacon)

    def custom(ctx):
        rule = {"title": "Prova porta regolare", "source": "flussi", "key": "porta di destinazione", "mode": "regolare", "min_events": 3}
        api(client, "PUT", f"/api/jobs/{jid}/patterns/rules", json={"rules": [rule]})
        saved = jget(client, f"/api/jobs/{jid}/patterns/rules")["custom"]
        ctx.require(len(saved) == 1, f"regola non salvata: {saved}")
        p = jget(client, f"/api/jobs/{jid}/patterns")
        ctx.require(any(x.get("title") == "Prova porta regolare" for x in p["patterns"]), "la regola personalizzata non viene eseguita")
        for bad in ({**rule, "source": "x; drop table packets"}, {**rule, "mode": "sql"}, {**rule, "key": "'; select 1 --"}):
            api(client, "PUT", f"/api/jobs/{jid}/patterns/rules", expect=(400,), json={"rules": [bad]})
        api(client, "PUT", f"/api/jobs/{jid}/patterns/rules", json={"rules": []})
    check("Pattern", "Regola personalizzata dichiarativa; SQL libero e valori sospetti rifiutati", custom)


def persistence_checks(client, args):
    import app
    import layers
    jid = STATE.get("lid")
    if not jid or not STATE.get("all_loaded"):
        return

    def parquet(ctx):
        import duckdb
        r = api(client, "POST", f"/api/jobs/{jid}/layers/export").json()
        ctx.require(r["files"], f"nessun file esportato: {r}")
        ctx.note(f"Parquet in {r['folder']}: {r['files']}")
        pk = Path(r["folder"]) / next(f for f in r["files"] if f.startswith("packets") or f.startswith("l3"))
        n = duckdb.connect(":memory:").execute(f"SELECT count(*) FROM read_parquet('{pk.as_posix()}')").fetchone()[0]
        ctx.require(n == STATE["total"], f"Parquet con {n:,} righe invece di {STATE['total']:,}")
    check("Persistenza", "Esporta in Parquet: file leggibile e completo", parquet)

    def restart(ctx):
        work = work_dir(jid)
        lv_unload(client, jid, LEVELS)
        lv_load(client, jid, ["L2", "L3"], args.timeout)
        api(client, "POST", f"/api/jobs/{jid}/layers/persist", json={"names": ["L3"], "value": True})
        app.jobs.clear()
        app.cache.clear()
        app.load_jobs()
        ctx.require(layers.loaded(work) == ["L3"], f"dopo il riavvio i livelli sono {layers.loaded(work)} invece di ['L3'] (L2 non persistente va scartato)")
        j = jget(client, f"/api/jobs/{jid}")
        ctx.require(j["index"] == "pronto", f"indice dopo il riavvio: {j['index']}")
        with pdb(jid) as db:
            ctx.require(db.execute("SELECT count(*) FROM packets").fetchone()[0] == STATE["total"], "dati persistenti incompleti dopo il riavvio")
        api(client, "POST", f"/api/jobs/{jid}/layers/persist", json={"names": ["L3"], "value": False})
        app.jobs.clear()
        app.load_jobs()
        ctx.require(not layers.loaded(work), "un livello non più persistente non è stato scartato al riavvio")
        ctx.require(jget(client, f"/api/jobs/{jid}")["index"] == "non caricato", "dopo lo scarto l'indice dovrebbe risultare non caricato")
        STATE["all_loaded"] = False
    check("Persistenza", "Riavvio: i livelli persistenti restano, gli altri vengono scartati", restart)


def security_checks(client, args):
    jid = STATE.get("lid")
    if not jid:
        return

    def headers(ctx):
        for method, path, body in (("POST", f"/api/jobs/{jid}/layers/load", {"levels": ["L3"]}), ("POST", f"/api/jobs/{jid}/layers/unload", {"levels": ["L3"]}),
                                   ("POST", f"/api/jobs/{jid}/query", {"sql": "select 1"}), ("PUT", f"/api/jobs/{jid}/patterns/rules", {"rules": []}),
                                   ("POST", f"/api/jobs/{jid}/tools/tshark/run", {}), ("DELETE", f"/api/jobs/{jid}/tools/tshark", None),
                                   ("POST", f"/api/jobs/{jid}/layers/export", None), ("POST", f"/api/jobs/{jid}/layers/persist", {"names": ["L3"], "value": True})):
            r = client.request(method, path, json=body) if body is not None else client.request(method, path)
            ctx.require(r.status_code == 403, f"{method} {path} senza header: HTTP {r.status_code} (atteso 403)")
        r = client.post("/api/jobs?name=x.pcap&mode=livelli", content=b"non pcap", headers=H)
        ctx.require(r.status_code == 400, f"file non pcap in modalità livelli: HTTP {r.status_code}")
    check("Sicurezza", "Le scritture richiedono l'header; i file non pcap sono rifiutati", headers)

    def unknown(ctx):
        for path in ("/api/jobs/zzzz/layers", "/api/jobs/zzzz/charts/L3", "/api/jobs/zzzz/catalog"):
            ctx.require(client.get(path).status_code in (404, 400), f"{path}: id inesistente non rifiutato")
        api(client, "GET", f"/api/jobs/{jid}/packet/-5/content", expect=(404, 422, 400))
        api(client, "GET", f"/api/jobs/{jid}/packet/99999999999/content", expect=(404, 422, 400))
    check("Sicurezza", "Id e numeri di pacchetto non validi: errore pulito", unknown)

    def injection(ctx):
        for sql in ("select * from packets where 1=1 union select * from glob('/*')", "with a as (select 1) select * from read_text('/etc/hostname')",
                    "select getenv('PATH')", "select * from duckdb_settings()", "pragma database_list", "select 1 /* ; */ ; drop table l3"):
            r = client.post(f"/api/jobs/{jid}/query", json={"sql": sql}, headers=H)
            ctx.require(r.status_code in (400, 409), f"query pericolosa accettata ({r.status_code}): {sql}")
    check("Sicurezza", "La query in sola lettura rifiuta file, ambiente, impostazioni, comandi", injection)


def perf_checks(client, args):
    jid = STATE.get("lid")
    if not jid:
        return

    def speed(ctx):
        total = STATE.get("total", 0)
        lv_unload(client, jid, LEVELS)
        t0 = time.time()
        lv_load(client, jid, LEVELS, args.timeout)
        secs = time.time() - t0
        rate = total / max(secs, 0.01)
        ctx.note(f"{total:,} pacchetti, tutti i livelli in {secs:.1f} s ({rate:,.0f} pacchetti/s)")
        ctx.expect(rate > 2000, f"caricamento lento: {rate:,.0f} pacchetti/s")
        t0 = time.time()
        for lvl in LEVELS:
            jget(client, f"/api/jobs/{jid}/charts/{lvl}")
        ctx.note(f"tutti i grafici in {time.time() - t0:.1f} s")
        t0 = time.time()
        jget(client, f"/api/jobs/{jid}/patterns")
        jget(client, f"/api/jobs/{jid}/findings")
        ctx.note(f"pattern + problemi in {time.time() - t0:.1f} s")
        STATE["all_loaded"] = True
    check("Prestazioni", "Caricamento completo, grafici, pattern, problemi", speed)


def ui_checks(client, args, app_module):
    jid = STATE.get("lid")
    if not jid or args.no_ui:
        return
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("  [SKIP] Interfaccia: playwright non installato")
        return
    import uvicorn
    port = 8798
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    name = app_module.jobs[jid]["name"]
    shots = Path(STATE["outdir"]) / "screens"
    shots.mkdir(exist_ok=True)
    try:
        with sync_playwright() as p:
            b = p.chromium.launch()
            page = b.new_page(viewport={"width": 1440, "height": 900})
            errors, alerts = [], []
            page.on("pageerror", lambda e: errors.append(f"JS: {e}"))
            page.on("console", lambda m: errors.append(f"console: {m.text}") if m.type == "error" and "status of 4" not in m.text else None)
            page.on("response", lambda r: errors.append(f"HTTP {r.status}: {r.url[:110]}") if r.status >= 500 else None)
            page.on("dialog", lambda d: (alerts.append(d.message) if d.type == "alert" else None, d.accept()))  # le conferme (stima, «Procedere?») si accettano
            page.goto(f"http://127.0.0.1:{port}/")
            page.wait_for_timeout(800)

            def opening(ctx):
                ctx.require(page.locator("#mode").count() == 1, "selettore #mode assente")
                opts = page.locator("#mode option").all_inner_texts()
                ctx.require(len(opts) == 2, f"le modalità devono essere 2, sono {opts}")
                page.click(f"#jobs li button[title=\"{name}\"]")
                page.wait_for_timeout(1500)
                tabs = [t.strip() for t in page.locator("#menu button span:first-child").all_inner_texts()]
                for need in ("Livelli", "Grafici", "Pattern"):
                    ctx.require(need in tabs, f"scheda «{need}» assente: {tabs}")
                ctx.require("Modalità: a livelli" in page.locator("body").inner_text() or "livelli" in page.locator("body").inner_text().lower(), "chip della modalità assente")
            check("Interfaccia livelli", "Selettore a 2 modalità e schede Livelli/Grafici/Pattern", opening)

            def load_all(ctx):
                page.click("#menu button:has(span:text-is('Livelli'))")
                page.wait_for_timeout(800)
                lv_unload(client, jid, LEVELS)
                page.click("#menu button:has(span:text-is('Pattern'))")
                page.click("#menu button:has(span:text-is('Livelli'))")
                page.wait_for_timeout(800)
                ctx.require(page.locator(".lvlevel").count() == 4, f"schede dei livelli: {page.locator('.lvlevel').count()}")
                page.click("button:has-text('Carica tutto')")
                for _ in range(int(args.timeout)):
                    page.wait_for_timeout(1000)
                    if page.locator(".lvlevel.on").count() == 4:
                        break
                ctx.require(page.locator(".lvlevel.on").count() == 4, "dopo «Carica tutto» non risultano 4 livelli caricati")
                ctx.require(not alerts, f"avvisi mostrati: {alerts[:3]}")
            check("Interfaccia livelli", "«Carica tutto» dalla pagina Livelli", load_all)

            def charts(ctx):
                page.click("#menu button:has(span:text-is('Grafici'))")
                page.wait_for_timeout(1200)
                for t in LEVELS:
                    page.click(f".subtabs button:has-text('{t}')")
                    page.wait_for_timeout(1200)
                    ctx.note(f"{t}: {page.locator('.lvchart').count()} grafici")
                    ctx.require(page.locator(".lvchart").count() > 0, f"sezione {t} senza grafici con il livello caricato")
                page.screenshot(path=str(shots / "livelli_grafici.png"))
            check("Interfaccia livelli", "Sezione Grafici: sottoschede L2, L3, L4, L7", charts)

            def pats(ctx):
                page.click("#menu button:has(span:text-is('Pattern'))")
                # scheda predefinita: linea del tempo dei comportamenti (.bhlegend / .bhsvg)
                with contextlib.suppress(Exception):
                    page.wait_for_selector(".bhlegend, .bhsvg", timeout=120000)
                ctx.require(page.locator(".bhlegend").count() + page.locator(".bhsvg").count() >= 1, "nessuna linea del tempo dei comportamenti")
                # ripetizioni a cadenza (schede .lvpat)
                page.click(".subtabs button:has-text('Cadenza e ripetizioni')")
                with contextlib.suppress(Exception):
                    page.wait_for_selector(".lvpat", timeout=120000)  # su pcap grandi i pattern richiedono qualche secondo
                ctx.require(page.locator(".lvpat").count() >= 1, "nessuna scheda di pattern a cadenza")
                # l'editor delle regole di cadenza è ora una tendina in fondo alla stessa pagina
                ctx.require(page.locator("button:has-text('Salva regola')").count() >= 1, "editor delle regole di cadenza assente")
            check("Interfaccia livelli", "Sezione Pattern e editor delle regole", pats)

            def blocked(ctx):
                lv_unload(client, jid, LEVELS)
                page.click("#menu button:has(span:text-is('Livelli'))")
                page.wait_for_timeout(800)
                for tab in ("Riepilogo", "Pacchetti", "Log Zeek"):
                    page.click(f"#menu button:has(span:text-is('{tab}'))")
                    page.wait_for_timeout(900)
                    txt = page.locator("#view").inner_text()
                    ctx.require("Livell" in txt or "carica" in txt.lower() or "caric" in txt.lower(), f"«{tab}» senza dati non spiega cosa fare: {clip(txt, 120)}")
                lv_load(client, jid, LEVELS, args.timeout)
            check("Interfaccia livelli", "Schede senza i dati: messaggio con pulsante, nessun errore", blocked)

            check("Interfaccia livelli", "Nessun errore JS/HTTP 5xx in tutta la sessione", lambda ctx: ctx.require(not errors, " ; ".join(clip(e, 200) for e in errors[:5])))
            b.close()
    finally:
        server.should_exit = True
    if not args.no_crawl:
        st.crawl_ui(args, jid, app_module, " [livelli]")


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", type=Path, nargs="+", default=None, help="uno o più pcap TUOI (oltre al sintetico, salvo --only-pcap)")
    ap.add_argument("--only-pcap", action="store_true", help="con --pcap: salta il pcap sintetico (e quindi IA/anonimizzazione cloud)")
    ap.add_argument("--simulate-zeek", action="store_true", help="Zeek simulato (log finti): solo pcap sintetico, senza Docker")
    ap.add_argument("--suricata", action="store_true", help="prova anche Suricata (Docker, scarica jasonish/suricata)")
    ap.add_argument("--real-ai", action="store_true", help="aggiunge una domanda a LM Studio vero")
    ap.add_argument("--no-ai", action="store_true", help="salta il gruppo IA")
    ap.add_argument("--no-ui", action="store_true")
    ap.add_argument("--no-crawl", action="store_true", help="salta il clic su ogni pulsante")
    ap.add_argument("--no-loss", action="store_true", help="salta «Cosa si perde» (sul tuo pcap)")
    ap.add_argument("--no-blindspots", action="store_true", help="salta «Cosa non trova» (sul tuo pcap)")
    ap.add_argument("--no-equivalence", action="store_true", help="salta il confronto con la modalità completa (non esegue Zeek per quella)")
    ap.add_argument("--tests", action="store_true", help="esegue anche la cartella tests/")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800, help="secondi massimi per ogni operazione (default 1800)")
    ap.add_argument("--probe-timeout", type=int, default=1800)
    ap.add_argument("--crawl-buttons", type=int, default=25)
    ap.add_argument("--out", type=Path, default=Path("selftest_livelli_report"))
    args = ap.parse_args()
    args.pcaps = [p.resolve() for p in (args.pcap or [])]
    args.pcap = None
    args.synthetic = not (args.pcaps and args.only_pcap)
    args.no_ai_base = True
    args.no_base = True
    for p in args.pcaps:
        if not p.is_file():
            sys.exit(f"File non trovato: {p}")
    if args.simulate_zeek and args.pcaps:
        sys.exit("--simulate-zeek funziona solo con il pcap sintetico")

    started = time.time()
    outdir = args.out.resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    STATE["outdir"] = str(outdir)
    st.ERRLOG = st.Tee(sys.stderr)
    sys.stderr = st.ERRLOG
    print("== Autotest modalità a livelli ==")
    env = st.environment(args)
    for k in ("docker", "immagine zeek", "tshark", "scapy", "httpx", "playwright"):
        print(f"  {k}: {env.get(k)}")
    try:
        __import__("psutil")
        env["psutil"] = "installato"
    except ImportError:
        env["psutil"] = "non installato (il misuratore di memoria usa un metodo di riserva)"
    if not args.pcaps and env.get("docker") == "NON trovato":
        args.simulate_zeek = True
        print("  Docker non trovato: Zeek SIMULATO sul pcap sintetico")
    if "NON installato" in str(env.get("scapy")) or "NON installato" in str(env.get("httpx")):
        sys.exit("Manca: pip install scapy httpx")

    tmp = Path(tempfile.mkdtemp(prefix="pcap_selftest_lv_"))
    try:
        import ai
        import app
        import cloud
        import engine
        import settings
        import yarascan
        from fastapi.testclient import TestClient
        app.DATA = tmp / "analisi"
        app.DATA.mkdir()
        app.jobs.clear()
        app.cache.clear()
        settings.PATH = tmp / "settings.json"
        settings._cache.clear()
        cloud.CONFIG_FILE = tmp / "ai_cloud.json"
        cloud._engine = None
        cloud.reset()
        ai.MODE_FILE = tmp / "ai_mode.json"
        app.LAYOUT_FILE = tmp / "ui_layout.json"
        app.YARA_CONFIG = tmp / "yara_config.json"
        shutil.copytree(yarascan.RULES_DIR, tmp / "yara_rules")
        yarascan.RULES_DIR = tmp / "yara_rules"
        yarascan._cache["sig"] = None
        cloud.update({"key": st.API_KEY, "consent": True, "enabled": False, "provider": "openai", "confirm": False, "custom": st.CUSTOM})
        client = TestClient(app.app, base_url="http://127.0.0.1")

        def run_suite(pcap: Path, info, user: bool, extra_pcap):
            for key in ("lid", "cid", "cid_probe", "all_loaded", "zeek_on", "zeek_sim", "total", "facts"):
                STATE.pop(key, None)
            STATE["user_pcap"] = user
            tag = f" [{pcap.name}]"
            print(f"\n--- {pcap.name} ({pcap.stat().st_size / 1e6:.1f} MB) ---")
            if not args.no_equivalence:
                # la modalità completa si crea PRIMA: con Zeek simulato usa i log finti del pcap sintetico
                if not user and args.simulate_zeek:
                    engine.run_zeek = lambda pf, ld: (st.write_sim_logs(info["sim"], ld), 0.0)[1]
            mode_checks(client, args, pcap)
            levels_checks(client, args, pcap)
            memory_checks(client, args, pcap)
            catalog_checks(client, args)
            not_run_checks(client, args)
            tools_checks(client, args, pcap, info)
            if not args.no_ai and not user and extra_pcap:
                ai_checks(client, args, info, extra_pcap)
            if not args.no_equivalence:
                equivalence_checks(client, args, pcap)
            charts_checks(client, args)
            pattern_checks(client, args)
            perf_checks(client, args)
            security_checks(client, args)
            persistence_checks(client, args)
            if user:
                lid = STATE.get("lid")
                if lid and not args.no_loss and STATE.get("cid"):
                    print("  Cosa si perde (modalità completa, tutti i livelli confrontati con tshark)")
                    st.loss_checks(client, STATE["cid"], pcap, args, tag)
                if lid and not args.no_blindspots:
                    lv_load(client, lid, LEVELS, args.timeout)
                    ensure_zeek(client, lid, args)
                    st.blindspot_checks(client, lid, pcap, args, " [livelli]" + tag)
            if STATE.get("lid"):
                lv_load(client, STATE["lid"], LEVELS, args.timeout) if not STATE.get("all_loaded") else None
                ui_checks(client, args, app)
            if not args.keep:
                for k in ("lid", "cid", "cid_probe"):
                    if STATE.get(k):
                        with contextlib.suppress(Exception):
                            api(client, "DELETE", f"/api/jobs/{STATE[k]}")

        extra = None
        if args.synthetic:
            main_pcap = tmp / "livelli_scenari.pcap"
            info = st.build_pcap(main_pcap, args.simulate_zeek)
            extra = tmp / "livelli_extra.pcap"
            st.build_extra(extra, args.simulate_zeek)
            st.SIM["on"] = args.simulate_zeek
            print(f"\n== PCAP SINTETICO ({info['packets']} pacchetti) ==")
            run_suite(main_pcap, info, False, extra)
        for pcap in args.pcaps:
            print("\n== IL TUO PCAP ==")
            run_suite(pcap, {}, True, None)

        if args.tests:
            print("\n== Test automatici (tests/) ==")

            def unit(ctx):
                out = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tests")], capture_output=True, text=True, cwd=ROOT, timeout=1800)
                tail = (out.stdout + out.stderr).strip().splitlines()
                ctx.note("\n".join(tail[-15:]))
                ctx.require(out.returncode == 0, "test falliti: " + " / ".join(tail[-6:]))
            check("Test", "Suite tests/ (unittest)", unit)
    finally:
        sys.stderr = st.ERRLOG.real
        if args.keep:
            print(f"\nCartella temporanea conservata: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    counts = st.write_report(outdir, args, env, started, time.time() - started)
    print(f"\n== Risultato: {counts['PASS']} ok · {counts['WARN']} avvisi · {counts['FAIL']} errori · {counts['SKIP']} saltati ==")
    print(f"Rapporto: {outdir / 'report.md'}\n>> Invia a Claude il file report.md (e, se esiste, la cartella screens/).")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
