"""API della modalità «a livelli» (vedi layers.py). Le scritture richiedono l'header x-pcap-analyzer come tutte le altre."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request

import charts_layers
import cancel
import layers
import patterns
import suricata_rules as sr

router = APIRouter()


def _app():
    import app as A  # import tardivo: app.py include questo router alla fine
    return A


def work_of(job_id: str) -> Path:
    A = _app()
    folder = A.job_dir(job_id)
    job = A.jobs[job_id]
    if job.get("mode") != "livelli":
        raise HTTPException(400, "Questa analisi non è in modalità a livelli")
    return folder / job.get("sha256", "-")[:16]


def invalidate(job_id: str) -> None:
    A = _app()
    A.cache.pop(job_id, None)
    for key in [k for k in A.memo if len(k) > 1 and k[1] == job_id]:
        A.memo.pop(key, None)


def _start(job_id: str, op: str, target, **info) -> None:
    A = _app()
    with A.lock:
        if layers.running.get(job_id, {}).get("status") == "in corso":
            raise HTTPException(409, "C'è già un'operazione in corso su questa analisi: attendi la fine")
        layers.running[job_id] = {"status": "in corso", "op": op, "progress": 0, "started": time.time(), **info}

    cancel.clear(job_id)

    def run():
        cancel.bind(job_id)

        def progress(f):
            cancel.check()  # «Annulla»: si esce dal passaggio sul pcap al primo avanzamento
            layers.running[job_id].update(progress=round(f * 100))
        try:
            result = target(progress)
            cancel.check()
            layers.running[job_id] = {"status": "finito", "op": op, "result": result, **info, "ended": time.time()}
        except cancel.Cancelled:
            layers.running[job_id] = {"status": "annullata", "op": op, **info, "ended": time.time()}
        except Exception as exc:
            layers.running[job_id] = {"status": "errore", "op": op, "error": str(exc)[:600], **info, "ended": time.time()}
        finally:
            invalidate(job_id)
            A.save(job_id, layers_rev=time.time())
    threading.Thread(target=run, daemon=True).start()


def overview(job_id: str) -> dict:
    A = _app()
    work = work_of(job_id)
    st = layers.read_state(work)
    pcap = A.job_dir(job_id) / "capture.pcap"
    per_row = layers.BYTES_PER_PACKET
    packets = st.get("packets", 0)
    lv = []
    sizes = layers.table_bytes(work)
    for name in layers.LEVELS:
        s = st["layers"].get(name, {})
        lv.append({"id": name, "label": layers.LABELS[name], "what": layers.WHAT[name], "loaded": bool(s.get("loaded")), "rows": s.get("rows", 0), "secs": s.get("secs"),
                   "persistent": bool(s.get("persistent")), "est_bytes": (sizes.get(layers.TABLE_OF[name]) or s.get("rows", 0) * per_row[name]) if s.get("loaded") else 0, "warning": s.get("warning", "")})
    tools = []
    for name, t in layers.TOOLS.items():
        ok, why = layers.tool_available(name)
        s = dict(st["tools"].get(name, {}))
        yara_rules = None
        if name == "yara" and ok:
            ok, why, yara_rules = _yara_ready(job_id)
        if name == "zeek" and s.get("status") == "pronto" and layers.zeek_real(work) == {}:
            s = {}  # lo stato dice «applicato» ma zeek.duckdb è vuoto (scartato o rimosso): si mostra com'è davvero
        tools.append({"id": name, **{k: t[k] for k in ("label", "levels", "requires", "cost", "what", "options")}, "available": ok, "why": why,
                      "status": s.get("status", ""), "rows": s.get("rows"), "secs": s.get("secs"), "error": s.get("error", ""), "persistent": bool(s.get("persistent")),
                      "scope": s.get("scope"), "preset": s.get("preset"), "rules": s.get("rules"),
                      **({"rules_info": layers.suri_rules_info()} if name == "suricata" else {}),
                      **({"rules": yara_rules} if name == "yara" else {})})
    mem = layers.memory()
    files = {n: (work / f"{n}.duckdb").stat().st_size for n in ("packets", "zeek") if (work / f"{n}.duckdb").exists()}
    return {"mode": "livelli", "pcap_bytes": pcap.stat().st_size if pcap.exists() else 0, "packets": packets, "levels": lv, "tools": tools,
            "memory": {"rss": mem.get("rss", 0), "total": mem.get("total", 0), "available": mem.get("available", 0), "limit": layers.memory_limit(), "files": files,
                       "data_bytes": sum(files.values()), "tables": {k: v for k, v in sizes.items() if v}},
            "running": layers.running.get(job_id), "not_run": layers.not_run(work), "catalog": layers.catalog(work)}


@router.get("/api/jobs/{job_id}/layers")
def get_layers(job_id: str):
    return overview(job_id)


@router.post("/api/jobs/{job_id}/layers/estimate")
def estimate(job_id: str, body: dict):
    A = _app()
    work_of(job_id)
    levels = [lv for lv in layers.LEVELS if lv in (body.get("levels") or [])]
    if not levels:
        raise HTTPException(400, "Indica i livelli")
    est = layers.estimate(A.job_dir(job_id) / "capture.pcap", levels, known_packets=int(A.jobs[job_id].get("packets") or 0))
    mem, limit = layers.memory(), layers.memory_limit()
    est["over_limit"] = bool(limit and mem.get("rss", 0) + est["bytes"] * 2 > limit)
    est["limit"] = limit
    return est


def _load(job_id: str, levels: list, force: bool = False) -> None:
    A = _app()
    work = work_of(job_id)
    pcap = A.job_dir(job_id) / "capture.pcap"
    if not force:
        est = layers.estimate(pcap, levels, known_packets=int(A.jobs[job_id].get("packets") or 0))
        limit, rss = layers.memory_limit(), layers.memory().get("rss", 0)
        if limit and rss + est["bytes"] * 2 > limit:
            raise HTTPException(409, f"Memoria: l'app usa già {rss // 1_000_000} MB e questo caricamento ne richiede circa {est['bytes'] * 2 // 1_000_000} MB "
                                     f"(tetto {limit // 1_000_000} MB). Scarica un livello oppure conferma con «forza».")
    layers.ensure_stub(work)

    def target(progress):
        notify = lambda **kw: A.save(job_id, **kw)  # noqa: E731
        return layers.load(work, pcap, levels, progress, notify)
    _start(job_id, "carico " + ", ".join(levels), target, levels=levels)


@router.post("/api/jobs/{job_id}/layers/load")
def load_layers(job_id: str, body: dict, request: Request):
    A = _app()
    A.require_header(request)
    work_of(job_id)
    levels = [lv for lv in layers.LEVELS if lv in (body.get("levels") or [])]
    if not levels:
        raise HTTPException(400, "Indica i livelli")
    _load(job_id, levels, bool(body.get("force")))
    return {"started": True, "levels": levels}


def start_all(job_id: str) -> None:
    """«Analisi completa»: carica L2-L7 e, finito, applica Zeek (se disponibile). È la modalità a livelli con un solo gesto: nessuna pipeline separata."""
    _load(job_id, list(layers.LEVELS), force=True)

    def chain():
        while layers.running.get(job_id, {}).get("status") == "in corso":
            time.sleep(0.5)
        if layers.running.get(job_id, {}).get("status") != "finito":
            return
        try:
            _run_tool(job_id, "zeek", {"preset": "completo"})
        except HTTPException:
            pass  # Zeek non disponibile (Docker spento): resta l'analisi sui pacchetti, lo si vede in «Livelli»
    threading.Thread(target=chain, daemon=True).start()


@router.post("/api/jobs/{job_id}/layers/load-all")
def load_all(job_id: str, request: Request):
    _app().require_header(request)
    work_of(job_id)
    start_all(job_id)
    return {"started": True}


@router.post("/api/jobs/{job_id}/layers/unload")
def unload_layers(job_id: str, body: dict, request: Request):
    A = _app()
    A.require_header(request)
    work = work_of(job_id)
    levels = [lv for lv in layers.LEVELS if lv in (body.get("levels") or [])]
    if layers.running.get(job_id, {}).get("status") == "in corso":
        raise HTTPException(409, "Operazione in corso: attendi la fine")
    try:
        layers.unload(work, levels, lambda **kw: A.save(job_id, **kw))
    except (RuntimeError, OSError) as exc:
        invalidate(job_id)
        raise HTTPException(409, f"Non riesco a scaricare il livello adesso: {str(exc)[:200]}")
    invalidate(job_id)
    return overview(job_id)


@router.post("/api/jobs/{job_id}/layers/persist")
def persist(job_id: str, body: dict, request: Request):
    _app().require_header(request)
    work = work_of(job_id)
    layers.set_persistent(work, [str(n) for n in body.get("names", [])], bool(body.get("value")))
    return overview(job_id)


@router.post("/api/jobs/{job_id}/layers/export")
def export(job_id: str, request: Request):
    A = _app()
    A.require_header(request)
    work = work_of(job_id)
    folder = A.job_dir(job_id) / "parquet"
    names = layers.export_parquet(work, folder)
    return {"folder": str(folder), "files": names}


@router.post("/api/jobs/{job_id}/tools/{name}/run")
def run_tool(job_id: str, name: str, body: dict, request: Request):
    _app().require_header(request)
    return _run_tool(job_id, name, body or {})


def _yara_ready(job_id: str) -> tuple[bool, str, int]:
    """YARA lavora sui file registrati da Zeek (files.log) e su regole attive: se manca una delle due lo strumento è spento con il motivo."""
    import yarascan
    A = _app()
    n = yarascan.status(A.yara_cfg())["rules_active"]
    if A.jobs[job_id].get("zeek") != "pronto":
        return False, "serve prima Zeek (YARA scansiona i file trasferiti registrati in files.log)", n
    if not n:
        return False, "nessuna regola YARA attiva: scarica o attiva dei set nella scheda «YARA»", n
    return True, "", n


def _run_yara(job_id: str) -> dict:
    import yarascan
    A = _app()
    work = work_of(job_id)
    ok, why, _n = _yara_ready(job_id)
    if not ok:
        raise HTTPException(409, f"YARA non può partire: {why}")
    if not A.transferred_files(job_id):
        raise HTTPException(409, "Nessun file trasferito registrato da Zeek (files.log) in questa analisi: non c'è nulla da scansionare")
    layers.tool_set(work, "yara", status="in corso", error="")

    def target(progress):
        t0 = time.perf_counter()
        A.yara_jobs[job_id] = {"status": "in corso", "done": 0, "total": 0}
        try:
            A.run_scan_all(job_id, progress)
            state = A.yara_jobs[job_id]
            if state.get("status") == "errore":
                raise RuntimeError(state.get("error") or "scansione YARA fallita")
        except cancel.Cancelled:
            layers.tool_set(work, "yara", status="", error="")
            raise
        except Exception as exc:
            layers.tool_set(work, "yara", status="errore", error=str(exc)[:600])
            raise
        flows = yarascan.load_results(A.job_dir(job_id))["flows"]
        hits = sum(len(x.get("matches", [])) for e in flows.values() for x in e.get("files", []))
        layers.tool_set(work, "yara", status="pronto", rows=hits, secs=round(time.perf_counter() - t0, 1), note=A.yara_jobs[job_id].get("note", ""))
        return {"rows": hits, "flows": len(flows)}
    _start(job_id, "applico yara", target, tool="yara")
    return {"started": True, "tool": "yara"}


def _run_tool(job_id: str, name: str, options: dict) -> dict:
    A = _app()
    work = work_of(job_id)
    try:
        layers.check_tool(work, name, options)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if name == "yara":
        return _run_yara(job_id)
    pcap = A.job_dir(job_id) / "capture.pcap"
    scope = options.get("scope") or {}
    if name == "zeek" and "L7" not in layers.loaded(work):
        options["preset"] = "flussi"  # Zeek solo sui livelli caricati: senza L7 niente protocolli applicativi
    layers.tool_set(work, name, status="in corso", error="", scope=scope, preset=options.get("preset"))
    if name == "zeek":
        A.save(job_id, zeek="in corso")

    def target(progress):
        notify = lambda **kw: A.save(job_id, **kw)  # noqa: E731
        try:
            res = layers.RUNNERS[name](work, pcap, options, notify)
        except cancel.Cancelled:
            layers.tool_set(work, name, status="", error="")  # annullato: come se non fosse mai partito
            if name == "zeek":
                A.save(job_id, zeek="non eseguito")
            raise
        except Exception as exc:
            layers.tool_set(work, name, status="errore", error=str(exc)[:600])
            if name == "zeek":
                A.save(job_id, zeek="errore", warnings=[*A.jobs[job_id].get("warnings", []), str(exc)[:300]])
            raise
        layers.tool_set(work, name, status="pronto", rows=res.get("rows"), secs=res.get("secs"), scope=scope, preset=options.get("preset"), rules=res.get("rules"))
        return res
    _start(job_id, f"applico {name}", target, tool=name)
    return {"started": True, "tool": name}


@router.delete("/api/jobs/{job_id}/tools/{name}")
def remove_tool(job_id: str, name: str, request: Request):
    import duckdb
    A = _app()
    A.require_header(request)
    work = work_of(job_id)
    if layers.running.get(job_id, {}).get("status") == "in corso":
        raise HTTPException(409, "Operazione in corso: attendi la fine")
    st = layers.read_state(work)
    if name == "zeek":
        (work / "zeek.duckdb").unlink(missing_ok=True)
        layers.ensure_stub(work)
        A.save(job_id, zeek="non eseguito", zeek_tables={})
    elif name == "yara":
        import yarascan
        with A.lock:
            yarascan.save_results(A.job_dir(job_id), {"flows": {}})
    elif name in ("tshark", "suricata") and (work / "packets.duckdb").exists():
        table = "tshark_pkts" if name == "tshark" else "suricata_alerts"
        with duckdb.connect(str(work / "packets.duckdb")) as db:
            db.execute(f'DROP TABLE IF EXISTS "{table}"')
    else:
        raise HTTPException(404, "Strumento sconosciuto")
    st["tools"].pop(name, None)
    layers.write_state(work, st)
    invalidate(job_id)
    return overview(job_id)


@router.get("/api/jobs/{job_id}/charts/{level}")
def charts(job_id: str, level: str):
    if level not in layers.LEVELS:
        raise HTTPException(404, "Livello sconosciuto")
    work = work_of(job_id)
    A = _app()
    key = ("lvcharts", job_id, level, A.data_sig(job_id), tuple(layers.loaded(work)))  # ogni cambio di scheda rifaceva tutte le query sul file intero
    if key not in A.memo:
        A.memo[key] = charts_layers.build(work, level)
    return A.memo[key]


@router.get("/api/jobs/{job_id}/layers/loaded")
def loaded_levels(job_id: str):
    """Solo quali livelli sono caricati (leggero: la panoramica completa calcola memoria, catalogo e dimensioni)."""
    return {"loaded": [lv for lv in layers.LEVELS if lv in layers.loaded(work_of(job_id))]}


@router.get("/api/jobs/{job_id}/catalog")
def get_catalog(job_id: str):
    return {"tables": layers.catalog(work_of(job_id))}


@router.post("/api/jobs/{job_id}/query")
def run_query(job_id: str, body: dict, request: Request):
    _app().require_header(request)
    try:
        return layers.query(work_of(job_id), str(body.get("sql", "")), int(body.get("limit") or 200))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/api/jobs/{job_id}/packet/{frame}/content")
def packet_content(job_id: str, frame: int):
    A = _app()
    try:
        return layers.read_packet(work_of(job_id), A.job_dir(job_id) / "capture.pcap", frame)
    except ValueError as exc:
        raise HTTPException(404, str(exc))


@router.get("/api/jobs/{job_id}/patterns")
def get_patterns(job_id: str):
    A = _app()
    work = work_of(job_id)
    out = patterns.run(work, A.job_dir(job_id))
    out["sources"] = {k: {"keys": list(v["keys"]), "needs": v["needs"]} for k, v in patterns.SOURCES.items()}
    out["modes"] = patterns.MODES
    return out


@router.get("/api/jobs/{job_id}/patterns/rules")
def get_pattern_rules(job_id: str):
    A = _app()
    work_of(job_id)
    return {"builtin": patterns.BUILTIN, "custom": patterns.custom_rules(A.job_dir(job_id)),
            "sources": {k: list(v["keys"]) for k, v in patterns.SOURCES.items()}, "modes": patterns.MODES}


@router.put("/api/jobs/{job_id}/patterns/rules")
def put_pattern_rules(job_id: str, body: dict, request: Request):
    A = _app()
    A.require_header(request)
    work_of(job_id)
    try:
        saved = patterns.save_rules(A.job_dir(job_id), [r for r in body.get("rules", []) if isinstance(r, dict)])
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc))
    return {"custom": saved}


@router.post("/api/jobs/{job_id}/cancel")
def cancel_operation(job_id: str, request: Request):
    """Annulla l'operazione in corso su questa analisi (caricamento livelli, Zeek, tshark, Suricata, analisi): ferma i processi e scarta i dati parziali."""
    A = _app()
    A.require_header(request)
    A.job_dir(job_id)
    busy = layers.running.get(job_id, {}).get("status") == "in corso" or A.jobs[job_id].get("status") == "in corso"
    if not busy:
        return {"cancelled": False}
    cancel.request(job_id)
    return {"cancelled": True}


@router.get("/api/jobs/{job_id}/suricata")
def suricata_view(job_id: str, sig: str = "", ip: str = "", sev: int = 0, limit: int = 200):
    """Scheda «Suricata»: riepilogo degli allarmi (per gravità, firma, coppia di host) e elenco filtrabile."""
    import duckdb
    work = work_of(job_id)
    st = layers.read_state(work)["tools"].get("suricata", {})
    out = {"status": st.get("status", ""), "error": st.get("error", ""), "secs": st.get("secs"), "scope": st.get("scope"), "rules": st.get("rules"),
           "rules_info": layers.suri_rules_info(), "ready": False}
    path = work / "packets.duckdb"
    if st.get("status") != "pronto" or not path.exists():
        return out
    with duckdb.connect(str(path), read_only=True) as db:
        if "suricata_alerts" not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
            return out
        where, args, w0, a0 = [], [], [], []
        if ip:
            w0.append("(src_ip = ? OR dst_ip = ?)"); a0 += [ip, ip]
        if sev:
            w0.append("severity = ?"); a0.append(int(sev))
        where, args = list(w0), list(a0)
        if sig:
            where.append("signature = ?"); args.append(sig)
        w = ("WHERE " + " AND ".join(where)) if where else ""
        ws = ("WHERE " + " AND ".join(w0)) if w0 else ""  # la tabella delle firme resta intera quando si filtra per firma
        n_sig = db.execute("SELECT count(DISTINCT signature) FROM suricata_alerts").fetchone()[0]
        total = db.execute("SELECT count(*) FROM suricata_alerts").fetchone()[0]
        by_sev = db.execute("SELECT coalesce(severity, 3), count(*) FROM suricata_alerts GROUP BY 1 ORDER BY 1").fetchall()
        sigs = db.execute(f"SELECT signature, any_value(category), min(severity), count(*), count(DISTINCT src_ip), count(DISTINCT dst_ip), min(ts), max(ts), "
                          f"any_value(src_ip), any_value(dst_ip), any_value(dst_port), any_value(sid) FROM suricata_alerts {ws} GROUP BY signature ORDER BY min(severity), count(*) DESC LIMIT 60", a0).fetchall()
        pairs = db.execute(f"SELECT src_ip, dst_ip, count(*), count(DISTINCT signature), min(severity) FROM suricata_alerts {w} GROUP BY 1, 2 ORDER BY min(severity), 3 DESC LIMIT 25", args).fetchall()
        has_app = "app_proto" in {r[0] for r in db.execute("DESCRIBE suricata_alerts").fetchall()}  # analisi fatte prima dei dettagli non l'hanno
        shown = db.execute(f"SELECT ts, src_ip, src_port, dst_ip, dst_port, proto, signature, category, severity, sid, rowid, {'app_proto' if has_app else 'NULL'} FROM suricata_alerts {w} ORDER BY ts LIMIT {max(1, min(int(limit), 1000))}", args).fetchall()
        n_filtered = db.execute(f"SELECT count(*) FROM suricata_alerts {w}", args).fetchone()[0]
    out.update(ready=True, total=total, filtered=n_filtered, n_signatures=n_sig,
               by_severity=[{"severity": r[0], "n": r[1]} for r in by_sev],
               signatures=[dict(zip(("signature", "category", "severity", "n", "sources", "targets", "first", "last", "src", "dst", "port", "sid"), r)) for r in sigs],
               pairs=[dict(zip(("src", "dst", "n", "signatures", "severity"), r)) for r in pairs],
               alerts=[dict(zip(("ts", "src", "src_port", "dst", "dst_port", "proto", "signature", "category", "severity", "sid", "id", "app_proto"), r)) for r in shown])
    return out


@router.get("/api/jobs/{job_id}/suricata/alert/{aid}")
def suricata_alert(job_id: str, aid: int):
    """Dettaglio di un allarme: campi di Suricata, testo della regola e pacchetto che l'ha fatto scattare (cercato per orario e 5-tupla nell'indice dei pacchetti)."""
    import json as _json
    import duckdb
    work = work_of(job_id)
    path = work / "packets.duckdb"
    if not path.exists():
        raise HTTPException(404, "Nessun allarme: Suricata non è stato applicato")
    with duckdb.connect(str(path), read_only=True) as db:
        tabs = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
        if "suricata_alerts" not in tabs:
            raise HTTPException(404, "Nessun allarme: Suricata non è stato applicato")
        cols = [r[0] for r in db.execute("DESCRIBE suricata_alerts").fetchall()]
        row = db.execute("SELECT * FROM suricata_alerts WHERE rowid = ?", [aid]).fetchone()
        if not row:
            raise HTTPException(404, "Allarme non trovato")
        a = dict(zip(cols, row))
        extra = {}
        try:
            extra = _json.loads(a.pop("extra", None) or "{}")
        except ValueError:
            a.pop("extra", None)
        a.pop("extra", None)
        frame, exact, pk_cols = None, False, set()
        if "packets" in tabs:
            pk_cols = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
        if a.get("ts") is not None and {"frame", "ts", "src_ip", "dst_ip"} <= pk_cols:
            cond, args = ["src_ip = ?", "dst_ip = ?"], [a["src_ip"], a["dst_ip"]]
            if "src_port" in pk_cols and a.get("src_port") is not None and a.get("dst_port") is not None and str(a.get("proto", "")).lower() in ("tcp", "udp"):
                cond += ["src_port = ?", "dst_port = ?"]
                args += [a["src_port"], a["dst_port"]]
            best = db.execute(f"SELECT frame, abs(ts - ?) AS d FROM packets WHERE {' AND '.join(cond)} ORDER BY d LIMIT 1", [a["ts"], *args]).fetchone()
            if best and best[1] < 0.5:
                frame, exact = int(best[0]), best[1] < 0.0005
        if frame is None and a.get("pcap_cnt") and "packets" in tabs and "frame" in pk_cols and not (work / "scope_suri.pcap").exists():
            hit = db.execute("SELECT frame FROM packets WHERE frame = ?", [a["pcap_cnt"]]).fetchone()  # senza ambito il numero di Suricata è il numero del pacchetto nel file
            frame = int(hit[0]) if hit else None
    rule = next((r for r in sr.parsed() if r["sid"] == a.get("sid")), None) if a.get("sid") is not None else None
    proto = str(a.get("proto") or "").lower()
    pf = {"ip": a.get("src_ip"), "peer": a.get("dst_ip")}
    if proto in ("tcp", "udp", "icmp"):
        pf["proto"] = proto
    if proto in ("tcp", "udp") and a.get("src_port") is not None and a.get("dst_port") is not None:
        pf.update(sport=a["src_port"], port=a["dst_port"])
    return {"alert": a, "extra": extra, "rule": rule["rule"] if rule else "", "frame": frame, "frame_exact": exact, "packet_filter": {k: v for k, v in pf.items() if v is not None}}


# ---- allarmi YARA: i riscontri della scansione dei file trasferiti
@router.get("/api/jobs/{job_id}/yara/alerts")
def yara_alerts(job_id: str):
    import yarascan
    A = _app()
    flows = yarascan.load_results(A.job_dir(job_id))["flows"]
    cfg = A.yara_cfg()
    items = []
    for uid, e in flows.items():
        conn = e.get("conn") or {}
        for f in e.get("files", []):
            ms = [m for m in f.get("matches", []) if not (f"{m.get('namespace')}::{m['rule']}" in cfg["off_rules"] or m.get("namespace") in cfg["off_files"])]
            if not ms:
                continue
            items.append({"uid": uid, "src": e.get("src"), "dst": e.get("dst"), "first": e.get("first"), "conn": conn, "name": f.get("name"), "size": f.get("size"),
                          "sha256": f.get("sha256"), "type": f.get("type"), "protocol": f.get("protocol"), "partial": bool(f.get("partial")),
                          "matches": [{"rule": m["rule"], "severity": m["severity"], "description": m.get("description") or "", "strings": (m.get("strings") or [])[:8],
                                       "namespace": m.get("namespace") or ""} for m in ms]})
    rank = {s: i for i, s in enumerate(("critica", "alta", "media", "bassa"))}
    items.sort(key=lambda x: (min(rank.get(m["severity"], 9) for m in x["matches"]), x["first"] or 0))
    return {"items": items, "flows_scanned": len(flows), "status": layers.read_state(work_of(job_id))["tools"].get("yara", {}).get("status", "")
            if A.jobs[job_id].get("mode") == "livelli" else ""}


# ---- regole di Suricata (globali, non legate a un'analisi): fonti, elenco, eliminazione
def _suri_free() -> None:
    if any(v.get("status") == "in corso" and v.get("tool") == "suricata" for v in layers.running.values()):
        raise HTTPException(409, "Suricata sta analizzando: attendi la fine prima di cambiare le regole")
    if not layers.docker_ok():
        raise HTTPException(409, "Docker non risponde (Docker Desktop avviato?)")


def _suri_op() -> dict:
    return {k: sr.op.get(k) for k in ("status", "what", "log", "error", "secs", "started")}


@router.get("/api/suricata/sources")
def suri_sources():
    st, cat = sr.load_state(), sr.catalog()
    ids = {x["id"] for x in cat["items"]}
    items = [{**x, "enabled": x["id"] in st["enabled"]} for x in cat["items"]]
    items += [{"id": e, "vendor": "", "summary": "(non è nell'elenco attuale)", "license": "", "enabled": True} for e in st["enabled"] if e not in ids]
    return {"items": items, "catalog_source": cat["source"], "catalog_at": cat["at"], "custom": st["custom"], "applied": st["applied"],
            "rules_info": layers.suri_rules_info(), "deleted": len(sr.disabled_sids()), "docker": layers.docker_ok(), "op": _suri_op()}


@router.get("/api/suricata/op")
def suri_op():
    return _suri_op()


def _clean_custom(raw) -> list:
    out = []
    for c in raw if isinstance(raw, list) else []:
        name, url = str((c or {}).get("name", "")).strip(), str((c or {}).get("url", "")).strip()
        if not sr.ID_RX.fullmatch(name) or not sr.URL_RX.fullmatch(url):
            raise HTTPException(400, f"Fonte personalizzata non valida: il nome usa lettere, numeri, . _ - e l'indirizzo deve essere http(s)://… senza spazi ({name or '?'})")
        out.append({"name": name, "url": url})
    return out


@router.post("/api/suricata/sources/apply")
def suri_apply(body: dict, request: Request):
    _app().require_header(request)
    enabled = [x for x in (body.get("enabled") or []) if isinstance(x, str)]
    if any(not sr.ID_RX.fullmatch(x) for x in enabled):
        raise HTTPException(400, "Nome di fonte non valido")
    custom, offline = _clean_custom(body.get("custom")), bool(body.get("offline"))
    if not enabled and not custom:
        raise HTTPException(400, "Scegli almeno una fonte")
    _suri_free()
    try:
        sr.start("scarico le regole" if not offline else "ricostruisco le regole dalla cache", lambda: sr.apply_sources(enabled, custom, offline))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return _suri_op()


@router.post("/api/suricata/sources/refresh")
def suri_refresh(request: Request):
    _app().require_header(request)
    _suri_free()
    try:
        sr.start("aggiorno l'elenco delle fonti", sr.refresh_catalog)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return _suri_op()


@router.get("/api/suricata/rules")
def suri_rules(q: str = "", classtype: str = "", action: str = "", offset: int = 0, limit: int = 100):
    return {**sr.browse(q, classtype, action, offset, limit), "rules_info": layers.suri_rules_info()}


@router.post("/api/suricata/rules/delete")
def suri_rules_delete(body: dict, request: Request):
    _app().require_header(request)
    if sr.busy():
        raise HTTPException(409, "C'è un'operazione sulle regole in corso")
    if any(v.get("status") == "in corso" and v.get("tool") == "suricata" for v in layers.running.values()):
        raise HTTPException(409, "Suricata sta analizzando: attendi la fine")
    try:
        if body.get("filter") is not None:
            f = body["filter"] or {}
            if not any(f.get(k) for k in ("q", "classtype", "action")):
                raise HTTPException(400, "Il filtro è vuoto: userebbe tutte le regole. Usa «Elimina tutte» solo con un filtro")
            n = sr.delete_rules(q=str(f.get("q", "")), classtype=str(f.get("classtype", "")), action=str(f.get("action", "")), everything_matching=True)
        else:
            n = sr.delete_rules(sids=[int(x) for x in body.get("sids") or []])
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"removed": n, "rules_info": layers.suri_rules_info(), "deleted": len(sr.disabled_sids())}


@router.post("/api/suricata/rules/restore")
def suri_rules_restore(request: Request):
    _app().require_header(request)
    _suri_free()
    try:
        sr.start("ripristino le regole eliminate", sr.restore_deleted)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return _suri_op()
