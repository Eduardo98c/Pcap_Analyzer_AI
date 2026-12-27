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
        if name == "zeek" and s.get("status") == "pronto" and layers.zeek_real(work) == {}:
            s = {}  # lo stato dice «applicato» ma zeek.duckdb è vuoto (scartato o rimosso): si mostra com'è davvero
        tools.append({"id": name, **{k: t[k] for k in ("label", "levels", "requires", "cost", "what", "options")}, "available": ok, "why": why,
                      "status": s.get("status", ""), "rows": s.get("rows"), "secs": s.get("secs"), "error": s.get("error", ""), "persistent": bool(s.get("persistent")),
                      "scope": s.get("scope"), "preset": s.get("preset")})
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


def _run_tool(job_id: str, name: str, options: dict) -> dict:
    A = _app()
    work = work_of(job_id)
    try:
        layers.check_tool(work, name, options)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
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
        layers.tool_set(work, name, status="pronto", rows=res.get("rows"), secs=res.get("secs"), scope=scope, preset=options.get("preset"))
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
