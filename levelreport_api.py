"""API dell'analisi per livelli (vedi levelreport.py, levelai.py, levelexport.py). Le scritture richiedono l'header x-pcap-analyzer."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

import ai
import aitrace
import cancel
import cloud
import layers
import levelai
import levelexport
import levelreport as lr

router = APIRouter()
STATE: dict[str, dict] = {}  # job_id -> operazione in corso o conclusa (solo in memoria)
_lock = threading.Lock()


def _app():
    import app as A
    return A


def _need_header(request: Request) -> None:
    if request.headers.get("x-pcap-analyzer") != "1":
        raise HTTPException(403, "Richiesta non valida")


def _paths(job_id: str):
    A = _app()
    folder = A.job_dir(job_id)
    job = A.jobs[job_id]
    pcap = folder / "capture.pcap"
    work = folder / job["sha256"][:16] if job.get("sha256") else None
    return A, folder, job, pcap, work


def _busy(job_id: str) -> None:
    if STATE.get(job_id, {}).get("status") == "in corso":
        raise HTTPException(409, "C'è già un'analisi per livelli in corso su questo caso")
    if layers.running.get(job_id, {}).get("status") == "in corso":
        raise HTTPException(409, "C'è un caricamento di livelli in corso: attendi la fine")


def _zeek_path(work: Path | None) -> Path | None:
    return work / "zeek.duckdb" if work is not None else None


def _start(job_id: str, op: str, target, **info) -> dict:
    with _lock:
        _busy(job_id)
        STATE[job_id] = {"status": "in corso", "op": op, "step": "avvio", "done": 0, "total": 1, "started": time.time(), **info}
    cancel.clear(job_id)

    def run():
        cancel.bind(job_id)
        try:
            target()
            STATE[job_id] = {"status": "pronto", "op": op, "ended": time.time(), **info}
        except cancel.Cancelled:
            STATE[job_id] = {"status": "annullata", "op": op, "ended": time.time(), **info}
        except Exception as exc:  # noqa: BLE001 - l'errore va mostrato, non perso nel thread
            STATE[job_id] = {"status": "errore", "op": op, "error": f"{type(exc).__name__}: {str(exc)[:400]}", "ended": time.time(), **info}
        finally:
            aitrace.end() if op == "report" else None
    threading.Thread(target=run, daemon=True).start()
    return STATE[job_id]


def _progress(job_id: str, label: str):
    def cb(f):
        cancel.check()
        STATE[job_id].update(step=label, done=int(f * 100), total=100)
    return cb


def compute(job_id: str, levels: list[str]) -> dict:
    """Analisi deterministica dei livelli richiesti (una sola lettura del pcap per tutti); salva nel caso e restituisce {livello: risultato}."""
    A, folder, job, pcap, work = _paths(job_id)
    if not pcap.exists():
        raise RuntimeError("Il pcap originale non c'è più: l'analisi per livelli lo rilegge dal file catturato")
    st = A.current_settings()
    zeek = "ZEEK" in levels
    pk = [x for x in levels if x in lr.LEVELS]
    results: dict = {}
    if pk:
        with lr.open_data(folder, work, pcap, pk, st, _progress(job_id, "lettura del pcap"), _zeek_path(work)) as c:
            for i, lv in enumerate(pk):
                cancel.check()
                STATE[job_id].update(step=f"analisi {lv}", done=i, total=len(pk))
                results[lv] = lr.analyze(c, lv)
                lr.put(folder, lv, results[lv])
            if len(results) >= 2 or lr.load(folder):
                every = {**{k: v for k, v in lr.load(folder).items() if k in (*lr.LEVELS, "ZEEK")}, **results}
                cor = lr.correlate(every, c)
                cor["at"] = time.time()
                lr.put(folder, "_correlation", cor)
            if zeek and c.zeek is not None:
                results["ZEEK"] = lr.analyze(c, "ZEEK")
                lr.put(folder, "ZEEK", results["ZEEK"])
    elif zeek:
        zp = _zeek_path(work)
        if not zp or not zp.exists() or not layers.zeek_real(zp.parent):
            raise RuntimeError("Nessun log di Zeek per questo caso")
        import duckdb
        with duckdb.connect(str(zp), read_only=True) as zdb:
            c = lr.Ctx(zdb, set(), st, zdb, "log di Zeek")
            results["ZEEK"] = lr.analyze(c, "ZEEK")
        lr.put(folder, "ZEEK", results["ZEEK"])
    A.cache.pop(job_id, None)
    return results


def overview(job_id: str) -> dict:
    A, folder, job, pcap, work = _paths(job_id)
    data = lr.load(folder)
    have = set(layers.loaded(work)) if work is not None and (work / "packets.duckdb").exists() else set()
    zp = _zeek_path(work)
    zeek = bool(zp and zp.exists() and layers.zeek_real(work)) if work is not None else False
    levels = []
    for lv in lr.LEVELS:
        r = data.get(lv)
        ready = lr.loaded_ok(work, lv)
        levels.append({"id": lv, "title": lr.TITLES[lv], "loaded": lv in have, "ready": ready, "analysed": bool(r), "at": (r or {}).get("at"),
                       "findings": len([f for f in (r or {}).get("findings", []) if f["severity"] != "info"]), "source": (r or {}).get("source", ""),
                       "ai": bool((r or {}).get("ai")), "needs": [x for x in lr.CONTEXT[lv] if x not in have]})
    r = data.get("ZEEK")
    levels.append({"id": "ZEEK", "title": lr.TITLES["ZEEK"], "loaded": zeek, "ready": zeek, "analysed": bool(r), "at": (r or {}).get("at"), "available": zeek,
                   "findings": len([f for f in (r or {}).get("findings", []) if f["severity"] != "info"]), "source": "log di Zeek", "ai": bool((r or {}).get("ai")), "needs": []})
    return {"levels": levels, "data": data, "state": STATE.get(job_id, {"status": "assente"}), "pcap": pcap.exists()}


@router.get("/api/jobs/{job_id}/levels-analysis")
def get_analysis(job_id: str):
    return overview(job_id)


@router.post("/api/jobs/{job_id}/levels-analysis/run")
def run_analysis(job_id: str, request: Request, body: dict | None = None):
    """Analisi approfondita (senza IA) di uno o più livelli: funziona sia con i livelli caricati sia senza."""
    _need_header(request)
    asked = (body or {}).get("levels") or ["L2"]
    levels = [x for x in (lr.LEVELS + ["ZEEK"] if asked == "all" else asked) if x in (*lr.LEVELS, "ZEEK")]
    if not levels:
        raise HTTPException(400, "Livello non valido")
    _paths(job_id)
    return _start(job_id, "analisi", lambda: compute(job_id, levels), levels=levels)


@router.post("/api/jobs/{job_id}/levels-analysis/ai")
def run_level_ai(job_id: str, request: Request, body: dict):
    """Lettura dell'IA di un livello già analizzato (la calcola prima se manca)."""
    _need_header(request)
    level = str(body.get("level", ""))
    if level not in (*lr.LEVELS, "ZEEK"):
        raise HTTPException(400, "Livello non valido")
    A, folder, *_ = _paths(job_id)
    A.need_engine(str(body.get("engine", "")))
    engine, preferred, deep = str(body.get("engine", "")), str(body.get("model", "")), bool(body.get("deep", True))

    def work():
        ai.use(engine)
        cloud.begin(f"Analisi IA {level} · " + str(A.jobs[job_id].get("name", job_id)))
        data = lr.load(folder)
        if level not in data:
            compute(job_id, [level])
            data = lr.load(folder)
        STATE[job_id].update(step=f"lettura IA di {level}")
        text = levelai.narrate(ai.model(preferred), level, data[level], deep)
        r = data[level]
        r["ai"] = {"text": text or "(nessuna risposta dal modello)", "at": time.time(), "model": preferred or "automatico", "deep": deep}
        lr.put(folder, level, r)
    return _start(job_id, "ai-livello", work, levels=[level])


@router.post("/api/jobs/{job_id}/levels-report/run")
def run_report(job_id: str, request: Request, body: dict | None = None):
    """Analisi IA a livelli (alternativa al report classico): livelli 2, 3, 4, 7 uno alla volta, Zeek se c'è, correlazione e sintesi; salva il report nel caso."""
    _need_header(request)
    body = body or {}
    A, folder, job, pcap, work = _paths(job_id)
    A.need_engine(str(body.get("engine", "")))
    engine, preferred, deep = str(body.get("engine", "")), str(body.get("model", "")), bool(body.get("deep", True))

    def work_fn():
        ai.use(engine)
        name = job.get("name", job_id)
        cloud.begin("Analisi IA a livelli · " + str(name))
        aitrace.begin(folder, "analisi", "Analisi IA a livelli · " + str(name), motore=engine or "locale", modello=preferred or "automatico", leggera=ai.light(), approfondita=deep)
        data = lr.load(folder)
        wanted = [lv for lv in lr.LEVELS if lr.loaded_ok(work, lv) or lv not in data]  # i livelli già analizzati e non ricaricabili si riusano
        zp = _zeek_path(work)
        has_zeek = bool(zp and zp.exists() and layers.zeek_real(work))
        if has_zeek and "ZEEK" not in data:
            wanted.append("ZEEK")
        if body.get("refresh") or wanted:
            todo = list(lr.LEVELS) + (["ZEEK"] if has_zeek else []) if body.get("refresh") else wanted
            compute(job_id, todo)
            data = lr.load(folder)
        results = {lv: data[lv] for lv in (*lr.LEVELS, "ZEEK") if lv in data and (lv != "ZEEK" or has_zeek)}
        cor = data.get("_correlation") or {"items": [], "text": ""}
        if not cor.get("text") and len(results) >= 2:
            cor = lr.correlate(results)
            lr.put(folder, "_correlation", cor)

        def prog(done, total, label):
            cancel.check()
            STATE[job_id].update(step=label or "fine", done=done, total=total)
        out = levelai.run_report(results, cor, preferred, deep, prog)
        out["sources"] = {lv: r.get("source", "") for lv, r in results.items()}
        lr.put(folder, "_report", out)
    return _start(job_id, "report", work_fn)


@router.get("/api/jobs/{job_id}/levels-report")
def get_report(job_id: str):
    return overview(job_id)


@router.get("/api/jobs/{job_id}/levels-report/export")
def export_report(job_id: str, format: str = "pdf"):
    A, folder, job, pcap, work = _paths(job_id)
    data = lr.load(folder)
    if not any(k in data for k in (*lr.LEVELS, "ZEEK")):
        raise HTTPException(409, "Nessuna analisi per livelli da esportare: esegui prima l'analisi")
    if format == "md":
        return Response(levelexport.to_markdown(job, data).encode("utf-8"), media_type="text/markdown; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="analisi_livelli_{job_id}.md"'})
    return Response(levelexport.to_pdf(job, data), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="analisi_livelli_{job_id}.pdf"'})


@router.delete("/api/jobs/{job_id}/levels-analysis")
def clear(job_id: str, request: Request):
    _need_header(request)
    A, folder, *_ = _paths(job_id)
    lr.store_path(folder).unlink(missing_ok=True)
    STATE.pop(job_id, None)
    return {"cleared": True}
