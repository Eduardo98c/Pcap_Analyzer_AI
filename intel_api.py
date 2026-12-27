"""API degli indicatori di compromissione (vedi intel.py). Le scritture richiedono l'header x-pcap-analyzer; le chiavi API non vengono mai restituite."""
from __future__ import annotations

import threading

from fastapi import APIRouter, HTTPException, Request

import iocfound
import intel

router = APIRouter()


def _app():
    import app as A
    return A


def _need_header(request: Request) -> None:
    if request.headers.get("x-pcap-analyzer") != "1":
        raise HTTPException(403, "Richiesta non valida")


def _changed() -> None:
    A = _app()
    A.cache.clear()  # i problemi dipendono dai feed
    A.memo.clear()


def candidates(job_id: str, limit: int) -> list[str]:
    """Gli IP esterni che vale la pena verificare: sorgenti/bersagli esterni dei problemi più gravi (gli scanner autorizzati sono esclusi), dal più grave."""
    A = _app()
    st = A.current_settings()
    seen: dict = {}
    for f in A.active_items(job_id):
        rank = {"critica": 0, "alta": 1, "media": 2, "bassa": 3}.get(f["severity"], 4)
        for ip in (f.get("src"), f.get("dst")):
            if ip and st.is_external(ip) and not st.is_trusted(ip) and intel.is_public(ip):
                seen[ip] = min(seen.get(ip, 9), rank)
    return [ip for ip, _ in sorted(seen.items(), key=lambda kv: kv[1])][:limit]


@router.get("/api/intel")
def get_intel(job_id: str = ""):
    k = intel.keys()
    out = {"feeds": intel.status(), "keys": {p: bool(k[p]) for p in intel.LIMITS}, "abusech": bool(k["abusech"]), "auto_hours": intel.auto_hours(), "usage": intel.usage(), "run": {x: intel.RUN[x] for x in ("running", "done", "total", "message", "results")}}
    if job_id:
        A = _app()
        if job_id not in A.jobs:
            raise HTTPException(404, "Analisi non trovata")
        try:
            out["candidates"] = candidates(job_id, 30)
        except HTTPException:
            out["candidates"] = []
    return out


@router.put("/api/intel/keys")
def put_keys(request: Request, body: dict):
    _need_header(request)
    try:
        intel.set_keys({p: body.get(p) for p in (*intel.LIMITS, "abusech") if p in body})
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {p: bool(v) for p, v in intel.keys().items()}


@router.put("/api/intel/auto")
def put_auto(request: Request, body: dict):
    """Intervallo in ore dell'aggiornamento automatico dei feed (0 = disattivato)."""
    _need_header(request)
    try:
        intel.set_auto_hours(body.get("hours", 24))
    except (TypeError, ValueError):
        raise HTTPException(400, "Numero di ore non valido")
    return {"auto_hours": intel.auto_hours()}


@router.get("/api/intel/lookup")
def lookup(ip: str):
    """Scheda threat intelligence di un IP, dai feed scaricati e dalla cache (nessuna richiesta di rete)."""
    import fascicolo
    if not fascicolo.valid_ip(ip):
        raise HTTPException(400, "Indirizzo IP non valido")
    return intel.lookup(ip)


@router.post("/api/intel/lookup")
def lookup_online(request: Request, body: dict):
    """Verifica a richiesta di UN IP su AbuseIPDB/VirusTotal (l'IP viene comunicato al servizio)."""
    _need_header(request)
    import fascicolo
    ip = str(body.get("ip", ""))
    if not fascicolo.valid_ip(ip):
        raise HTTPException(400, "Indirizzo IP non valido")
    try:
        r = intel.check_public(ip, str(body["provider"])) if body.get("provider") else intel.check_one(ip)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _changed()
    return r


@router.post("/api/intel/hits")
def batch_hits(body: dict):
    """Per un elenco di IP (massimo 500): quali compaiono nei feed. Serve a evidenziarli nelle tabelle."""
    ips = [i for i in (body.get("ips") or [])[:500] if isinstance(i, str)]
    return {ip: intel.describe(h) for ip, h in intel.hits(ips).items()}


@router.post("/api/intel/update")
def update_feeds(request: Request, body: dict):
    """Scarica un feed (o tutti). Gli errori di un feed non fermano gli altri."""
    _need_header(request)
    wanted = [body["feed"]] if body.get("feed") and body["feed"] != "all" else list(intel.FEEDS)
    done, errors = {}, []
    for feed in wanted:
        try:
            done[feed] = intel.update(feed)
        except ValueError as exc:
            errors.append(str(exc))
    _changed()
    return {"updated": done, "errors": errors, "feeds": intel.status()}


@router.post("/api/intel/import")
def import_list(request: Request, body: dict):
    _need_header(request)
    try:
        fid, n = intel.import_text(body.get("name", ""), str(body.get("text", ""))[:30_000_000])
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _changed()
    return {"id": fid, "count": n, "feeds": intel.status()}


@router.post("/api/intel/remove")
def remove_list(request: Request, body: dict):
    _need_header(request)
    fid = str(body.get("feed", ""))
    if not fid.startswith("custom_") and fid not in intel.FEEDS:
        raise HTTPException(400, "Feed sconosciuto")
    intel.remove(fid)
    _changed()
    return {"feeds": intel.status()}


@router.post("/api/jobs/{job_id}/intel/check")
def start_check(job_id: str, request: Request, body: dict):
    """Verifica su AbuseIPDB/VirusTotal i principali IP esterni di questa analisi (in background: VirusTotal accetta 4 richieste al minuto)."""
    _need_header(request)
    A = _app()
    if job_id not in A.jobs:
        raise HTTPException(404, "Analisi non trovata")
    if intel.RUN["running"]:
        raise HTTPException(409, "Una verifica è già in corso")
    keys = intel.keys()
    use = [p for p in (body.get("providers") or list(intel.LIMITS)) if p in intel.LIMITS and keys.get(p)]
    if not use:
        raise HTTPException(400, "Configura prima una chiave API (AbuseIPDB o VirusTotal)")
    ips = candidates(job_id, max(1, min(int(body.get("limit") or 30), 100)))
    if not ips:
        raise HTTPException(400, "Nessun IP esterno da verificare tra i problemi di questa analisi")
    intel.RUN.update(running=True, done=0, total=len(ips), message="", results=[])

    def work():
        try:
            intel.check(ips, use)
        finally:
            _changed()
    threading.Thread(target=work, daemon=True).start()
    return {"started": len(ips), "providers": use}


def _found_base(job_id: str) -> dict:
    """IP della cattura presenti nei feed, con il loro traffico: salvato su disco finché dati, perimetro e feed non cambiano."""
    import diskcache
    A = _app()
    if job_id not in A.jobs:
        raise HTTPException(404, "Analisi non trovata")
    sig = A.data_sig(job_id)
    key = [list(sig), A.current_settings().version, intel.version()]
    mem = ("iocfound", job_id)
    norm = A._norm_key(key)
    if mem in A.memo and A.memo[mem][0] == norm:
        return A.memo[mem][1]
    base = diskcache.load(A.data_folder(job_id), "ioc_found", key) if sig != (None, None) else None
    if base is None:
        try:
            with A.quick_db(job_id) as db:
                folder = A.data_folder(job_id)
                coll = diskcache.load(folder, "ioc_ips", [list(sig)]) if sig != (None, None) else None
                if coll is None:  # gli IP pubblici dipendono solo dai pacchetti: non si rifanno se cambiano i feed o il perimetro
                    coll = iocfound.collect(db)
                    if sig != (None, None) and coll.get("available"):
                        diskcache.save(folder, "ioc_ips", [list(sig)], coll)
                base = iocfound.compute(db, A.current_settings().is_mine, coll)
        except HTTPException as exc:
            return {"available": False, "reason": str(exc.detail)}
        if sig != (None, None):
            diskcache.save(A.data_folder(job_id), "ioc_found", key, base)
    A.memo[mem] = (norm, base)
    return base


@router.get("/api/jobs/{job_id}/intel/found")
def found(job_id: str, page: int = 0, size: int = 25, q: str = "", level: str = "", feed: str = "", fmt: str = "", links: int = 0):
    """Indicatori di compromissione presenti nella cattura, dal più critico, a pagine."""
    A = _app()
    base = _found_base(job_id)
    feeds_loaded = sum(1 for f in intel.status() if f["count"])
    if not base.get("available"):
        return {"available": False, "reason": base.get("reason", ""), "feeds_loaded": feeds_loaded}
    pending = False
    try:  # i problemi collegati si usano se sono già calcolati: la scheda non aspetta il loro calcolo (links=1 lo chiede)
        if links or A.findings_ready(job_id):
            items = iocfound.build(base, A.active_items(job_id))
        else:
            pending = True
            items = iocfound.build(base, [])
    except HTTPException:
        items = iocfound.build(base, [])
    q = q.strip().lower()
    if q:
        items = [x for x in items if q in x["ip"] or any(q in (f["name"] + " " + f["label"]).lower() for f in x["feeds"]) or any(q in l["title"].lower() for l in x["linked"])]
    if feed:
        items = [x for x in items if any(f["feed"] == feed for f in x["feeds"])]
    counts = {n: sum(1 for x in items if x["level"] == n) for _, n in iocfound.LEVELS}
    feeds: dict = {}
    for x in items:
        for f in x["feeds"]:
            feeds.setdefault(f["feed"], {"feed": f["feed"], "name": f["name"], "n": 0})["n"] += 1
    if level:
        items = [x for x in items if x["level"] == level]
    if fmt == "csv":
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["ip", "criticita", "punteggio", "liste", "reputazione", "traffico", "pacchetti", "byte", "problemi_collegati"])
        for x in items:
            w.writerow([x["ip"], x["level"], x["score"], "; ".join(intel.describe([f]) for f in x["feeds"]), "; ".join(r["text"] for r in x["reputation"]), x["traffic"], x["packets"], x["bytes"], "; ".join(f"{l['id']} {l['title']}" for l in x["linked"])])
        from fastapi.responses import Response
        return Response(buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="ioc_trovati_{job_id}.csv"'})
    size = max(5, min(size, 200))
    pages = max(1, -(-len(items) // size))
    page = max(0, min(page, pages - 1))
    return {"available": True, "total": len(items), "page": page, "pages": pages, "size": size, "items": items[page * size:(page + 1) * size], "counts": counts,
            "feeds": sorted(feeds.values(), key=lambda f: -f["n"]), "feeds_loaded": feeds_loaded, "ips_seen": base.get("ips_seen", 0), "with_packets": base.get("with_packets", False),
            "links_pending": pending, "can_check": [p for p, v in intel.keys().items() if v and p in intel.LIMITS], "public_providers": list(intel.PUBLIC)}
