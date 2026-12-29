"""Web app locale. Avvio: python app.py  ->  http://127.0.0.1:8000"""
import sys
import contextlib
import hashlib
import ipaddress
import functools
import json
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

import duckdb
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

import ai
import aitrace
import cloud
import correlate
import engine
import discover
import dossier
import diagnose
import ics
import ports
import fascicolo
import findings
import groups
import quick
import payloads
import layers
import cancel
import layers_api
import behavior_story
import behaviors
import behaviors_api
import intel
import diskcache
import intel_api
import levelreport
import levelreport_api

if __name__ == "__main__":  # avviato con «python app.py»: i router fanno «import app», che senza questa riga creerebbe una SECONDA copia del modulo
    sys.modules.setdefault("app", sys.modules["__main__"])  # con un proprio elenco di analisi, fermo a quelle presenti all'avvio («Analisi non trovata»)
import reader
import report
import sessions
import settings
import timeline
import triage
import yararules
import yarascan

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "analisi"
PAGE = 100
FLOW_LIMIT = 5000

app = FastAPI(title="Pcap_Analyzer_AI")
app.include_router(layers_api.router)
app.include_router(behaviors_api.router)
app.include_router(intel_api.router)
app.include_router(levelreport_api.router)


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    """Errori imprevisti: messaggio leggibile nell'interfaccia e traccia completa nel terminale."""
    import traceback
    traceback.print_exception(exc)
    return JSONResponse({"detail": f"Errore interno ({type(exc).__name__}): {str(exc)[:300]}"}, status_code=500)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


@app.middleware("http")
async def slow_log(request: Request, call_next):
    """Scrive sul terminale le richieste lente (> 3 s): aiuta a capire cosa rallenta con catture molto grandi."""
    start = time.perf_counter()
    response = await call_next(request)
    took = time.perf_counter() - start
    if took > 3 and request.url.path.startswith("/api/"):
        print(f"[lento] {took:.1f}s {request.method} {request.url.path}", flush=True)
    return response
jobs: dict[str, dict] = {}
lock = threading.Lock()
db_lock = threading.RLock()  # ATTACH di "pk" vale per tutta l'istanza DuckDB: va fatto da un solo thread alla volta


def job_dir(job_id: str) -> Path:
    if job_id not in jobs:
        raise HTTPException(404, "Analisi non trovata")
    return DATA / job_id


def save(job_id: str, **changes) -> None:
    with lock:
        jobs[job_id].update(changes)
        (DATA / job_id / "job.json").write_text(json.dumps(jobs[job_id]), encoding="utf-8")


def remove_tree(folder: Path) -> None:
    """Elimina una cartella anche su Windows, dove un file aperto (antivirus, OneDrive, Docker/Zeek, tshark, DuckDB) fa fallire rmtree:
    riprova togliendo il sola-lettura; se non basta, la sposta in «_cestino_…» (sparisce dall'elenco) e la elimina al prossimo avvio."""
    def unlock(func, path, _exc):
        with contextlib.suppress(OSError):
            Path(path).chmod(0o700)
            func(path)
    for attempt in range(6):
        shutil.rmtree(folder, onerror=unlock)
        if not folder.exists():
            return
        time.sleep(0.3 * (attempt + 1))
    trash = folder.parent / f"_cestino_{folder.name}_{uuid.uuid4().hex[:6]}"
    try:
        folder.rename(trash)
    except OSError as exc:
        raise HTTPException(409, f"Impossibile eliminare la cartella (file in uso da un altro programma, es. antivirus, OneDrive o Docker): {exc}")
    with contextlib.suppress(OSError):
        (trash / "job.json").unlink()


@app.on_event("startup")
def _intel_auto() -> None:
    """Scarica in sottofondo i feed di indicatori scaduti (si disattiva da Impostazioni → Indicatori; non scatta nei test)."""
    intel.start_auto()


def purge_trash() -> None:
    for old in DATA.glob("_cestino_*"):
        shutil.rmtree(old, ignore_errors=True)


def load_jobs() -> None:
    purge_trash()
    for meta in DATA.glob("*/job.json"):
        if meta.parent.name.startswith("_cestino_"):
            continue
        job = json.loads(meta.read_text(encoding="utf-8"))
        if job.get("status") == "in corso":
            job.update(status="errore", warnings=["Analisi interrotta: ricarica il file"])
        jobs[meta.parent.name] = job
        if job.get("mode") == "livelli":  # i livelli e gli strumenti non persistenti non sopravvivono al riavvio
            try:
                layers.cleanup(meta.parent / job.get("sha256", "-")[:16])
                job["index"] = "pronto" if layers.loaded(meta.parent / job.get("sha256", "-")[:16]) else "non caricato"
                if "zeek" not in layers.read_state(meta.parent / job.get("sha256", "-")[:16])["tools"]:
                    job.update(zeek="non eseguito", zeek_tables={})
            except Exception:
                pass


def run_job(job_id: str, digest: str) -> None:
    folder = DATA / job_id
    cancel.clear(job_id)
    cancel.bind(job_id)
    try:
        # Ogni job ha la sua cartella: risultati in <job>/<hash>/.
        report = engine.analyze(folder / "capture.pcap", folder, digest=digest,
                                notify=lambda **kw: save(job_id, **kw))
        failed = "errore" in (jobs[job_id].get("zeek"), jobs[job_id].get("index"))
        save(job_id, status="errore" if failed else "completato",
             warnings=report["warnings"], total_s=report["total_s"])
    except cancel.Cancelled:
        save(job_id, status="errore", warnings=["Analisi annullata: se serve, riavviala con «Passa a «a livelli»» o ricarica il file"], index="non caricato", zeek="non eseguito")
    except Exception as exc:
        save(job_id, status="errore", warnings=[str(exc)])


def database(job_id: str, name: str) -> duckdb.DuckDBPyConnection:
    folder = job_dir(job_id)
    path = folder / jobs[job_id].get("sha256", "-")[:16] / f"{name}.duckdb"
    layered = jobs[job_id].get("mode") == "livelli" and (name == "zeek" or bool(layers.loaded(path.parent)))
    if (jobs[job_id].get("index" if name == "packets" else "zeek") != "pronto" and not layered) or not path.exists():
        raise HTTPException(409, "Dati non ancora disponibili" if jobs[job_id].get("mode") != "livelli" else "Dati non caricati: apri «Livelli» e carica il livello o applica lo strumento richiesto")
    return duckdb.connect(str(path), read_only=True)


def rows(cursor) -> list[dict]:
    names = [d[0] for d in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


@app.post("/api/jobs")
async def create_job(request: Request, name: str = "capture.pcap", mode: str = "completa"):
    # L'header personalizzato impedisce ad altri siti di inviare file a localhost.
    if request.headers.get("x-pcap-analyzer") != "1":
        raise HTTPException(403, "Richiesta non valida")
    job_id = uuid.uuid4().hex[:12]
    folder = DATA / job_id
    folder.mkdir(parents=True)
    digest = hashlib.sha256()
    try:
        # blocchi grandi: scrivere e calcolare l'hash a pezzi da 64 KB, uno per volta nel threadpool, rallentava molto i file grandi
        with (folder / "capture.pcap").open("wb", buffering=0) as out:
            def flush(data: bytes):
                digest.update(data)
                out.write(data)
            pending, size = [], 0
            async for chunk in request.stream():
                pending.append(chunk)
                size += len(chunk)
                if size >= 16_000_000:
                    await run_in_threadpool(flush, b"".join(pending))
                    pending, size = [], 0
            if pending:
                await run_in_threadpool(flush, b"".join(pending))
        with (folder / "capture.pcap").open("rb") as f:
            if f.read(4) not in (*reader.PCAP_MAGIC, b"\n\r\r\n"):
                raise HTTPException(400, "Il file non è un pcap o pcapng")
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    jobs[job_id] = {"id": job_id, "name": name[:200], "status": "in corso",
                    "size": (folder / "capture.pcap").stat().st_size}
    if mode in ("livelli", "tutto"):  # nessuna analisi automatica: si carica ciò che serve da Livelli («tutto» = carica tutto e applica Zeek, in modalità a livelli)
        work = folder / digest.hexdigest()[:16]
        layers.ensure_stub(work)
        jobs[job_id].update(mode="livelli", status="completato", sha256=digest.hexdigest(), index="non caricato", zeek="non eseguito", zeek_tables={}, packets=0)
        save(job_id)
        if mode == "tutto":
            layers_api.start_all(job_id)
        return jobs[job_id]
    save(job_id)
    threading.Thread(target=run_job, args=(job_id, digest.hexdigest()), daemon=True).start()
    return jobs[job_id]


@app.post("/api/jobs/{job_id}/mode")
def change_mode(job_id: str, body: dict, request: Request):
    """Passa un'analisi già creata da «completa» a «a livelli» o viceversa, riusando il pcap già salvato (niente nuovo invio).
    I dati derivati (indice, Zeek, livelli) si scartano e si rifanno; restano pcap, valutazioni, fascicolo e regole dei pattern."""
    require_header(request)
    folder = job_dir(job_id)
    job = jobs[job_id]
    new = "livelli" if body.get("mode") == "livelli" else "completa"
    if (job.get("mode") or "completa") == new:
        return job
    if job["status"] == "in corso" or layers.running.get(job_id, {}).get("status") == "in corso":
        raise HTTPException(409, "Operazione in corso su questa analisi: attendi la fine")
    digest = job.get("sha256")
    if not digest:
        with (folder / "capture.pcap").open("rb") as f:
            h = hashlib.sha256()
            while block := f.read(16_000_000):
                h.update(block)
        digest = h.hexdigest()
    remove_tree(folder / digest[:16]) if (folder / digest[:16]).exists() else None
    cache.pop(job_id, None)
    for key in [k for k in memo if len(k) > 1 and k[1] == job_id]:
        del memo[key]
    layers.running.pop(job_id, None)
    for k in ("warnings", "total_s", "zeek_s", "zeek_info", "index_s", "index_info", "progress", "layers_rev", "wifi"):
        job.pop(k, None)
    if new == "livelli":
        layers.ensure_stub(folder / digest[:16])
        save(job_id, mode="livelli", status="completato", sha256=digest, index="non caricato", zeek="non eseguito", zeek_tables={}, packets=0)
    else:
        save(job_id, mode="completa", status="in corso", sha256=digest, index="in attesa", zeek="in attesa", zeek_tables={}, packets=0)
        threading.Thread(target=run_job, args=(job_id, digest), daemon=True).start()
    return jobs[job_id]


@app.get("/api/jobs")
def list_jobs():
    return sorted(jobs.values(), key=lambda j: (DATA / j["id"]).stat().st_mtime, reverse=True)


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    job_dir(job_id)
    job = jobs[job_id]
    if job.get("mode") == "livelli" and job.get("sha256"):  # l'indice «pronto» dipende da ciò che è davvero caricato, non da un valore rimasto indietro
        work = job_dir(job_id) / job["sha256"][:16]
        job["index"] = "pronto" if layers.loaded(work) else "non caricato"
        real = layers.zeek_real(work)  # lo stesso vale per Zeek: conta il contenuto di zeek.duckdb, non lo stato scritto in job.json
        if real is not None and job.get("zeek") not in ("in corso", "errore"):
            job["zeek"] = "pronto" if real else "non eseguito"
            job["zeek_tables"] = real
    return jobs[job_id]


@app.delete("/api/jobs/{job_id}")
def delete_job(job_id: str, request: Request):
    folder = job_dir(job_id)
    if request.headers.get("x-pcap-analyzer") != "1" or jobs[job_id]["status"] == "in corso":
        raise HTTPException(409, "Analisi ancora in corso")
    cache.pop(job_id, None)
    layers.running.pop(job_id, None)
    remove_tree(folder)
    del jobs[job_id]
    cache.pop(job_id, None)
    for key in [k for k in memo if k[1] == job_id]:
        del memo[key]
    return {"ok": True}


def packet_overview(job_id: str) -> dict:
    """Panoramica ricavata dai soli pacchetti (modalità a livelli senza Zeek): stessa forma di quella di Zeek, conteggi in pacchetti."""
    out: dict = {"tables": [], "unit": "pacchetti"}
    with database(job_id, "packets") as db:
        have = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
        lo, hi = db.execute("SELECT min(ts), max(ts) FROM packets").fetchone()
        if lo is None:
            return out
        step = max((hi - lo) / 60, 1)
        found = {i: (n, sz) for i, n, sz in db.execute(
            "SELECT least(floor((ts - ?) / ?), 59)::INT, count(*), sum(length) FROM packets GROUP BY 1", [lo, step]).fetchall()}
        out["timeline"] = {"start": lo, "end": hi, "values": [found.get(i, (0, 0))[0] for i in range(60)],
                           "bytes": [int(found.get(i, (0, 0))[1] or 0) for i in range(60)]}
        for key, col in (("sources", "src_ip"), ("destinations", "dst_ip"), ("ports", "dst_port"), ("states", "transport")):
            if col in have and key != "states":
                out[key] = rows(db.execute(f"SELECT {col} AS value, count(*) AS n FROM packets WHERE {col} IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10"))
    return out


@app.get("/api/jobs/{job_id}/overview")
def overview(job_id: str):
    try:
        zdb = database(job_id, "zeek")
    except HTTPException:
        return packet_overview(job_id)  # senza Zeek la panoramica si ricava dai pacchetti
    with zdb as db:
        tables = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
        out = {"tables": sorted(tables)}
        if "zeek_conn" not in tables:
            return packet_overview(job_id)
        if "zeek_conn" in tables:
            cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
            lo, hi = db.execute("SELECT min(ts), max(ts) FROM zeek_conn").fetchone()
            if lo is not None:
                step = max((hi - lo) / 60, 1)
                size = bytes_sql(cols)
                found = {i: (n, s) for i, n, s in db.execute(
                    f"SELECT least(floor((ts - ?) / ?), 59)::INT, count(*), sum({size}) FROM zeek_conn GROUP BY 1",
                    [lo, step]).fetchall()}
                out["timeline"] = {"start": lo, "end": hi, "values": [found.get(i, (0, 0))[0] for i in range(60)]}
                if size != "0":
                    out["timeline"]["bytes"] = [int(found.get(i, (0, 0))[1] or 0) for i in range(60)]
            for key, col in (("sources", "id.orig_h"), ("destinations", "id.resp_h"),
                             ("ports", "id.resp_p"), ("states", "conn_state"), ("services", "service")):
                if col in cols:
                    out[key] = rows(db.execute(
                        f'SELECT "{col}" AS value, count(*) AS n FROM zeek_conn '
                        f'WHERE "{col}" IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10'))
        return out


@app.get("/api/jobs/{job_id}/logs/{table}")
def logs(job_id: str, table: str, q: str = "", page: int = 0, sort: str = "", desc: bool = False, direction: str = "",
         start: float | None = None, end: float | None = None):
    st = current_settings()
    with database(job_id, "zeek") as db:
        st.install(db)
        if table not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
            raise HTTPException(404, "Log non presente")
        cols = [r[0] for r in db.execute(f'DESCRIBE "{table}"').fetchall()]
        quoted = ['"' + c.replace('"', '""') + '"' for c in cols]
        where, params = "", []
        terms = q.split()
        if terms:  # tutte le parole devono comparire in qualche colonna
            text = "concat_ws(' ', " + ", ".join(f"CAST({c} AS VARCHAR)" for c in quoted) + ")"
            where = "WHERE " + " AND ".join(f"contains(lower({text}), ?)" for _ in terms)
            params = [t.lower() for t in terms]
        if direction and table == "zeek_conn" and "id.orig_h" in cols:
            clause = st.direction_where(direction, set(cols))
            if not clause:
                raise HTTPException(400, "Direzione non valida")
            where = f"{where} AND ({clause})" if where else f"WHERE {clause}"
        if "ts" in cols and (start is not None or end is not None):
            for clause, value in (("ts >= ?", start), ("ts <= ?", end)):
                if value is not None:
                    where = f"{where} AND {clause}" if where else f"WHERE {clause}"
                    params.append(value)
        order = f"ORDER BY {quoted[cols.index(sort)]} {'DESC' if desc else 'ASC'} NULLS LAST" if sort in cols else ""
        total = db.execute(f'SELECT count(*) FROM "{table}" {where}', params).fetchone()[0]
        result = db.execute(f'SELECT * FROM "{table}" {where} {order} LIMIT {PAGE} OFFSET ?',
                            params + [max(page, 0) * PAGE])
        data = json.loads(json.dumps(rows(result), default=str))
        if table == "zeek_conn" and "id.orig_h" in cols:  # verso rispetto al perimetro, solo per le righe mostrate
            for row in data:
                label, uncertain = st.direction(row.get("id.orig_h"), row.get("id.resp_h"), row.get("proto"), row.get("history"))
                row["direzione"] = label + ("?" if uncertain else "")
            cols = cols + ["direzione"]
        return {"columns": cols, "rows": data, "total": total, "page_size": PAGE}


# Servizi noti per porta: il filtro «servizio» dei pacchetti (non è un'analisi del contenuto: una porta dice cosa ci si aspetta, non cosa c'è dentro)
SERVICES = {"http": (80, 8080, 8000, 8008, 8888, 3128), "https": (443, 8443), "dns": (53, 5353), "ssh": (22,), "telnet": (23,), "ftp": (21, 20), "smtp": (25, 465, 587),
            "pop3": (110, 995), "imap": (143, 993), "smb": (445, 139), "rdp": (3389,), "ntp": (123,), "snmp": (161, 162), "dhcp": (67, 68), "tftp": (69,), "ldap": (389, 636),
            "syslog": (514,), "sip": (5060, 5061), "ipsec/ike": (500, 4500), "mqtt": (1883, 8883), "modbus": (502,), "s7comm": (102,), "dnp3": (20000,),
            "enip": (44818, 2222), "bacnet": (47808,), "opcua": (4840,)}


# Protocolli riconosciuti dal CONTENUTO del payload (livello 7), senza Zeek: schema sulle prime byte stampabili del pacchetto
CONTENT = {"http": r"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE) \S+ HTTP/|^HTTP/[0-9.]+ [0-9]{3}",
           "ssh": r"^SSH-[0-9.]+-", "ftp": r"^(220[ -]|USER |PASS |PASV|RETR |STOR |230 |331 |530 )", "smtp": r"^(EHLO |HELO |MAIL FROM:|RCPT TO:|DATA\r?$|250[ -]|220 .*(SMTP|ESMTP))",
           "smb": r"^.SMB", "telnet-testo": r"^(login:|Password:|Username:)", "sip": r"^(INVITE|REGISTER|OPTIONS|SIP/2.0) ", "pop3/imap": r"^(\+OK|\* OK|A[0-9]+ (LOGIN|OK)|USER |PASS )"}


@app.get("/api/services")
def services_list():
    return {"services": list(SERVICES), "extra": ["con payload (livello 7)"], "content": list(CONTENT)}


def data_folder(job_id: str) -> Path:
    return job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16]


def disk_cached(name: str):
    """Decoratore per gli endpoint che rileggono tutti i pacchetti: il risultato resta in memoria e su disco finché i dati e le impostazioni non cambiano."""
    def wrap(fn):
        @functools.wraps(fn)
        def inner(job_id: str):
            sig = data_sig(job_id)
            if sig == (None, None):
                return fn(job_id)
            key = [sig, current_settings().version]
            mem = ("disk", name, job_id)
            if mem in memo and memo[mem][0] == _norm_key(key):
                return memo[mem][1]
            out = diskcache.load(data_folder(job_id), name, key)
            if out is None:
                out = fn(job_id)
                diskcache.save(data_folder(job_id), name, key, out)
            memo[mem] = (_norm_key(key), out)
            return out
        return inner
    return wrap


def _norm_key(key) -> str:
    return json.dumps(key, default=str, sort_keys=True)


@app.get("/api/jobs/{job_id}/services-found")
@disk_cached("services_found")
def services_found(job_id: str):
    """Protocolli presenti nella cattura, in due elenchi separati: «scan» (porte + contenuto del livello 7, senza Zeek) e «zeek» (campo service di conn.log; None se Zeek non c'è)."""
    scan: list[dict] = []
    try:
        with database(job_id, "packets") as db:
            have = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
            if "src_port" in have:
                sel = ", ".join(f"count(*) FILTER (WHERE src_port IN ({','.join(str(int(p)) for p in (v if isinstance(v, tuple) else (v,)))}) "
                                f"OR dst_port IN ({','.join(str(int(p)) for p in (v if isinstance(v, tuple) else (v,)))}))" for v in SERVICES.values())
                counts = db.execute(f"SELECT {sel} FROM packets").fetchone()
                scan += [{"value": k, "label": f"{k} (porta)", "n": n} for k, n in zip(SERVICES, counts) if n]
            if db.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'l7'").fetchone()[0]:
                for name, rx in CONTENT.items():
                    n = db.execute("SELECT count(*) FROM l7 WHERE payload_len > 0 AND regexp_matches(payload_head, ?)", [rx]).fetchone()[0]
                    if n:
                        scan.append({"value": "payload:" + name, "label": f"{name} (contenuto)", "n": n})
                scan.append({"value": "payload", "label": "con payload", "n": db.execute("SELECT count(*) FROM l7 WHERE payload_len > 0").fetchone()[0]})
    except HTTPException:
        pass
    zeek = None
    try:
        with database(job_id, "zeek") as db:
            cols = conn_columns(db)
            if cols and "service" in cols:
                found: dict[str, int] = {}
                for value, n in db.execute("SELECT service, count(*) FROM zeek_conn WHERE service IS NOT NULL AND service <> '' GROUP BY 1").fetchall():
                    for part in str(value).split(","):
                        found[part] = found.get(part, 0) + n
                zeek = [{"value": k, "label": k, "n": n} for k, n in sorted(found.items(), key=lambda kv: -kv[1])]
    except HTTPException:
        zeek = None
    return {"scan": scan, "zeek": zeek}


@app.get("/api/jobs/{job_id}/packets")
def packets(job_id: str, ip: str = "", port: int | None = None, peer: str = "",
            sport: int | None = None, proto: str = "", start: float | None = None,
            end: float | None = None, mac: str = "", mac_peer: str = "", page: int = 0, service: str = "", zeek_service: str = ""):
    """Con ip+peer filtra una conversazione nei due sensi; altrimenti filtri liberi."""
    try:
        ip, peer = (str(ipaddress.ip_address(v)) if v else "" for v in (ip.strip(), peer.strip()))
    except ValueError:
        raise HTTPException(400, "Indirizzo IP non valido")
    cond, params = [], []
    if ip and peer:
        a, b = ["src_ip = ?", "dst_ip = ?"], ["dst_ip = ?", "src_ip = ?"]
        pa, pb = [ip, peer], [ip, peer]
        if proto in ("tcp", "udp") and sport is not None and port is not None:
            a += ["src_port = ?", "dst_port = ?"]
            b += ["dst_port = ?", "src_port = ?"]
            pa += [sport, port]
            pb += [sport, port]
        cond.append(f"(({' AND '.join(a)}) OR ({' AND '.join(b)}))")
        params += pa + pb
    else:
        if ip:
            cond.append("(src_ip = ? OR dst_ip = ?)")
            params += [ip, ip]
        if port is not None:
            cond.append("(src_port = ? OR dst_port = ?)")
            params += [port, port]
    if mac or mac_peer:
        mac, mac_peer = valid_mac(mac), valid_mac(mac_peer)
        if mac and mac_peer:  # conversazione tra due interfacce, nei due sensi
            cond.append("((eth_src = ? AND eth_dst = ?) OR (eth_src = ? AND eth_dst = ?))")
            params += [mac, mac_peer, mac_peer, mac]
        else:
            cond.append("(eth_src = ? OR eth_dst = ?)")
            params += [mac or mac_peer] * 2
    if service:
        if service == "payload":
            cond.append("frame IN (SELECT frame FROM l7 WHERE payload_len > 0)")
        elif service.startswith("payload:") and service[8:] in CONTENT:
            cond.append("frame IN (SELECT frame FROM l7 WHERE payload_len > 0 AND regexp_matches(payload_head, ?))")
            params.append(CONTENT[service[8:]])
        elif service in SERVICES:
            ports = tuple(SERVICES[service]) if isinstance(SERVICES[service], tuple) else (SERVICES[service],)
            marks = ",".join("?" * len(ports))
            cond.append(f"(src_port IN ({marks}) OR dst_port IN ({marks}))")
            params += list(ports) * 2
        else:
            raise HTTPException(400, "Servizio sconosciuto")
    if zeek_service:  # pacchetti delle connessioni che Zeek ha classificato con quel servizio (richiede Zeek)
        with database(job_id, "zeek") as zdb:
            zc = conn_columns(zdb)
            if not zc or "service" not in zc:
                raise HTTPException(409, "Zeek non ha prodotto il registro delle connessioni")
            tuples = zdb.execute('SELECT DISTINCT "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p" FROM zeek_conn '
                                 "WHERE list_contains(string_split(service, ','), ?) LIMIT 3000", [zeek_service]).fetchall()
        vals = []
        for a, ap, b, bp in tuples:  # dati non fidati: si validano prima di scriverli nella query
            try:
                vals.append(f"('{ipaddress.ip_address(a)}', {int(ap)}, '{ipaddress.ip_address(b)}', {int(bp)})")
            except (ValueError, TypeError):
                continue
        if not vals:
            cond.append("1 = 0")
        else:
            lst = ", ".join(vals)
            cond.append(f"((src_ip, src_port, dst_ip, dst_port) IN (VALUES {lst}) OR (dst_ip, dst_port, src_ip, src_port) IN (VALUES {lst}))")
    if proto in layers.NO_L4:  # senza livello 4 i pacchetti TCP/UDP si chiamano ip/6, ip/17: il filtro «tcp» li trova comunque
        cond.append("transport IN (?, ?)")
        params += [proto, layers.NO_L4[proto]]
        proto = None
    for clause, value in (("transport = ?", proto), ("ts >= ?", start), ("ts <= ?", end)):
        if value not in (None, ""):
            cond.append(clause)
            params.append(value)
    where = "WHERE " + " AND ".join(cond) if cond else ""
    with database(job_id, "packets") as db:
        have = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
        has_eth = "eth_src" in have
        if (mac or mac_peer) and not has_eth:
            raise HTTPException(409, "Indice creato da una versione precedente: ricarica il PCAP")
        if service.startswith("payload") and not db.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'l7'").fetchone()[0]:
            raise HTTPException(409, "Il filtro «con payload» usa il livello 7: caricalo da «Livelli»")
        if service and not service.startswith("payload") and "src_port" not in have:
            raise HTTPException(409, "Il filtro per servizio usa le porte (livello 4 o 7)")
        total = db.execute(f"SELECT count(*) FROM packets {where}", params).fetchone()[0]
        data = rows(db.execute(
            "SELECT frame, ts, length, src_ip, src_port, dst_ip, dst_port, transport, tcp_flags, icmp_type, arp_op"
            + (", eth_src, eth_dst" if has_eth else "") + ", file_offset, caplen, linktype " +
            f"FROM packets {where} ORDER BY frame LIMIT {PAGE} OFFSET ?", params + [max(page, 0) * PAGE]))
        layered = jobs[job_id].get("mode") == "livelli"
        if layered:  # a livelli il TTL è un dato del livello 3: senza L3 caricato la colonna resta vuota
            ttls = {}
            if db.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'l3'").fetchone()[0] and data:
                ttls = dict(db.execute("SELECT frame, ttl FROM l3 WHERE frame BETWEEN ? AND ?", [data[0]["frame"], data[-1]["frame"]]).fetchall())
            for p in data:
                p["ttl"] = ttls.get(p["frame"])
    with database(job_id, "packets") as db3:  # protocollo di livello 7 delle righe della pagina: dal contenuto (se L7 caricato), altrimenti dalla porta
        heads = {}
        if data and db3.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'l7'").fetchone()[0]:
            marks = ",".join("?" * len(data))
            heads = dict(db3.execute(f"SELECT frame, payload_head FROM l7 WHERE payload_len > 0 AND frame IN ({marks})", [p["frame"] for p in data]).fetchall())
    for p in data:
        label = ""
        head = heads.get(p["frame"])
        if head:
            label = next((n for n, rx in CONTENT.items() if re.search(rx, head)), "")
        if not label and p.get("src_port") is not None:
            label = next((f"{n}?" for n, v in SERVICES.items() if p["src_port"] in (v if isinstance(v, tuple) else (v,)) or p["dst_port"] in (v if isinstance(v, tuple) else (v,))), "")
        p["l7"] = label
    try:  # il TTL non è nell'indice: si legge dal pcap solo per le righe della pagina
        with (job_dir(job_id) / "capture.pcap").open("rb") as f:
            for p in ([] if layered else data):
                if p.get("file_offset") is not None and p.get("transport") != "arp":
                    f.seek(p["file_offset"])
                    p["ttl"] = reader.ip_ttl(f.read(min(p.get("caplen") or 80, 80)), p.get("linktype"))
    except OSError:
        pass
    for p in data:
        for k in ("file_offset", "caplen", "linktype"):
            p.pop(k, None)
    present = {}
    if not total:  # nessun risultato: si dice quali protocolli ci sono davvero nel file, così non sembra che manchino dati
        with database(job_id, "packets") as db2:
            present = dict(db2.execute("SELECT coalesce(transport, '(non IP)'), count(*) FROM packets GROUP BY 1 ORDER BY 2 DESC LIMIT 8").fetchall())
    return {"rows": data, "total": total, "page_size": PAGE, "limit": FLOW_LIMIT, "present": present}


@app.get("/api/jobs/{job_id}/wifi")
def wifi_summary(job_id: str):
    """Reti Wi-Fi viste nella cattura (beacon/probe response), eventi di deautenticazione/EAPOL e SSID cercati dai client."""
    with database(job_id, "packets") as db:
        if not db.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'wifi'").fetchone()[0]:
            return {"networks": [], "events": {}, "probes": []}
        nets = rows(db.execute(
            "SELECT bssid, any_value(ssid) ssid, any_value(channel) channel, any_value(security) security, any_value(ciphers) ciphers, "
            "any_value(group_cipher) group_cipher, any_value(akm) akm, max(pmf) pmf, max(wps) wps, count(*) frames, min(ts) first, max(ts) last "
            "FROM wifi WHERE kind IN ('beacon', 'probe_resp') GROUP BY bssid ORDER BY frames DESC LIMIT 200"))
        events = {k: n for k, n in db.execute("SELECT kind, count(*) FROM wifi GROUP BY kind").fetchall()}
        probes = rows(db.execute("SELECT sa, list(DISTINCT ssid)[1:10] ssids, count(*) frames FROM wifi WHERE kind = 'probe_req' AND ssid <> '' "
                                 "GROUP BY sa ORDER BY frames DESC LIMIT 30"))
    return {"networks": nets, "events": events, "probes": probes}


def packet_text(job_id: str, frame: int) -> tuple[str, dict]:
    """Dissezione tshark di un singolo pacchetto e i suoi campi principali (indirizzi, protocollo, porte)."""
    with database(job_id, "packets") as db:
        cols = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
        extra = ", eth_src, eth_dst" if "eth_src" in cols else ""
        row = db.execute("SELECT ts, length, file_offset, caplen, linktype, src_ip, dst_ip, src_port, dst_port, transport"
                         f"{extra} FROM packets WHERE frame = ?", [frame]).fetchone()
        info_cols = ["ts", "length", "file_offset", "caplen", "linktype", "src_ip", "dst_ip", "src_port", "dst_port", "transport"] + (["eth_src", "eth_dst"] if extra else [])
    if not row:
        raise HTTPException(404, "Pacchetto non trovato")
    info = dict(zip(info_cols, row))
    with tempfile.TemporaryDirectory() as tmp:
        mini = Path(tmp) / "one.pcap"
        reader.write_subset(job_dir(job_id) / "capture.pcap", [row[:5]], mini)
        try:
            res = subprocess.run([engine.find_tshark(), "-n", "-r", str(mini), "-V", "-x"],
                                 capture_output=True, timeout=30)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            raise HTTPException(500, str(exc))
    if res.returncode:
        raise HTTPException(500, res.stderr.decode(errors="replace")[-500:])
    return res.stdout.decode(errors="replace"), {k: info.get(k) for k in ("src_ip", "dst_ip", "src_port", "dst_port", "transport", "eth_src", "eth_dst")}


@app.get("/api/jobs/{job_id}/packets/{frame}")
def packet_detail(job_id: str, frame: int):
    """Estrae il singolo pacchetto per posizione e lo fa dissezionare a tshark."""
    text, info = packet_text(job_id, frame)
    return {"text": text, "info": info}


@app.post("/api/jobs/{job_id}/packets/{frame}/explain")
def packet_explain(job_id: str, frame: int, request: Request, body: dict):
    """Spiegazione con l'IA di un singolo pacchetto (anche Wi-Fi o senza IP), a partire dalla dissezione di tshark."""
    require_header(request)
    text, info = packet_text(job_id, frame)
    try:
        return {"answer": ai.explain_packet(frame, text, str(body.get("model", "")))}
    except ai.AIError as exc:
        raise HTTPException(503, str(exc))


cache: dict[str, dict] = {}
ai_state: dict[str, dict] = {}


def current_settings() -> settings.State:
    """Perimetro e host fidati correnti; le regole SQL leggono il perimetro da findings.PERIM."""
    st = settings.state()
    findings.use_settings(st)
    return st


def data_sig(job_id: str) -> tuple:
    """Firma dei file di dati (dimensione e data di packets.duckdb e zeek.duckdb): se cambia, i risultati in cache sono vecchi.
    Serve in modalità a livelli: un livello caricato mentre un calcolo era in corso non deve lasciare problemi vecchi in cache."""
    folder = job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16]
    out = []
    for n in ("packets", "zeek"):
        try:
            stt = (folder / f"{n}.duckdb").stat()
            out.append((stt.st_mtime_ns, stt.st_size))
        except OSError:
            out.append(None)
    return tuple(out)


def has_data(job_id: str) -> bool:
    """A livelli: c'è almeno un livello caricato o Zeek pronto? Senza dati nulla di ciò che deriva dal traffico (YARA, mappe, anomalie) deve comparire."""
    if jobs[job_id].get("mode") != "livelli":
        return True
    work = job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16]
    return bool(layers.loaded(work)) or jobs[job_id].get("zeek") == "pronto"


def _loaded_levels(job_id: str) -> set:
    return set(layers.loaded(job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16]))


def has_ip_data(job_id: str) -> bool:
    """Gli indirizzi IP e le relazioni tra host esistono solo con il livello 3 (o Zeek): con il solo livello 2 si hanno MAC e ARP."""
    if jobs[job_id].get("mode") != "livelli":
        return True
    return jobs[job_id].get("zeek") == "pronto" or "L3" in _loaded_levels(job_id)


def has_files_data(job_id: str) -> bool:
    """I file (e quindi YARA) si ricavano da Zeek oppure dai pacchetti con livelli 3, 4 e 7 insieme."""
    if jobs[job_id].get("mode") != "livelli":
        return True
    return jobs[job_id].get("zeek") == "pronto" or {"L3", "L4", "L7"} <= _loaded_levels(job_id)


def get_findings(job_id: str) -> dict:
    ready = jobs[job_id].get("index") == "pronto"
    with db_lock:
        st = current_settings()
        sig = data_sig(job_id)
        entry = cache.get(job_id)
        if entry is None or entry[0] != ready or entry[1] != st.version or (len(entry) > 3 and entry[3] != sig):  # i pacchetti, Zeek e il perimetro cambiano i risultati
            path = job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16] / "packets.duckdb" if ready else None
            if path:
                try:  # analisi vecchie: aggiunge i riscontri sugli attacchi web
                    engine.ensure_web_hits(job_dir(job_id) / "capture.pcap", path)
                except Exception:
                    pass
            saved = diskcache.load(data_folder(job_id), "findings", [ready, st.version, data_sig(job_id), intel.version()])
            if saved is not None:  # stessi dati e stesso perimetro di una sessione precedente: nessun ricalcolo
                cache[job_id] = (ready, st.version, saved, data_sig(job_id))
            else:
              with database(job_id, "zeek") as db:
                st.install(db)
                try:
                    cache[job_id] = (ready, st.version, findings.detect(db, path), data_sig(job_id))
                    diskcache.save(data_folder(job_id), "findings", [ready, st.version, cache[job_id][3], intel.version()], cache[job_id][2])
                finally:
                    try:
                        db.execute("DETACH DATABASE IF EXISTS pk")
                    except duckdb.Error:
                        pass
        stored_rules = groups.load()
        base = cache[job_id][2]
        extra = fascicolo.manual_items(job_dir(job_id)) + (yarascan.problems(job_dir(job_id), yara_cfg()) if has_files_data(job_id) else [])
        if extra:  # problemi segnalati dall'analista: dopo la cache, come le regole di gruppo
            rank = {s: i for i, s in enumerate(fascicolo.SEVERITIES)}
            base = {**base, "items": sorted(base["items"] + extra, key=lambda f: rank.get(f["severity"], 9))}
        result = triage.apply(base, triage.load(job_dir(job_id)), st.is_trusted,
                              lambda f: groups.find(stored_rules, findings.kind(f), f.get("src")))
    for f in result["items"]:
        f.setdefault("kind", findings.kind(f))  # la pagina Problemi raggruppa a tendina i problemi dello stesso tipo
        if f.get("src_zone") == "esterno" or f.get("dst_zone") == "esterno":  # feed IOC e reputazioni già in cache (nessuna richiesta di rete)
            f["intel"] = intel.notes(*[ip for ip, z in ((f.get("src"), f.get("src_zone")), (f.get("dst"), f.get("dst_zone"))) if z == "esterno"])
    result["settings"] = st.data
    if jobs[job_id].get("mode") == "livelli":
        try:
            result["not_run"] = layers.not_run(job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16])
        except Exception:
            result["not_run"] = []
    return result


def _sequences_text(job_id: str) -> str:
    import behaviors_api
    try:
        return behaviors_api.sequences_text(sys.modules[__name__], job_id)
    except Exception as exc:  # senza dati dei pacchetti: lo si dice all'IA invece di fallire
        return f"Sequenze non disponibili: {getattr(exc, 'detail', exc)}"


def findings_ready(job_id: str) -> bool:
    """True se i problemi sono già calcolati (memoria o disco): si possono leggere senza attendere."""
    try:
        ready = jobs[job_id].get("index") == "pronto"
        st = current_settings()
        sig = data_sig(job_id)
        entry = cache.get(job_id)
        if entry is not None and entry[0] == ready and entry[1] == st.version and (len(entry) <= 3 or entry[3] == sig):
            return True
        return diskcache.load(data_folder(job_id), "findings", [ready, st.version, sig, intel.version()]) is not None
    except Exception:
        return False


def active_items(job_id: str) -> list[dict]:
    """Problemi non scartati come falsi positivi: quelli che contano per IA, report e mappe."""
    return triage.active(get_findings(job_id))


def search_rows(job_id: str, table: str, text: str, limit: int = 15) -> list[dict]:
    table = table.strip().lower()
    if table != "packets":
        known = list(jobs.get(job_id, {}).get("zeek_tables", {}))
        table = table if table.startswith("zeek_") else "zeek_" + table  # "dns" -> "zeek_dns"
        if known and table not in known:
            raise ValueError(f"tabella inesistente; disponibili: {', '.join(known)}")
        words = text.split()
        found = logs(job_id, table, q=text)["rows"][:limit]
        if not found and len(words) > 1:  # il modello a volte mette troppe parole: si prova ognuna
            for word in words:
                found += logs(job_id, table, q=word)["rows"][:limit // len(words) + 1]
        return found[:limit]
    if table == "packets":  # problemi trovati sui pacchetti: il testo è l'IP
        try:
            return packets(job_id, ip=(text.split() or [""])[0])["rows"][:limit]
        except HTTPException:
            return []
    return logs(job_id, table, q=text)["rows"][:limit]


def need_l7(job_id: str) -> None:
    """In modalità a livelli il payload è il livello 7: finché non lo carichi non si legge (nemmeno da Zeek o dal pcap)."""
    job = jobs.get(job_id) or {}
    if job.get("mode") == "livelli" and "L7" not in layers.loaded(job_dir(job_id) / job.get("sha256", "-")[:16]):
        raise HTTPException(409, "Il payload è il livello 7: apri «Livelli» e caricalo (nel livello 4 ci sono porte e flag, non il contenuto)")


def zeek_conn_row(job_id: str, uid: str) -> dict | None:
    """Riga di zeek_conn per uid; None se Zeek non c'è, non ha prodotto conn.log o non conosce quel flusso (niente errori interni)."""
    try:
        with database(job_id, "zeek") as db:
            if not conn_columns(db):
                return None
            found = rows(db.execute("SELECT * FROM zeek_conn WHERE uid = ? LIMIT 1", [uid]))
    except (HTTPException, duckdb.Error):
        return None
    return found[0] if found else None


def session_payload(job_id: str, uid: str) -> dict:
    found = [c] if (c := zeek_conn_row(job_id, uid)) else []
    if not found:
        raise HTTPException(404, "Sessione non presente in conn.log (Zeek non applicato o non ha visto questo flusso)")
    with database(job_id, "packets") as db:
        try:
            return payloads.extract(db, job_dir(job_id) / "capture.pcap", found[0])
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            raise HTTPException(500, str(exc))


def flow_payload(job_id: str, ip: str, peer: str, proto: str = "", port: int | None = None) -> list[dict]:
    """Payload di una conversazione tra due host, per qualsiasi protocollo: TCP/UDP dalle sessioni di Zeek
    (le tre più grandi), ICMP direttamente dai pacchetti (compresi i frammenti IP)."""
    need_l7(job_id)
    proto = (proto or "").lower()
    out: list[dict] = []
    if proto in ("", "tcp", "udp"):
        uids: list = []
        try:
            zdb = database(job_id, "zeek")
        except HTTPException:
            zdb = None  # Zeek non applicato (o non pronto)
        if zdb is not None:
            with zdb as db:
                cols = conn_columns(db)
                if cols:
                    cond = ['((("id.orig_h" = ? AND "id.resp_h" = ?) OR ("id.orig_h" = ? AND "id.resp_h" = ?)))', "proto IN ('tcp', 'udp')"]
                    params = [ip, peer, peer, ip]
                    if proto:
                        cond[1] = "proto = ?"
                        params.append(proto)
                    if port is not None:
                        cond.append('("id.orig_p" = ? OR "id.resp_p" = ?)')
                        params += [port, port]
                    uids = [r[0] for r in db.execute(f"SELECT uid FROM zeek_conn WHERE {' AND '.join(cond)} "
                                                     f"ORDER BY {bytes_sql(cols)} DESC LIMIT 3", params).fetchall()]
        for uid in uids:
            try:
                out.append(session_payload(job_id, uid))
            except HTTPException as exc:
                out.append({"uid": uid, "notes": [str(exc.detail)], "streams": [], "industrial": []})
        if not uids:  # senza Zeek (o senza quella sessione nei suoi log) il payload si ricostruisce dai pacchetti del livello 7
            try:
                with database(job_id, "packets") as pdb:
                    for conn in payloads.conns_from_packets(pdb, ip, peer, proto, port):
                        try:
                            item = payloads.extract(pdb, job_dir(job_id) / "capture.pcap", conn)
                        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
                            item = {"uid": conn["uid"], "notes": [str(exc)], "streams": [], "industrial": []}
                        item.setdefault("notes", []).append("Sessione ricostruita direttamente dai pacchetti (non serve Zeek).")
                        out.append(item)
            except HTTPException as exc:
                if zdb is None:
                    out.append({"uid": "-", "notes": [str(exc.detail)], "streams": [], "industrial": []})
            except (OSError, duckdb.Error) as exc:
                out.append({"uid": "-", "notes": [f"Lettura dei pacchetti non riuscita: {exc}"], "streams": [], "industrial": []})
    if proto in ("", "icmp"):
        try:
            with database(job_id, "packets") as db:
                icmp = payloads.extract_icmp(db, job_dir(job_id) / "capture.pcap", ip, peer)
            if proto == "icmp" or icmp["streams"] or not out:
                out.append(icmp)
        except HTTPException:
            out.append({"uid": "-", "notes": ["Indice dei pacchetti non pronto: i payload ICMP non sono ancora leggibili."],
                        "streams": [], "industrial": []})
        except (OSError, duckdb.Error) as exc:
            out.append({"uid": "-", "notes": [f"Lettura dei pacchetti non riuscita: {exc}"], "streams": [], "industrial": []})
    if proto not in ("", "tcp", "udp", "icmp"):
        out.append({"uid": "-", "notes": [f"Estrazione del payload non disponibile per il protocollo {proto}."], "streams": [], "industrial": []})
    if not out:
        out.append({"uid": "-", "notes": ["Nessuna sessione trovata tra questi due host."], "streams": [], "industrial": []})
    return out


def flow_args(ip: str, peer: str, proto: str, port) -> tuple:
    ip, peer = valid_host(ip), valid_host(peer)
    try:
        port = int(port) if port not in (None, "") else None
    except (TypeError, ValueError):
        raise HTTPException(400, "Porta non valida")
    return ip, peer, str(proto or "").lower()[:10], port


@app.get("/api/jobs/{job_id}/flow-payload")
def flow_payload_api(job_id: str, ip: str, peer: str, proto: str = "", port: str = "", depth: int = 0):
    payloads.depth_var.set(max(0, min(depth, payloads.MAX_DEPTH)))  # quanto in profondità leggere: «carica altri» aumenta il livello
    return flow_payload(job_id, *flow_args(ip, peer, proto, port))


@app.post("/api/jobs/{job_id}/flow-payload/explain")
def flow_payload_explain(job_id: str, request: Request, body: dict):
    require_header(request)
    args = flow_args(str(body.get("ip", "")), str(body.get("peer", "")), str(body.get("proto", "")), body.get("port"))
    try:
        return {"answer": ai.explain_payload(flow_payload(job_id, *args), str(body.get("model", "")))}
    except ai.AIError as exc:
        raise HTTPException(503, str(exc))


def l2_payload(job_id: str, mac: str, peer: str = "") -> list[dict]:
    """Problemi di livello 2 / Wi-Fi (solo MAC): non hanno sessioni TCP, quindi si leggono tre frame campione
    (primo, centrale, ultimo) con la dissezione di tshark ridotta."""
    cond, params = "(eth_src = ? OR eth_dst = ?)", [mac, mac]
    if peer:
        cond = "((eth_src = ? AND eth_dst = ?) OR (eth_src = ? AND eth_dst = ?))"
        params = [mac, peer, peer, mac]
    try:
        with database(job_id, "packets") as db:
            total = db.execute(f"SELECT count(*) FROM packets WHERE {cond}", params).fetchone()[0]
            frames = [r[0] for r in db.execute(
                f"SELECT frame FROM (SELECT frame, row_number() OVER (ORDER BY frame) rn FROM packets WHERE {cond}) "
                f"WHERE rn IN (1, ?, ?) ORDER BY frame", params + [max(1, total // 2), max(1, total)]).fetchall()]
    except HTTPException:
        return [{"uid": "-", "notes": ["Indice dei pacchetti non pronto: i frame non sono ancora leggibili."], "streams": [], "industrial": []}]
    if not frames:
        return [{"uid": "-", "notes": ["Nessun frame trovato per questi MAC."], "streams": [], "industrial": []}]
    streams = []
    for frame in frames:
        try:
            raw = ai.relabel(packet_text(job_id, frame)[0], frame)
            hit = re.search(r"^(Radiotap Header|IEEE 802\.11|Ethernet II)", raw, re.M)
            body = ai.packet_digest(raw[hit.start():] if hit else raw, 1500)
            text = f"Frame {frame}\n" + body
        except HTTPException as exc:
            text = f"non leggibile: {exc.detail}"
        streams.append({"direction": f"frame {frame}", "bytes": len(text), "frames": [frame], "indicators": [], "text": text})
    return [{"uid": f"L2 {mac}", "client": mac, "server": peer or "(tutti)", "proto": "802.11/Ethernet", "streams": streams,
             "industrial": [], "notes": [f"{total} frame in totale; qui {len(frames)} frame campione (primo, centrale, ultimo)."]}]


def host_payload(job_id: str, ip: str, top: int = 3, port=None, proto: str = "") -> list[dict]:
    """Payload di un HOST senza dover conoscere con chi parlava: le conversazioni più importanti (prima quelle dei suoi problemi, poi quelle con più byte)."""
    ip = valid_host(ip)
    picks: list[tuple] = []
    for f in active_items(job_id):
        flt = f.get("packet_filter") or {}
        if ip in (f.get("src"), f.get("dst")) and (f.get("src") and f.get("dst")):
            peer = f["dst"] if f.get("src") == ip else f["src"]
            key = (peer, flt.get("port") if isinstance(flt.get("port"), int) else None, str(flt.get("proto") or "").lower())
            if key not in picks and is_ip(peer):
                picks.append(key)
    picks = picks[:2]
    want_proto = (proto or "").lower()
    try:
        with database(job_id, "packets") as db:
            cond = "transport IN ('tcp', 'udp')" if want_proto not in ("tcp", "udp") else f"transport = '{want_proto}'"
            params: list = [ip, ip, ip]
            extra = ""
            if port is not None:
                extra = " AND (src_port = ? OR dst_port = ?)"
                params += [port, port]
            rows = db.execute("SELECT CASE WHEN src_ip = ? THEN dst_ip ELSE src_ip END AS peer, transport, "
                              "CASE WHEN src_ip = ? THEN dst_port ELSE src_port END AS rport, sum(length) AS b FROM packets "
                              f"WHERE (src_ip = ? OR dst_ip = ?) AND {cond} AND src_ip IS NOT NULL AND dst_ip IS NOT NULL{extra} "
                              "GROUP BY 1, 2, 3 ORDER BY b DESC LIMIT 12", [ip, ip, ip, ip] + params[3:]).fetchall()
    except (HTTPException, duckdb.Error):
        rows = []
    for peer, tr, rport, _b in rows:
        key = (peer, int(rport) if rport is not None else None, tr)
        if peer and key not in picks and not any(p[0] == peer and p[1] == key[1] for p in picks):
            picks.append(key)
    out: list[dict] = []
    for peer, rport, tr in picks[:top]:
        items = flow_payload(job_id, ip, peer, tr or want_proto, rport if rport is not None else port)
        for it in items:
            it.setdefault("notes", []).insert(0, f"Conversazione {ip} ↔ {peer}" + (f" porta {rport}" if rport else "") + " scelta tra le più rilevanti dell'host")
        out += items
    if not out:
        out.append({"uid": "-", "notes": [f"Nessuna conversazione TCP/UDP con dati trovata per {ip}: controlla che l'IP sia nella cattura."], "streams": [], "industrial": []})
    return out


def read_payload(job_id: str, reference: str) -> list[dict]:
    """reference = ID di un problema (P3, M1), uid Zeek, un IP (le sue conversazioni principali) oppure {ip, peer, ...}."""
    need_l7(job_id)
    if isinstance(reference, dict) and reference.get("ip") and not reference.get("peer"):
        port = reference.get("porta")
        return host_payload(job_id, reference["ip"], port=int(port) if str(port or "").isdigit() else None, proto=str(reference.get("protocollo") or ""))
    if isinstance(reference, str) and is_ip(reference.strip()):
        return host_payload(job_id, reference.strip())
    if isinstance(reference, dict):  # l'IA indica una conversazione: ip + peer (+ porta, protocollo)
        port = reference.get("porta")
        return flow_payload(job_id, reference["ip"], reference["peer"], str(reference.get("protocollo") or "").lower(),
                            int(port) if str(port or "").isdigit() else None)
    reference = reference.strip()
    items = get_findings(job_id)["items"]
    match = next((f for f in items if f["id"] == reference.upper()), None)
    if not match and (not reference or not re.fullmatch(r"[CF][A-Za-z0-9]{16,17}", reference)):
        # non è un ID né un uid: una parola del problema («xss») o niente = il problema più grave che combacia
        words = [w for w in re.split(r"\W+", reference.lower()) if len(w) > 1]
        pool = [f for f in items if not triage.excluded(f)] or items
        hits = [f for f in pool if all(w in " ".join(str(f.get(k) or "") for k in ("title", "category", "meaning")).lower() for w in words)]
        found = hits if words else pool  # parole senza riscontri: non è un problema, si tratta come uid
        match = found[0] if found else None
    flt = (match or {}).get("packet_filter") or {}
    if match and not match["uids"] and flt.get("ip") and flt.get("peer"):  # problemi sui pacchetti (ICMP, manuali)
        return flow_payload(job_id, flt["ip"], flt["peer"], flt.get("proto", ""), flt.get("port"))
    if match and not match["uids"] and flt.get("mac"):  # problemi di livello 2 / Wi-Fi
        return l2_payload(job_id, flt["mac"], flt.get("mac_peer", ""))
    uids = match["uids"] if match else [reference]
    out = []
    for uid in uids[:3]:
        try:
            out.append(session_payload(job_id, uid))
        except HTTPException as exc:
            saved = yarascan.load_results(job_dir(job_id))["flows"].get(uid) or {}
            conn = saved.get("conn") or {}
            if saved.get("src") and saved.get("dst"):  # senza Zeek: la conversazione si rilegge dai pacchetti (L7), con le porte salvate dal riscontro se ci sono
                p = conn.get("resp_p")
                out += flow_payload(job_id, saved["src"], saved["dst"], str(conn.get("proto") or ""), int(p) if isinstance(p, int) else None)
            else:
                out.append({"uid": uid, "notes": [str(exc.detail)], "streams": [], "industrial": []})
    if not out:
        out.append({"uid": "-", "notes": ["Questo problema non ha sessioni collegate."], "streams": [], "industrial": []})
    return out


@app.get("/api/jobs/{job_id}/payload")
def payload_api(job_id: str, ref: str, depth: int = 0):
    payloads.depth_var.set(max(0, min(depth, payloads.MAX_DEPTH)))
    return read_payload(job_id, ref)


@app.post("/api/jobs/{job_id}/payload/explain")
def explain_api(job_id: str, body: dict, request: Request):
    require_header(request)
    try:
        return {"answer": ai.explain_payload(read_payload(job_id, str(body.get("ref", ""))), str(body.get("model", "")))}
    except ai.AIError as exc:
        raise HTTPException(503, str(exc))


def ai_file(job_id: str) -> Path:
    return job_dir(job_id) / "ai.json"


def ai_result(job_id: str) -> dict:
    if job_id in ai_state:
        return ai_state[job_id]
    path = ai_file(job_id)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"status": "assente"}


def require_header(request: Request) -> None:
    if request.headers.get("x-pcap-analyzer") != "1":
        raise HTTPException(403, "Richiesta non valida")


@app.get("/api/jobs/{job_id}/findings")
def findings_api(job_id: str):
    return get_findings(job_id)


@app.put("/api/jobs/{job_id}/triage/{key}")
def set_triage(job_id: str, key: str, request: Request, body: dict):
    """Valutazione dell'analista su un problema: status (confermato/falso_positivo/da_verificare/"") e nota."""
    require_header(request)
    if not any(f["key"] == key for f in get_findings(job_id)["items"]):
        raise HTTPException(404, "Problema non trovato")
    try:
        with lock:
            entry = triage.set_entry(job_dir(job_id), key, str(body.get("status") or ""), str(body.get("note") or ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    for memo_key in [k for k in memo if k[1] == job_id]:  # i riepiloghi dipendono dai problemi attivi
        del memo[memo_key]
    return {"key": key, "triage": entry, "counts": get_findings(job_id)["counts"]}


LAYOUT_FILE = ai.MODE_FILE.parent / "ui_layout.json"
PANEL_IDS = ("chat", "ideas", "quick", "analysis", "levels", "anon", "outbox")


def clean_layout(data) -> dict:
    """Disposizione dei pannelli dell'Assistente IA: righe («main» e «bottom») di gruppi affiancati, ognuno con le sue schede."""
    data = data if isinstance(data, dict) else {}
    if "zones" in data and "rows" not in data:  # formato precedente: sinistra / centro / destra / basso
        zones, sizes, active = data.get("zones") or {}, data.get("sizes") or {}, data.get("active") or {}
        weight = {"left": sizes.get("left", 340), "center": 600, "right": sizes.get("right", 440)}
        data = {"rows": {"main": [{"tabs": zones.get(k) or [], "active": active.get(k, ""), "size": weight[k]} for k in ("left", "center", "right")],
                         "bottom": [{"tabs": zones.get("bottom") or [], "active": active.get("bottom", ""), "size": 600}]},
                "bottomH": sizes.get("bottom"), "home": {p: ("bottom" if z == "bottom" else "main") for p, z in (data.get("home") or {}).items()}}
    rows, seen = {}, set()
    source = data.get("rows") if isinstance(data.get("rows"), dict) else {}
    for row in ("main", "bottom"):
        groups = []
        for g in source.get(row, []) if isinstance(source.get(row), list) else []:
            if not isinstance(g, dict):
                continue
            tabs = []
            for panel in g.get("tabs") or []:
                if panel in PANEL_IDS and panel not in seen:
                    seen.add(panel)
                    tabs.append(panel)
            if tabs:
                size = g.get("size")
                groups.append({"tabs": tabs, "active": g.get("active") if g.get("active") in tabs else tabs[0],
                               "size": float(size) if isinstance(size, (int, float)) and 80 <= size <= 4000 else 400.0})
        rows[row] = groups[:6]
    bottom_h, height = data.get("bottomH"), data.get("height")
    return {"rows": rows, "bottomH": int(bottom_h) if isinstance(bottom_h, (int, float)) and 140 <= bottom_h <= 900 else 240,
            "height": int(height) if isinstance(height, (int, float)) and 300 <= height <= 3000 else 0,
            "home": {p: z for p, z in (data.get("home") or {}).items() if p in PANEL_IDS and z in ("main", "bottom")}}


def layout_store() -> dict:
    try:
        data = json.loads(LAYOUT_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if "rows" in data or "zones" in data:  # file di una versione precedente: un solo profilo, vale per entrambi
        return {"locale": clean_layout(data), "cloud": clean_layout(data)}
    return {k: clean_layout(v) for k, v in data.items() if k in ("locale", "cloud") and isinstance(v, dict)}


@app.get("/api/ui/layout")
def ui_layout(engine: str = "locale"):
    """Disposizione dei pannelli: un profilo per «IA locale» e uno per «IA cloud»."""
    return layout_store().get("cloud" if engine == "cloud" else "locale", {})


@app.put("/api/ui/layout")
def ui_layout_set(request: Request, body: dict, engine: str = "locale"):
    require_header(request)
    layout = clean_layout(body)
    store = layout_store()
    store["cloud" if engine == "cloud" else "locale"] = layout
    LAYOUT_FILE.write_text(json.dumps(store), encoding="utf-8")
    return layout


@app.get("/api/ai/mode")
def ai_mode():
    return {"light": ai._load_light(), "ignored": cloud.active(), "timeout": ai.TIMEOUT_LIGHT if ai._load_light() else ai.TIMEOUT}


@app.put("/api/ai/mode")
def ai_mode_set(request: Request, body: dict):
    require_header(request)
    ai.set_light(bool(body.get("light")))
    return ai_mode()


def need_engine(engine: str) -> None:
    """Sceglie il motore della richiesta; la scheda «IA cloud» non deve mai ripiegare in silenzio sul motore locale."""
    ai.use(engine)
    if engine == "cloud" and not cloud.ready():
        raise HTTPException(400, "IA cloud non configurata: servono chiave API e consenso nelle Impostazioni")


def cloud_call(fn, *args):
    try:
        return fn(*args)
    except cloud.CloudError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/ai/cloud")
def ai_cloud():
    return cloud.public()


@app.put("/api/ai/cloud")
def ai_cloud_set(request: Request, body: dict):
    require_header(request)
    return cloud_call(cloud.update, body)


@app.post("/api/ai/cloud/models")
def ai_cloud_models(request: Request):
    require_header(request)
    return {"models": cloud_call(cloud.list_models)}


@app.post("/api/ai/cloud/test")
def ai_cloud_test(request: Request):
    require_header(request)
    return cloud_call(cloud.test)


@app.post("/api/ai/cloud/preview")
def ai_cloud_preview(request: Request, body: dict):
    """Mostra come verrebbe anonimizzato un testo, senza inviare nulla a nessuno."""
    require_header(request)
    return cloud_call(cloud.preview, str(body.get("text") or ""))


@app.get("/api/ai/cloud/outbox")
def cloud_outbox(light: bool = False):
    return cloud_call(cloud.outbox, light)


@app.get("/api/ai/cloud/outbox/{entry_id}")
def cloud_outbox_entry(entry_id: str):
    return cloud_call(cloud.outbox_entry, entry_id)


@app.post("/api/ai/cloud/outbox/clear")
def cloud_outbox_clear(request: Request):
    require_header(request)
    cloud.clear_log()
    return {"ok": True}


@app.post("/api/ai/cloud/outbox/{entry_id}")
def cloud_outbox_decide(entry_id: str, body: dict, request: Request):
    require_header(request)
    hide = [str(w) for w in body.get("hide", []) if isinstance(w, str)][:20] if isinstance(body.get("hide"), list) else None
    return cloud_call(cloud.decide, entry_id, body.get("action") == "approve", hide, bool(body.get("rest")))


@app.get("/api/ai/cloud/last")
def ai_cloud_last():
    return {"requests": cloud.last_requests(), "mapped": cloud.mapping_size()}


@app.post("/api/ai/cloud/reset")
def ai_cloud_reset(request: Request):
    """Svuota la mappatura della sessione attiva: gli stessi dati avranno falsi diversi."""
    require_header(request)
    return cloud.forget()


@app.get("/api/ai/cloud/session")
def ai_cloud_session():
    return cloud_call(cloud.session_status)


@app.post("/api/ai/cloud/session")
def ai_cloud_session_do(request: Request, body: dict):
    """Gestione delle sessioni di anonimizzazione: use, save (copia con nome), password, merge, delete."""
    require_header(request)
    action, name, password = str(body.get("action", "")), str(body.get("name", "")), str(body.get("password") or "")
    if action == "use":
        return cloud_call(cloud.session_use, name, password)
    if action == "save":
        return cloud_call(cloud.session_save_as, name, password or None)
    if action == "password":
        return cloud_call(cloud.session_set_password, password or None)
    if action == "merge":
        return cloud_call(cloud.session_merge, name, password)
    if action == "delete":
        return cloud_call(cloud.session_delete, name)
    raise HTTPException(400, "Azione non valida")


@app.post("/api/jobs/{job_id}/ai/cloud/session")
def ai_cloud_job_session(job_id: str, request: Request):
    """Con «una sessione per analisi» attiva, aprendo l'analisi si usa la sua mappatura (stessi falsi di sempre)."""
    require_header(request)
    job_dir(job_id)
    if not cloud.load().get("per_job", True):
        return cloud_call(cloud.session_status)
    return cloud_call(cloud.session_for_job, job_id)


@app.post("/api/ai/cloud/import")
def ai_cloud_import(request: Request, body: dict):
    """Elenco da CSV/TXT → righe per le parole da anonimizzare (non salva: lo fa «Salva»)."""
    require_header(request)
    mode = str(body.get("mode", "word"))
    return cloud_call(cloud.import_terms, str(body.get("existing") or ""), str(body.get("text") or ""),
                      mode if mode in ("word", "name", "plain") else "word", bool(body.get("split_words")))


@app.get("/api/settings")
def get_settings():
    st = current_settings()
    return {**st.data, "scan_min": findings.SCAN_MIN, "scan_out": findings.SCAN_OUT, "version": st.version, "custom": st.custom}


@app.put("/api/settings")
def put_settings(request: Request, body: dict):
    """Salva perimetro e host fidati. I risultati si ricalcolano da soli alla prossima lettura (Zeek non si rifà)."""
    require_header(request)
    try:
        with db_lock:
            st = settings.save(body.get("perimeter", []), body.get("trusted", []), body["scan_min"] if "scan_min" in body else "keep",
                               body["scan_out"] if "scan_out" in body else "keep",
                               body["exposed"] if "exposed" in body else "keep", body["outbound"] if "outbound" in body else "keep",
                               body["watch"] if "watch" in body else "keep")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    findings.use_settings(st)
    cache.clear()
    memo.clear()
    return {**st.data, "scan_min": findings.SCAN_MIN, "scan_out": findings.SCAN_OUT, "version": st.version, "custom": st.custom,
            "notes": getattr(st, "notes", [])}


def packet_directions(job_id: str, st: settings.State) -> dict | None:
    """Pacchetti e byte per direzione (inbound/outbound/interna/esterna/altro) dall'indice dei pacchetti: serve senza Zeek.
    TCP/UDP seguono il verso della SESSIONE (client → server, vedi flowdir); il resto (ICMP, ARP…) il verso del pacchetto,
    classificando le coppie di IP distinte (al massimo 300.000, le più frequenti)."""
    import flowdir
    try:
        with database(job_id, "packets") as db:
            if not {"src_ip", "dst_ip", "length"} <= {r[0] for r in db.execute("DESCRIBE packets").fetchall()}:
                return None
            oriented = flowdir.directions(db, st, pk="packets")
            rest = "WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL" + (" AND (transport IS NULL OR transport NOT IN ('tcp', 'udp'))" if oriented else "")
            pairs = db.execute(f"SELECT src_ip, dst_ip, count(*), sum(length) FROM packets {rest} GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 300000").fetchall()
    except HTTPException:
        return None
    packets, size = dict.fromkeys(settings.LABELS, 0), dict.fromkeys(settings.LABELS, 0)
    for label, n in ((oriented or {}).get("packets") or {}).items():
        packets[label] += n
        size[label] += (oriented["bytes"] or {}).get(label, 0)
    for src, dst, n, b in pairs:
        label = st.direction(src, dst)[0]
        packets[label] += n
        size[label] += int(b or 0)
    return {"packets": packets, "bytes": size}


@app.get("/api/jobs/{job_id}/directions")
@disk_cached("directions")
def directions(job_id: str):
    """Quante connessioni sono inbound/outbound/interne/esterne col perimetro attuale (per verificarlo)."""
    st = current_settings()
    try:
        zdb = database(job_id, "zeek")
    except HTTPException:
        zdb = None
    if zdb is None or "zeek_conn" not in {r[0] for r in zdb.execute("SHOW TABLES").fetchall()}:
        if zdb is not None:
            zdb.close()
        found = packet_directions(job_id, st)  # senza log di Zeek: dai pacchetti (livelli 3 caricato)
        if found is None:
            return {"total": 0, "counts": {}, "uncertain": 0, "custom": st.custom}
        return {"total": sum(found["packets"].values()), "counts": found["packets"], "bytes": found["bytes"], "uncertain": 0, "custom": st.custom, "unit": "pacchetti"}
    with zdb as db:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
        st.install(db)
        counts = {label: db.execute(f"SELECT count(*) FROM zeek_conn WHERE {st.direction_where(label)}").fetchone()[0]
                  for label in settings.LABELS}
        unsure = db.execute(f"SELECT count(*) FROM zeek_conn WHERE {st.direction_where('incerta', cols)}").fetchone()[0]
        total = db.execute("SELECT count(*) FROM zeek_conn").fetchone()[0]
    return {"total": total, "counts": counts, "uncertain": unsure, "custom": st.custom}


def packet_servers(job_id: str, st: settings.State) -> tuple[list[dict], list[dict]]:
    """(server nel perimetro che rispondono a client esterni, host del perimetro che escono verso l'esterno) letti dai pacchetti con il verso dei flussi."""
    import flowdir
    try:
        with database(job_id, "packets") as db:
            servers = flowdir.servers(db, st, pk="packets")
            out = flowdir.outgoing(db, st, pk="packets")
    except HTTPException:
        return [], []
    return servers, out


@app.get("/api/jobs/{job_id}/direction-quality")
@disk_cached("direction_quality")
def direction_quality(job_id: str):
    """Con quali prove si è deciso chi è client e chi server nei flussi dei pacchetti (handshake, indicazioni tue, porte, primo pacchetto)."""
    import flowdir
    st = current_settings()
    try:
        with database(job_id, "packets") as db:
            q = flowdir.quality(db, st, pk="packets")
    except HTTPException:
        q = None
    return q or {"available": False}


@app.get("/api/jobs/{job_id}/perimeter-suggestions")
@disk_cached("perimeter_suggestions")
def perimeter_suggestions(job_id: str):
    """Da questa analisi: chi riceve sessioni dall'esterno (server esposti, con tutte le porte rilevate), chi esce verso internet e chi sembra scansionare
    dall'esterno. Usa i log di Zeek se ci sono e i pacchetti (con il verso dei flussi) altrimenti o in aggiunta."""
    st = current_settings()
    exposed, going_out, scanners = [], [], []
    try:
        zdb = database(job_id, "zeek")
    except HTTPException:
        zdb = None
    if zdb is not None:
        with zdb as db:
            if "zeek_conn" in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
                st.install(db)
                ok = "conn_state NOT IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR')"
                failed = "conn_state IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR')"
                inbound, outbound = st.direction_where("inbound"), st.direction_where("outbound")
                exposed = [{"ip": ip, "port": p, "proto": pr, "n": n, "sources": s, "from": "Zeek"} for ip, p, pr, n, s in db.execute(
                    f'SELECT "id.resp_h", "id.resp_p", proto, count(*), count(DISTINCT "id.orig_h") FROM zeek_conn WHERE {inbound} AND {ok} '
                    "AND proto IN ('tcp', 'udp') GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 400").fetchall()]
                going_out = [{"ip": ip, "n": n, "targets": t} for ip, n, t in db.execute(
                    f'SELECT "id.orig_h", count(*), count(DISTINCT "id.resp_h") FROM zeek_conn WHERE {outbound} AND {ok} GROUP BY 1 ORDER BY 2 DESC LIMIT 100').fetchall()]
                scanners = db.execute(f'SELECT "id.orig_h", count(DISTINCT "id.resp_p"), count(DISTINCT "id.resp_h"), count(*) FROM zeek_conn '
                                      f"WHERE {inbound} AND {failed} GROUP BY 1 HAVING count(DISTINCT \"id.resp_p\") >= 20 OR count(DISTINCT \"id.resp_h\") >= 20 "
                                      "ORDER BY 4 DESC LIMIT 10").fetchall()
    servers, outgoing = packet_servers(job_id, st)
    seen = {(r["ip"], r["port"], r["proto"]) for r in exposed}
    exposed += [{**r, "from": "pacchetti"} for r in servers if (r["ip"], r["port"], r["proto"]) not in seen]
    known = {r["ip"] for r in going_out}
    going_out += [{**r, "from": "pacchetti"} for r in outgoing if r["ip"] not in known]
    for r in exposed:
        r["listed"] = st.is_exposed(r["ip"], r["port"])
    return {"exposed": exposed,
            "outbound": [{**r, "listed": st.outbound.contains(r["ip"])} for r in going_out],
            "scanners": [{"ip": ip, "ports": p, "hosts": h, "n": n, "listed": st.is_trusted(ip)} for ip, p, h, n in scanners]}


@app.post("/api/jobs/{job_id}/triage-similar")
def set_triage_similar(job_id: str, request: Request, body: dict):
    """Applica la stessa valutazione a tutti i problemi dello stesso tipo (e, se richiesto, della stessa sorgente)."""
    require_header(request)
    items = get_findings(job_id)["items"]
    base = next((f for f in items if f["key"] == str(body.get("key", ""))), None)
    if not base:
        raise HTTPException(404, "Problema non trovato")
    same_source = bool(body.get("same_source", True))
    kind = findings.kind(base)
    keys = [f["key"] for f in items if findings.kind(f) == kind and (not same_source or f["src"] == base["src"])]
    try:
        with lock:
            triage.set_many(job_dir(job_id), keys, str(body.get("status") or ""), str(body.get("note") or ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    memo.clear()
    return {"changed": len(keys), "kind": kind, "counts": get_findings(job_id)["counts"]}


# ---------- fascicolo dell'indagine, regole di gruppo e dossier host ----------

def case_data(job_id: str) -> dict:
    return fascicolo.build(active_items(job_id), fascicolo.load(job_dir(job_id)), current_settings().role)


@app.get("/api/jobs/{job_id}/case")
def case_api(job_id: str):
    return json.loads(json.dumps(case_data(job_id), default=str))


def _attack_l2(job_id: str) -> dict | None:
    """Dati di livello 2 per la mappa (MAC, collegamenti, VLAN); None se il livello 2 non è caricato."""
    try:
        base = dict(layer2(job_id, 300))
    except Exception:
        return None
    base["vlans"] = {}
    try:
        with database(job_id, "packets") as db:
            if "l2" in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
                for mac, vlan in db.execute("SELECT DISTINCT eth_src, vlan FROM l2 WHERE vlan IS NOT NULL AND eth_src IS NOT NULL LIMIT 5000").fetchall():
                    base["vlans"].setdefault(mac, []).append(int(vlan))
    except Exception:
        pass
    return base


def _anomalies(job_id: str) -> dict | None:
    """Anomalie statistiche sull'indice dei pacchetti (funziona senza Zeek); in cache finché i dati non cambiano."""
    key = ("anomaly", job_id, data_sig(job_id))
    if key not in memo:
        import anomaly
        try:
            saved = diskcache.load(data_folder(job_id), "anomalies", list(key[2]))
            if saved is not None:
                memo[key] = saved
            else:
                with database(job_id, "packets") as db:
                    memo[key] = anomaly.analyze(db)
                diskcache.save(data_folder(job_id), "anomalies", list(key[2]), memo[key])
        except HTTPException:
            memo[key] = {"available": False, "reason": "indice dei pacchetti non caricato"}
    return memo[key]


def host_roles(job_id: str, ips) -> dict:
    """Per ogni IP: zona (mio/esterno), ruolo dichiarato (host in uscita, server esposto…) e se risulta un attaccante, cioè un IP esterno che nei problemi
    scansiona o attacca (o è nell'elenco «IP sospetti»). Serve ai grafici per evidenziarlo."""
    st = current_settings()
    try:
        sus = findings.suspects(active_items(job_id))
    except HTTPException:
        sus = {}
    out = {}
    for ip in ips:
        z = "mio" if st.is_mine(ip) else ("esterno" if st.is_external(ip) else "altro")
        role = st.role(ip)
        bad = ip in sus or role == "sospetto"
        out[ip] = {"zone": z, "role": role, "attacker": bad, "why": sus[ip][1] if ip in sus else ("nell'elenco «IP sospetti»" if role == "sospetto" else "")}
    return out


@app.get("/api/jobs/{job_id}/anomalies")
def anomalies(job_id: str):
    an = _anomalies(job_id)
    if not an or not an.get("available"):
        return an
    ips = {h["ip"] for h in an.get("hosts", [])} | set((an.get("evolution") or {}).get("hosts", [])) | set((an.get("series") or {}).keys())
    return {**an, "who": host_roles(job_id, ips)}


@app.get("/api/jobs/{job_id}/host-card")
def host_card(job_id: str, ip: str):
    """Scheda unica di un host per il pannello laterale: ruolo, problemi, anomalia statistica, MAC e VLAN."""
    if not fascicolo.valid_ip(ip):
        raise HTTPException(400, "Indirizzo IP non valido")
    items = active_items(job_id)
    case = fascicolo.build(items, fascicolo.load(job_dir(job_id)), current_settings().role)
    actor = next((x for x in case["actors"] if x["ip"] == ip), None)
    rank = {s: i for i, s in enumerate(findings.SEVERITIES)}
    mine = sorted((f for f in items if ip in (f.get("src"), f.get("dst"))), key=lambda f: (rank.get(f.get("severity"), 9), f.get("first") or 0))
    an = _anomalies(job_id) or {}
    anomaly = next((h for h in an.get("hosts", []) if h["ip"] == ip), None)
    l2 = _attack_l2(job_id) or {}
    macs = [{"mac": m["mac"], "vlans": sorted(l2.get("vlans", {}).get(m["mac"], []))} for m in l2.get("macs", []) if ip in [i["ip"] for i in m.get("ips", [])]]
    st = current_settings()
    zone = "mio" if st.is_mine(ip) else ("esterno" if st.is_external(ip) else "altro")
    net_role = st.role(ip)
    return json.loads(json.dumps({
        "zone": zone, "net_role": net_role, "where": zone + (" · " + findings.ROLE_NAME[net_role] if net_role else ""),
        "ip": ip, "role": case["roles"].get(actor["role"], actor["role"]) if actor else "", "score": actor["score"] if actor else 0,
        "first": actor["first"] if actor else None, "last": actor["last"] if actor else None, "phases": list(actor["phases"]) if actor else [],
        "note": actor["note"] if actor else "", "kinds": actor["kinds"] if actor else {},
        "problems": [{"id": f["id"], "severity": f.get("severity"), "title": f["title"], "first": f.get("first"), "as": "origine" if f.get("src") == ip else "bersaglio"} for f in mine[:12]],
        "problem_count": len(mine), "anomaly": anomaly, "macs": macs, "ti": intel.describe(intel.hits([ip]).get(ip, []))}, default=str))


@app.get("/api/jobs/{job_id}/attack-map")
def attack_map(job_id: str):
    """Mappa d'attacco: host e frecce da problemi attivi, prove dell'analista e ipotesi dell'IA (stesso modello del Fascicolo)."""
    import attackmap
    if not has_data(job_id):  # nessun livello caricato: nulla da disegnare (le prove salvate tornano quando si ricaricano i dati)
        return {"empty": True, "reason": "Nessun livello caricato: apri «Livelli» e carica almeno il livello 3 per costruire la mappa.", "nodes": [], "edges": [], "roles": {}, "phases": [],
                "evidence": {}, "l2": {"available": False, "macs": [], "links": []}, "tmin": None, "tmax": None,
                "anomalies": {"available": False, "reason": "", "limits": [], "hosts": [], "bucket": None}, "campaigns": {"campaigns": [], "of": {}, "note": ""}, "hypotheses": []}
    items = active_items(job_id)
    case = fascicolo.build(items, fascicolo.load(job_dir(job_id)), current_settings().role)
    hidden = []
    if not has_ip_data(job_id) and case.get("evidence"):  # note e ipotesi dell'IA parlano di IP: senza livello 3 non si mostrano
        hidden.append(f"{len(case['evidence'])} prove salvate (note, ipotesi dell'IA)")
        case = {**case, "evidence": []}
    if not has_files_data(job_id):
        n = len(yarascan.problems(job_dir(job_id), yara_cfg()))
        if n:
            hidden.append(f"{n} riscontri YARA salvati")
    data = attackmap.build(items, case, _attack_l2(job_id), _anomalies(job_id))
    st = current_settings()
    for n in data.get("nodes", []):  # dove sta l'host rispetto al perimetro e che ruolo gli hai dato (host in uscita, server esposto…)
        z = "mio" if st.is_mine(n["id"]) else ("esterno" if st.is_external(n["id"]) else "altro")
        n["zone"], n["net_role"] = z, st.role(n["id"])
        n["where"] = z + (" · " + findings.ROLE_NAME[n["net_role"]] if n["net_role"] else "")
    data["hidden"] = hidden
    import campaigns
    data["campaigns"] = campaigns.build(data)
    for h in data.get("hypotheses", []):  # a quale campagna appartengono gli host dell'ipotesi
        h["campaign"] = data["campaigns"]["of"].get(h["src"]) or data["campaigns"]["of"].get(h["dst"]) or ""  # attaccanti collegati con la prova di ogni collegamento, vittime e fasi in ordine di tempo
    return json.loads(json.dumps(data, default=str))


hypo_runs: dict = {}  # job_id → stato dell'ultima richiesta di ipotesi (in memoria: la richiesta gira in un thread e sopravvive al cambio di scheda)


def _hypo_run(job_id: str, request: Request, body: dict, n: int) -> None:
    import hypo
    st = hypo_runs[job_id]
    try:
        data = attack_map(job_id)
        known = {x["id"] for x in data.get("nodes", [])}
        shown = {(e["source"], e["target"]) for e in data.get("edges", []) if e.get("origin") == "regola"}
        reply = chat_api(job_id, {"engine": str(body.get("engine") or "locale"), "model": str(body.get("model") or ""),
                                  "messages": [{"role": "user", "content": hypo.prompt(n, shown)}]}, request)
        answer = str(reply.get("answer", ""))
        res = hypo.parse(answer, known, shown, n)
        old = {(tuple(e.get("ips", [])[:2]), e.get("title")) for e in fascicolo.load(job_dir(job_id)).get("evidence", []) if e.get("kind") == "ia"}
        saved = 0
        with lock:
            for h in res["hypotheses"]:
                conf = h["confidence"] if h.get("confidence_stated", True) else "confidenza non indicata"
                title = f"{h['what']} ({conf})"
                if ((h["src"], h["dst"]), title) in old:
                    continue
                fascicolo.add_evidence(job_dir(job_id), "ia", title, f"{h['why']}\nIpotesi dell'IA, {conf}, non confermata.", "", [h["src"], h["dst"]])
                saved += 1
        res["saved"] = saved
        res["answer_empty"] = not res["parsed"] and "nessuna ipotesi" in answer.lower()
        res["unparsed"] = not res["parsed"] and not res["answer_empty"]
        res["answer_head"] = answer[:300] if res["unparsed"] else ""  # per capire cosa ha risposto un modello che non rispetta il formato
        st.update(status="pronto", result=res, finished=time.time())
    except HTTPException as exc:
        st.update(status="errore", error=str(exc.detail), finished=time.time())
    except Exception as exc:  # noqa: BLE001
        st.update(status="errore", error=f"{type(exc).__name__}: {exc}", finished=time.time())


def _hypo_state(job_id: str) -> dict:
    st = dict(hypo_runs.get(job_id) or {"status": ""})
    if st.get("status") == "in corso":
        st["elapsed"] = round(time.time() - st["started"])
    return st


@app.post("/api/jobs/{job_id}/case/ai-hypotheses")
def case_ai_hypotheses(job_id: str, request: Request, body: dict):
    """Avvia in background la richiesta di ipotesi all'IA (la risposta si legge con GET: la scheda può essere cambiata nel frattempo)."""
    require_header(request)
    if not has_ip_data(job_id):
        raise HTTPException(400, "Servono i dati degli IP (livello 3): carica prima il livello.")
    with lock:
        if (hypo_runs.get(job_id) or {}).get("status") == "in corso":
            return _hypo_state(job_id)
        hypo_runs[job_id] = {"status": "in corso", "started": time.time(), "engine": str(body.get("engine") or "locale")}
    n = max(1, min(int(body.get("max") or 6), 8))
    threading.Thread(target=_hypo_run, args=(job_id, request, body, n), daemon=True).start()
    return _hypo_state(job_id)


@app.get("/api/jobs/{job_id}/case/ai-hypotheses")
def case_ai_hypotheses_state(job_id: str):
    return _hypo_state(job_id)


@app.put("/api/jobs/{job_id}/case/role")
def case_role(job_id: str, request: Request, body: dict):
    require_header(request)
    try:
        with lock:
            fascicolo.set_role(job_dir(job_id), str(body.get("ip", "")), str(body.get("role") or ""), str(body.get("note") or ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@app.post("/api/jobs/{job_id}/case/evidence")
def case_add(job_id: str, request: Request, body: dict):
    """Salva nel fascicolo una nota, una risposta dell'IA, un'analisi di payload o un dossier."""
    require_header(request)
    ips = body.get("ips") if isinstance(body.get("ips"), list) else []
    try:
        with lock:
            return fascicolo.add_evidence(job_dir(job_id), str(body.get("kind") or "nota"), str(body.get("title") or ""),
                                          str(body.get("text") or ""), str(body.get("ref") or ""), ips, get_findings(job_id)["items"])
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.delete("/api/jobs/{job_id}/case/evidence/{eid}")
def case_delete(job_id: str, eid: str, request: Request):
    require_header(request)
    with lock:
        if not fascicolo.delete_evidence(job_dir(job_id), eid):
            raise HTTPException(404, "Prova non trovata")
    return {"ok": True}


@app.put("/api/jobs/{job_id}/case/step")
def case_step(job_id: str, request: Request, body: dict):
    require_header(request)
    try:
        with lock:
            fascicolo.set_done(job_dir(job_id), str(body.get("ip", "")), str(body.get("step", "")), bool(body.get("done")))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@app.get("/api/rules")
def rules_get():
    return {"rules": groups.load()}


@app.put("/api/rules")
def rules_put(request: Request, body: dict):
    require_header(request)
    try:
        with lock:
            saved = groups.save(body.get("rules"))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    memo.clear()
    return {"rules": saved}


@app.post("/api/jobs/{job_id}/rule")
def rule_from_problem(job_id: str, request: Request, body: dict):
    """Crea una regola di gruppo dal problema indicato: scope = tipo | sorgente | rete (/24 della sorgente)."""
    require_header(request)
    base = next((f for f in get_findings(job_id)["items"] if f["key"] == str(body.get("key", ""))), None)
    if not base:
        raise HTTPException(404, "Problema non trovato")
    scope, src = str(body.get("scope") or "tipo"), ""
    if scope in ("sorgente", "rete"):
        if not base.get("src"):
            raise HTTPException(400, "Questo problema non ha una sorgente")
        src = base["src"]
        if scope == "rete":
            ip = ipaddress.ip_address(src)
            src = str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))
    elif scope != "tipo":
        raise HTTPException(400, "Ambito non valido")
    try:
        with lock:
            current = groups.load()
            kind = findings.kind(base)
            current = [r for r in current if not (r["kind"] == kind and r["src"] == src)]
            saved = groups.save(current + [{"kind": kind, "src": src, "status": str(body.get("status") or ""),
                                            "note": str(body.get("note") or "")}])
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    memo.clear()
    return {"rules": saved, "kind": kind, "src": src, "counts": get_findings(job_id)["counts"]}


def actor_of(job_id: str, ip: str) -> dict | None:
    return next((a for a in case_data(job_id)["actors"] if a["ip"] == ip), None)


def host_dossier(job_id: str, ip: str, with_payload: bool = False) -> dict:
    items = active_items(job_id)
    stored = fascicolo.load(job_dir(job_id))
    if ":" in ip and not is_ip(ip):  # indirizzo MAC / BSSID
        ready = jobs[job_id].get("index") == "pronto"
        with quick_db(job_id) as db:
            return dossier.build_mac(db, ip, items, stored, ready,
                                     (lambda ref: ai.compact(read_payload(job_id, ref), 2000)) if with_payload else None)
    actor = next((a for a in fascicolo.build(items, stored, current_settings().role)["actors"] if a["ip"] == ip), None)
    tables = list(jobs[job_id].get("zeek_tables", {}))
    with quick_db(job_id) as db:
        pk = timeline.packet_summary(db, ip, "pk.packets") if jobs[job_id].get("index") == "pronto" else None
        out = dossier.build(db, ip, tables, items, actor, stored, current_settings().direction, pk,
                            (lambda ref: ai.compact(read_payload(job_id, ref), 700)) if with_payload else None)
    if with_payload and not out.get("payload"):  # nessun problema con sessioni collegate: si leggono le conversazioni principali dell'host
        try:
            out["payload"] = [{"id": "host", "title": f"conversazioni principali di {ip}", "text": ai.compact(host_payload(job_id, ip, top=2), 1400)}]
        except Exception as exc:
            out["payload"] = [{"id": "host", "title": f"conversazioni di {ip}", "text": f"non disponibile: {exc}"}]
    return out


def valid_mac(text: str) -> str:
    text = (text or "").strip().lower().replace("-", ":")
    if text and not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", text):
        raise HTTPException(400, "MAC non valido")
    return text


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip())
        return True
    except ValueError:
        return False


def valid_host(ip: str) -> str:
    """Identificatore di un dossier: indirizzo IP oppure MAC (aa:bb:cc:dd:ee:ff)."""
    text = (ip or "").strip()
    if is_ip(text):
        return str(ipaddress.ip_address(text))
    mac = text.lower().replace("-", ":")
    if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
        return mac
    raise HTTPException(400, "Indirizzo IP o MAC non valido")


def chat_dossier(job_id: str, ident: str) -> str:
    """Dossier per la chat: dati dell'host + payload + esito delle sessioni con i suoi interlocutori + comportamenti nel tempo."""
    try:
        ident = valid_host(ident)
        d = host_dossier(job_id, ident, with_payload=is_ip(ident))
        text = dossier.as_text(d, 2600)
        if not is_ip(ident):
            return text
        extra = []
        peers_ = [p["peer"] for p in (d.get("contacted") or [])[:3]] + [p["peer"] for p in (d.get("contacted_by") or [])[:2]]
        peers_ += [x["other"] for x in (d.get("chronology") or []) if x.get("other") and is_ip(str(x["other"]))][:4]  # senza Zeek: gli interlocutori dei suoi problemi
        try:
            with quick_db(job_id) as db:
                names = correlate.tables_of(db)
                for peer in dict.fromkeys(peers_):
                    for g in sessions.summarize(db, ident, peer, names, limit=2) + sessions.summarize(db, peer, ident, names, limit=1):
                        extra.append("Sessione: " + g["text"])
        except Exception:
            pass
        bs = behavior_story_data(job_id)
        extra.append(behavior_story.host_text(bs, ident, 1800))
        return (text + "\n" + "\n".join(extra[:8]))[:5200]
    except HTTPException as exc:
        return f"Identificatore non valido ({exc.detail}): usa un indirizzo IP o un MAC aa:bb:cc:dd:ee:ff."


@app.get("/api/jobs/{job_id}/dossier/{ip}")
def dossier_api(job_id: str, ip: str, payload: bool = False):
    return dossier.to_json(host_dossier(job_id, valid_host(ip), payload))


@app.post("/api/jobs/{job_id}/dossier/{ip}/ai")
def dossier_ai(job_id: str, ip: str, request: Request, body: dict | None = None):
    """Conclusione dell'IA scritta a partire dal dossier già raccolto (con payload)."""
    require_header(request)
    ip = valid_host(ip)
    try:
        text = dossier.as_text(host_dossier(job_id, ip, True))
        return {"answer": ai.conclude_host(ip, text, str((body or {}).get("model", "")), fascicolo.memory_text(case_data(job_id), 900))}
    except ai.AIError as exc:
        raise HTTPException(503, str(exc))


# ---------- problemi segnalati dall'analista ----------

def conversation_stats(job_id: str, flt: dict) -> dict:
    """Pacchetti, byte e dimensione media dei pacchetti che corrispondono al filtro (indice pronto)."""
    cond, params = [], []
    ip, peer = flt.get("ip"), flt.get("peer")
    if ip and peer:
        cond.append("((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?))")
        params += [ip, peer, peer, ip]
    elif ip:
        cond.append("(src_ip = ? OR dst_ip = ?)")
        params += [ip, ip]
    mac, mac2 = flt.get("mac"), flt.get("mac_peer")
    if mac and mac2:
        cond.append("((eth_src = ? AND eth_dst = ?) OR (eth_src = ? AND eth_dst = ?))")
        params += [mac, mac2, mac2, mac]
    elif mac or mac2:
        cond.append("(eth_src = ? OR eth_dst = ?)")
        params += [mac or mac2] * 2
    if flt.get("proto"):
        cond.append("transport = ?")
        params.append(flt["proto"])
    if flt.get("port") is not None:
        cond.append("(src_port = ? OR dst_port = ?)")
        params += [flt["port"]] * 2
    try:
        with database(job_id, "packets") as db:
            r = db.execute("SELECT count(*), coalesce(sum(length), 0), coalesce(round(avg(length)), 0), min(ts), max(ts) FROM packets "
                           + ("WHERE " + " AND ".join(cond) if cond else ""), params).fetchone()
    except (HTTPException, duckdb.Error):
        return {}
    return {"packets": r[0], "bytes": int(r[1]), "avg_len": int(r[2]), "first": r[3], "last": r[4]}


@app.post("/api/jobs/{job_id}/problems")
def problem_create(job_id: str, request: Request, body: dict):
    """Segnala un problema che le regole non hanno rilevato: compare con id M1, M2… e si valuta come gli altri."""
    require_header(request)
    try:
        flt = fascicolo.clean_problem(body)["filter"]
        stats = conversation_stats(job_id, flt) if flt else {}
        with lock:
            made = fascicolo.add_problem(job_dir(job_id), body, (stats.get("packets") or 1, stats.get("first"), stats.get("last")))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    memo.clear()
    return next(f for f in get_findings(job_id)["items"] if f["id"] == f"M{made['n']}")


@app.delete("/api/jobs/{job_id}/problems/{mid}")
def problem_delete(job_id: str, mid: str, request: Request):
    require_header(request)
    with lock:
        if not fascicolo.delete_problem(job_dir(job_id), mid):
            raise HTTPException(404, "Problema manuale non trovato")
    memo.clear()
    return {"ok": True}


@app.post("/api/jobs/{job_id}/problem-draft")
def problem_draft(job_id: str, request: Request, body: dict):
    """Bozza di problema per una conversazione: con regole semplici, oppure con l'IA (ai=true). L'analista rivede e salva."""
    require_header(request)
    return make_draft(job_id, body)


def make_draft(job_id: str, body: dict) -> dict:
    mac, mac2 = valid_mac(str(body.get("mac", ""))), valid_mac(str(body.get("mac_peer", "")))
    if (mac or mac2) and not (body.get("ip") or body.get("peer")):  # solo livello 2: interfacce, senza indirizzi IP
        proto = str(body.get("proto") or "").lower()
        if proto not in fascicolo.PROTOS:
            raise HTTPException(400, "Protocollo non valido")
        flt = {"mac": mac, "mac_peer": mac2, **({"proto": proto} if proto else {})}
        flt = {k: v for k, v in flt.items() if v}
        stats = conversation_stats(job_id, flt)
        d = fascicolo.draft_l2(stats, mac, mac2, proto)
        result = {"draft": d, "source": "regole", "stats": stats}
        if body.get("ai"):
            facts = json.dumps({"statistiche": stats, "mac_a": mac, "mac_b": mac2, "protocollo": proto or "qualsiasi"})
            try:
                proposed = ai.draft_problem(facts, mac or mac2, mac2 if mac else "", str(body.get("hint") or ""), str(body.get("model", "")))
                proposed["filter"], proposed["src"], proposed["dst"], proposed["origin"] = d["filter"], "", "", "ia"
                fascicolo.clean_problem(proposed)
                result["draft"], result["source"] = proposed, "ia"
            except (ai.AIError, ValueError) as exc:
                result["ai_error"] = str(exc)
        return result
    ip, peer, proto, port = flow_args(str(body.get("ip", "")), str(body.get("peer", "")), str(body.get("proto", "")), body.get("port"))
    if proto not in fascicolo.PROTOS:
        raise HTTPException(400, "Protocollo non valido")
    flt = {"ip": ip, "peer": peer, **({"proto": proto} if proto else {}), **({"port": port} if port is not None else {})}
    try:
        flow = flow_payload(job_id, ip, peer, proto, port)
    except HTTPException as exc:
        if exc.status_code != 409:
            raise
        flow = [{"uid": "-", "notes": [str(exc.detail)], "streams": [], "industrial": []}]  # senza L7 la bozza usa solo le statistiche dei pacchetti
    stats = conversation_stats(job_id, flt)
    result = {"draft": fascicolo.draft(flow, stats, ip, peer, proto), "source": "regole", "stats": stats}
    result["draft"]["filter"] = {**result["draft"]["filter"], **({"port": port} if port is not None else {})}
    if body.get("ai"):
        facts = json.dumps({"statistiche": stats, "payload": ai.compact(flow, 3500)}, default=str)
        try:
            proposed = ai.draft_problem(facts, ip, peer, str(body.get("hint") or ""), str(body.get("model", "")))
            proposed["filter"], proposed["src"], proposed["dst"] = result["draft"]["filter"], ip, peer
            proposed["origin"] = "ia"
            fascicolo.clean_problem(proposed)  # se l'IA ha scritto valori non validi si resta sulla bozza a regole
            result["draft"], result["source"] = proposed, "ia"
        except (ai.AIError, ValueError) as exc:
            result["ai_error"] = str(exc)
    return result


@app.get("/api/jobs/{job_id}/host/{ip}")
def host_timeline(job_id: str, ip: str, types: str = "", offset: int = 0, limit: int = timeline.PAGE, desc: bool = False):
    """Cronologia di un host: log Zeek + problemi in ordine di tempo, con riepilogo di connessioni e pacchetti."""
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(400, "Indirizzo IP non valido")
    limit, offset = min(max(limit, 1), 500), max(offset, 0)
    wanted = {t for t in types.split(",") if re.fullmatch(r"[a-z0-9_]{1,30}", t)}
    tables = list(jobs[job_id].get("zeek_tables", {}))
    items = active_items(job_id)
    with quick_db(job_id) as db:
        data = timeline.build(db, ip, tables, items, wanted or None, offset, limit, desc, current_settings().direction)
        data["summary"] = {"connections": timeline.connection_summary(db, ip), "packets": None}
        if jobs[job_id].get("index") == "pronto":
            data["summary"]["packets"] = timeline.packet_summary(db, ip, "pk.packets")
            if not data["summary"]["connections"]:  # senza Zeek: stesso riepilogo, dai pacchetti
                data["summary"]["connections"] = timeline.packet_connection_summary(db, ip, "pk.packets")
        data["problems"] = [{"id": f["id"], "severity": f["severity"], "title": f["title"]}
                            for f in items if ip in (f["src"], f["dst"])]
    return json.loads(json.dumps(data, default=str))


@contextlib.contextmanager
def quick_db(job_id: str):
    """Connessione con i log Zeek (se ci sono) e l'indice pacchetti collegato come pk."""
    with db_lock:
        try:
            db = database(job_id, "zeek")
        except HTTPException:
            db = duckdb.connect()
        current_settings().install(db)
        attached = False
        try:
            if jobs[job_id].get("index") == "pronto":
                path = job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16] / "packets.duckdb"
                if path.exists():
                    db.execute("DETACH DATABASE IF EXISTS pk")
                    db.execute(f"ATTACH '{str(path).replace(chr(39), chr(39) * 2)}' AS pk (READ_ONLY)")
                    attached = True
            yield db
        finally:
            if attached:
                try:
                    db.execute("DETACH DATABASE IF EXISTS pk")
                except duckdb.Error:
                    pass
            db.close()


@app.get("/api/jobs/{job_id}/quick")
def quick_list(job_id: str):
    with quick_db(job_id) as db:
        out = quick.available(db)
        if quick.has_packets(db):
            out.append({"key": "ttl_hosts", "label": "TTL per host (sistema probabile e anomalie)", "available": True, "group": "Pacchetti"})
        return out


@app.get("/api/jobs/{job_id}/quick/{key}")
def quick_run(job_id: str, key: str):
    if key == "ttl_hosts":
        return ttl_table(job_id)
    try:
        with quick_db(job_id) as db:
            return quick.run(db, key)
    except KeyError:
        raise HTTPException(404, "Domanda sconosciuta")


@app.get("/api/jobs/{job_id}/suggestions")
def suggestions(job_id: str):
    """Domande pronte da fare all'IA, scelte in base a cosa c'è davvero in questo pcap."""
    # non si aspetta il calcolo dei problemi: se non è ancora fatto si propongono le domande generiche
    pending = not findings_ready(job_id)
    items = [] if pending else active_items(job_id)
    tables = set(jobs[job_id].get("zeek_tables", {}))
    out = []
    if pending:
        out += [{"text": "Riassumi i problemi più gravi e dimmi da quale iniziare"},
                {"text": "Quali host sembrano più sospetti e perché?"},
                {"text": "Ricostruisci in ordine cronologico cosa è successo"}]
    elif items:
        out += [{"text": "Riassumi i problemi più gravi e dimmi da quale iniziare"},
                {"text": "Quali host sembrano più sospetti e perché?"},
                {"text": "Tra i problemi rilevati, quali sono probabili falsi positivi?"}]
        seen = set()
        for f in items:  # un suggerimento per ogni tipo di problema, dal più grave
            k = findings.kind(f)
            if k not in seen and len(seen) < 6:
                seen.add(k)
                out.append({"text": f"Spiegami «{k}» ({f['severity']}) e cosa verificare", "focus": f["id"]})
        out += [{"text": "Come posso mitigare i problemi critici e alti?"},
                {"text": "Ricostruisci in ordine cronologico cosa è successo"}]
    else:
        out.append({"text": "Non sono stati rilevati problemi: cosa conviene controllare comunque?"})
    topics = [({"zeek_dns"}, "Ci sono domini DNS sospetti (DGA, tunneling, nomi molto lunghi)?"),
              ({"zeek_http", "zeek_ftp"}, "Ci sono credenziali o dati sensibili in chiaro?"),
              ({"zeek_modbus", "zeek_dnp3"}, "Nel traffico industriale ci sono comandi di scrittura o controllo pericolosi?"),
              ({"zeek_ssl", "zeek_x509"}, "Ci sono connessioni o certificati TLS anomali?"),
              ({"zeek_ssh"}, "Ci sono tentativi di forza bruta o accessi SSH insoliti?"),
              ({"zeek_files"}, "Sono stati trasferiti file eseguibili o sospetti?")]
    out += [{"text": text} for need, text in topics if need & tables]
    top = _top_host(job_id)
    if top:
        out.append({"text": f"Cosa ha fatto {top}, l'host più attivo? Guarda anche i pacchetti"})
    return out


@disk_cached("top_host")
def _top_host(job_id: str):
    try:
        with quick_db(job_id) as db:
            row = db.execute("SELECT src_ip FROM pk.packets WHERE src_ip IS NOT NULL GROUP BY 1 ORDER BY count(*) DESC LIMIT 1"
                             ).fetchone() if quick.has_packets(db) else None
    except (HTTPException, duckdb.Error):
        return None
    return row[0] if row else None


@app.get("/api/ai")
def ai_status(model: str = "", engine: str = ""):
    ai.use(engine)
    if engine == "cloud" and not cloud.ready():
        return {"online": False, "cloud": True, "error": "Imposta chiave e consenso nella scheda Impostazioni", "endpoint": "cloud"}
    try:
        if ai.use_cloud():
            cfg = cloud.public()
            return {"online": True, "cloud": True, "model": cfg["model"], "models": ai.models(),
                    "endpoint": f"{cfg['providers'][cfg['provider']]['label']} (dati anonimizzati)"}
        return {"online": True, "model": ai.model(model), "models": ai.models(), "endpoint": ai.ENDPOINT, "cloud": False}
    except ai.AIError as exc:
        return {"online": False, "error": str(exc), "endpoint": ai.ENDPOINT, "cloud": False}


def packet_sample(job_id: str, flt: dict, limit: int = 12) -> list[dict]:
    """Primi pacchetti che corrispondono ai filtri, senza campi vuoti. Vuoto se l'indice non c'è."""
    try:
        data = packets(job_id, **flt)["rows"][:limit]
    except (HTTPException, TypeError, ValueError):
        return []
    return [{k: v for k, v in r.items() if v is not None} for r in data]


def packet_summary(job_id: str, flt: dict) -> list[dict]:
    """Riepilogo aggregato dei pacchetti di un problema (protocollo, flag, quanti host, quando)."""
    cond, params = [], []
    ip, peer = flt.get("ip"), flt.get("peer")
    if ip and peer:
        cond.append("((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?))")
        params += [ip, peer, peer, ip]
    elif ip:
        cond.append("(src_ip = ? OR dst_ip = ?)")
        params += [ip, ip]
    if flt.get("port") is not None:
        cond.append("(src_port = ? OR dst_port = ?)")
        params += [flt["port"]] * 2
    for clause, key in (("transport = ?", "proto"), ("ts >= ?", "start"), ("ts <= ?", "end")):
        if flt.get(key) not in (None, ""):
            cond.append(clause)
            params.append(flt[key])
    where = "WHERE " + " AND ".join(cond) if cond else ""
    try:
        with database(job_id, "packets") as db:
            return rows(db.execute(
                "SELECT transport, tcp_flags, count(*) AS pacchetti, count(DISTINCT src_ip) AS sorgenti, "
                "count(DISTINCT dst_ip) AS destinazioni, count(DISTINCT dst_port) AS porte_dest, "
                f"round(min(ts), 3) AS inizio, round(max(ts), 3) AS fine FROM packets {where} "
                "GROUP BY ALL ORDER BY 3 DESC LIMIT 8", params))
    except (HTTPException, duckdb.Error):
        return []


def evidence_for(job_id: str, f: dict, deep: bool = False) -> list[dict]:
    """Prove per un problema: righe di log; con deep anche pacchetti reali, riepilogo e payload."""
    try:
        found = search_rows(job_id, f["table"], f["uids"][0] if f["uids"] else f["search"], 6)
    except (HTTPException, ValueError):
        found = []
    if deep:
        flt = dict(f.get("packet_filter") or {})
        if not flt and f["src"] and f["dst"]:
            flt = {"ip": f["src"], "peer": f["dst"]}
        elif not flt and (f["src"] or f["dst"]):
            flt = {"ip": f["src"] or f["dst"]}
        if flt:
            summary, sample = packet_summary(job_id, flt), packet_sample(job_id, flt)
            if sample:
                found.insert(0, {"pacchetti_di_esempio": sample})
            if summary:
                found.insert(0, {"riepilogo_pacchetti": summary})
    if (f["severity"] in ("critica", "alta") or deep) and (f["uids"] or (f.get("packet_filter") or {}).get("peer") or (f.get("packet_filter") or {}).get("mac")):
        try:
            found.insert(0, {"payload": ai.compact(read_payload(job_id, f["id"]), 2200)})
        except Exception as exc:  # senza payload l'analisi prosegue sui log
            found.insert(0, {"payload": f"non disponibile: {exc}"})
    return found


def behaviors_data(job_id: str) -> dict | None:
    """Episodi comportamentali annotati (stesso calcolo della pagina Comportamento); None se i pacchetti non sono pronti."""
    import behaviors_api
    job = jobs[job_id]
    folder = job_dir(job_id)
    try:
        db = database(job_id, "packets")
    except HTTPException:
        return None
    try:
        with db:
            path = folder / job.get("sha256", "-")[:16] / "packets.duckdb"
            sig = f"{path.stat().st_mtime_ns}:{path.stat().st_size}" if path.exists() else ""
            st = current_settings()
            return behaviors.annotate(behaviors.run(db, behaviors_api._levels(sys.modules[__name__], job_id), folder, sig, st), st)
    except Exception:  # i comportamenti sono un di più: senza, la storia resta valida
        return None


def behavior_story_data(job_id: str, items: list | None = None) -> dict:
    items = items if items is not None else active_items(job_id)
    covered = {ip for f in items for ip in (f.get("src"), f.get("dst")) if ip}
    return behavior_story.build(behaviors_data(job_id), covered)


def story_data(job_id: str) -> dict:
    """Panoramica + incidenti correlati (cronologia unica, fatti dai log, payload web) + comportamenti: materiale di report, IA e chat."""
    items, case = active_items(job_id), case_data(job_id)
    bstory = behavior_story_data(job_id, items)
    with quick_db(job_id) as db:
        story = correlate.build(db, items, case, fascicolo.phase_of, current_settings().direction, behav=bstory)
        story["behavior"] = bstory
        story["overview"] = correlate.overview(db, get_job(job_id))
    story["overview_text"] = correlate.overview_text(story["overview"])
    return story


@app.get("/api/jobs/{job_id}/story")
def story_api(job_id: str):
    return json.loads(json.dumps(story_data(job_id), default=str))


def ttl_stats(job_id: str, ip: str = "", top: int = 15, per_host: int = 3000) -> list[dict]:
    """TTL dei pacchetti inviati da ogni host (letti dal file pcap, a campione): sistema probabile, salti e anomalie."""
    from collections import Counter
    if ip:
        ip = valid_host(ip)
    with database(job_id, "packets") as db:
        if ip:
            hosts = db.execute("SELECT src_ip, count(*) FROM packets WHERE src_ip = ? GROUP BY 1", [ip]).fetchall()
        else:
            hosts = db.execute("SELECT src_ip, count(*) c FROM packets WHERE src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT ?", [top]).fetchall()
        samples = {}
        for host, total in hosts:
            step = max(1, total // per_host)
            samples[host] = (total, db.execute(
                "SELECT frame, file_offset, caplen, linktype FROM packets WHERE src_ip = ? AND frame % ? = 0 ORDER BY frame LIMIT ?",
                [host, step, per_host]).fetchall())
    out = []
    with (job_dir(job_id) / "capture.pcap").open("rb") as f:
        for host, (total, sample) in samples.items():
            seen, first = Counter(), {}
            for frame, offset, caplen, linktype in sample:
                f.seek(offset)
                t = reader.ip_ttl(f.read(min(caplen, 80)), linktype)
                if t is not None:
                    seen[t] += 1
                    first.setdefault(t, frame)
            if not seen:
                continue
            common = seen.most_common(1)[0][0]
            initial = next((i for i in (32, 64, 128, 255) if common <= i), 255)
            system_guess = {32: "vecchi sistemi/dispositivi embedded", 64: "Linux/Unix, macOS, iOS, Android", 128: "Windows",
                            255: "router, switch, Solaris o dispositivi di rete"}[initial]
            spread = max(seen) - min(seen)
            note = ""
            if len(seen) > 3 or spread > 20:
                note = "TTL molto vario: possibile IP falsificato (spoofing), più dispositivi dietro lo stesso IP (NAT) o percorsi diversi"
            elif len(seen) > 1:
                note = "pochi TTL diversi: normale con più percorsi o dispositivi dietro un router"
            out.append({"host": host, "pacchetti_totali": total, "campionati": sum(seen.values()),
                        "ttl": ", ".join(f"{t}×{n}" for t, n in seen.most_common(5)), "ttl_min": min(seen), "ttl_max": max(seen),
                        "ttl_iniziale_stimato": initial, "salti_stimati": initial - common, "sistema_probabile": system_guess,
                        "nota": note, "esempi": {str(t): f"[[pacchetto:{first[t]}]]" for t, _ in seen.most_common(3)}})
    return out


def ttl_text(job_id: str, ip: str = "") -> str:
    """TTL in forma compatta per l'IA (una riga per host, mai troncata a metà)."""
    data = ttl_stats(job_id, ip)
    if not data:
        return "Nessun pacchetto IP trovato per questo filtro."
    lines = ["TTL a campione letti dal pcap. Per ogni host: valori ×quantità, TTL iniziale stimato, salti, sistema probabile, anomalia, pacchetto d'esempio."]
    for r in data:
        lines.append(f"{r['host']}: TTL {r['ttl']}; iniziale {r['ttl_iniziale_stimato']}, salti {r['salti_stimati']}, {r['sistema_probabile']}"
                     + (f"; ANOMALIA: {r['nota']}" if r["nota"] else "") + "; es. " + " ".join(r["esempi"].values()))
    return "\n".join(lines)


def connections_text(job_id: str, ip: str, peer: str = "", outcome: str = "tutte", port=None) -> str:
    d = connections_of(job_id, ip, peer, outcome, port)
    lines = [f"Connessioni di {ip}: riuscite {d['riepilogo']['riuscite']}, fallite {d['riepilogo']['fallite']}. {d['nota']}"]
    for r in d["connessioni"]:
        lines.append(f"{r['rif']} {r.get('ts', '')} {r.get('orig_h')}:{r.get('orig_p')} → {r.get('resp_h')}:{r.get('resp_p')} "
                     f"{r.get('proto', '')}/{r.get('service') or '-'} stato {r.get('conn_state')} ({r['esito']}) byte {r.get('orig_bytes')}/{r.get('resp_bytes')}")
    return "\n".join(lines)


def arp_text(job_id: str, ip: str = "") -> str:
    """Analisi dei pacchetti ARP per l'IA: richieste/risposte, IP con più MAC, MAC con più IP, gratuiti, risposte non richieste."""
    ip = valid_host(ip) if ip else ""
    with database(job_id, "packets") as db:
        have = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
        if "arp_op" not in have:
            return "Indice dei pacchetti senza campi ARP: ricarica il PCAP."
        flt = f"AND (arp_spa = '{ip}' OR arp_tpa = '{ip}')" if ip and is_ip(ip) else ""   # ip già validato: solo cifre, punti e due punti
        db.execute(f"CREATE TEMP VIEW arp AS SELECT frame, ts, arp_op, arp_spa, arp_tpa, arp_sha, eth_src FROM packets WHERE transport = 'arp' {flt}")
        req, rep = (db.execute(f"SELECT count(*) FROM arp WHERE arp_op = {n}").fetchone()[0] for n in (1, 2))
        if not req and not rep:
            return "Nessun pacchetto ARP" + (f" per {ip}" if ip else "") + " in questa cattura."
        lines = [f"ARP{' di ' + ip if ip else ''}: {req} richieste, {rep} risposte."]

        def section(title, sql, fmt):
            found = db.execute(sql).fetchall()
            lines.append(f"{title}: {len(found) if found else 'nessuno'}")
            lines.extend("  " + fmt(r) for r in found[:8])
        section("IP annunciati da più MAC (possibile spoofing)",
                "SELECT arp_spa, count(DISTINCT arp_sha), list(DISTINCT arp_sha)[1:4], count(*), min(frame) FROM arp WHERE arp_op = 2 AND arp_spa <> '0.0.0.0' "
                "GROUP BY 1 HAVING count(DISTINCT arp_sha) >= 2 ORDER BY 2 DESC LIMIT 20",
                lambda r: f"{r[0]}: {r[1]} MAC ({', '.join(r[2])}), {r[3]} risposte, es. [[pacchetto:{r[4]}]]")
        section("MAC che rispondono per più IP",
                "SELECT arp_sha, count(DISTINCT arp_spa), list(DISTINCT arp_spa)[1:4], count(*), min(frame) FROM arp WHERE arp_op = 2 AND arp_spa <> '0.0.0.0' "
                "GROUP BY 1 HAVING count(DISTINCT arp_spa) >= 3 ORDER BY 2 DESC LIMIT 20",
                lambda r: f"{r[0]}: {r[1]} IP ({', '.join(r[2])}), {r[3]} risposte, es. [[pacchetto:{r[4]}]]")
        section("ARP gratuiti (IP mittente = IP richiesto)",
                "SELECT arp_spa, arp_sha, count(*), min(frame) FROM arp WHERE arp_spa = arp_tpa GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 20",
                lambda r: f"{r[0]} ({r[1]}): {r[2]} annunci, es. [[pacchetto:{r[3]}]]")
        section("Risposte senza richiesta nei 10 secondi precedenti",
                "SELECT r.arp_spa, r.arp_sha, count(*), min(r.frame) FROM arp r WHERE r.arp_op = 2 AND r.arp_spa <> r.arp_tpa AND NOT EXISTS ("
                "SELECT 1 FROM arp q WHERE q.arp_op = 1 AND q.arp_spa = r.arp_tpa AND q.arp_tpa = r.arp_spa AND q.ts BETWEEN r.ts - 10 AND r.ts) "
                "GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 20",
                lambda r: f"{r[0]} ({r[1]}): {r[2]} risposte non richieste, es. [[pacchetto:{r[3]}]]")
        section("Risposte con MAC dichiarato diverso dal MAC Ethernet (sospetto)",
                "SELECT arp_spa, arp_sha, eth_src, count(*), min(frame) FROM arp WHERE arp_op = 2 AND eth_src IS NOT NULL AND arp_sha <> eth_src "
                "GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 20",
                lambda r: f"{r[0]} dichiara {r[1]} ma arriva da {r[2]}: {r[3]} volte, es. [[pacchetto:{r[4]}]]")
        top = db.execute("SELECT arp_spa, arp_sha, count(*), min(frame) FROM arp WHERE arp_op = 2 GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 5").fetchall()
        lines.append("Chi risponde di più: " + "; ".join(f"{r[0]} ({r[1]}) {r[2]}× es. [[pacchetto:{r[3]}]]" for r in top))
    return "\n".join(lines)


def ttl_table(job_id: str, ip: str = "") -> dict:
    data = ttl_stats(job_id, ip)
    cols = ["host", "pacchetti_totali", "ttl", "ttl_iniziale_stimato", "salti_stimati", "sistema_probabile", "nota"]
    return {"key": "ttl_hosts", "title": "TTL per host (sistema probabile, salti, anomalie)", "columns": cols, "group": "Pacchetti",
            "rows": [[r[c] for c in cols] for r in data],
            "note": "" if data else "Nessun pacchetto IP trovato." + " Il TTL è letto a campione dal file pcap."}


SUCCESS_STATES = ("SF", "S1", "S2", "S3", "RSTO", "RSTR")


def connections_of(job_id: str, ip: str, peer: str = "", outcome: str = "tutte", port: int | None = None, limit: int = 25) -> dict:
    """Connessioni di un host con esito (riuscite = handshake completato) e riferimenti ai flussi."""
    ip = valid_host(ip)
    peer = valid_host(peer) if peer else ""
    outcome = {"riuscita": "riuscite", "ok": "riuscite", "fallita": "fallite", "fallite": "fallite"}.get(outcome.lower(), outcome.lower())
    cond, params = ["(\"id.orig_h\" = ? OR \"id.resp_h\" = ?)"], [ip, ip]
    if peer:
        cond.append("(\"id.orig_h\" = ? OR \"id.resp_h\" = ?)")
        params += [peer, peer]
    if port is not None:
        cond.append("\"id.resp_p\" = ?")
        params.append(int(port))
    where = " AND ".join(cond)
    marks = ", ".join("?" for _ in SUCCESS_STATES)
    with database(job_id, "zeek") as db:
        have = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
        counts = dict(db.execute(f"SELECT CASE WHEN conn_state IN ({marks}) THEN 'riuscite' ELSE 'fallite' END, count(*) FROM zeek_conn "
                                 f"WHERE {where} GROUP BY 1", [*SUCCESS_STATES, *params]).fetchall())
        extra = ""
        if outcome == "riuscite":
            extra = f" AND conn_state IN ({marks})"
        elif outcome == "fallite":
            extra = f" AND conn_state NOT IN ({marks})"
        keep = [c for c in ("uid", "ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state", "history",
                            "duration", "orig_bytes", "resp_bytes") if c in have]
        sel = ", ".join(f'"{c}"' for c in keep)
        found = rows(db.execute(f"SELECT {sel} FROM zeek_conn WHERE {where}{extra} ORDER BY ts LIMIT ?",
                                [*params, *(SUCCESS_STATES if extra else ()), limit]))
    lines = []
    for r in found:
        r = {k.replace("id.", ""): v for k, v in r.items()}
        r["esito"] = "riuscita" if r.get("conn_state") in SUCCESS_STATES else "fallita"
        r["ts"] = correlate.when(r["ts"]) if isinstance(r.get("ts"), (int, float)) else r.get("ts")
        r["rif"] = f"[[flusso:{r['uid']}]]"
        lines.append(r)
    return {"riepilogo": {"riuscite": counts.get("riuscite", 0), "fallite": counts.get("fallite", 0)},
            "nota": "riuscita = handshake TCP completato (stati SF, S1, S2, S3, RSTO, RSTR); le altre (S0, REJ, RSTOS0...) sono fallite. "
                    f"Mostrate al massimo {limit} righe.", "connessioni": lines}


# ---- file trasferiti e YARA (opzionale)
YARA_CONFIG = ai.MODE_FILE.parent / "yara_config.json"
yara_jobs: dict[str, dict] = {}


def yara_cfg() -> dict:
    return yarascan.load_config(YARA_CONFIG)


@app.get("/api/yara")
def yara_status():
    return yarascan.status(yara_cfg())


@app.put("/api/yara")
def yara_set(request: Request, body: dict):
    require_header(request)
    cfg = yarascan.save_config(YARA_CONFIG, body)
    return yarascan.status(cfg)


@app.post("/api/yara/rules")
async def yara_upload(request: Request, name: str):
    """Carica un file di regole (.yar/.yara, testo) nella cartella yara_rules; si salva solo se si compila."""
    require_header(request)
    body = await request.body()
    try:
        added = yarascan.add_rule_file(name.strip(), body)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {**added, "yara": yarascan.status(yara_cfg())}


@app.get("/api/yara/sets")
def yara_sets():
    return {"sets": yararules.listing(), "op": yararules.op_state(), "yara": yarascan.status(yara_cfg())}


@app.get("/api/yara/op")
def yara_op():
    return yararules.op_state()


@app.post("/api/yara/sets/{set_id}/install")
def yara_set_install(set_id: str, request: Request):
    require_header(request)
    if set_id not in yararules.BY_ID:
        raise HTTPException(404, "Set sconosciuto")
    if not yarascan.available():
        raise HTTPException(409, "yara-python non è installato: pip install yara-python")
    try:
        yararules.start(f"scarico «{yararules.BY_ID[set_id]['name']}»", lambda: yararules.install_set(set_id), after=lambda: yarascan.compile_rules(yara_cfg()))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return yararules.op_state()


@app.delete("/api/yara/sets/{set_id}")
def yara_set_delete(set_id: str, request: Request):
    require_header(request)
    try:
        yararules.delete_set(set_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    cfg = yara_cfg()
    pre = f"set-{set_id}/"
    cfg = yarascan.save_config(YARA_CONFIG, {"off_files": [x for x in cfg["off_files"] if not x.startswith(pre)], "off_rules": [x for x in cfg["off_rules"] if not x.startswith(pre)]})
    return {"sets": yararules.listing(), "yara": yarascan.status(cfg)}


@app.delete("/api/yara/rules")
def yara_remove(request: Request, name: str):
    require_header(request)
    try:
        yarascan.delete_rule_file(name.strip())
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    cfg = yarascan.save_config(YARA_CONFIG, {"off_files": [x for x in yara_cfg()["off_files"] if x != name],
                                             "off_rules": [x for x in yara_cfg()["off_rules"] if not x.startswith(name + "::")]})
    return yarascan.status(cfg)


def transferred_files(job_id: str, ip: str = "") -> list[dict]:
    """File visti da Zeek (files.log), con i tipi più a rischio in testa. Non estrae nulla."""
    try:
        db = database(job_id, "zeek")
    except HTTPException:
        return []
    with db:
        if "zeek_files" not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
            return []
        cols = [r[0] for r in db.execute("DESCRIBE zeek_files").fetchall()]
        want = [c for c in ("ts", "fuid", "source", "mime_type", "filename", "total_bytes", "seen_bytes", "md5", "sha1", "sha256",
                            "conn_uids", "uid", "tx_hosts", "rx_hosts", "id.orig_h", "id.resp_h") if c in cols]
        if not want:
            return []
        data = rows(db.execute("SELECT " + ", ".join(f'"{c}"' for c in want) + " FROM zeek_files ORDER BY ts LIMIT 5000"))
        uris: dict[str, str] = {}
        if any(not d.get("filename") or d.get("filename") == "-" for d in data) and "zeek_http" in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
            wanted = list({u for d in data for u in yarascan.uids_of(d.get("conn_uids") or d.get("uid"))})[:2000]
            if wanted:
                marks = ",".join("?" * len(wanted))
                for u, uri in db.execute(f"SELECT uid, uri FROM zeek_http WHERE uid IN ({marks}) AND uri IS NOT NULL", wanted).fetchall():
                    uris.setdefault(str(u), str(uri))
    out = []
    for r in data:
        r = {k: (v if isinstance(v, (int, float, type(None))) else str(v)) for k, v in r.items()}
        r["uids"] = yarascan.uids_of(r.get("conn_uids") or r.get("uid"))
        if not r.get("filename") or r.get("filename") == "-":  # Zeek spesso non scrive il nome nel files.log: si ricava dall'indirizzo richiesto (http.log)
            guess = next((uris[u].split("?")[0].rstrip("/").rsplit("/", 1)[-1] for u in r["uids"] if u in uris), "")
            r["filename"] = guess[:120] or None
            r["filename_from"] = "http" if guess else ""
        r["risk"] = yarascan.risk_kind(r.get("mime_type") or "", r.get("filename") or "")
        hosts = " ".join(str(r.get(k) or "") for k in ("tx_hosts", "rx_hosts", "id.orig_h", "id.resp_h"))
        if ip and ip not in hosts:
            continue
        out.append(r)
    out.sort(key=lambda r: (not r["risk"], r.get("ts") or 0))
    return out[:500]


# Firme (prime byte stampabili del payload, vedi l7.payload_head) di file che viaggiano in chiaro: servono senza Zeek
FILE_SIGNATURES = {"eseguibile Windows (MZ)": r"^MZ", "eseguibile Linux (ELF)": r"^.ELF", "PDF": r"^%PDF-", "archivio ZIP/Office/APK": r"^PK\.\.",
                   "immagine GIF": r"^GIF8[79]a", "immagine PNG": r"^.PNG", "archivio RAR": r"^Rar!", "archivio 7-Zip": r"^7z\.\.\.",
                   "script di shell": r"^#!/"}


def packet_files(job_id: str, ip: str = "") -> list[dict]:
    """File riconosciuti dalla firma all'inizio del payload (livello 7), senza Zeek. Non estrae nulla: indica dove guardare."""
    try:
        with database(job_id, "packets") as db:
            have = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
            if "src_ip" not in have or not db.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'l7'").fetchone()[0]:
                return []
            ports = ("src_port, dst_port" if "src_port" in have else "NULL, NULL")
            out = []
            for kind, rx in FILE_SIGNATURES.items():
                where, params = "l7.payload_len > 0 AND regexp_matches(l7.payload_head, ?)", [rx]
                if ip:
                    where += " AND (p.src_ip = ? OR p.dst_ip = ?)"
                    params += [ip, ip]
                for src, dst, sp, dp, tr, n, first, frame in db.execute(
                        f"SELECT p.src_ip, p.dst_ip, {ports.replace('src_port', 'any_value(p.src_port)').replace('dst_port', 'any_value(p.dst_port)')}, "
                        f"any_value(p.transport), count(*), min(p.ts), min(p.frame) FROM packets p JOIN l7 ON l7.frame = p.frame "
                        f"WHERE {where} GROUP BY p.src_ip, p.dst_ip ORDER BY 6 DESC LIMIT 50", params).fetchall():
                    out.append({"kind": kind, "src": src, "dst": dst, "sport": sp, "dport": dp, "proto": tr, "packets": n, "first": first, "frame": frame})
            return sorted(out, key=lambda r: r["first"] or 0)[:200]
    except HTTPException:
        return []


@app.get("/api/jobs/{job_id}/files")
def files_list(job_id: str, ip: str = ""):
    job_dir(job_id)
    if ip:
        ip = valid_host(ip)
    results = yarascan.load_results(job_dir(job_id))["flows"]
    files = transferred_files(job_id, ip)
    for f in files:
        f["scanned"] = any(u in results for u in f["uids"])
        f["matches"] = sorted({m["rule"] for u in f["uids"] for x in results.get(u, {}).get("files", []) for m in x["matches"]
                               if x["sha256"] == f.get("sha256")} if f.get("sha256") else set())
    return {"files": files, "yara": yarascan.status(yara_cfg()), "scanned_flows": len(results), "from_packets": [] if files else packet_files(job_id, ip)}


def scan_flow(job_id: str, uid: str, budget: list | None = None) -> dict:
    """Estrae i file di un flusso dal pcap e li scansiona con YARA; salva solo hash e riscontri."""
    cfg = yara_cfg()
    if not yarascan.available():
        raise HTTPException(409, "yara-python non è installato: pip install yara-python")
    if not re.fullmatch(r"[A-Za-z0-9]{6,40}", uid):
        raise HTTPException(400, "uid non valido")
    c = zeek_conn_row(job_id, uid)
    if not c:
        saved = yarascan.load_results(job_dir(job_id))["flows"].get(uid) or {}
        sc_ = saved.get("conn")  # Zeek non c'è più: si riusano i dati del flusso salvati dalla scansione precedente
        if not sc_:
            raise HTTPException(404, "Flusso non presente in conn.log (Zeek non applicato): la scansione YARA parte da un flusso di Zeek")
        c = {"id.orig_h": sc_["orig_h"], "id.orig_p": sc_["orig_p"], "id.resp_h": sc_["resp_h"], "id.resp_p": sc_["resp_p"], "proto": sc_["proto"], "ts": saved.get("first")}
    a, b, pa, pb, proto = c.get("id.orig_h"), c.get("id.resp_h"), c.get("id.orig_p"), c.get("id.resp_p"), str(c.get("proto") or "")
    cond, params = ["((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?))"], [a, b, b, a]
    if proto in ("tcp", "udp") and pa is not None and pb is not None:
        cond.append("((src_port = ? AND dst_port = ?) OR (src_port = ? AND dst_port = ?))")
        params += [pa, pb, pb, pa]
        cond.append("transport = ?")
        params.append(proto)
    with database(job_id, "packets") as db:
        q = "SELECT ts, length, file_offset, caplen, linktype FROM packets WHERE "
        pk = db.execute(q + " AND ".join(cond) + " ORDER BY frame", params).fetchall()
        if not pk and len(cond) > 1:
            # senza il livello 4 porte e protocollo non sono nell'indice: si prendono tutti i pacchetti fra i due indirizzi
            pk = db.execute(q + cond[0] + " ORDER BY frame", params[:4]).fetchall()
    if not pk:
        raise HTTPException(404, "Nessun pacchetto di questo flusso nell'indice: in modalità a livelli carica almeno il livello 3")
    work = Path(tempfile.mkdtemp(prefix="pcapflow_"))
    try:
        mini = work / "flow.pcap"
        try:
            reader.write_subset(job_dir(job_id) / "capture.pcap", pk, mini)
            res = yarascan.extract_and_scan(mini, engine.find_tshark(), cfg, budget)
        except (reader.CaptureError, RuntimeError, OSError) as exc:
            raise HTTPException(500, str(exc))
    finally:
        yarascan.cleanup(work)
    entry = {"files": res["files"], "notes": res["notes"], "src": a, "dst": b, "first": c.get("ts"), "packets": len(pk), "when": time.time(),
             "conn": {"orig_h": a, "orig_p": pa, "resp_h": b, "resp_p": pb, "proto": proto}}
    with lock:
        data = yarascan.load_results(job_dir(job_id))
        data["flows"][uid] = entry
        data["signature"] = yarascan.status(cfg)["signature"]
        yarascan.save_results(job_dir(job_id), data)
    return entry


@app.post("/api/jobs/{job_id}/files/scan/{uid}")
def files_scan_flow(job_id: str, uid: str, request: Request):
    require_header(request)
    job_dir(job_id)
    entry = scan_flow(job_id, uid)
    return {"uid": uid, **entry, "text": yarascan.summary_text(entry, uid)}


def run_scan_all(job_id: str, progress=None) -> None:
    state = yara_jobs[job_id]
    cfg = yara_cfg()
    budget = [cfg["total_mb"] * yarascan.MB]
    try:
        uids = list(dict.fromkeys(u for f in transferred_files(job_id) for u in f["uids"]))
        state.update(total=len(uids), done=0)
        for n, uid in enumerate(uids, 1):
            if budget[0] <= 0:
                state["note"] = "tetto totale di scansione raggiunto: i flussi rimanenti non sono stati scansionati"
                break
            try:
                scan_flow(job_id, uid, budget)
            except HTTPException as exc:
                state["note"] = f"{uid}: {exc.detail}"
            state["done"] = n
            if progress:
                progress(n / max(len(uids), 1))
        state["status"] = "pronto"
    except Exception as exc:
        state.update(status="errore", error=str(exc))


@app.post("/api/jobs/{job_id}/files/scan")
def files_scan_all(job_id: str, request: Request):
    require_header(request)
    job_dir(job_id)
    if not yarascan.available():
        raise HTTPException(409, "yara-python non è installato: pip install yara-python")
    with lock:
        if yara_jobs.get(job_id, {}).get("status") == "in corso":
            return yara_jobs[job_id]
        yara_jobs[job_id] = {"status": "in corso", "done": 0, "total": 0}
    threading.Thread(target=run_scan_all, args=(job_id,), daemon=True).start()
    return yara_jobs[job_id]


@app.get("/api/jobs/{job_id}/files/scan")
def files_scan_state(job_id: str):
    job_dir(job_id)
    return yara_jobs.get(job_id, {"status": "assente"})


@app.delete("/api/jobs/{job_id}/files/scan")
def files_scan_clear(job_id: str, request: Request):
    require_header(request)
    with lock:
        yarascan.save_results(job_dir(job_id), {"flows": {}})
    return {"ok": True}


def files_text(job_id: str, ip: str = "") -> str:
    files = transferred_files(job_id, ip)
    if not files:
        return "Nessun file trasferito registrato da Zeek (files.log) per questa richiesta."
    results = yarascan.load_results(job_dir(job_id))["flows"]
    lines = [f"{len(files)} file trasferiti (i più rischiosi per primi); uid = flusso da aprire con [[flusso:UID]]:"]
    for f in files[:25]:
        hit = sorted({m["rule"] for u in f["uids"] for x in results.get(u, {}).get("files", []) for m in x["matches"]})
        lines.append(f"- {str(f.get('filename') or '-')[:50]} | {f.get('mime_type') or '?'} | {f.get('total_bytes') or '?'} byte | "
                     f"uid {','.join(f['uids']) or '-'} | sha256 {str(f.get('sha256') or '-')[:16]}"
                     + (f" | YARA: {', '.join(hit)}" if hit else (" | non ancora scansionato" if f["uids"] and not any(u in results for u in f["uids"]) else "")))
    return "\n".join(lines)


def yara_text(job_id: str, uid: str) -> str:
    uid = uid.strip()
    if not yarascan.available():
        return "yara-python non è installato: l'analisi YARA non è disponibile."
    saved = yarascan.load_results(job_dir(job_id))["flows"].get(uid)
    return yarascan.summary_text(saved if saved else scan_flow(job_id, uid), uid)



@app.get("/api/jobs/{job_id}/flow/{uid}")
def flow_row(job_id: str, uid: str):
    """Riga di conn.log di un flusso (serve ai link nelle risposte dell'IA)."""
    if not re.fullmatch(r"[A-Za-z0-9]{6,40}", uid):
        raise HTTPException(400, "uid non valido")
    found = zeek_conn_row(job_id, uid)
    if not found:
        raise HTTPException(404, "Flusso non presente in conn.log (Zeek non applicato o non ha visto questo flusso)")
    return found


def behavior_text(job_id: str, ip: str = "") -> str:
    """Comportamenti nel tempo di un host (o di tutta la cattura): ripetizioni, ritmo, host in parallelo, host non segnalati dai problemi."""
    bs = behavior_story_data(job_id)
    if not bs.get("hosts"):
        return "Nessun comportamento rilevato nei pattern analizzati (o pacchetti/livelli L3-L4 non caricati)."
    ip = (ip or "").strip()
    return behavior_story.host_text(bs, valid_host(ip)) if ip else behavior_story.story_text(bs, limit=3500, n=8)


def _correlation_full(job_id: str) -> dict:
    """Strumenti di correlazione per la chat: panoramica, incidenti, cronologia di un host, ricerca in tutti i log."""
    box: dict = {}

    def story() -> dict:
        if "s" not in box:
            box["s"] = story_data(job_id)
        return box["s"]

    def incident(ref: str) -> str:
        st = story()
        ref = ref.strip()
        if ref.isdigit():
            inc = next((i for i in st["incidents"] if i["n"] == int(ref)), None)
            if inc:
                return correlate.incident_text(inc, events_limit=28, facts_limit=10)
            return f"Nessun incidente numero {ref}: ce ne sono {len(st['incidents'])}."
        inc = next((i for i in st["incidents"] if ref in i["ips"]), None)
        if inc:
            return correlate.incident_text(inc, events_limit=28, facts_limit=10)
        return "Nessun incidente contiene " + (ref or "questo riferimento") + ": usa cronologia(ip) per vedere gli eventi di un host."

    def chronology(ip: str, start=None, end=None) -> str:
        ip = valid_host(ip)
        with quick_db(job_id) as db:
            names = correlate.tables_of(db)
            ov = story()["overview"]
            lo, hi = ov.get("first"), ov.get("last")
            if lo is None:
                return "Nessun log di connessione: cronologia non disponibile."
            a = lo + float(start) if start not in (None, "") else lo
            b = lo + float(end) if end not in (None, "") else hi
            ev = correlate.events(db, [ip], a, b, active_items(job_id), names, current_settings().direction, limit=45, conn_limit=20, per_table=40)
        if not ev:
            return f"Nessun evento per {ip} nell'intervallo."
        return f"Cronologia di {ip} (UTC; la cattura va dalle {correlate.when(lo)} alle {correlate.when(hi)}):\n" + "\n".join(
            f"{correlate.when(e['ts'])} [{e['type']}] {e['text']}"[:230] for e in ev)

    def everywhere(text: str) -> str:
        text = text.strip()[:80]
        if len(text) < 2:
            return "Indica un IP, un uid, un dominio o una parola (almeno 2 caratteri)."
        lines = []
        with quick_db(job_id) as db:
            for table in sorted(correlate.tables_of(db)):
                if not table.startswith("zeek_"):
                    continue
                n = db.execute(f'SELECT count(*) FROM "{table}" t WHERE t::VARCHAR ILIKE ?', [f"%{text}%"]).fetchone()[0]
                if n:
                    lines.append(f"{table}: {n} righe")
                    try:
                        for r in ai.safe_rows(search_rows(job_id, table, text, 2)):
                            lines.append("   es. " + json.dumps(r, default=str)[:260])
                    except Exception:
                        pass
            if correlate.has_webhits(db):
                n, sample = db.execute("SELECT count(*), any_value(src_ip || ' → ' || dst_ip || ' ' || kind || ': ' || sample) FROM pk.webhits "
                                       "WHERE (src_ip || dst_ip || sample || kind) ILIKE ?", [f"%{text}%"]).fetchone()
                if n:
                    lines.append(f"attacchi web nei payload: {n} (es. {sample})")
        hits = ai.find_problems(active_items(job_id), text)
        if hits:
            lines.append("problemi: " + "; ".join(f"{h['id']} {h['title'][:60]}" for h in hits[:6]))
        return "\n".join(lines) or f"«{text}» non compare in nessun log, problema o payload web."

    def overview_text() -> str:
        st = story()
        lines = [st.get("overview_text", ""), *(["Collegamenti: " + " ".join(st["links"][:4])] if st.get("links") else [])]
        if st.get("behavior"):
            lines.append(behavior_story.story_text(st["behavior"], limit=1500, n=4))
        for i in st["incidents"][:5]:
            lines.append(f"Incidente {i['n']} [{i['severity']}]: {i['title']}; host {', '.join(i['ips'][:5])}"
                         + (f"; fasi {i['sequence']}" if i.get("sequence") else ""))
        return "\n".join(x for x in lines if x)

    try:
        panorama = overview_text()
    except Exception:  # senza log Zeek la chat funziona comunque con gli strumenti di base
        return {"ttl": lambda ip="": ttl_text(job_id, str(ip or "")), "arp": lambda ip="": arp_text(job_id, str(ip or "")),
                "file": lambda ip="": files_text(job_id, str(ip or "")), "yara": lambda uid="": yara_text(job_id, str(uid or "")),
                "comportamenti": lambda ip="": behavior_text(job_id, ip)}
    return {"panoramica": panorama, "comportamenti": lambda ip="": behavior_text(job_id, ip), "incidente": incident, "cronologia": chronology, "ovunque": everywhere,
            "ttl": lambda ip="": ttl_text(job_id, str(ip or "")),
            "sequenze": lambda: _sequences_text(job_id),
            "arp": lambda ip="": arp_text(job_id, str(ip or "")),
            "file": lambda ip="": files_text(job_id, str(ip or "")), "yara": lambda uid="": yara_text(job_id, str(uid or "")),
            "connessioni": lambda ip, peer="", esito="tutte", porta=None: connections_text(
                job_id, str(ip), str(peer or ""), str(esito or "tutte"), int(porta) if str(porta or "").isdigit() else None)}


def correlation_tools(job_id: str) -> dict:
    """Strumenti per la chat. Nella modalità a livelli solo quelli i cui dati sono caricati, più catalogo, interrogazione e payload."""
    if jobs[job_id].get("mode") != "livelli":
        return _correlation_full(job_id)
    work = job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16]
    have = set(layers.loaded(work))
    zt = jobs[job_id].get("zeek_tables") or {}
    pcap = job_dir(job_id) / "capture.pcap"
    out: dict = {}
    if zt.get("zeek_conn"):
        full = _correlation_full(job_id)
        out.update(full)
        for key, lvl in (("ttl", "L3"), ("arp", "L2")):  # leggono i pacchetti: senza quel livello caricato non vanno offerti (darebbero solo errore)
            if lvl not in have:
                out.pop(key, None)
    if "L3" in have:
        out["ttl"] = lambda ip="": ttl_text(job_id, str(ip or ""))
    if "L2" in have:
        out["arp"] = lambda ip="": arp_text(job_id, str(ip or ""))
    if zt.get("zeek_files"):
        out["file"] = lambda ip="": files_text(job_id, str(ip or ""))
        out["yara"] = lambda uid="": yara_text(job_id, str(uid or ""))

    def describe() -> str:
        cat = layers.catalog(work)
        lines = [f"{c['table']} ({c['rows']} righe): {c['doc']}. Colonne: {', '.join(c['columns'][:30])}" for c in cat]
        miss = [lv for lv in layers.LEVELS if lv not in have]
        return ("Dati caricati dall'analista (solo questi esistono):\n" + "\n".join(lines) if lines else "Nessun dato caricato.") + \
               (f"\nLivelli NON caricati: {', '.join(miss)}: non puoi rispondere su ciò che contengono, dillo all'utente." if miss else "") + \
               "\nPer cercare un IP, MAC, porta, protocollo, flag TCP o testo nei livelli caricati usa cerca_nei_livelli(valore) (niente SQL); per una panoramica di un livello usa riassunto_livello(livello); interroga_dati solo per conteggi particolari."
    out["catalogo"] = describe

    def rules_state() -> str:
        """Cosa hanno trovato le regole per livello, e cosa NON è stato eseguito: serve a rispondere a «dammi i problemi di livello 3»."""
        items = active_items(job_id)
        lines = ["PROBLEMI PER LIVELLO (sono i risultati delle regole, NON tabelle: per «problemi di livello N» elencali da qui o con cerca_problemi, mai dal catalogo dei dati):"]
        for lv in layers.LEVELS:
            rules_lv = [r for r, need in layers.RULE_NEEDS.items() if lv in need]
            if not rules_lv:
                continue
            found = [f for f in items if f.get("rule") in rules_lv]
            if lv not in have:
                lines.append(f"- {lv}: livello NON caricato, le sue regole non sono state eseguite ({', '.join(rules_lv)}).")
            elif found:
                lines.append(f"- {lv}: {len(found)} problemi: " + "; ".join(f"{f['id']} [{f['severity']}] {f['title']}" for f in found[:12]))
            else:
                lines.append(f"- {lv}: caricato, regole eseguite ({', '.join(rules_lv)}): nessun problema trovato.")
        miss = [n for n in layers.not_run(work) if n["kind"] == "strumento"]
        if miss:
            lines.append("- Regole sui log di Zeek: NON eseguite (Zeek non applicato).")
        return "\n".join(lines)
    out["regole"] = rules_state
    out["comportamenti"] = lambda ip="": behavior_text(job_id, ip)
    out["query"] = lambda sql, limit=100: json.dumps(ai.safe_rows(layers.query(work, str(sql), min(int(limit or 100), 200))["rows"]), default=str)[:6000]
    out["cerca_livelli"] = lambda valore, livello="": json.dumps(ai.safe_rows([layers.search_levels(work, pcap, str(valore), str(livello or ""))])[0], default=str)
    def level_report(livello: str) -> str:
        """Riassunto di un livello + problemi rilevati dalle sue regole + coppie di host più attive: i dati già correlati tra loro."""
        lv = str(livello).upper()
        text = layers.summarize_level(work, lv)
        rules_lv = [r for r, need in layers.RULE_NEEDS.items() if lv in need]
        found = [f for f in active_items(job_id) if f.get("rule") in rules_lv]
        if lv not in have:
            return text
        text += f"\nPROBLEMI RILEVATI dalle regole di {lv} ({', '.join(rules_lv) or 'nessuna regola'}): " + (
            "; ".join(f"{f['id']} [{f['severity']}] {f['title']} ({f.get('src') or '?'} -> {f.get('dst') or '?'})" for f in found[:12]) if found else "nessuno")
        if lv == "L3":
            with database(job_id, "packets") as db:
                pairs = db.execute("SELECT src_ip, dst_ip, transport, count(*) FROM packets WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL "
                                   "GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 6").fetchall()
            text += "\nCOPPIE DI HOST PIÙ ATTIVE (mittente -> destinatario, protocollo, pacchetti): " + "; ".join(f"{a} -> {b} {t} {n}" for a, b, t, n in pairs)
            involved = {ip for f in found for ip in (f.get("src"), f.get("dst")) if ip}
            hot = [f"{a} -> {b}" for a, b, _t, _n in pairs if a in involved or b in involved]
            if hot:
                text += "\nCORRELAZIONE: le coppie più attive coinvolte nei problemi sono " + ", ".join(hot) + "."
        return text
    out["riassunto_livello"] = level_report
    if "L7" in have:
        out["payload_l7"] = lambda frame: json.dumps(layers.read_packet(work, pcap, int(frame)), default=str)
        out["cerca_payload"] = lambda testo, ip="", porta=None: json.dumps(layers.search_payload(work, pcap, str(testo), str(ip or ""), int(porta) if str(porta or "").isdigit() else None), default=str)
    return out


discover_state: dict[str, dict] = {}


def discover_file(job_id: str) -> Path:
    return job_dir(job_id) / "discover.json"


def discover_result(job_id: str) -> dict:
    if job_id in discover_state:
        return discover_state[job_id]
    path = discover_file(job_id)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"status": "assente", "proposals": []}


def run_discover(job_id: str, use_ai: bool, model: str, hint: str) -> None:
    """Cerca conversazioni non spiegate dalle regole e prepara una bozza per ciascuna (con l'IA se richiesto): l'analista conferma."""
    state = discover_state[job_id]
    try:
        items = active_items(job_id)
        with quick_db(job_id) as db:
            cands = discover.find(db, items, current_settings().direction, 4 if ai.light() else 8)
        state.update(total=len(cands), done=0, note="")
        proposals, ai_ok = [], use_ai
        for n, c in enumerate(cands, 1):
            body = {"ip": c["ip"], "peer": c["peer"], "proto": c["proto"], "port": c["port"], "mac": c.get("mac", ""), "mac_peer": c.get("mac_peer", ""),
                    "hint": (hint + " " if hint else "") + "Motivi per cui è stata scelta: " + "; ".join(c["reasons"]), "model": model, "ai": ai_ok}
            try:
                r = make_draft(job_id, body)
            except HTTPException as exc:
                state["note"] = f"{c['ip'] or c.get('mac')}: {exc.detail}"
                state["done"] = n
                continue
            if ai_ok and r.get("ai_error"):  # IA non raggiungibile: si prosegue con le bozze a regole, senza riprovare ogni volta
                ai_ok = False
                state["note"] = f"IA non utilizzabile ({r['ai_error']}): bozze preparate con le regole"
            d = r["draft"]
            if r["source"] != "ia":  # bozza a regole: titolo e spiegazione dicono perché la conversazione è stata scelta
                why = "; ".join(c["reasons"])
                d["title"] = f"{c['reasons'][0][:1].upper()}{c['reasons'][0][1:70]}: {c['ip'] or c.get('mac')}" + (f" → {c['peer']}" if c["peer"] else "")
                d["meaning"] = (f"Trovata dalla ricerca automatica perché {why}. " + d["meaning"].replace(" segnalata dall'analista.", ".")
                                + " Non è detto che sia un problema: serve il confronto con il traffico atteso.")[:1500]
            proposals.append({"id": n, "ip": c["ip"], "peer": c["peer"], "proto": c["proto"], "port": c["port"], "mac": c.get("mac", ""),
                              "mac_peer": c.get("mac_peer", ""), "reasons": c["reasons"], "facts": c.get("facts", []), "score": c["score"],
                              "source": r["source"], "normal": r["source"] == "ia" and d.get("severity") == "bassa",
                              "draft": {k: d.get(k, "") for k in ("severity", "category", "title", "meaning", "action", "filter", "src", "dst")}})
            state["done"] = n
        result = {"status": "pronto", "proposals": proposals, "with_ai": use_ai, "note": state.get("note", ""), "total": len(cands)}
        discover_file(job_id).write_text(json.dumps(result, default=str), encoding="utf-8")
        discover_state[job_id] = result
    except Exception as exc:
        discover_state[job_id] = {"status": "errore", "error": str(exc), "proposals": []}


@app.post("/api/jobs/{job_id}/discover")
def discover_start(job_id: str, request: Request, body: dict | None = None):
    require_header(request)
    body = body or {}
    with lock:
        if discover_state.get(job_id, {}).get("status") == "in corso":
            return discover_state[job_id]
        discover_state[job_id] = {"status": "in corso", "done": 0, "total": 0, "proposals": []}
    threading.Thread(target=run_discover, args=(job_id, bool(body.get("ai")), str(body.get("model", "")), str(body.get("hint", ""))[:300]),
                     daemon=True).start()
    return discover_state[job_id]


@app.get("/api/jobs/{job_id}/discover")
def discover_get(job_id: str):
    job_dir(job_id)
    return json.loads(json.dumps(discover_result(job_id), default=str))


@app.delete("/api/jobs/{job_id}/discover/{pid}")
def discover_dismiss(job_id: str, pid: int, request: Request):
    """Scarta o segna come confermata una proposta: sparisce dall'elenco."""
    require_header(request)
    with lock:
        res = discover_result(job_id)
        res["proposals"] = [p for p in res.get("proposals", []) if p["id"] != pid]
        discover_file(job_id).write_text(json.dumps(res, default=str), encoding="utf-8")
        if job_id in discover_state and discover_state[job_id].get("status") != "in corso":
            discover_state[job_id] = res
    return {"ok": True}


def run_ai(job_id: str, items: list[dict], preferred: str = "", deep: bool = False, engine: str = "") -> None:
    ai.use(engine)  # i thread non ereditano il motore scelto dalla richiesta
    cloud.begin("Analisi IA · " + str(jobs.get(job_id, {}).get("name", job_id)))
    aitrace.begin(job_dir(job_id), "analisi", "Analisi IA · " + str(jobs.get(job_id, {}).get("name", job_id)), motore=engine or "locale",
                  modello=preferred or "automatico", leggera=ai.light(), problemi=len(items), approfondita=deep)
    try:
        def evidence(f):
            return evidence_for(job_id, f, deep)

        result = ai.report(items, evidence, lambda done, total: ai_state[job_id].update(done=done, total=total), preferred,
                           story=story_data(job_id), hosts=lambda ip: chat_dossier(job_id, ip),
                           payload=lambda ref: read_payload(job_id, ref))
        result["status"] = "pronto"
        ai_file(job_id).write_text(json.dumps(result), encoding="utf-8")
        ai_state.pop(job_id, None)
    except Exception as exc:
        ai_state[job_id] = {"status": "errore", "error": str(exc)}
        aitrace.step("errore", testo=f"{type(exc).__name__}: {exc}")
    finally:
        aitrace.end()


@app.post("/api/jobs/{job_id}/ai")
def start_ai(job_id: str, request: Request, body: dict | None = None):
    deep = bool((body or {}).get("deep"))
    require_header(request)
    need_engine(str((body or {}).get("engine", "")))
    items = active_items(job_id)
    with lock:
        if ai_state.get(job_id, {}).get("status") == "in corso":
            return ai_state[job_id]
        ai_state[job_id] = {"status": "in corso", "done": 0, "total": 0}
    threading.Thread(target=run_ai, args=(job_id, items, str((body or {}).get("model", "")), deep, str((body or {}).get("engine", ""))), daemon=True).start()
    return ai_state[job_id]


@app.get("/api/jobs/{job_id}/ai")
def get_ai(job_id: str):
    job_dir(job_id)
    return ai_result(job_id)


def columns_of(job_id: str) -> dict:
    with quick_db(job_id) as db:
        out = {t: sorted(c) for t, c in quick.schema(db).items()}
        pk = quick.has_packets(db)
        if pk:
            out["pk.packets (indice pacchetti)"] = sorted(pk)
        return out


def quick_cb(job_id: str):
    def run(key: str):
        if key in ("ttl_hosts", "ttl"):
            return ttl_table(job_id)
        with quick_db(job_id) as db:
            return quick.run(db, key)
    return run


def chat_file(job_id: str, engine: str) -> Path:
    return job_dir(job_id) / f"chat_{'cloud' if engine == 'cloud' else 'locale'}.json"


def clean_chat(messages) -> list[dict]:
    """Messaggi della chat da salvare: solo campi noti, con limiti di dimensione."""
    out = []
    for m in (messages if isinstance(messages, list) else [])[-200:]:
        if not isinstance(m, dict) or m.get("role") not in ("user", "assistant", "info"):
            continue
        if m["role"] == "info":
            cols = [str(c)[:80] for c in m.get("columns", [])][:30] if isinstance(m.get("columns"), list) else []
            data = [[v if isinstance(v, (int, float)) or v is None else str(v)[:300] for v in r[:30]]
                    for r in m.get("rows", [])[:200] if isinstance(r, list)] if isinstance(m.get("rows"), list) else []
            out.append({"role": "info", "title": str(m.get("title", ""))[:200], "columns": cols, "rows": data, "note": str(m.get("note") or "")[:300]})
            continue
        item = {"role": m["role"], "content": str(m.get("content", ""))[:20000]}
        if m.get("focus"):
            item["focus"] = str(m["focus"])[:20]
        if isinstance(m.get("queries"), list):
            item["queries"] = [str(q)[:200] for q in m["queries"]][:30]
        if isinstance(m.get("timings"), dict):
            item["timings"] = {k: float(v) for k, v in m["timings"].items() if k in ("totale", "modello", "strumenti", "chiamate") and isinstance(v, (int, float))}
        out.append(item)
    return out


@app.get("/api/jobs/{job_id}/chat-history")
def chat_history(job_id: str, engine: str = "locale"):
    """Chat salvata di questa analisi (una per motore): sopravvive alla chiusura dell'app."""
    try:
        return {"messages": clean_chat(json.loads(chat_file(job_id, engine).read_text(encoding="utf-8")))}
    except (OSError, ValueError):
        return {"messages": []}


@app.put("/api/jobs/{job_id}/chat-history")
def chat_history_set(job_id: str, body: dict, request: Request, engine: str = "locale"):
    require_header(request)
    messages = clean_chat(body.get("messages"))
    chat_file(job_id, engine).write_text(json.dumps(messages, ensure_ascii=False), encoding="utf-8")
    return {"saved": len(messages)}


@app.post("/api/jobs/{job_id}/chat")
def chat_api(job_id: str, body: dict, request: Request):
    require_header(request)
    need_engine(str(body.get("engine", "")))
    history = [{"role": m["role"], "content": str(m["content"])[:4000]}
               for m in body.get("messages", []) if isinstance(m, dict) and m.get("role") in ("user", "assistant")]
    if not history:
        raise HTTPException(400, "Messaggio vuoto")
    cloud.begin("Chat · " + history[-1]["content"][:80])
    items = active_items(job_id)
    case = case_data(job_id)
    focus = next((f for f in items if f["id"] == str(body.get("focus", "")).upper()), None)
    attach = ""
    if focus:  # domanda su un problema: si allegano subito log, pacchetti e payload
        attach = json.dumps({"problema": ai.brief(focus), "prove": ai.safe_rows(evidence_for(job_id, focus, True))},
                            default=str)[:6000]
    if jobs[job_id].get("mode") == "livelli":  # «che problemi ci sono a livello 3?»: i dati del livello si allegano subito, un modello piccolo non deve scegliere lo strumento giusto
        asked = {m for t in re.findall(r"(?i)\bliv\w*\s*([2347])\b|\bL([2347])\b", history[-1]["content"]) for m in t if m}
        tools = correlation_tools(job_id)
        for lv in sorted(asked)[:2]:
            with contextlib.suppress(Exception):
                attach += f"\n[DATI GIÀ RACCOLTI — livello {lv}]\n" + tools["riassunto_livello"]("L" + lv)[:3500]
    tools_now = correlation_tools(job_id)
    pack, used = "", []
    aitrace.begin(job_dir(job_id), "chat", history[-1]["content"][:200], motore=str(body.get("engine") or "locale"), modello=str(body.get("model") or "automatico"),
                  leggera=ai.light(), problemi=len(items), livelli=sorted(_loaded_levels(job_id)) if jobs[job_id].get("mode") == "livelli" else "classico")
    aitrace.step("domanda", testo=history[-1]["content"][:4000], focus=str(body.get("focus") or ""), messaggi_precedenti=len(history) - 1)
    with contextlib.suppress(Exception):  # fatti pertinenti già raccolti e correlati: il modello fa meno giri
        import briefing
        aitrace.step("intenti", **briefing.intents(history[-1]["content"]))
        pack, used = briefing.build(history[-1]["content"], items, case, _anomalies(job_id), tools_now, lambda ip: chat_dossier(job_id, ip))
        if briefing.CAMPAIGN_RE.search(history[-1]["content"]) and has_data(job_id):  # domande su campagne/fasi/collegamenti: i collegamenti li calcola l'app
            import campaigns
            ctext = campaigns.all_text(attack_map(job_id).get("campaigns", {}))
            if ctext:
                pack, used = (pack + "\n\n" if pack else "") + ctext, [*used, "campagne d'attacco"]
        lv_text = levelreport.chat_text(job_dir(job_id))  # analisi per livello e correlazione già salvate nel caso
        if lv_text:
            pack, used = (pack + "\n" if pack else "") + "[ANALISI PER LIVELLO GIÀ SVOLTE]\n" + lv_text, [*used, "analisi per livello"]
        aitrace.step("dati_raccolti", voci=used, car=len(pack), testo=aitrace.clip(pack, 6500))
    try:
        reply = ai.chat(history, items, list(jobs[job_id].get("zeek_tables", {})),
                       lambda table, text: search_rows(job_id, table, text),
                       lambda reference: read_payload(job_id, reference),
                       str(body.get("model", "")),
                       quick=quick_cb(job_id), columns=columns_of(job_id), attach=attach,
                       case_text=fascicolo.memory_text(case) if has_ip_data(job_id) else "",
                       dossier=lambda ip: chat_dossier(job_id, ip),
                       correlation=tools_now, pack=pack,
                       packets=lambda flt: packet_sample(job_id, {
                           "ip": str(flt.get("ip", "")), "peer": str(flt.get("peer") or ""),
                           "port": int(flt["porta"]) if str(flt.get("porta") or "").isdigit() else None,
                           "proto": str(flt.get("protocollo") or "").lower()}, 15))
        if used:
            reply["queries"] = [q for q in reply["queries"] if q != "dati già raccolti"]
            reply["queries"].insert(0, "già raccolti dall'app: " + ", ".join(used))
        with lock:  # la chat ricorda le ultime domande anche dopo aver cambiato scheda o ricaricato la pagina
            fascicolo.remember_qa(job_dir(job_id), history[-1]["content"], reply["answer"])
        return reply
    except ai.AIError as exc:
        aitrace.step("errore", testo=str(exc))
        raise HTTPException(503, str(exc))
    finally:
        aitrace.end()


@app.get("/api/jobs/{job_id}/ai-trace")
def ai_trace(job_id: str, run: str = "ultima", download: bool = True):
    """Traccia di ciò che l'IA ha fatto (Markdown): da consegnare a chi deve capire perché una risposta è lenta o povera."""
    directory = job_dir(job_id)
    if run not in ("ultima", "tutte") and not re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9]{3}", run):
        raise HTTPException(400, "Esecuzione non valida")
    text = aitrace.render_md(directory, run, str(jobs.get(job_id, {}).get("name", job_id)))
    headers = {"Content-Disposition": f'attachment; filename="traccia_ia_{job_id}.md"'} if download else {}
    return Response(text, media_type="text/markdown; charset=utf-8", headers=headers)


@app.get("/api/jobs/{job_id}/ai-trace/runs")
def ai_trace_runs(job_id: str):
    out = []
    for r in aitrace.read_runs(job_dir(job_id)):
        start = next((e for e in r["events"] if e["k"] == "inizio"), {})
        end = next((e for e in r["events"] if e["k"] == "fine"), None)
        out.append({"id": r["id"], "tipo": start.get("tipo", "?"), "titolo": start.get("titolo", ""), "durata": end["dt"] if end else None, "eventi": len(r["events"])})
    return {"runs": out[-30:]}


@app.delete("/api/jobs/{job_id}/ai-trace")
def ai_trace_clear(job_id: str, request: Request):
    require_header(request)
    aitrace.clear(job_dir(job_id))
    return {"cleared": True}


@app.get("/api/jobs/{job_id}/report")
def report_api(job_id: str, with_ai: bool = False):
    analysis = None
    if with_ai:
        analysis = ai_result(job_id)
        if analysis["status"] != "pronto":
            raise HTTPException(409, "Esegui prima l'analisi IA")
    pdf = report.build(get_job(job_id), get_findings(job_id), overview(job_id), analysis, case_data(job_id), story_data(job_id))  # items con triage
    name = f"report_{'ia' if with_ai else 'tecnico'}_{job_id}.pdf"
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


LOCAL_RE = re.compile(findings.LOCAL)
PRIVATE_RE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)")
RANK = {s: i for i, s in enumerate(findings.SEVERITIES)}
memo: dict[tuple, dict] = {}  # i dati di Zeek non cambiano più quando sono pronti


byte_cols = quick.byte_cols


def bytes_sql(cols: set) -> str:
    pair = byte_cols(cols)
    return f"(coalesce({pair[0]}, 0) + coalesce({pair[1]}, 0))" if pair else "0"


def conn_columns(db):
    if "zeek_conn" not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
        return None
    return {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}


def histogram(db, expr: str, steps: list, last: str) -> list[dict]:
    cases = " ".join(f"WHEN {expr} < {limit} THEN {i}" for i, (limit, _) in enumerate(steps))
    found = dict(db.execute(f"SELECT b, count(*) FROM (SELECT CASE {cases} ELSE {len(steps)} END b FROM zeek_conn "
                            f"WHERE {expr} IS NOT NULL) GROUP BY 1").fetchall())
    out = [{"label": label, "n": found.get(i, 0)} for i, label in enumerate([s[1] for s in steps] + [last])]
    missing = db.execute(f"SELECT count(*) FROM zeek_conn WHERE {expr} IS NULL").fetchone()[0]
    if missing:
        out.insert(0, {"label": "senza durata", "n": missing})
    return out


def industrial(db, cols: set, size: str) -> list[dict]:
    """Protocolli industriali: riconosciuti da Zeek, dedotti dalla porta (connessioni con dati) e semplici tentativi
    sulla porta (nessun dato scambiato: tipico delle scansioni, non prova che il protocollo sia in uso)."""
    if "id.resp_p" not in cols and "service" not in cols:
        return []
    by_service = ics.by_service_sql() if "service" in cols else "NULL"
    by_port = ics.by_port_sql() if "id.resp_p" in cols else "NULL"
    port = '"id.resp_p"' if "id.resp_p" in cols else "NULL"
    data = ics.has_data_sql(cols, size)
    rel = ics.conn_rel(db, cols)
    found = db.execute(
        f"SELECT name, count(*), sum(b), count(DISTINCT o), count(DISTINCT r), min(ts), max(ts), count(*) FILTER (WHERE seen), "
        f"count(*) FILTER (WHERE NOT seen AND d), count(*) FILTER (WHERE NOT seen AND NOT d), mode(port) "
        f"FROM (SELECT coalesce({by_service}, {by_port}) AS name, ({by_service} IS NOT NULL) AS seen, {data} AS d, {port} AS port, "
        f'{size} AS b, "id.orig_h" AS o, "id.resp_h" AS r, ts FROM {rel}) WHERE name IS NOT NULL GROUP BY name ORDER BY 2 DESC').fetchall()
    return [{"name": n, "conns": c, "bytes": int(b or 0), "clients": o, "servers": r, "first": lo, "last": hi,
             "detected": d, "inferred": i, "attempts": t, "port": p, "key": ics.KEYS.get(n, "")}
            for n, c, b, o, r, lo, hi, d, i, t, p in found]


@app.get("/api/ports/{proto}/{port}")
def port_info(proto: str, port: int):
    """Nome e descrizione di una porta (elenco integrato o registro IANA, se scaricato) e link di ricerca."""
    if proto.lower() not in ("tcp", "udp", "icmp") or not 0 <= port <= 65535:
        raise HTTPException(400, "Porta non valida")
    return ports.lookup(port, proto)


@app.post("/api/ports/update")
def ports_update(request: Request):
    """Scarica il registro ufficiale IANA delle porte (unica richiesta a internet, solo su richiesta dell'analista)."""
    require_header(request)
    try:
        return {"ports": ports.update_iana()}
    except Exception as exc:
        raise HTTPException(502, f"Download non riuscito ({type(exc).__name__}: {str(exc)[:150]}). Controlla la connessione o scarica il file a mano in data/iana_ports.csv.")


@app.post("/api/jobs/{job_id}/port-explain")
def port_explain(job_id: str, request: Request, body: dict):
    """Spiegazione con l'IA locale di una porta, a partire da ciò che la cattura fa su quella porta."""
    require_header(request)
    proto, port = str(body.get("proto", "tcp")).lower(), body.get("port")
    if proto not in ("tcp", "udp") or not isinstance(port, int) or not 0 <= port <= 65535:
        raise HTTPException(400, "Porta non valida")
    with database(job_id, "zeek") as db:
        cols = conn_columns(db)
        stats = diagnose.port_stats(db, cols, bytes_sql(cols), proto, port) if cols else {}
    try:
        return {"answer": ai.explain_port(ports.lookup(port, proto), stats, str(body.get("model", ""))), "stats": stats}
    except ai.AIError as exc:
        raise HTTPException(503, str(exc))


@app.get("/api/jobs/{job_id}/unknown")
def unknown_traffic(job_id: str):
    """Rapporto sul traffico senza servizio riconosciuto: porte, stati, sorgenti e log di protocollo di Zeek."""
    with database(job_id, "zeek") as db:
        cols = conn_columns(db)
        if cols is None:
            raise HTTPException(404, "Questa analisi non ha il log delle connessioni di Zeek")
        report = diagnose.run(db, cols, bytes_sql(cols))
    return {"data": report, "text": diagnose.as_text(report)}


def packet_charts(job_id: str) -> dict:
    out: dict = {"unit": "pacchetti"}
    try:
        with database(job_id, "packets") as db:
            have = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
            out["bytes"] = True
            if "src_ip" in have:
                out["hosts"] = rows(db.execute(
                    "SELECT host, sum(sent) AS sent, sum(received) AS received FROM ("
                    " SELECT src_ip AS host, sum(length) AS sent, 0 AS received FROM packets WHERE src_ip IS NOT NULL GROUP BY 1"
                    " UNION ALL SELECT dst_ip, 0, sum(length) FROM packets WHERE dst_ip IS NOT NULL GROUP BY 1)"
                    " GROUP BY host ORDER BY sum(sent) + sum(received) DESC LIMIT 10"))
            if "src_port" in have:
                parts = []
                for name, v in SERVICES.items():
                    ports = ",".join(str(int(p)) for p in (v if isinstance(v, tuple) else (v,)))
                    parts.append(f"SELECT '{name}' AS label, count(*) AS conns, sum(length) AS bytes FROM packets WHERE dst_port IN ({ports}) OR src_port IN ({ports})")
                out["services"] = [r for r in rows(db.execute(" UNION ALL ".join(parts) + " ORDER BY 2 DESC")) if r["conns"]][:10]
            out["protocols"] = rows(db.execute("SELECT coalesce(transport, '(non IP)') AS label, count(*) AS conns, sum(length) AS bytes FROM packets GROUP BY 1 ORDER BY 2 DESC"))
    except HTTPException:
        pass
    return out


@app.get("/api/jobs/{job_id}/charts")
def charts(job_id: str):
    st = current_settings()
    key = ("charts", job_id, data_sig(job_id), st.version)  # il perimetro cambia direzioni e colori: non è la stessa cache
    if key not in memo:
        out = {"bytes": False, "hosts": [], "services": [], "protocols": [], "durations": [], "sizes": []}
        try:
            zdb = database(job_id, "zeek")
        except HTTPException:
            zdb = None
        with (zdb if zdb is not None else contextlib.nullcontext()) as db:
            cols = conn_columns(db) if zdb is not None else None
            if cols is None:  # senza Zeek (o senza conn.log): grafici dai pacchetti, in pacchetti e byte
                out.update(packet_charts(job_id))
            if cols is not None:
                b = bytes_sql(cols)
                out["bytes"] = b != "0"
                if out["bytes"]:
                    o, r = byte_cols(cols)
                    out["hosts"] = rows(db.execute(
                        "SELECT host, sum(sent) AS sent, sum(received) AS received FROM ("
                        f' SELECT "id.orig_h" AS host, coalesce({o}, 0) AS sent, coalesce({r}, 0) AS received FROM zeek_conn'
                        f' UNION ALL SELECT "id.resp_h", coalesce({r}, 0), coalesce({o}, 0) FROM zeek_conn)'
                        " GROUP BY host ORDER BY sum(sent) + sum(received) DESC LIMIT 10"))
                label = ics.service_label_sql(cols, b if b != "0" else "0")
                out["services"] = rows(db.execute(
                    f"SELECT {label} AS label, count(*) AS conns, sum({b}) AS bytes FROM {ics.conn_rel(db, cols)} GROUP BY 1 ORDER BY 2 DESC LIMIT 10"))
                out["industrial"] = industrial(db, cols, b)
                if "proto" in cols:
                    out["protocols"] = rows(db.execute(
                        f"SELECT proto AS label, count(*) AS conns, sum({b}) AS bytes FROM zeek_conn GROUP BY 1 ORDER BY 2 DESC"))
                if "duration" in cols:
                    out["durations"] = histogram(db, "duration", [(0.001, "< 1 ms"), (0.01, "< 10 ms"), (0.1, "< 100 ms"),
                                                                  (1, "< 1 s"), (10, "< 10 s"), (100, "< 100 s"), (1000, "< 1000 s")], ">= 1000 s")
                if out["bytes"]:
                    out["sizes"] = histogram(db, b, [(100, "< 100 B"), (1e3, "< 1 KB"), (1e4, "< 10 KB"), (1e5, "< 100 KB"),
                                                     (1e6, "< 1 MB"), (1e7, "< 10 MB")], ">= 10 MB")
        for h in out.get("hosts", []):  # mio / esterno secondo il perimetro attuale
            h["zone"] = "mio" if st.is_mine(h["host"]) else ("esterno" if st.is_external(h["host"]) else "altro")
            h["role"] = findings.ROLE_NAME.get(st.role(h["host"]), "")  # host in uscita / server esposto / fidato / IP sospetto
        out["directions"] = direction_chart(job_id, st)
        memo[key] = out
    return memo[key]


def direction_chart(job_id: str, st: settings.State) -> dict | None:
    """Traffico per direzione secondo il perimetro: connessioni e byte (Zeek) oppure pacchetti e byte (solo indice dei pacchetti)."""
    try:
        zdb = database(job_id, "zeek")
    except HTTPException:
        zdb = None
    if zdb is not None:
        with zdb as db:
            cols = conn_columns(db)
            if cols is not None:
                st.install(db)
                b = bytes_sql(cols)
                items = []
                for label in settings.LABELS:
                    n, size = db.execute(f"SELECT count(*), coalesce(sum({b}), 0) FROM zeek_conn WHERE {st.direction_where(label)}").fetchone()
                    items.append({"label": label, "conns": n, "bytes": int(size or 0)})
                return {"unit": "connessioni", "items": items, "custom": st.custom}
    found = packet_directions(job_id, st)
    if found is None:
        return None
    return {"unit": "pacchetti", "items": [{"label": k, "conns": found["packets"][k], "bytes": found["bytes"][k]} for k in settings.LABELS], "custom": st.custom}


TL_SPLITS = {"none": None, "service": "service", "proto": "proto", "state": "conn_state"}


@app.get("/api/jobs/{job_id}/timeline")
def timeline_api(job_id: str, start: float | None = None, end: float | None = None, buckets: int = 80,
                 metric: str = "conns", split: str = "none", host: str = ""):
    """Serie temporali per la timeline interattiva: connessioni/byte (log Zeek) o pacchetti/byte (indice pacchetti),
    nell'intervallo [start, end], divise in al massimo 6 serie più «altri»."""
    buckets = min(max(buckets, 10), 300)
    if metric not in ("conns", "bytes", "packets", "pkt_bytes") or split not in TL_SPLITS:
        raise HTTPException(400, "Parametri non validi")
    try:
        host = str(ipaddress.ip_address(host.strip())) if host.strip() else ""
    except ValueError:
        raise HTTPException(400, "Indirizzo IP non valido")
    from_packets = metric in ("packets", "pkt_bytes")
    try:
        database(job_id, "packets" if from_packets else "zeek").close()
    except HTTPException:
        if from_packets:
            raise
        return {"available": False}  # senza Zeek non ci sono connessioni: la pagina passa ai pacchetti
    with database(job_id, "packets" if from_packets else "zeek") as db:
        if from_packets:
            table, cols = "packets", {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
            tcol, ocol, rcol = "ts", "src_ip", "dst_ip"
            value = "length" if metric == "pkt_bytes" else "1"
            label = "coalesce(transport, 'altro')" if split != "none" else "'tutto'"
        else:
            cols = conn_columns(db)
            if cols is None:
                return {"available": False}
            table, tcol, ocol, rcol = (ics.conn_rel(db, cols) if split == "service" else "zeek_conn"), "ts", '"id.orig_h"', '"id.resp_h"'
            size = bytes_sql(cols)
            if metric == "bytes" and size == "0":
                raise HTTPException(409, "Zeek non ha registrato i byte per queste connessioni")
            value = size if metric == "bytes" else "1"
            col = TL_SPLITS[split]
            if split == "service":
                label = ics.service_label_sql(cols, size)
            elif col and col in cols:
                label = f"coalesce(CAST({col} AS VARCHAR), '-')"
            else:
                label = "'tutto'"
        lo, hi = db.execute(f"SELECT min({tcol}), max({tcol}) FROM {table}").fetchone()
        if lo is None:
            return {"available": False}
        a = lo if start is None else max(start, lo)
        b = hi if end is None else min(end, hi)
        if b <= a:
            b = a + 1
        step = (b - a) / buckets
        where, params = [f"{tcol} >= ? AND {tcol} <= ?"], [a, b]
        if host:
            where.append(f"({ocol} = ? OR {rcol} = ?)")
            params += [host, host]
        data = db.execute(
            f"SELECT least(floor(({tcol} - ?) / ?), ?)::INT AS bk, {label} AS lab, count(*), sum({value}) FROM {table} "
            f"WHERE {' AND '.join(where)} GROUP BY 1, 2", [a, step, buckets - 1] + params).fetchall()
    use = 1 if metric in ("conns", "packets") else 2
    index = 2 if use == 1 else 3
    totals: dict[str, float] = {}
    for bk, lab, n, v in data:
        totals[lab] = totals.get(lab, 0) + float((n if use == 1 else v) or 0)
    top = [k for k, _ in sorted(totals.items(), key=lambda kv: -kv[1])[:6]]
    series = {k: [0] * buckets for k in top}
    if len(totals) > len(top):
        series["altri"] = [0] * buckets
    for row in data:
        bk, lab = row[0], row[1]
        series[lab if lab in series else "altri"][bk] += float(row[index] or 0)
    names = list(series)
    return {"available": True, "start": a, "end": b, "full_start": lo, "full_end": hi, "step": step, "buckets": buckets,
            "metric": metric, "split": split, "host": host, "has_packets": jobs[job_id].get("index") == "pronto",
            "series": [{"name": n, "values": [int(v) for v in series[n]]} for n in names],
            "total": [int(sum(series[n][i] for n in names)) for i in range(buckets)]}


@app.get("/api/jobs/{job_id}/network")
def network(job_id: str, limit: int = 100, host: str = "", problems: bool = False):
    key = ("network", job_id, data_sig(job_id), limit, host, problems)  # stessa mappa finché i dati e le valutazioni non cambiano (memo si svuota con le valutazioni)
    if key not in memo:
        memo[key] = _network(job_id, limit, host, problems)
    return memo[key]


def _network(job_id: str, limit: int, host: str, problems: bool):
    """Mappa degli host: archi principali per byte (o per connessioni se Zeek non li ha)."""
    limit = min(max(limit, 10), 400)
    try:
        host = str(ipaddress.ip_address(host.strip())) if host.strip() else ""
    except ValueError:
        raise HTTPException(400, "Indirizzo IP non valido")
    worst: dict[str, str] = {}
    for f in active_items(job_id):
        for ip in (f["src"], f["dst"]):
            if ip and RANK[f["severity"]] < RANK.get(worst.get(ip), 99):
                worst[ip] = f["severity"]
    empty = {"nodes": [], "edges": [], "total": 0, "bytes": False}
    with database(job_id, "zeek") as db:
        cols = conn_columns(db)
        if cols is None:
            if jobs[job_id].get("mode") == "livelli":
                return network_from_packets(job_id, limit, host, worst)
            return empty
        size = bytes_sql(cols)
        where, params = "", []
        if host:
            where, params = 'WHERE "id.orig_h" = ? OR "id.resp_h" = ?', [host, host]
        elif problems:
            if not worst:
                return empty
            where, params = 'WHERE list_contains(?, "id.orig_h") OR list_contains(?, "id.resp_h")', [list(worst)] * 2
        total = db.execute(f'SELECT count(*) FROM (SELECT 1 FROM zeek_conn {where} GROUP BY "id.orig_h", "id.resp_h")',
                           params).fetchone()[0]
        pairs = db.execute(f'SELECT "id.orig_h", "id.resp_h", count(*), sum({size}) FROM zeek_conn {where} '
                           "GROUP BY 1, 2 ORDER BY 4 DESC, 3 DESC LIMIT ?", params + [limit]).fetchall()
    edges, nodes = {}, {}
    for a, c, n, volume in pairs:  # direzioni opposte diventano un solo arco
        pair = tuple(sorted((a, c)))
        e = edges.setdefault(pair, {"source": pair[0], "target": pair[1], "conns": 0, "bytes": 0})
        e["conns"] += n
        e["bytes"] += int(volume or 0)
        for ip in (a, c):
            v = nodes.setdefault(ip, {"id": ip, "conns": 0, "bytes": 0, "internal": current_settings().is_mine(ip),
                                      "severity": worst.get(ip)})
            v["conns"] += n
            v["bytes"] += int(volume or 0)
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "total": total, "bytes": size != "0"}


def network_from_packets(job_id: str, limit: int, host: str, worst: dict) -> dict:
    """Mappa degli host dai pacchetti (livello 3) quando Zeek non è stato applicato: i «collegamenti» sono pacchetti."""
    empty = {"nodes": [], "edges": [], "total": 0, "bytes": True}
    try:
        db = database(job_id, "packets")
    except HTTPException:
        return empty
    with db:
        if "src_ip" not in {r[0] for r in db.execute("DESCRIBE packets").fetchall()}:
            return empty
        where, params = "WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL", []
        if host:
            where += " AND (src_ip = ? OR dst_ip = ?)"
            params = [host, host]
        total = db.execute(f"SELECT count(*) FROM (SELECT 1 FROM packets {where} GROUP BY src_ip, dst_ip)", params).fetchone()[0]
        pairs = db.execute(f"SELECT src_ip, dst_ip, count(*), sum(length) FROM packets {where} GROUP BY 1, 2 ORDER BY 4 DESC, 3 DESC LIMIT ?", params + [limit]).fetchall()
    edges, nodes = {}, {}
    for a, c, n, volume in pairs:
        pair = tuple(sorted((a, c)))
        e = edges.setdefault(pair, {"source": pair[0], "target": pair[1], "conns": 0, "bytes": 0})
        e["conns"] += n
        e["bytes"] += int(volume or 0)
        for ip in (a, c):
            v = nodes.setdefault(ip, {"id": ip, "conns": 0, "bytes": 0, "internal": current_settings().is_mine(ip), "severity": worst.get(ip)})
            v["conns"] += n
            v["bytes"] += int(volume or 0)
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "total": total, "bytes": True, "unit": "pacchetti"}


@app.get("/api/jobs/{job_id}/matrix")
def matrix(job_id: str):
    key = ("matrix", job_id, data_sig(job_id))
    if key not in memo:
        out = {"labels": [], "cells": [], "bytes": False}
        with database(job_id, "zeek") as db:
            cols = conn_columns(db)
            if cols is not None:
                size = bytes_sql(cols)

                def net(col):
                    return (f"CASE WHEN {col} LIKE '%:%' THEN 'IPv6' ELSE split_part({col}, '.', 1) || '.' || "
                            f"split_part({col}, '.', 2) || '.' || split_part({col}, '.', 3) || '.0/24' END")

                pairs = db.execute(f'SELECT {net(chr(34) + "id.orig_h" + chr(34))}, {net(chr(34) + "id.resp_h" + chr(34))}, '
                                   f"count(*), sum({size}) FROM zeek_conn GROUP BY 1, 2").fetchall()
                total: dict[str, int] = {}
                for a, c, n, _ in pairs:
                    total[a] = total.get(a, 0) + n
                    total[c] = total.get(c, 0) + n
                top = sorted(total, key=total.get, reverse=True)[:12]
                cells: dict[tuple, list] = {}
                for a, c, n, volume in pairs:
                    k = (a if a in top else "altre", c if c in top else "altre")
                    cell = cells.setdefault(k, [0, 0])
                    cell[0] += n
                    cell[1] += int(volume or 0)
                out = {"labels": top + (["altre"] if any("altre" in k for k in cells) else []),
                       "cells": [{"src": k[0], "dst": k[1], "conns": v[0], "bytes": v[1]} for k, v in cells.items()],
                       "bytes": size != "0"}
        memo[key] = out
    return memo[key]


@app.get("/api/jobs/{job_id}/l2")
def layer2(job_id: str, limit: int = 120):
    key = ("l2", job_id, data_sig(job_id), limit)
    if key not in memo:
        memo[key] = _layer2(job_id, limit)
    return memo[key]


def _layer2(job_id: str, limit: int):
    """Mappa dei MAC Ethernet e associazioni MAC-IP (dall'indice dei pacchetti)."""
    limit = min(max(limit, 10), 300)
    with database(job_id, "packets") as db:
        if "eth_src" not in {r[0] for r in db.execute("DESCRIBE packets").fetchall()}:
            raise HTTPException(409, "Indice creato da una versione precedente: ricarica il PCAP")
        pairs = db.execute(
            "SELECT mac, ip, sum(n) FROM ("
            " SELECT eth_src AS mac, src_ip AS ip, count(*) AS n FROM packets WHERE eth_src IS NOT NULL "
            "  AND src_ip IS NOT NULL AND coalesce(transport, '') <> 'arp' GROUP BY 1, 2"
            " UNION ALL SELECT arp_sha, arp_spa, count(*) FROM packets WHERE transport = 'arp' "
            "  AND arp_sha IS NOT NULL AND arp_spa <> '0.0.0.0' GROUP BY 1, 2) GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 50000").fetchall()
        raw = db.execute("SELECT eth_src, eth_dst, count(*), sum(length) FROM packets WHERE eth_src IS NOT NULL "
                         "AND eth_dst IS NOT NULL GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 600").fetchall()
        total = db.execute("SELECT count(*) FROM (SELECT 1 FROM packets WHERE eth_src IS NOT NULL "
                           "GROUP BY eth_src, eth_dst)").fetchone()[0]

    def special(mac):  # bit di gruppo: broadcast e multicast
        return bool(int(mac[:2], 16) & 1)

    macs: dict[str, dict] = {}
    by_ip: dict[str, list] = {}
    for mac, ip, n in pairs:
        m = macs.setdefault(mac, {"mac": mac, "ips": [], "packets": 0, "special": special(mac)})
        m["ips"].append({"ip": ip, "n": int(n)})
        m["packets"] += int(n)
        by_ip.setdefault(ip, []).append({"mac": mac, "n": int(n)})
    for m in macs.values():
        m["ip_count"] = len(m["ips"])
        m["ips"] = m["ips"][:5]
    multi = [{"ip": ip, "macs": sorted(v, key=lambda x: -x["n"])} for ip, v in by_ip.items()
             if len(v) >= 2 and (current_settings().is_mine(ip) if current_settings().custom else PRIVATE_RE.match(ip)) and not any(special(x["mac"]) for x in v)]
    multi.sort(key=lambda x: (-len(x["macs"]), -sum(m["n"] for m in x["macs"])))
    edges, nodes = {}, {}
    for a, c, n, volume in raw:
        pair = tuple(sorted((a, c)))
        e = edges.setdefault(pair, {"source": pair[0], "target": pair[1], "packets": 0, "bytes": 0})
        e["packets"] += n
        e["bytes"] += int(volume or 0)
    edges = sorted(edges.values(), key=lambda e: -e["bytes"])[:limit]
    for e in edges:
        for mac in (e["source"], e["target"]):
            base = macs.get(mac, {"mac": mac, "ips": [], "ip_count": 0, "special": special(mac), "packets": 0})
            v = nodes.setdefault(mac, dict(base, id=mac, bytes=0))
            v["bytes"] += e["bytes"]
    return {"nodes": list(nodes.values()), "edges": edges, "total": total, "multi": multi[:50],
            "macs": sorted(macs.values(), key=lambda m: -m["packets"])[:100]}


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


@app.middleware("http")
async def no_cache_static(request: Request, call_next):
    """JS e CSS si rivalidano a ogni caricamento: dopo un aggiornamento il browser non usa la versione vecchia."""
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
DATA.mkdir(exist_ok=True)
load_jobs()

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
