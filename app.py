"""Web app locale. Avvio: python app.py  ->  http://127.0.0.1:8000"""
import hashlib
import ipaddress
import json
import shutil
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path

import duckdb
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

import ai
import engine
import findings
import payloads
import reader
import report

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "analisi"
PAGE = 100
FLOW_LIMIT = 5000

app = FastAPI(title="Pcap_Analyzer_AI")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
jobs: dict[str, dict] = {}
lock = threading.Lock()


def job_dir(job_id: str) -> Path:
    if job_id not in jobs:
        raise HTTPException(404, "Analisi non trovata")
    return DATA / job_id


def save(job_id: str, **changes) -> None:
    with lock:
        jobs[job_id].update(changes)
        (DATA / job_id / "job.json").write_text(json.dumps(jobs[job_id]), encoding="utf-8")


def load_jobs() -> None:
    for meta in DATA.glob("*/job.json"):
        job = json.loads(meta.read_text(encoding="utf-8"))
        if job.get("status") == "in corso":
            job.update(status="errore", warnings=["Analisi interrotta: ricarica il file"])
        jobs[meta.parent.name] = job


def run_job(job_id: str, digest: str) -> None:
    folder = DATA / job_id
    try:
        # Ogni job ha la sua cartella: risultati in <job>/<hash>/.
        report = engine.analyze(folder / "capture.pcap", folder, digest=digest,
                                notify=lambda **kw: save(job_id, **kw))
        failed = "errore" in (jobs[job_id].get("zeek"), jobs[job_id].get("index"))
        save(job_id, status="errore" if failed else "completato",
             warnings=report["warnings"], total_s=report["total_s"])
    except Exception as exc:
        save(job_id, status="errore", warnings=[str(exc)])


def database(job_id: str, name: str) -> duckdb.DuckDBPyConnection:
    folder = job_dir(job_id)
    path = folder / jobs[job_id].get("sha256", "-")[:16] / f"{name}.duckdb"
    if jobs[job_id].get("index" if name == "packets" else "zeek") != "pronto" or not path.exists():
        raise HTTPException(409, "Dati non ancora disponibili")
    return duckdb.connect(str(path), read_only=True)


def rows(cursor) -> list[dict]:
    names = [d[0] for d in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


@app.post("/api/jobs")
async def create_job(request: Request, name: str = "capture.pcap"):
    # L'header personalizzato impedisce ad altri siti di inviare file a localhost.
    if request.headers.get("x-pcap-analyzer") != "1":
        raise HTTPException(403, "Richiesta non valida")
    job_id = uuid.uuid4().hex[:12]
    folder = DATA / job_id
    folder.mkdir(parents=True)
    digest = hashlib.sha256()
    try:
        with (folder / "capture.pcap").open("wb") as out:
            async for chunk in request.stream():
                digest.update(chunk)
                await run_in_threadpool(out.write, chunk)
        with (folder / "capture.pcap").open("rb") as f:
            if f.read(4) not in (*reader.PCAP_MAGIC, b"\n\r\r\n"):
                raise HTTPException(400, "Il file non è un pcap o pcapng")
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    jobs[job_id] = {"id": job_id, "name": name[:200], "status": "in corso",
                    "size": (folder / "capture.pcap").stat().st_size}
    save(job_id)
    threading.Thread(target=run_job, args=(job_id, digest.hexdigest()), daemon=True).start()
    return jobs[job_id]


@app.get("/api/jobs")
def list_jobs():
    return sorted(jobs.values(), key=lambda j: (DATA / j["id"]).stat().st_mtime, reverse=True)


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    job_dir(job_id)
    return jobs[job_id]


@app.delete("/api/jobs/{job_id}")
def delete_job(job_id: str, request: Request):
    folder = job_dir(job_id)
    if request.headers.get("x-pcap-analyzer") != "1" or jobs[job_id]["status"] == "in corso":
        raise HTTPException(409, "Analisi ancora in corso")
    shutil.rmtree(folder)
    del jobs[job_id]
    cache.pop(job_id, None)
    return {"ok": True}


@app.get("/api/jobs/{job_id}/overview")
def overview(job_id: str):
    with database(job_id, "zeek") as db:
        tables = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
        out = {"tables": sorted(tables)}
        if "zeek_conn" in tables:
            lo, hi = db.execute("SELECT min(ts), max(ts) FROM zeek_conn").fetchone()
            if lo is not None:
                step = max((hi - lo) / 60, 1)
                found = dict(db.execute("SELECT least(floor((ts - ?) / ?), 59)::INT, count(*) "
                                        "FROM zeek_conn GROUP BY 1", [lo, step]).fetchall())
                out["timeline"] = {"start": lo, "end": hi, "values": [found.get(i, 0) for i in range(60)]}
            cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
            for key, col in (("sources", "id.orig_h"), ("destinations", "id.resp_h"),
                             ("ports", "id.resp_p"), ("states", "conn_state"), ("services", "service")):
                if col in cols:
                    out[key] = rows(db.execute(
                        f'SELECT "{col}" AS value, count(*) AS n FROM zeek_conn '
                        f'WHERE "{col}" IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10'))
        return out


@app.get("/api/jobs/{job_id}/logs/{table}")
def logs(job_id: str, table: str, q: str = "", page: int = 0, sort: str = "", desc: bool = False):
    with database(job_id, "zeek") as db:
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
        order = f"ORDER BY {quoted[cols.index(sort)]} {'DESC' if desc else 'ASC'} NULLS LAST" if sort in cols else ""
        total = db.execute(f'SELECT count(*) FROM "{table}" {where}', params).fetchone()[0]
        result = db.execute(f'SELECT * FROM "{table}" {where} {order} LIMIT {PAGE} OFFSET ?',
                            params + [max(page, 0) * PAGE])
        data = json.loads(json.dumps(rows(result), default=str))
        return {"columns": cols, "rows": data, "total": total, "page_size": PAGE}


@app.get("/api/jobs/{job_id}/packets")
def packets(job_id: str, ip: str = "", port: int | None = None, peer: str = "",
            sport: int | None = None, proto: str = "", start: float | None = None,
            end: float | None = None, page: int = 0):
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
    for clause, value in (("transport = ?", proto), ("ts >= ?", start), ("ts <= ?", end)):
        if value not in (None, ""):
            cond.append(clause)
            params.append(value)
    where = "WHERE " + " AND ".join(cond) if cond else ""
    with database(job_id, "packets") as db:
        total = db.execute(f"SELECT count(*) FROM packets {where}", params).fetchone()[0]
        data = rows(db.execute(
            "SELECT frame, ts, length, src_ip, src_port, dst_ip, dst_port, transport, tcp_flags, icmp_type, arp_op "
            f"FROM packets {where} ORDER BY frame LIMIT {PAGE} OFFSET ?", params + [max(page, 0) * PAGE]))
    return {"rows": data, "total": total, "page_size": PAGE, "limit": FLOW_LIMIT}


@app.get("/api/jobs/{job_id}/packets/{frame}")
def packet_detail(job_id: str, frame: int):
    """Estrae il singolo pacchetto per posizione e lo fa dissezionare a tshark."""
    with database(job_id, "packets") as db:
        row = db.execute("SELECT ts, length, file_offset, caplen, linktype FROM packets "
                         "WHERE frame = ?", [frame]).fetchone()
    if not row:
        raise HTTPException(404, "Pacchetto non trovato")
    with tempfile.TemporaryDirectory() as tmp:
        mini = Path(tmp) / "one.pcap"
        reader.write_subset(job_dir(job_id) / "capture.pcap", [row], mini)
        try:
            res = subprocess.run([engine.find_tshark(), "-n", "-r", str(mini), "-V", "-x"],
                                 capture_output=True, timeout=30)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            raise HTTPException(500, str(exc))
    if res.returncode:
        raise HTTPException(500, res.stderr.decode(errors="replace")[-500:])
    return {"text": res.stdout.decode(errors="replace")}


cache: dict[str, dict] = {}
ai_state: dict[str, dict] = {}


def get_findings(job_id: str) -> dict:
    ready = jobs[job_id].get("index") == "pronto"
    if job_id not in cache or cache[job_id][0] != ready:  # le regole sui pacchetti servono l'indice
        path = job_dir(job_id) / jobs[job_id].get("sha256", "-")[:16] / "packets.duckdb" if ready else None
        with database(job_id, "zeek") as db:
            cache[job_id] = (ready, findings.detect(db, path))
    return cache[job_id][1]


def search_rows(job_id: str, table: str, text: str, limit: int = 15) -> list[dict]:
    if table == "packets":  # problemi trovati sui pacchetti: il testo è l'IP
        try:
            return packets(job_id, ip=(text.split() or [""])[0])["rows"][:limit]
        except HTTPException:
            return []
    return logs(job_id, table, q=text)["rows"][:limit]


def session_payload(job_id: str, uid: str) -> dict:
    with database(job_id, "zeek") as db:
        found = rows(db.execute("SELECT * FROM zeek_conn WHERE uid = ? LIMIT 1", [uid]))
    if not found:
        raise HTTPException(404, "Sessione non presente in conn.log")
    with database(job_id, "packets") as db:
        try:
            return payloads.extract(db, job_dir(job_id) / "capture.pcap", found[0])
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            raise HTTPException(500, str(exc))


def read_payload(job_id: str, reference: str) -> list[dict]:
    """reference = ID di un problema (P3) oppure uid Zeek."""
    reference = reference.strip()
    match = next((f for f in get_findings(job_id)["items"] if f["id"] == reference.upper()), None)
    uids = match["uids"] if match else [reference]
    out = []
    for uid in uids[:3]:
        try:
            out.append(session_payload(job_id, uid))
        except HTTPException as exc:
            out.append({"uid": uid, "notes": [str(exc.detail)], "streams": [], "industrial": []})
    if not out:
        out.append({"uid": "-", "notes": ["Questo problema non ha sessioni collegate."], "streams": [], "industrial": []})
    return out


@app.get("/api/jobs/{job_id}/payload")
def payload_api(job_id: str, ref: str):
    return read_payload(job_id, ref)


@app.post("/api/jobs/{job_id}/payload/explain")
def explain_api(job_id: str, body: dict, request: Request):
    require_header(request)
    try:
        return {"answer": ai.explain_payload(read_payload(job_id, str(body.get("ref", ""))))}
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


@app.get("/api/ai")
def ai_status():
    try:
        return {"online": True, "model": ai.model(), "endpoint": ai.ENDPOINT}
    except ai.AIError as exc:
        return {"online": False, "error": str(exc), "endpoint": ai.ENDPOINT}


def run_ai(job_id: str, items: list[dict]) -> None:
    try:
        def evidence(f):
            text = f["uids"][0] if f["uids"] else f["search"]
            found = search_rows(job_id, f["table"], text, 6)
            if f["severity"] in ("critica", "alta") and f["uids"]:
                try:
                    found.insert(0, {"payload": ai.compact(read_payload(job_id, f["id"]), 2200)})
                except Exception as exc:  # senza payload l'analisi prosegue sui log
                    found.insert(0, {"payload": f"non disponibile: {exc}"})
            return found

        result = ai.report(items, evidence, lambda done, total: ai_state[job_id].update(done=done, total=total))
        result["status"] = "pronto"
        ai_file(job_id).write_text(json.dumps(result), encoding="utf-8")
        ai_state.pop(job_id, None)
    except Exception as exc:
        ai_state[job_id] = {"status": "errore", "error": str(exc)}


@app.post("/api/jobs/{job_id}/ai")
def start_ai(job_id: str, request: Request):
    require_header(request)
    items = get_findings(job_id)["items"]
    with lock:
        if ai_state.get(job_id, {}).get("status") == "in corso":
            return ai_state[job_id]
        ai_state[job_id] = {"status": "in corso", "done": 0, "total": 0}
    threading.Thread(target=run_ai, args=(job_id, items), daemon=True).start()
    return ai_state[job_id]


@app.get("/api/jobs/{job_id}/ai")
def get_ai(job_id: str):
    job_dir(job_id)
    return ai_result(job_id)


@app.post("/api/jobs/{job_id}/chat")
def chat_api(job_id: str, body: dict, request: Request):
    require_header(request)
    history = [{"role": m["role"], "content": str(m["content"])[:4000]}
               for m in body.get("messages", []) if isinstance(m, dict) and m.get("role") in ("user", "assistant")]
    if not history:
        raise HTTPException(400, "Messaggio vuoto")
    items = get_findings(job_id)["items"]
    try:
        return ai.chat(history, items, list(jobs[job_id].get("zeek_tables", {})),
                       lambda table, text: search_rows(job_id, table, text),
                       lambda reference: read_payload(job_id, reference))
    except ai.AIError as exc:
        raise HTTPException(503, str(exc))


@app.get("/api/jobs/{job_id}/report")
def report_api(job_id: str, with_ai: bool = False):
    analysis = None
    if with_ai:
        analysis = ai_result(job_id)
        if analysis["status"] != "pronto":
            raise HTTPException(409, "Esegui prima l'analisi IA")
    pdf = report.build(get_job(job_id), get_findings(job_id), overview(job_id), analysis)
    name = f"report_{'ia' if with_ai else 'tecnico'}_{job_id}.pdf"
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
DATA.mkdir(exist_ok=True)
load_jobs()

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
