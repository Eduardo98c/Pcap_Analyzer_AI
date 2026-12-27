"""API dei pattern comportamentali (vedi behaviors.py): valida in entrambe le modalità. Le scritture richiedono l'header x-pcap-analyzer."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

import behaviors
import layers

router = APIRouter()


def _app():
    import app as A
    return A


def _levels(A, job_id: str) -> set:
    job = A.jobs[job_id]
    if job.get("mode") != "livelli":
        return set(layers.LEVELS)
    return set(layers.loaded(A.job_dir(job_id) / job.get("sha256", "-")[:16]))


def _job(A, job_id: str):
    if job_id not in A.jobs:
        raise HTTPException(404, "Analisi non trovata")
    return A.jobs[job_id]


@router.get("/api/jobs/{job_id}/behaviors")
def get_behaviors(job_id: str):
    A = _app()
    job = _job(A, job_id)
    loaded = _levels(A, job_id)
    folder = A.job_dir(job_id)
    try:
        db = A.database(job_id, "packets")
    except HTTPException as exc:
        if exc.status_code != 409:
            raise
        out = {"span": None, "episodes": [], "message": "Nessun dato dei pacchetti: " + str(exc.detail), "filters": {}, "metrics": behaviors.METRICS, "groups": behaviors.GROUPS, "kinds": behaviors.KINDS,
               "patterns": [{**{k: r[k] for k in r if k in behaviors.ALLOWED or k == "custom"}, "needs": list(behaviors.levels_for(r)), "status": "non_eseguito", "missing": list(behaviors.levels_for(r)), "episodes": 0, "actors": 0,
                             "described": behaviors.FILTERS[r["filter"]][2]} for r in behaviors.all_rules(folder)]}
        return out
    with db:
        path = folder / job.get("sha256", "-")[:16] / "packets.duckdb"
        sig = f"{path.stat().st_mtime_ns}:{path.stat().st_size}" if path.exists() else ""
        st = A.current_settings()
        out = behaviors.annotate(behaviors.run(db, loaded, folder, sig, st), st)
    out = dict(out)
    out["message"] = ""
    out["mode"] = job.get("mode", "completa")
    return with_names(out, folder)


def names_file(folder):
    return folder / "sequence_names.json"


def load_names(folder) -> dict:
    import json
    try:
        data = json.loads(names_file(folder).read_text(encoding="utf-8"))
        return {str(k): str(v)[:80] for k, v in data.items()} if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def with_names(out: dict, folder) -> dict:
    """Aggiunge i nomi scelti dall'analista alle sequenze (la copia in cache non si tocca)."""
    names = load_names(folder)
    seqs = out.get("sequences") or {}
    if seqs.get("sequences"):
        out = {**out, "sequences": {**seqs, "sequences": [{**q, "custom_name": names.get(q["id"], "")} for q in seqs["sequences"]]}}
    return out


def sequences_text(A, job_id: str) -> str:
    """Testo per l'assistente IA: le sequenze trovate, dove si ripetono e la «frase» di ogni host."""
    res = get_behaviors(job_id)
    seqs = res.get("sequences") or {}
    if not seqs.get("sequences"):
        return "Nessuna sequenza ripetuta di comportamenti nei dati caricati (servono almeno due occorrenze di una successione di 2+ comportamenti)."
    lines = ["Alfabeto: " + "; ".join(f"{c} = {a['title']}" for c, a in seqs["alphabet"].items())]
    for q in seqs["sequences"]:
        occ = "; ".join(f"{o['actor']} {behaviors_time(o['start'])}→{behaviors_time(o['end'])}" for o in q["occurrences"][:8])
        lines.append(f"{q['id']} «{q.get('custom_name') or q['name']}» [{q['formula']}]: {q['count']} volte su {len(q['hosts'])} host. {occ}")
    lines.append("Frasi per host: " + "; ".join(f"{a}: {s}" for a, s in list(seqs["strings"].items())[:20]))
    return "\n".join(lines)


def behaviors_time(t) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%m-%d %H:%M:%S")


@router.put("/api/jobs/{job_id}/behaviors/sequences/{seq_id}/name")
def put_sequence_name(job_id: str, seq_id: str, body: dict, request: Request):
    import json
    import re
    A = _app()
    A.require_header(request)
    _job(A, job_id)
    if not re.fullmatch(r"Q-[0-9A-F]{4}", seq_id):
        raise HTTPException(400, "Codice sequenza non valido")
    folder = A.job_dir(job_id)
    names = load_names(folder)
    name = " ".join(str(body.get("name") or "").split())[:80]
    if name:
        names[seq_id] = name
    else:
        names.pop(seq_id, None)
    names_file(folder).write_text(json.dumps(names, ensure_ascii=False), encoding="utf-8")
    return {"id": seq_id, "name": name}


@router.get("/api/jobs/{job_id}/behaviors/rules")
def get_rules(job_id: str):
    A = _app()
    _job(A, job_id)
    return {"builtin": behaviors.BUILTIN, "custom": behaviors.custom_rules(A.job_dir(job_id)), "filters": {k: {"label": v[2], "needs": list(v[1])} for k, v in behaviors.FILTERS.items()},
            "metrics": behaviors.METRICS, "groups": behaviors.GROUPS, "kinds": behaviors.KINDS}


@router.put("/api/jobs/{job_id}/behaviors/rules")
def put_rules(job_id: str, body: dict, request: Request):
    A = _app()
    A.require_header(request)
    _job(A, job_id)
    try:
        saved = behaviors.save_rules(A.job_dir(job_id), [r for r in body.get("rules", []) if isinstance(r, dict)])
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc))
    return {"custom": saved}
