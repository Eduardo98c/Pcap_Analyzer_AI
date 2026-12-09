"""Dossier di un host: le domande che farebbe un analista, in fila, con risposte esatte (senza IA).

Chi è → cosa ha fatto (in ordine di tempo) → chi ha contattato e chi lo ha contattato → cosa è riuscito →
payload dei casi più gravi → prove salvate → prossimi passi. L'IA, se c'è, scrive solo la conclusione a partire da qui.
"""
import json

import timeline

OK_STATES = ("SF", "S1", "S2", "S3", "RSTO", "RSTR")
BAD_STATES = ("S0", "REJ", "RSTOS0", "SH", "SHR", "RSTRH")
SEV_ORDER = ["critica", "alta", "media", "bassa"]


def peers(db, ip: str, outgoing: bool, has_state: bool) -> list[dict]:
    me, other = ("id.orig_h", "id.resp_h") if outgoing else ("id.resp_h", "id.orig_h")
    ok = ", ".join(f"'{s}'" for s in OK_STATES)
    bad = ", ".join(f"'{s}'" for s in BAD_STATES)
    extra = (f", count(*) FILTER (WHERE conn_state IN ({ok})), count(*) FILTER (WHERE conn_state IN ({bad}))" if has_state
             else ", NULL, NULL")
    rows = db.execute(f'SELECT "{other}", count(*) n, count(DISTINCT "id.resp_p"){extra}, '
                      f'mode("id.resp_p") FROM zeek_conn WHERE "{me}" = ? GROUP BY 1 ORDER BY n DESC LIMIT 8', [ip]).fetchall()
    return [{"peer": r[0], "conns": r[1], "ports": r[2], "ok": r[3], "failed": r[4], "top_port": r[5]} for r in rows]


def outcome(db, ip: str, has_state: bool) -> dict | None:
    if not has_state:
        return None
    ok = ", ".join(f"'{s}'" for s in OK_STATES)
    bad = ", ".join(f"'{s}'" for s in BAD_STATES)
    r = db.execute(f'SELECT count(*) FILTER (WHERE conn_state IN ({ok})), count(*) FILTER (WHERE conn_state IN ({bad})), count(*) '
                   'FROM zeek_conn WHERE "id.orig_h" = ?', [ip]).fetchone()
    return {"established": r[0], "failed": r[1], "total": r[2]}


def build(db, ip: str, tables: list[str], items: list[dict], actor: dict | None, stored: dict, classify,
          packets: dict | None = None, payload=None) -> dict:
    names = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
    cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()} if "zeek_conn" in names else set()
    has_state = "conn_state" in cols
    mine = [f for f in items if ip in (f.get("src"), f.get("dst"))]
    tl = timeline.build(db, ip, tables, items, None, 0, 1, False, classify)
    out = {"ip": ip, "role": (actor or {}).get("role", "coinvolto"), "auto_role": (actor or {}).get("auto_role", "coinvolto"),
           "manual": bool((actor or {}).get("manual")), "note": (actor or {}).get("note", ""),
           "score": (actor or {}).get("score", 0), "connections": timeline.connection_summary(db, ip),
           "packets": packets, "counts": {k: v for k, v in tl["counts"].items() if v}}
    out["chronology"] = [{"ts": f.get("first"), "last": f.get("last"), "id": f["id"], "severity": f["severity"], "title": f["title"],
                          "phase": (actor or {}).get("phases") and next((p for p, ids in actor["phases"].items() if f["id"] in ids), ""),
                          "role": "sorgente" if f.get("src") == ip else "destinazione",
                          "other": f.get("dst") if f.get("src") == ip else f.get("src")}
                         for f in sorted(mine, key=lambda f: (f.get("first") is None, f.get("first") or 0))]
    if "zeek_conn" in names and {"id.orig_h", "id.resp_h", "id.resp_p"} <= cols:
        out["contacted"] = peers(db, ip, True, has_state)
        out["contacted_by"] = peers(db, ip, False, has_state)
        out["outcome"] = outcome(db, ip, has_state)
    if payload:
        shots = []
        for f in sorted((f for f in mine if f.get("uids") or (f.get("packet_filter") or {}).get("peer")), key=lambda f: SEV_ORDER.index(f["severity"]))[:3]:
            try:
                shots.append({"id": f["id"], "title": f["title"], "text": payload(f["id"])})
            except Exception as exc:  # il dossier resta valido anche senza payload
                shots.append({"id": f["id"], "title": f["title"], "text": f"non disponibile: {exc}"})
        out["payload"] = shots
    out["evidence"] = [e for e in stored.get("evidence", []) if ip in e.get("ips", [])][:8]
    out["steps"] = (actor or {}).get("steps", [])
    out["triage"] = [{"id": f["id"], "status": (f.get("triage") or {}).get("status", ""), "note": (f.get("triage") or {}).get("note", "")}
                     for f in mine if f.get("triage")]
    return out


def as_text(d: dict, limit: int = 3500) -> str:
    """Testo compatto per l'IA e per la chat."""
    lines = [f"HOST {d['ip']} ruolo: {d['role']}" + (f" (nota analista: {d['note']})" if d["note"] else "")]
    c = d.get("connections")
    if c:
        lines.append(f"Connessioni: {c['outgoing']} in uscita, {c['incoming']} in entrata, {c['peers']} host diversi")
        if c["ports_used"]:
            lines.append("Porte contattate: " + ", ".join(f"{p['port']}/{p['proto']} x{p['n']}" for p in c["ports_used"]))
    o = d.get("outcome")
    if o:
        lines.append(f"Esito connessioni in uscita: {o['established']} riuscite, {o['failed']} fallite/respinte su {o['total']}")
    if d["counts"]:
        lines.append("Eventi nei log: " + ", ".join(f"{k} {v}" for k, v in d["counts"].items() if k != "problema"))
    if d["chronology"]:
        lines.append("Problemi in ordine di tempo: " + "; ".join(
            f"{x['id']} [{x['severity']}] {x['title']} ({x['role']}{' ' + x['other'] if x['other'] else ''})" for x in d["chronology"][:12]))
    if d.get("contacted"):
        lines.append("Ha contattato: " + ", ".join(
            f"{p['peer']} ({p['conns']} conn" + (f", {p['ok']} riuscite" if p["ok"] is not None else "") + ")" for p in d["contacted"][:6]))
    if d.get("contacted_by"):
        lines.append("Contattato da: " + ", ".join(f"{p['peer']} ({p['conns']} conn)" for p in d["contacted_by"][:6]))
    for p in d.get("payload", [])[:3]:
        lines.append(f"Payload {p['id']}: " + str(p["text"])[:500].replace("\n", " "))
    for e in d["evidence"][:4]:
        lines.append(f"Prova salvata: {e['title']}: {e['text'][:200]}".replace("\n", " "))
    return "\n".join(lines)[:limit]


def to_json(d: dict) -> dict:
    return json.loads(json.dumps(d, default=str))
