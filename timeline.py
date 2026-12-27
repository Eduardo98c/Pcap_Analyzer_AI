"""Cronologia di un host: log Zeek, problemi e riepilogo pacchetti uniti in un'unica lista ordinata per tempo."""
import json

ORIG, RESP = "id.orig_h", "id.resp_h"
PAGE = 200
SCAN_LIMIT = 5000      # righe lette per tabella (le più vecchie, oltre si pagina con l'offset)
KNOWN = ("conn", "dns", "http", "ssl", "ssh", "ftp", "files", "weird", "notice")


def kind_of(table: str) -> str:
    return table[5:] if table.startswith("zeek_") else table


def dur(v) -> str:
    return "" if v in (None, "") else f"{float(v):.1f}s"


def human(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def fmt(table: str, r: dict, ip: str, classify=None) -> tuple[str, str]:
    """(direzione, testo) di una riga di log. Il testo viene mostrato con textContent: i dati sono ostili."""
    out = r.get(ORIG) == ip
    peer = r.get(RESP) if out else r.get(ORIG)
    arrow = "→" if out else "←"
    k = kind_of(table)
    port = r.get("id.resp_p")
    if k == "conn":
        size = (r.get("orig_ip_bytes") or 0) + (r.get("resp_ip_bytes") or 0)
        label = ""
        if classify:
            name, uncertain = classify(r.get(ORIG), r.get(RESP), r.get("proto"), r.get("history"))
            label = f"[{name}{'?' if uncertain else ''}]"
        parts = [label, f"{r.get('proto') or ''}/{r.get('service') or port}", f"{peer}:{port}" if out else f"{peer}",
                 r.get("conn_state"), dur(r.get("duration")), human(size) if size else ""]
        return arrow, f"{arrow} " + " · ".join(str(p) for p in parts if p not in (None, ""))
    if k == "dns":
        ans = r.get("answers")
        ans = ", ".join(map(str, ans[:3])) if isinstance(ans, list) else (ans or "")
        return arrow, f"DNS {r.get('qtype_name') or ''} {r.get('query')} → {r.get('rcode_name') or ''} {ans}".strip()
    if k == "http":
        return arrow, f"HTTP {r.get('method')} {r.get('host') or peer}{r.get('uri') or ''} → {r.get('status_code') or '-'}"
    if k == "ssl":
        return arrow, f"TLS {r.get('version') or ''} {r.get('server_name') or peer} {'(errore: ' + str(r['validation_status']) + ')' if r.get('validation_status') not in (None, '', 'ok') else ''}".strip()
    if k == "ssh":
        return arrow, f"SSH {peer} accesso {'riuscito' if r.get('auth_success') else 'fallito' if r.get('auth_success') is False else '?'}"
    if k == "ftp":
        return arrow, f"FTP {r.get('command') or ''} {r.get('arg') or ''} {r.get('reply_code') or ''}".strip()
    if k == "weird":
        return arrow, f"Anomalia: {r.get('name')}"
    if k == "files":
        return arrow, f"File {r.get('mime_type') or ''} {r.get('filename') or ''} {human(r.get('total_bytes')) if r.get('total_bytes') else ''}".strip()
    extras = [f"{c}={v}" for c, v in r.items() if v not in (None, "") and c not in ("ts", "uid", ORIG, RESP, "id.orig_p", "id.resp_p")][:4]
    return arrow, f"{k}: " + " ".join(extras)


def build(db, ip: str, tables: list[str], findings: list[dict], types: set | None = None,
          offset: int = 0, limit: int = PAGE, desc: bool = False, classify=None) -> dict:
    """db: connessione con i log Zeek (può essere vuota). findings: problemi attivi con src/dst/first."""
    have = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
    counts, events = {}, []
    want = offset + limit
    for table in tables:
        if table not in have:
            continue
        cols = {r[0] for r in db.execute(f'DESCRIBE "{table}"').fetchall()}
        if ORIG not in cols or "ts" not in cols:
            continue
        k = kind_of(table)
        where = f'WHERE "{ORIG}" = ?' + (f' OR "{RESP}" = ?' if RESP in cols else "")
        params = [ip] * (2 if RESP in cols else 1)
        counts[k] = db.execute(f'SELECT count(*) FROM "{table}" {where}', params).fetchone()[0]
        if types and k not in types:
            continue
        cur = db.execute(f'SELECT * FROM "{table}" {where} ORDER BY ts {"DESC" if desc else "ASC"} LIMIT {min(want, SCAN_LIMIT)}', params)
        names = [d[0] for d in cur.description]
        for row in cur.fetchall():
            r = dict(zip(names, row))
            arrow, text = fmt(table, r, ip, classify)
            events.append({"ts": r["ts"], "type": k, "dir": arrow, "text": text, "uid": r.get("uid"),
                           "peer": r.get(RESP) if r.get(ORIG) == ip else r.get(ORIG),
                           "port": r.get("id.resp_p"), "proto": r.get("proto")})
    mine = [f for f in findings if ip in (f.get("src"), f.get("dst"))]
    counts["problema"] = len(mine)
    if not types or "problema" in types:
        for f in mine:
            events.append({"ts": f["first"], "type": "problema", "dir": "!", "text": f"{f['title']} ({f['id']})",
                           "severity": f["severity"], "id": f["id"], "uid": (f.get("uids") or [None])[0],
                           "peer": f["dst"] if f["src"] == ip else f["src"]})
    events = [e for e in events if e["ts"] is not None]
    events.sort(key=lambda e: e["ts"], reverse=desc)
    total = sum(counts[k] for k in counts if not types or k in types)
    return {"ip": ip, "events": events[offset:offset + limit], "total": total, "counts": counts,
            "offset": offset, "limit": limit, "truncated": any(c > SCAN_LIMIT for k, c in counts.items() if not types or k in types)}


def packet_summary(db, ip: str, table: str = "packets") -> dict | None:
    """Riepilogo dai pacchetti (db con la tabella pk.packets o packets)."""
    row = db.execute("SELECT count(*), min(ts), max(ts), sum(CASE WHEN src_ip = ? THEN 1 ELSE 0 END), "
                     "sum(CASE WHEN dst_ip = ? THEN 1 ELSE 0 END), count(DISTINCT CASE WHEN src_ip = ? THEN dst_ip ELSE src_ip END), "
                     "list(DISTINCT eth_src) FILTER (WHERE src_ip = ?) FROM " + table + " WHERE src_ip = ? OR dst_ip = ?",
                     [ip] * 6).fetchone()
    if not row or not row[0]:
        return None
    return {"packets": row[0], "first": row[1], "last": row[2], "sent": row[3], "received": row[4],
            "peers": row[5], "macs": (row[6] or [])[:5]}


def connection_summary(db, ip: str) -> dict | None:
    if "zeek_conn" not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
        return None
    cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
    sent = "orig_ip_bytes" if "orig_ip_bytes" in cols else None
    recv = "resp_ip_bytes" if "resp_ip_bytes" in cols else None
    out = db.execute(f"SELECT count(*) FILTER (WHERE \"{ORIG}\" = ?), count(*) FILTER (WHERE \"{RESP}\" = ?), "
                     f"min(ts), max(ts), count(DISTINCT CASE WHEN \"{ORIG}\" = ? THEN \"{RESP}\" ELSE \"{ORIG}\" END) "
                     f"FROM zeek_conn WHERE \"{ORIG}\" = ? OR \"{RESP}\" = ?", [ip] * 5).fetchone()
    top = db.execute(f"SELECT \"id.resp_p\", proto, count(*) n FROM zeek_conn WHERE \"{ORIG}\" = ? "
                     "GROUP BY 1, 2 ORDER BY n DESC LIMIT 5", [ip]).fetchall()
    served = db.execute(f"SELECT \"id.resp_p\", proto, count(*) n FROM zeek_conn WHERE \"{RESP}\" = ? "
                        "GROUP BY 1, 2 ORDER BY n DESC LIMIT 5", [ip]).fetchall()
    res = {"outgoing": out[0], "incoming": out[1], "first": out[2], "last": out[3], "peers": out[4],
           "ports_used": [{"port": p, "proto": pr, "n": n} for p, pr, n in top],
           "ports_served": [{"port": p, "proto": pr, "n": n} for p, pr, n in served]}
    if sent and recv:
        b = db.execute(f"SELECT coalesce(sum(CASE WHEN \"{ORIG}\" = ? THEN {sent} ELSE {recv} END), 0), "
                       f"coalesce(sum(CASE WHEN \"{ORIG}\" = ? THEN {recv} ELSE {sent} END), 0) "
                       f"FROM zeek_conn WHERE \"{ORIG}\" = ? OR \"{RESP}\" = ?", [ip] * 4).fetchone()
        res["bytes_sent"], res["bytes_received"] = b
    return res


def packet_connection_summary(db, ip: str, table: str = "pk.packets") -> dict | None:
    """Stesso formato di connection_summary, ma calcolato dai pacchetti (senza Zeek): i conteggi sono in pacchetti."""
    have = {r[0] for r in db.execute(f"DESCRIBE {table}").fetchall()}
    if "src_ip" not in have:
        return None
    row = db.execute(f"SELECT count(*) FILTER (WHERE src_ip = ?), count(*) FILTER (WHERE dst_ip = ?), min(ts), max(ts), "
                     f"count(DISTINCT CASE WHEN src_ip = ? THEN dst_ip ELSE src_ip END), "
                     f"coalesce(sum(length) FILTER (WHERE src_ip = ?), 0), coalesce(sum(length) FILTER (WHERE dst_ip = ?), 0) "
                     f"FROM {table} WHERE src_ip = ? OR dst_ip = ?", [ip] * 7).fetchone()
    if not row or not (row[0] or row[1]):
        return None
    res = {"unit": "pacchetti", "outgoing": row[0], "incoming": row[1], "first": row[2], "last": row[3], "peers": row[4],
           "bytes_sent": row[5], "bytes_received": row[6], "ports_used": [], "ports_served": []}
    if "dst_port" in have:
        res["ports_used"] = [{"port": p, "proto": pr, "n": n} for p, pr, n in db.execute(
            f"SELECT dst_port, transport, count(*) n FROM {table} WHERE src_ip = ? AND dst_port IS NOT NULL GROUP BY 1, 2 ORDER BY n DESC LIMIT 5", [ip]).fetchall()]
        res["ports_served"] = [{"port": p, "proto": pr, "n": n} for p, pr, n in db.execute(
            f"SELECT dst_port, transport, count(*) n FROM {table} WHERE dst_ip = ? AND dst_port IS NOT NULL GROUP BY 1, 2 ORDER BY n DESC LIMIT 5", [ip]).fetchall()]
    return res
