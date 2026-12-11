"""Diagnostica del traffico «non riconosciuto»: di che cosa è fatto davvero e quali porte/host lo producono."""
import ics
import ports

def port_stats(db, cols: set, size: str, proto: str, port: int) -> dict:
    """Che cosa fa la cattura su una porta: connessioni, dati, stati, sorgenti e destinazioni principali (per l'IA)."""
    if "id.resp_p" not in cols:
        return {}
    rel = ics.conn_rel(db, cols)
    data = ics.has_data_sql(cols, size)
    state = "conn_state" if "conn_state" in cols else "'?'"
    where = f'"id.resp_p" = ? AND {"proto = ?" if "proto" in cols else "TRUE"}'
    params = [port] + ([proto] if "proto" in cols else [])
    n, d, b, s, t, lo, hi = db.execute(
        f'SELECT count(*), count(*) FILTER (WHERE {data}), coalesce(sum({size}), 0), count(DISTINCT "id.orig_h"), count(DISTINCT "id.resp_h"), '
        f"min(ts), max(ts) FROM {rel} WHERE {where}", params).fetchone()
    return {"connessioni": n, "con_dati": d, "senza_dati": n - d, "byte": int(b), "sorgenti": s, "destinazioni": t, "primo_ts": lo, "ultimo_ts": hi,
            "stati": dict(db.execute(f"SELECT {state}, count(*) FROM {rel} WHERE {where} GROUP BY 1 ORDER BY 2 DESC LIMIT 6", params).fetchall()),
            "sorgenti_principali": [r[0] for r in db.execute(f'SELECT "id.orig_h" FROM {rel} WHERE {where} GROUP BY 1 ORDER BY count(*) DESC LIMIT 5', params).fetchall()],
            "servizi_zeek": [r[0] for r in db.execute(f"SELECT DISTINCT service FROM {rel} WHERE {where} AND coalesce(service, '') <> '' LIMIT 5", params).fetchall()]
            if "service" in cols else []}


def port_name(port, proto="") -> str:
    if port is None:
        return "-"
    return ports.lookup(port, proto or "tcp")["name"]


def run(db, cols: set, size: str) -> dict:
    data = ics.has_data_sql(cols, size)
    rel = ics.conn_rel(db, cols)
    unknown = "coalesce(service, '') = ''" if "service" in cols else "TRUE"
    port = '"id.resp_p"' if "id.resp_p" in cols else "NULL"
    proto = "proto" if "proto" in cols else "'?'"
    state = "conn_state" if "conn_state" in cols else "'?'"
    src, dst = '"id.orig_h"', '"id.resp_h"'
    t = db.execute(f"SELECT count(*), count(*) FILTER (WHERE {unknown}), count(*) FILTER (WHERE {unknown} AND {data}), "
                   f"count(*) FILTER (WHERE {unknown} AND NOT {data}), coalesce(sum({size}), 0), "
                   f"coalesce(sum({size}) FILTER (WHERE {unknown}), 0), count(*) FILTER (WHERE {data}) FROM {rel}").fetchone()
    out = {"total": t[0], "unknown": t[1], "unknown_data": t[2], "unknown_nodata": t[3], "bytes": int(t[4]), "unknown_bytes": int(t[5]),
           "with_data": t[6]}
    out["states"] = [{"state": s, "n": n} for s, n in db.execute(
        f"SELECT {state}, count(*) FROM {rel} WHERE {unknown} GROUP BY 1 ORDER BY 2 DESC LIMIT 8").fetchall()]
    out["ports_data"] = [{"proto": p, "port": q, "name": port_name(q), "conns": n, "bytes": int(b or 0), "sources": s, "targets": d}
                         for p, q, n, b, s, d in db.execute(
        f"SELECT {proto}, {port}, count(*), sum({size}), count(DISTINCT {src}), count(DISTINCT {dst}) FROM {rel} "
        f"WHERE {unknown} AND {data} GROUP BY 1, 2 ORDER BY 4 DESC, 3 DESC LIMIT 15").fetchall()]
    out["ports_nodata"] = [{"proto": p, "port": q, "name": port_name(q), "conns": n, "sources": s, "targets": d}
                           for p, q, n, s, d in db.execute(
        f"SELECT {proto}, {port}, count(*), count(DISTINCT {src}), count(DISTINCT {dst}) FROM {rel} "
        f"WHERE {unknown} AND NOT {data} GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 8").fetchall()]
    out["sources"] = [{"ip": ip, "conns": n, "targets": d, "ports": p, "bytes": int(b or 0), "nodata": z}
                      for ip, n, d, p, b, z in db.execute(
        f"SELECT {src}, count(*), count(DISTINCT {dst}), count(DISTINCT {port}), sum({size}), count(*) FILTER (WHERE NOT {data}) "
        f"FROM {rel} WHERE {unknown} GROUP BY 1 ORDER BY 2 DESC LIMIT 8").fetchall()]
    names = [r[0] for r in db.execute("SHOW TABLES").fetchall() if r[0].startswith("zeek_") and r[0] != "zeek_conn"]
    out["zeek_logs"] = sorted(((n[5:], db.execute(f'SELECT count(*) FROM "{n}"').fetchone()[0]) for n in names), key=lambda x: -x[1])
    return out


def pct(a, b) -> str:
    return f"{100 * a / b:.1f}%" if b else "0%"


def as_text(d: dict) -> str:
    lines = ["DIAGNOSTICA DEL TRAFFICO NON RICONOSCIUTO",
             f"Connessioni totali: {d['total']}; senza servizio Zeek: {d['unknown']} ({pct(d['unknown'], d['total'])})",
             f"  di cui con dati scambiati: {d['unknown_data']} ({pct(d['unknown_data'], d['unknown'])}); "
             f"senza dati (tentativi/scansioni/rifiutate): {d['unknown_nodata']} ({pct(d['unknown_nodata'], d['unknown'])})",
             f"Connessioni con dati in totale: {d['with_data']}; classificate da Zeek: {d['with_data'] - d['unknown_data']} "
             f"({pct(d['with_data'] - d['unknown_data'], d['with_data'])})",
             f"Byte senza servizio: {d['unknown_bytes']} su {d['bytes']} ({pct(d['unknown_bytes'], d['bytes'])})", "",
             "Stati delle connessioni senza servizio: " + ", ".join(f"{s['state']} {s['n']}" for s in d["states"]), "",
             "Porte con DATI ma senza servizio (per byte):"]
    for r in d["ports_data"]:
        lines.append(f"  {r['proto']}/{r['port']} {r['name'] or '(porta non nota)'}: {r['conns']} conn, {r['bytes']} B, "
                     f"{r['sources']} sorgenti, {r['targets']} destinazioni")
    lines += ["", "Porte colpite SENZA dati (probabili scansioni):"]
    for r in d["ports_nodata"]:
        lines.append(f"  {r['proto']}/{r['port']} {r['name'] or ''}: {r['conns']} conn da {r['sources']} sorgenti verso {r['targets']} host")
    lines += ["", "Sorgenti con più connessioni senza servizio:"]
    for r in d["sources"]:
        lines.append(f"  {r['ip']}: {r['conns']} conn ({r['nodata']} senza dati), {r['targets']} destinazioni, {r['ports']} porte, {r['bytes']} B")
    lines += ["", "Log di protocollo prodotti da Zeek (righe): " + (", ".join(f"{n} {c}" for n, c in d["zeek_logs"]) or "nessuno")]
    return "\n".join(lines)
