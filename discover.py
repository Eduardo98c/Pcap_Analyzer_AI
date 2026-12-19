"""Candidati per «cerca problemi non rilevati»: conversazioni che le regole non hanno segnalato ma che un analista guarderebbe.

Solo euristiche su dati già calcolati (log Zeek, indice pacchetti): nessuna IA qui. L'IA, se c'è, scrive la bozza di ogni candidato
e l'analista conferma o scarta."""
import math

import correlate

OK = correlate.OK
COMMON = {20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 135, 137, 138, 139, 143, 161, 389, 443, 445, 465, 514, 587, 636, 993, 995,
          1900, 3306, 3389, 5353, 5432, 8080, 8443, 1433}
CLEARTEXT = {21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 161: "SNMP", 80: "HTTP"}
SENSITIVE_IN = {22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 102, 502, 20000, 44818}
ODD_UA = ("curl/", "wget/", "python-", "go-http", "powershell", "okhttp", "libwww", "java/", "scrapy", "masscan", "zgrab")
RISKY_METHODS = {"PUT", "DELETE", "CONNECT", "TRACE", "PROPFIND"}
BAD_WEIRD = ("bad_HTTP_request", "malformed", "data_before_established", "possible_split_routing", "TCP_ack_underflow_or_misorder")


def entropy(text: str) -> float:
    return -sum(text.count(c) / len(text) * math.log2(text.count(c) / len(text)) for c in set(text)) if text else 0.0


def covered(items: list[dict]) -> set:
    """Coppie già spiegate da un problema (comprese quelle manuali): non si riproporranno."""
    out = set()
    for f in items:
        flt = f.get("packet_filter") or {}
        for a, b in ((f.get("src"), f.get("dst")), (flt.get("ip"), flt.get("peer"))):
            if a and b:
                out.add(frozenset((a, b)))
    return out


def conn_candidates(db, names: set, classify, done: set) -> dict:
    cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
    need = {"id.orig_h", "id.resp_h", "id.resp_p", "proto"}
    if not need <= cols:
        return {}
    ok = ", ".join(f"'{s}'" for s in OK)
    est = f"count(*) FILTER (WHERE conn_state IN ({ok}))" if "conn_state" in cols else "count(*)"
    up = "coalesce(sum(orig_bytes), 0)" if "orig_bytes" in cols else "0"
    down = "coalesce(sum(resp_bytes), 0)" if "resp_bytes" in cols else "0"
    dur = "coalesce(max(duration), 0)" if "duration" in cols else "0"
    rows = db.execute(
        f'SELECT "id.orig_h", "id.resp_h", "id.resp_p", proto, count(*), {est}, {up}, {down}, {dur}, min(ts), max(ts) '
        f'FROM zeek_conn GROUP BY 1, 2, 3, 4 HAVING {est} > 0 ORDER BY 7 DESC LIMIT 4000').fetchall()
    out: dict = {}
    for o, r, port, proto, n, established, sent, recv, maxdur, a, b in rows:
        if frozenset((o, r)) in done:
            continue
        label = classify(o, r, proto, None)[0] if classify else ""
        reasons, score = [], 0
        mb = lambda v: f"{v / 1e6:.1f} MB"  # noqa: E731
        if label == "outbound" and sent > 2_000_000 and sent > 3 * recv + 1_000_000:
            reasons.append(f"invia {mb(sent)} verso l'esterno e ne riceve solo {mb(recv)}")
            score += 4
        if maxdur and maxdur > 3600:
            reasons.append(f"sessione molto lunga ({maxdur / 60:.0f} minuti)")
            score += 2
        if label in ("outbound", "inbound") and port is not None and port not in COMMON and port >= 1024 and established >= 3:
            reasons.append(f"{established} sessioni su una porta insolita ({proto}/{port})")
            score += 2
        if label == "outbound" and port in CLEARTEXT and port != 80:
            reasons.append(f"{CLEARTEXT[port]} in chiaro verso l'esterno")
            score += 2
        if label == "inbound" and port in SENSITIVE_IN:
            reasons.append(f"sessione dall'esterno su una porta sensibile ({port})")
            score += 3
        if score:
            out[(o, r)] = {"ip": o, "peer": r, "proto": proto if proto in ("tcp", "udp", "icmp") else "", "port": int(port) if port is not None else None,
                           "reasons": reasons, "score": score, "first": a, "last": b}
    return out


def http_candidates(db, names: set, done: set, cands: dict) -> None:
    if "zeek_http" not in names:
        return
    cols = {r[0] for r in db.execute("DESCRIBE zeek_http").fetchall()}
    if not {"id.orig_h", "id.resp_h"} <= cols:
        return
    sel = lambda c: c if c in cols else "NULL"  # noqa: E731
    for o, r, ua, method, uri, code, n in db.execute(
            f'SELECT "id.orig_h", "id.resp_h", {sel("user_agent")}, {sel("method")}, {sel("uri")}, {sel("status_code")}, count(*) '
            'FROM zeek_http GROUP BY ALL LIMIT 20000').fetchall():
        if frozenset((o, r)) in done:
            continue
        c = cands.setdefault((o, r), {"ip": o, "peer": r, "proto": "tcp", "port": 80, "reasons": [], "score": 0, "first": None, "last": None})
        text = (ua or "").lower()
        if ua is not None and (not ua.strip() or any(x in text for x in ODD_UA)):
            msg = f"User-Agent da strumento o vuoto ({(ua or 'vuoto')[:40]})"
            if msg not in c["reasons"]:
                c["reasons"].append(msg)
                c["score"] += 2
        if method in RISKY_METHODS:
            c["reasons"].append(f"metodo HTTP {method}")
            c["score"] += 2
        if uri and len(uri) > 300:
            c["reasons"].append(f"URI molto lunga ({len(uri)} caratteri)")
            c["score"] += 2
        if code in (401, 403) and n >= 10:
            c["reasons"].append(f"{n} risposte {code}: accessi negati ripetuti")
            c["score"] += 2
        if code in (500, 502, 503) and n >= 10:
            c["reasons"].append(f"{n} errori {code} dal server")
            c["score"] += 1
    for k in [k for k, v in cands.items() if not v["score"]]:
        del cands[k]


def dns_candidates(db, names: set, cands: dict) -> None:
    if "zeek_dns" not in names:
        return
    cols = {r[0] for r in db.execute("DESCRIBE zeek_dns").fetchall()}
    if not {"id.orig_h", "query"} <= cols:
        return
    per: dict = {}
    for o, q, n in db.execute('SELECT "id.orig_h", query, count(*) FROM zeek_dns WHERE query IS NOT NULL GROUP BY 1, 2 LIMIT 50000').fetchall():
        label = q.split(".")[0]
        if len(q) > 60 or (len(label) >= 16 and entropy(label) > 3.7):
            per.setdefault(o, []).append(q)
    for o, qs in per.items():
        if len(qs) >= 3:
            res = db.execute('SELECT "id.resp_h" FROM zeek_dns WHERE "id.orig_h" = ? GROUP BY 1 ORDER BY count(*) DESC LIMIT 1', [o]).fetchone() \
                if "id.resp_h" in cols else None
            c = cands.setdefault((o, res[0] if res else ""), {"ip": o, "peer": res[0] if res else "", "proto": "udp", "port": 53,
                                                              "reasons": [], "score": 0, "first": None, "last": None})
            c["reasons"].append(f"{len(qs)} nomi DNS lunghi o casuali (es. {qs[0][:60]})")
            c["score"] += 3


def tls_candidates(db, names: set, done: set, cands: dict) -> None:
    if "zeek_ssl" not in names:
        return
    cols = {r[0] for r in db.execute("DESCRIBE zeek_ssl").fetchall()}
    if not {"id.orig_h", "id.resp_h", "validation_status"} <= cols:
        return
    for o, r, st, n in db.execute('SELECT "id.orig_h", "id.resp_h", validation_status, count(*) FROM zeek_ssl '
                                  "WHERE validation_status IS NOT NULL AND validation_status <> 'ok' GROUP BY 1, 2, 3 LIMIT 500").fetchall():
        if frozenset((o, r)) in done:
            continue
        c = cands.setdefault((o, r), {"ip": o, "peer": r, "proto": "tcp", "port": 443, "reasons": [], "score": 0, "first": None, "last": None})
        c["reasons"].append(f"certificato TLS non valido ({st}) in {n} sessioni")
        c["score"] += 2


def l2_candidates(db, limit: int) -> list[dict]:
    """Catture senza IP (Wi-Fi/Ethernet puro): le coppie di MAC che parlano di più."""
    try:
        # solo catture davvero senza IP: con traffico IP la coppia di MAC più rumorosa è quasi sempre il gateway, non un sospetto
        if db.execute("SELECT count(*) FROM (SELECT 1 FROM pk.packets WHERE src_ip IS NOT NULL LIMIT 1)").fetchone()[0]:
            return []
        rows = db.execute("SELECT eth_src, eth_dst, count(*) n, min(ts), max(ts) FROM pk.packets WHERE eth_src IS NOT NULL AND eth_dst IS NOT NULL "
                          "AND eth_dst NOT LIKE 'ff:ff:%' AND eth_dst NOT LIKE '01:%' AND eth_dst NOT LIKE '33:33:%' GROUP BY 1, 2 ORDER BY n DESC LIMIT ?", [limit]).fetchall()
    except Exception:
        return []
    return [{"ip": "", "peer": "", "mac": a, "mac_peer": b, "proto": "", "port": None, "reasons": [f"{n} pacchetti fra questi due dispositivi"],
             "score": 1, "first": f, "last": t} for a, b, n, f, t in rows]


def find(db, items: list[dict], classify=None, limit: int = 8) -> list[dict]:
    names = correlate.tables_of(db)
    done = covered(items)
    cands: dict = {}
    if "zeek_conn" in names:
        cands = conn_candidates(db, names, classify, done)
        http_candidates(db, names, done, cands)
        dns_candidates(db, names, cands)
        tls_candidates(db, names, done, cands)
    out = sorted((c for c in cands.values() if c["score"] >= 2), key=lambda c: (-c["score"], c["ip"]))[:limit]
    if not out and "zeek_conn" not in names and correlate.has_pk(db):
        out = l2_candidates(db, min(limit, 5))
    for c in out:
        c["facts"] = correlate.pair_facts(db, c["ip"], c["peer"], names)[:4] if c.get("ip") and c.get("peer") else []
        if c.get("ip") and not c.get("peer"):
            c["facts"] = correlate.host_facts(db, c["ip"], names)[:3]
    return out
