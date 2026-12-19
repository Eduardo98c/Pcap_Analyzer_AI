"""Grafici della modalità a livelli: una sezione per livello. Ogni grafico è una specifica {id, title, kind, data, note}
che l'interfaccia disegna (bars, donut, columns, line, heat, table). Compare solo ciò che i dati caricati permettono."""
from __future__ import annotations

from pathlib import Path

import duckdb

import layers
import ports

BINS = 60
ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN", 0x88CC: "LLDP", 0x8809: "LACP", 0x88A8: "QinQ", 0x8847: "MPLS", 0x8863: "PPPoE",
              0x8864: "PPPoE", 0x88F7: "PTP", 0x8892: "PROFINET", 0x88E1: "HomePlug", 0x0842: "Wake-on-LAN", 0x22F0: "AVB"}


def _tables(db) -> set[str]:
    return {r[0] for r in db.execute("SHOW TABLES").fetchall()}


def _span(db):
    lo, hi = db.execute("SELECT min(ts), max(ts) FROM base").fetchone()
    return lo, hi, max((hi - lo) / BINS, 1e-6) if lo is not None else 1


def _series(db, lo, step, where, joins="", label_sql="'tutti'", sources="base"):
    """serie[label] = conteggi per intervallo di tempo."""
    out: dict[str, list[int]] = {}
    sql = (f"SELECT {label_sql} AS label, least(floor((base.ts - ?) / ?), {BINS - 1})::INT AS b, count(*) FROM base {joins} "
           f"WHERE {where} GROUP BY 1, 2")
    for label, b, n in db.execute(sql, [lo, step]).fetchall():
        out.setdefault(str(label), [0] * BINS)[b] = n
    return out


def _bars(title, rows, note="", fmt=None):
    return {"title": title, "kind": "bars", "data": [{"label": str(a), "value": int(b)} for a, b in rows], "note": note, **({"fmt": fmt} if fmt else {})}


def _hist(db, title, expr, edges, where, sources, note=""):
    """Istogramma con intervalli (limiti inferiori in edges)."""
    parts = " ".join(f"WHEN {expr} >= {e} THEN {i}" for i, e in reversed(list(enumerate(edges))))
    rows = db.execute(f"SELECT CASE {parts} ELSE -1 END b, count(*) FROM {sources} WHERE {where} GROUP BY 1").fetchall()
    cnt = {b: n for b, n in rows}
    labels = [f"{edges[i]}–{edges[i + 1] - 1}" if i + 1 < len(edges) else f"≥{edges[i]}" for i in range(len(edges))]
    return {"title": title, "kind": "columns", "data": [{"label": labels[i], "value": int(cnt.get(i, 0))} for i in range(len(edges))], "note": note}


def level2(db, tabs):
    out = []
    if "l2" not in tabs:
        return out
    lo, hi, step = _span(db)
    s = _series(db, lo, step, "l2.arp_op IN (1, 2)", "JOIN l2 ON l2.frame = base.frame", "CASE l2.arp_op WHEN 1 THEN 'richieste' ELSE 'risposte' END")
    if s:
        out.append({"title": "ARP nel tempo", "kind": "line", "data": {"start": lo, "step": step, "series": s}, "note": "Molte risposte senza richieste o picchi improvvisi indicano spoofing o scansioni ARP."})
    rows = db.execute("SELECT ethertype, count(*) FROM l2 WHERE ethertype IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12").fetchall()
    if rows:
        out.append(_bars("Tipi di frame (EtherType)", [(ETHERTYPES.get(a, f"0x{a:04x}"), n) for a, n in rows]))
    rows = db.execute("SELECT vlan, count(*) FROM l2 WHERE vlan IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15").fetchall()
    if rows:
        out.append(_bars("VLAN", [(f"VLAN {a}", n) for a, n in rows]))
    rows = db.execute("""SELECT CASE WHEN eth_dst = 'ff:ff:ff:ff:ff:ff' THEN 'broadcast' WHEN (('0x' || substr(eth_dst, 1, 2))::INT & 1) = 1 THEN 'multicast' ELSE 'unicast' END, count(*)
                         FROM l2 WHERE eth_dst IS NOT NULL GROUP BY 1""").fetchall()
    if rows:
        out.append({"title": "Unicast, broadcast e multicast", "kind": "donut", "data": [{"label": a, "value": int(n)} for a, n in rows], "note": ""})
    rows = db.execute("SELECT eth_src, count(*) FROM l2 WHERE eth_src IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12").fetchall()
    if rows:
        out.append(_bars("MAC più attivi (frame inviati)", rows))
    rows = db.execute("SELECT eth_src, count(DISTINCT arp_spa) n FROM l2 WHERE arp_op = 2 AND eth_src IS NOT NULL GROUP BY 1 HAVING n > 1 ORDER BY 2 DESC LIMIT 12").fetchall()
    out.append(_bars("MAC che rispondono ARP per più IP", rows, "Più di un IP per lo stesso MAC può essere un router o un proxy ARP, ma anche spoofing." if rows else "Nessun MAC risponde ARP per più IP."))
    return out


def level3(db, tabs):
    out = []
    if "l3" not in tabs:
        return out
    lo, hi, step = _span(db)
    ip = "src_ip IS NOT NULL AND transport <> 'arp'"
    for label, col in (("Host che inviano più pacchetti", "src_ip"), ("Host che ricevono più pacchetti", "dst_ip")):
        rows = db.execute(f"SELECT {col}, count(*) FROM l3 WHERE {ip} GROUP BY 1 ORDER BY 2 DESC LIMIT 12").fetchall()
        if rows:
            out.append(_bars(label, rows))
    rows = db.execute(f"SELECT transport, count(*) FROM l3 WHERE transport IS NOT NULL GROUP BY 1 ORDER BY 2 DESC").fetchall()
    if "l4" not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
        rows = [(layers.NO_L4.get(a, a), n) for a, n in rows]
    if rows:
        out.append({"title": "Protocolli", "kind": "donut", "data": [{"label": a, "value": int(n)} for a, n in rows], "note": ""})
    rows = db.execute("SELECT ttl, count(*) FROM l3 WHERE ttl IS NOT NULL GROUP BY 1 ORDER BY 1").fetchall()
    if rows:
        out.append({"title": "Distribuzione dei TTL (tutti i pacchetti)", "kind": "columns", "data": [{"label": str(a), "value": int(n)} for a, n in rows],
                    "note": "Picchi vicino a 64, 128 o 255 sono sistemi diversi; molti valori diversi dallo stesso host possono indicare IP falsificati o NAT."})
    rows = db.execute("SELECT src_ip, mode(ttl), count(DISTINCT ttl), min(ttl), max(ttl), count(*) FROM l3 WHERE src_ip IS NOT NULL AND ttl IS NOT NULL AND transport <> 'arp' "
                      "GROUP BY 1 ORDER BY 6 DESC LIMIT 40").fetchall()
    guess = lambda t: "Linux/macOS/dispositivi (64)" if 33 <= t <= 64 else "Windows (128)" if 65 <= t <= 128 else "router/apparati di rete (255)" if t > 128 else "TTL basso (molti salti)"  # noqa: E731
    out.append({"title": "TTL per host (valore più frequente)", "kind": "table",
                "data": {"columns": ["host", "TTL più frequente", "sistema probabile", "TTL diversi", "min", "max", "pacchetti"],
                         "rows": [[a, t, guess(t), d, lo_, hi_, n] for a, t, d, lo_, hi_, n in rows]},
                "note": "Il TTL osservato è quello iniziale meno i salti: 64 e 128 sono i valori di partenza più comuni." if rows else "Nessun pacchetto IP con TTL."})
    rows = db.execute("SELECT src_ip, count(DISTINCT ttl) n, min(ttl), max(ttl), count(*) FROM l3 WHERE src_ip IS NOT NULL AND ttl IS NOT NULL AND transport <> 'arp' "
                      "GROUP BY 1 HAVING n > 3 OR max(ttl) - min(ttl) > 20 ORDER BY 5 DESC LIMIT 15").fetchall()
    out.append({"title": "Host con TTL anomalo (più di 3 valori o scarto > 20)", "kind": "table",
                "data": {"columns": ["host", "TTL diversi", "min", "max", "pacchetti"], "rows": [list(r) for r in rows]},
                "note": "" if rows else "Nessun host con TTL anomalo."})
    s = _series(db, lo, step, "l3.icmp_type IS NOT NULL", "JOIN l3 ON l3.frame = base.frame",
                "CASE l3.icmp_type WHEN 8 THEN 'echo request' WHEN 0 THEN 'echo reply' WHEN 3 THEN 'irraggiungibile' WHEN 11 THEN 'TTL scaduto' ELSE 'altro' END")
    if s:
        out.append({"title": "ICMP nel tempo", "kind": "line", "data": {"start": lo, "step": step, "series": s}, "note": ""})
    rows = db.execute("SELECT split_part(src_ip, '.', 1) || '.' || split_part(src_ip, '.', 2) || '.' || split_part(src_ip, '.', 3) || '.0/24' a, "
                      "split_part(dst_ip, '.', 1) || '.' || split_part(dst_ip, '.', 2) || '.' || split_part(dst_ip, '.', 3) || '.0/24' b, count(*) n "
                      "FROM l3 WHERE src_ip NOT LIKE '%:%' AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND transport <> 'arp' GROUP BY 1, 2").fetchall()
    if rows:
        tops = [r[0] for r in db.execute("SELECT a FROM (SELECT split_part(src_ip, '.', 1) || '.' || split_part(src_ip, '.', 2) || '.' || split_part(src_ip, '.', 3) || '.0/24' a, "
                                         "count(*) n FROM l3 WHERE src_ip NOT LIKE '%:%' AND src_ip IS NOT NULL AND transport <> 'arp' GROUP BY 1) ORDER BY n DESC LIMIT 10").fetchall()]
        cols = sorted({b for a, b, n in rows if a in tops}, key=lambda c: -sum(n for a, b, n in rows if b == c))[:10]
        grid = {(a, b): n for a, b, n in rows}
        out.append({"title": "Traffico tra sottoreti /24 (pacchetti)", "kind": "heat",
                    "data": {"rows": tops, "cols": cols, "values": [[int(grid.get((a, b), 0)) for b in cols] for a in tops], "rowlabel": "da", "collabel": "verso"}, "note": ""})
    return out


def _flag_expr(mask, val=None):
    return f"(l4.tcp_flags & {mask}) = {val if val is not None else mask}"


def level4(db, tabs):
    out = []
    if "l4" not in tabs:
        return out
    lo, hi, step = _span(db)
    have3 = "l3" in tabs
    for proto in (("tcp",), ("udp",)) if have3 else (None,):
        where = "l4.dst_port IS NOT NULL" + (f" AND l3.transport = '{proto[0]}'" if proto else "")
        join = "JOIN l3 ON l3.frame = l4.frame" if proto else ""
        rows = db.execute(f"SELECT l4.dst_port, count(*) FROM l4 {join} WHERE {where} GROUP BY 1 ORDER BY 2 DESC LIMIT 15").fetchall()
        if rows:
            label = f"Porte di destinazione più usate ({proto[0].upper()})" if proto else "Porte di destinazione più usate"
            out.append(_bars(label, [(f"{a} {ports.lookup(a, proto[0] if proto else 'tcp').get('name') or ''}".strip(), n) for a, n in rows]))
    s = {}
    for label, cond in (("SYN", "(l4.tcp_flags & 18) = 2"), ("SYN/ACK", "(l4.tcp_flags & 18) = 18"), ("RST", "(l4.tcp_flags & 4) = 4"), ("FIN", "(l4.tcp_flags & 1) = 1")):
        got = _series(db, lo, step, f"l4.tcp_flags IS NOT NULL AND {cond}", "JOIN l4 ON l4.frame = base.frame")
        if got:
            s[label] = got["tutti"]
    if s:
        out.append({"title": "Flag TCP nel tempo", "kind": "line", "data": {"start": lo, "step": step, "series": s},
                    "note": "Tanti SYN senza SYN/ACK = scansione o SYN flood; tanti RST = porte chiuse o connessioni rifiutate."})
    if "flows" in tabs:
        f = db.execute(f"SELECT least(floor((first_ts - ?) / ?), {BINS - 1})::INT b, count(*) FROM flows GROUP BY 1", [lo, step]).fetchall()
        if f:
            arr = [0] * BINS
            for b, n in f:
                arr[b] = n
            out.append({"title": "Nuovi flussi nel tempo", "kind": "line", "data": {"start": lo, "step": step, "series": {"flussi": arr}}, "note": ""})
        out.append(_hist(db, "Durata dei flussi (secondi)", "(last_ts - first_ts)", [0, 1, 5, 30, 120, 600], "true", "flows"))
        out.append(_hist(db, "Byte per flusso", "bytes", [0, 100, 1000, 10000, 100000, 1000000], "true", "flows"))
        top_src = [r[0] for r in db.execute("SELECT src_ip FROM flows WHERE dst_port IS NOT NULL GROUP BY 1 ORDER BY count(*) DESC LIMIT 12").fetchall()]
        top_port = [r[0] for r in db.execute("SELECT dst_port FROM flows WHERE dst_port IS NOT NULL GROUP BY 1 ORDER BY count(*) DESC LIMIT 12").fetchall()]
        if top_src and top_port:
            ph = ",".join("?" * len(top_port))
            rows = db.execute(f"SELECT src_ip, dst_port, count(*) FROM flows WHERE dst_port IN ({ph}) GROUP BY 1, 2", top_port).fetchall()
            grid = {(a, b): n for a, b, n in rows}
            out.append({"title": "Mappa di calore: host × porta di destinazione (flussi)", "kind": "heat",
                        "data": {"rows": top_src, "cols": [str(p) for p in top_port], "values": [[int(grid.get((a, p), 0)) for p in top_port] for a in top_src],
                                 "rowlabel": "host", "collabel": "porta"}, "note": "Una riga piena di colori su molte porte è una scansione."})
        rows = db.execute("SELECT CASE WHEN syn > 0 AND packets = syn THEN 'solo SYN (nessuna risposta)' WHEN rst > 0 THEN 'con RST' WHEN fin > 0 THEN 'chiuso con FIN' ELSE 'altro' END, count(*) "
                          "FROM flows WHERE transport = 'tcp' GROUP BY 1").fetchall()
        if rows:
            out.append({"title": "Esito dei flussi TCP (stima dai flag)", "kind": "donut", "data": [{"label": a, "value": int(n)} for a, n in rows], "note": ""})
    return out


def level7(db, tabs, zeek_db):
    out = []
    if "l7" in tabs:
        rows = db.execute("SELECT l4.dst_port, count(*) n FROM l7 JOIN l4 ON l4.frame = l7.frame WHERE l7.payload_len > 0 AND l4.dst_port IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15").fetchall() \
            if "l4" in tabs else []
        if rows:
            out.append(_bars("Servizi (pacchetti con payload, per porta di destinazione)", [(f"{p} {ports.lookup(p).get('name') or ''}".strip(), n) for p, n in rows]))
        out.append(_hist(db, "Lunghezza del payload (byte)", "payload_len", [1, 16, 64, 256, 1024], "payload_len > 0", "l7"))
        out.append(_hist(db, "Entropia del payload (0 = ripetitivo, 8 = casuale/cifrato)", "entropy", [0, 2, 4, 6, 7], "entropy IS NOT NULL", "l7",
                         "Valori vicini a 8 sono dati cifrati o compressi; sotto 5 di solito testo o protocolli in chiaro."))
        rows = db.execute("SELECT CASE WHEN printable >= 0.9 THEN 'testo' WHEN printable >= 0.5 THEN 'misto' ELSE 'binario' END, count(*) FROM l7 WHERE printable IS NOT NULL GROUP BY 1").fetchall()
        if rows:
            out.append({"title": "Natura dei payload", "kind": "donut", "data": [{"label": a, "value": int(n)} for a, n in rows], "note": ""})
        rows = db.execute("SELECT payload_sha, any_value(payload_head), count(*) n FROM l7 WHERE payload_len >= 32 AND payload_sha IS NOT NULL GROUP BY 1 HAVING n >= 5 ORDER BY n DESC LIMIT 12").fetchall()
        out.append({"title": "Payload identici ripetuti (≥ 5 volte)", "kind": "table", "data": {"columns": ["impronta", "inizio", "volte"], "rows": [[a, b[:48], n] for a, b, n in rows]},
                    "note": "" if rows else "Nessun payload si ripete."})
        wh = db.execute("SELECT kind, count(*) FROM webhits GROUP BY 1 ORDER BY 2 DESC LIMIT 12").fetchall() if "webhits" in tabs else []
        if wh:
            out.append(_bars("Attacchi web trovati nei payload", wh))
    if "tshark_pkts" in tabs:
        for title, col in (("Metodi HTTP (tshark)", "http_method"), ("Codici HTTP (tshark)", "http_code"), ("Nomi DNS interrogati (tshark)", "dns_qry"), ("Server TLS (SNI, tshark)", "tls_sni")):
            rows = db.execute(f"SELECT {col}, count(*) FROM tshark_pkts WHERE {col} IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12").fetchall()
            if rows:
                out.append(_bars(title, rows))
        rows = db.execute("SELECT regexp_extract(protocols, '([^:]+)$') p, count(*) FROM tshark_pkts GROUP BY 1 ORDER BY 2 DESC LIMIT 12").fetchall()
        if rows:
            out.append(_bars("Protocolli più alti decodificati da tshark", rows))
    if "suricata_alerts" in tabs:
        rows = db.execute("SELECT signature, count(*) FROM suricata_alerts GROUP BY 1 ORDER BY 2 DESC LIMIT 12").fetchall()
        out.append(_bars("Allarmi di Suricata per firma", rows, "" if rows else "Suricata non ha generato allarmi."))
    if zeek_db is not None:
        zt = _tables(zeek_db)
        for table, col, title in (("zeek_http", "method", "Metodi HTTP (Zeek)"), ("zeek_http", "status_code", "Codici HTTP (Zeek)"), ("zeek_dns", "qtype_name", "Tipi di richieste DNS (Zeek)"),
                                  ("zeek_dns", "rcode_name", "Esiti DNS (Zeek)"), ("zeek_ssl", "version", "Versioni TLS (Zeek)"), ("zeek_ssl", "server_name", "Server TLS (SNI, Zeek)"),
                                  ("zeek_files", "mime_type", "Tipi di file (Zeek)"), ("zeek_conn", "service", "Servizi riconosciuti da Zeek"), ("zeek_modbus", "func", "Funzioni Modbus"),
                                  ("zeek_dnp3", "fc_request", "Funzioni DNP3")):
            if table in zt and col in {r[0] for r in zeek_db.execute(f'DESCRIBE "{table}"').fetchall()}:
                rows = zeek_db.execute(f'SELECT "{col}", count(*) FROM "{table}" WHERE "{col}" IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12').fetchall()
                if rows:
                    out.append(_bars(title, rows))
    return out


def build(work: Path, level: str) -> dict:
    """Grafici di un livello; `missing` dice cosa caricare se non ce ne sono."""
    path = work / "packets.duckdb"
    needs = {"L2": ["L2"], "L3": ["L3"], "L4": ["L4"], "L7": ["L7"]}[level]
    have = set(layers.loaded(work))
    if not path.exists() or any(n not in have for n in needs) and level != "L7":
        return {"level": level, "charts": [], "missing": needs, "message": f"Carica il livello {level[1]} per vedere questi grafici."}
    with duckdb.connect(str(path), read_only=True) as db:
        tabs = _tables(db)
        if "base" not in tabs:
            return {"level": level, "charts": [], "missing": needs, "message": "Nessun livello caricato."}
        if level == "L2":
            charts = level2(db, tabs)
        elif level == "L3":
            charts = level3(db, tabs)
        elif level == "L4":
            charts = level4(db, tabs)
        else:
            zdb = None
            zpath = work / "zeek.duckdb"
            if zpath.exists():
                zdb = duckdb.connect(str(zpath), read_only=True)
            try:
                charts = level7(db, tabs, zdb)
            finally:
                if zdb is not None:
                    zdb.close()
    for i, c in enumerate(charts):
        c["id"] = f"{level.lower()}-{i}"
    message = "" if charts else ("Carica il livello 7, oppure applica uno strumento (Zeek, tshark, Suricata), per avere dati qui." if level == "L7" else "Nessun dato per questi grafici in questa cattura.")
    return {"level": level, "charts": charts, "missing": [] if charts else needs, "message": message}
