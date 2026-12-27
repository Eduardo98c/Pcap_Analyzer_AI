"""Esito reale delle sessioni tra due host: ha risposto? handshake completato? sono passati dati? come è finita? era cifrata?

Serve al report e all'IA: dire «ha tentato una scansione» non basta, bisogna dire cosa è successo davvero (porte aperte che hanno
risposto, sessioni rifiutate o rimaste senza risposta, volume di dati, chi ha chiuso, TLS/versione/nome del server).
Con Zeek si leggono `conn_state`, `history` e i byte; senza Zeek si ricostruisce tutto dai flag TCP dei pacchetti (stime marcate come tali).
"""
from collections import Counter

ENCRYPTED_PORTS = {443: "TLS/HTTPS", 993: "TLS/IMAPS", 995: "TLS/POP3S", 465: "TLS/SMTPS", 636: "TLS/LDAPS", 8443: "TLS", 853: "TLS/DNS-over-TLS",
                   22: "SSH", 989: "FTPS", 990: "FTPS", 3389: "RDP (cifrato)", 5061: "TLS/SIP", 8883: "TLS/MQTT"}
CLEAR_PORTS = {80: "HTTP", 21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 53: "DNS", 69: "TFTP", 161: "SNMP", 389: "LDAP", 8080: "HTTP", 1883: "MQTT"}
OK_STATES = ("SF", "S1", "S2", "S3", "RSTO", "RSTR")
HEADER = 66  # intestazioni tipiche Ethernet+IP+TCP (con opzioni): ciò che supera questa soglia è considerato dato applicativo (stima)


def size(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def explain_history(h: str) -> dict:
    """history di Zeek: maiuscole = chi ha iniziato (client), minuscole = chi ha risposto (server)."""
    h = h or ""
    return {"handshake": "S" in h and "h" in h, "data": "D" in h or "d" in h, "client_data": "D" in h, "server_data": "d" in h,
            "fin_client": "F" in h, "fin_server": "f" in h, "rst_client": "R" in h, "rst_server": "r" in h,
            "midstream": bool(h) and "S" not in h and "h" not in h, "syn_only": h.replace("^", "") in ("S", "SS", "SSS")}


def closing(c: Counter) -> str:
    parts = []
    if c["fin_both"]:
        parts.append(f"{c['fin_both']} chiuse regolarmente (FIN da entrambi)")
    if c["fin_one"]:
        parts.append(f"{c['fin_one']} chiuse da una parte sola (FIN)")
    if c["rst_client"]:
        parts.append(f"{c['rst_client']} interrotte con RST dal client")
    if c["rst_server"]:
        parts.append(f"{c['rst_server']} interrotte con RST dal server")
    if c["open"]:
        parts.append(f"{c['open']} senza chiusura nel file (ancora aperte o catturate a metà)")
    return "; ".join(parts)


def encryption(port: int, proto: str, ssl: dict | None, data: bool) -> str:
    if ssl:
        bits = [f"TLS verificato da Zeek ({ssl['n']} handshake, {ssl['established']} completati)"]
        if ssl.get("version"):
            bits.append("versione " + ssl["version"])
        if ssl.get("server_name"):
            bits.append("nome del server (SNI) " + ssl["server_name"])
        if ssl.get("validation"):
            bits.append("certificato: " + ssl["validation"])
        return ", ".join(bits)
    if port in ENCRYPTED_PORTS:
        return f"porta tipicamente cifrata ({ENCRYPTED_PORTS[port]}); il contenuto non è stato verificato" if data else f"porta tipicamente cifrata ({ENCRYPTED_PORTS[port]}), ma non c'è stato scambio di dati"
    if port in CLEAR_PORTS and data:
        return f"protocollo in chiaro ({CLEAR_PORTS[port]}): il contenuto è leggibile nei pacchetti"
    return ""


def verdict(row: dict) -> str:
    """Frase di sintesi: la cosa più importante che un analista vuole sapere."""
    if row.get("proto") in ("icmp", "icmpv6"):
        return "traffico ICMP: non ha handshake né sessione, indica solo che i pacchetti sono passati (il contenuto va letto nei pacchetti)"
    n, est, noreply, refused, mid = row["sessions"], row["established"], row["noreply"], row["refused"], row["midstream"]
    if est and row["bytes_up"] + row["bytes_down"] > 0:
        return "ha avuto successo: sessione stabilita con scambio di dati"
    if est:
        return "sessione stabilita ma senza dati applicativi (porta aperta, nessun contenuto scambiato)"
    if mid and not noreply and not refused:
        return "sessione già in corso a inizio cattura (senza handshake nel file)"
    if refused and not noreply:
        return "respinta: la porta è chiusa o filtrata con rifiuto"
    if noreply and not refused:
        return "senza risposta: nessun pacchetto di ritorno (porta filtrata, host spento o traffico non catturato)"
    return "esito misto" if n > 1 else "esito non determinabile"


def zeek_rows(db, a: str, b: str, names: set) -> list[dict]:
    if "zeek_conn" not in names:
        return []
    cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
    if not {"id.orig_h", "id.resp_h", "id.resp_p", "conn_state"} <= cols:
        return []
    sel = ", ".join(["\"id.resp_p\"", "proto", "conn_state", "history" if "history" in cols else "NULL",
                     "orig_bytes" if "orig_bytes" in cols else "NULL", "resp_bytes" if "resp_bytes" in cols else "NULL",
                     "duration" if "duration" in cols else "NULL", "service" if "service" in cols else "NULL"])
    return db.execute(f'SELECT {sel} FROM zeek_conn WHERE "id.orig_h" = ? AND "id.resp_h" = ? LIMIT 20000', [a, b]).fetchall()


def ssl_info(db, a: str, b: str, names: set) -> dict:
    """{porta: {...}} dai log TLS di Zeek per la coppia."""
    if "zeek_ssl" not in names:
        return {}
    cols = {r[0] for r in db.execute("DESCRIBE zeek_ssl").fetchall()}
    if not {"id.orig_h", "id.resp_h", "id.resp_p"} <= cols:
        return {}
    ver = "version" if "version" in cols else "NULL"
    sn = "server_name" if "server_name" in cols else "NULL"
    est = "established" if "established" in cols else "NULL"
    val = "validation_status" if "validation_status" in cols else "NULL"
    out: dict = {}
    for port, v, s, e, st in db.execute(f'SELECT "id.resp_p", {ver}, {sn}, {est}, {val} FROM zeek_ssl WHERE "id.orig_h" = ? AND "id.resp_h" = ? LIMIT 5000', [a, b]).fetchall():
        d = out.setdefault(int(port), {"n": 0, "established": 0, "version": "", "server_name": "", "validation": ""})
        d["n"] += 1
        d["established"] += 1 if e else 0
        d["version"] = d["version"] or (v or "")
        d["server_name"] = d["server_name"] or (s or "")
        if st and st != "ok":
            d["validation"] = d["validation"] or str(st)
    return out


def from_zeek(rows, ssl: dict, a: str, b: str) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for port, proto, state, hist, ob, rb, dur, service in rows:
        g = groups.setdefault((int(port), proto), {"client": a, "server": b, "port": int(port), "proto": proto, "sessions": 0, "established": 0, "noreply": 0,
                                                    "refused": 0, "midstream": 0, "bytes_up": 0, "bytes_down": 0, "service": "", "close": Counter(),
                                                    "duration": 0.0, "source": "Zeek"})
        g["sessions"] += 1
        h = explain_history(hist)
        g["bytes_up"] += int(ob or 0)
        g["bytes_down"] += int(rb or 0)
        g["duration"] = max(g["duration"], float(dur or 0))
        g["service"] = g["service"] or (service or "")
        if state in ("S0",):
            g["noreply"] += 1
        elif state in ("REJ", "RSTOS0", "RSTRH"):
            g["refused"] += 1
        elif state in OK_STATES or h["handshake"]:
            g["established"] += 1
        elif h["midstream"]:
            g["midstream"] += 1
        elif state in ("SH", "SHR", "OTH"):
            g["midstream"] += 1
        else:
            g["noreply"] += 1
        c = g["close"]
        if h["fin_client"] and h["fin_server"]:
            c["fin_both"] += 1
        elif h["fin_client"] or h["fin_server"]:
            c["fin_one"] += 1
        if h["rst_client"]:
            c["rst_client"] += 1
        if h["rst_server"]:
            c["rst_server"] += 1
        if not (h["fin_client"] or h["fin_server"] or h["rst_client"] or h["rst_server"]) and (h["data"] or h["handshake"]):
            c["open"] += 1
    for g in groups.values():
        g["tls"] = ssl.get(g["port"])
    return list(groups.values())


def from_packets(db, a: str, b: str) -> list[dict]:
    """Ricostruzione dai flag TCP (tabella pk.packets): stime di dati e chiusura."""
    try:
        rows = db.execute(
            "SELECT src_ip, src_port, dst_ip, dst_port, transport, count(*), sum(length), sum(greatest(length - ?, 0)), "
            "count(*) FILTER (WHERE (coalesce(tcp_flags, 0) & 18) = 2), count(*) FILTER (WHERE (coalesce(tcp_flags, 0) & 18) = 18), "
            "count(*) FILTER (WHERE (coalesce(tcp_flags, 0) & 4) = 4), count(*) FILTER (WHERE (coalesce(tcp_flags, 0) & 1) = 1) "
            "FROM pk.packets WHERE transport IN ('tcp', 'udp') AND ((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?)) GROUP BY 1, 2, 3, 4, 5 LIMIT 50000",
            [HEADER, a, b, b, a]).fetchall()
    except Exception:
        return []
    dirs: dict[tuple, dict] = {}
    for sip, sp, dip, dp, tr, n, total, payload, syn, synack, rst, fin in rows:
        dirs[(tr, sip, sp, dip, dp)] = {"n": n, "bytes": total or 0, "payload": payload or 0, "syn": syn, "synack": synack, "rst": rst, "fin": fin}
    seen, groups = set(), {}
    for (tr, sip, sp, dip, dp), d in dirs.items():
        rev = dirs.get((tr, dip, dp, sip, sp))
        key = (tr, *sorted(((sip, sp), (dip, dp))))
        if key in seen:
            continue
        seen.add(key)
        if d["syn"] or (not rev or not rev["syn"]) and (sp or 0) >= (dp or 0):  # client = chi manda il SYN, altrimenti la porta più alta
            c_ip, s_ip, s_port, up, down = sip, dip, dp, d, rev
        else:
            c_ip, s_ip, s_port, up, down = dip, sip, sp, rev, d
        down = down or {"n": 0, "bytes": 0, "payload": 0, "syn": 0, "synack": 0, "rst": 0, "fin": 0}
        up = up or {"n": 0, "bytes": 0, "payload": 0, "syn": 0, "synack": 0, "rst": 0, "fin": 0}
        g = groups.setdefault((tr, s_ip, s_port, c_ip), {"client": c_ip, "server": s_ip, "port": int(s_port or 0), "proto": tr, "sessions": 0, "established": 0,
                                                       "noreply": 0, "refused": 0, "midstream": 0, "bytes_up": 0, "bytes_down": 0, "service": "", "close": Counter(),
                                                       "duration": 0.0, "source": "pacchetti (stima)", "tls": None})
        g["sessions"] += 1
        g["bytes_up"] += up["payload"]
        g["bytes_down"] += down["payload"]
        if tr == "udp":
            g["established" if down["n"] else "noreply"] += 1
            continue
        if not down["n"]:
            g["noreply"] += 1
        elif down["rst"] and down["n"] <= 2 and up["syn"]:
            g["refused"] += 1
        elif down["synack"] or (up["syn"] and down["n"] >= 2 and not down["rst"]) or (up["n"] >= 3 and down["n"] >= 3 and not up["syn"]):
            if up["syn"] or down["synack"]:
                g["established"] += 1
            else:
                g["midstream"] += 1
        else:
            g["midstream"] += 1
        c = g["close"]
        if up["fin"] and down["fin"]:
            c["fin_both"] += 1
        elif up["fin"] or down["fin"]:
            c["fin_one"] += 1
        if up["rst"]:
            c["rst_client"] += 1
        if down["rst"] and not (down["n"] <= 2 and up["syn"]):
            c["rst_server"] += 1
        if not (up["fin"] or down["fin"] or up["rst"] or down["rst"]):
            c["open"] += 1
    return list(groups.values())


def label(g: dict) -> str:
    return f"{g['server']} ({g['ports_n']} porte diverse, {g['proto']})" if g.get("ports_n") else f"{g['server']}:{g['port']}/{g['proto']}"


def merge(rest: list[dict]) -> dict:
    """Le porte meno rilevanti (tipico di una scansione) in una sola riga, per non riempire il report."""
    first = rest[0]
    g = {**first, "port": 0, "ports_n": len({r["port"] for r in rest}), "service": "", "tls": None, "close": Counter(), "duration": 0.0}
    for k in ("sessions", "established", "noreply", "refused", "midstream", "bytes_up", "bytes_down"):
        g[k] = sum(r[k] for r in rest)
    for r in rest:
        g["close"].update(r["close"])
    return g


def describe(g: dict) -> str:
    parts = []
    n = g["sessions"]
    if g["established"]:
        parts.append(f"{g['established']} stabilite")
    if g["refused"]:
        parts.append(f"{g['refused']} respinte (RST)")
    if g["noreply"]:
        parts.append(f"{g['noreply']} senza risposta")
    if g["midstream"]:
        parts.append(f"{g['midstream']} già in corso/senza handshake")
    vol = ""
    if g["bytes_up"] or g["bytes_down"]:
        pre = "≈" if "stima" in g["source"] else ""
        vol = f"; dati {pre}{size(g['bytes_up'])} inviati dal client e {pre}{size(g['bytes_down'])} ricevuti"
    else:
        vol = "; nessun dato applicativo scambiato"
    close = closing(g["close"])
    enc = encryption(g["port"], g["proto"], g.get("tls"), bool(g["bytes_up"] or g["bytes_down"]))
    svc = f" [{g['service']}]" if g.get("service") else ""
    return (f"{g['client']} → {label(g)}{svc}: {n} {'sessione' if n == 1 else 'sessioni'} ({', '.join(parts) or 'esito non determinabile'}){vol}"
            + (f"; chiusura: {close}" if close else "") + (f"; cifratura: {enc}" if enc else "") + f". Esito: {verdict(g)}. [fonte: {g['source']}]")


def summarize(db, a: str, b: str, names: set, limit: int = 4) -> list[dict]:
    """Sessioni a→b raggruppate per porta di destinazione, le più rilevanti prima (stabilite con dati, poi per numero)."""
    groups = from_zeek(zeek_rows(db, a, b, names), ssl_info(db, a, b, names), a, b)
    if not groups:
        groups = [g for g in from_packets(db, a, b) if g["client"] == a]
    groups.sort(key=lambda g: (-(g["established"] and (g["bytes_up"] + g["bytes_down"]) > 0), -g["established"], -g["sessions"]))
    if len(groups) > limit:
        groups = groups[:limit - 1] + [merge(groups[limit - 1:])]
    for g in groups:
        g["label"] = label(g)
        g["text"] = describe(g)
    return groups


def compact(g: dict) -> dict:
    """Versione serializzabile (senza Counter) per l'API e il PDF."""
    out = {k: v for k, v in g.items() if k != "close"}
    out["close"] = dict(g["close"])
    out["verdict"] = verdict(g)
    return out


def host_digest(db, ip: str, names: set) -> dict | None:
    """Esito complessivo delle sessioni APERTE da un host verso TUTTI i suoi bersagli (non solo la coppia principale).
    Distingue porte aperte trovate (sessione stabilita senza dati) da sessioni con scambio di dati (uso del servizio, accesso)."""
    if "zeek_conn" in names:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
        if {"id.orig_h", "id.resp_h", "id.resp_p", "conn_state"} <= cols:
            ob = "coalesce(orig_bytes, 0)" if "orig_bytes" in cols else "0"
            rb = "coalesce(resp_bytes, 0)" if "resp_bytes" in cols else "0"
            ok = ", ".join(f"'{x}'" for x in OK_STATES)
            r = db.execute(
                f'SELECT count(*), count(DISTINCT "id.resp_h"), count(DISTINCT "id.resp_p"), count(*) FILTER (WHERE conn_state IN ({ok}) AND {ob} + {rb} > 0), '
                f'count(*) FILTER (WHERE conn_state IN ({ok}) AND {ob} + {rb} = 0), count(*) FILTER (WHERE conn_state IN (\'REJ\', \'RSTOS0\', \'RSTRH\')), '
                f'count(*) FILTER (WHERE conn_state = \'S0\') FROM zeek_conn WHERE "id.orig_h" = ? AND proto = \'tcp\'', [ip]).fetchone()
            if not r or not r[0]:
                return None
            top = db.execute(
                f'SELECT "id.resp_p", count(*), count(DISTINCT "id.resp_h"), sum({ob} + {rb}) FROM zeek_conn WHERE "id.orig_h" = ? AND proto = \'tcp\' '
                f'AND conn_state IN ({ok}) AND {ob} + {rb} > 0 GROUP BY 1 ORDER BY 2 DESC LIMIT 6', [ip]).fetchall()
            opened = db.execute(
                f'SELECT "id.resp_p", count(DISTINCT "id.resp_h") FROM zeek_conn WHERE "id.orig_h" = ? AND proto = \'tcp\' AND conn_state IN ({ok}) AND {ob} + {rb} = 0 '
                'GROUP BY 1 ORDER BY 2 DESC LIMIT 6', [ip]).fetchall()
            d = {"ip": ip, "sessions": r[0], "peers": r[1], "ports": r[2], "with_data": r[3], "open_no_data": r[4], "refused": r[5], "noreply": r[6],
                 "data_ports": [(int(p), n, h, int(b or 0)) for p, n, h, b in top], "open_ports": [(int(p), h) for p, h in opened], "source": "Zeek"}
            d["text"] = digest_text(d)
            return d
    try:
        r = db.execute(
            "SELECT count(*) FILTER (WHERE (coalesce(tcp_flags, 0) & 18) = 2), count(DISTINCT dst_ip) FILTER (WHERE (coalesce(tcp_flags, 0) & 18) = 2), "
            "count(DISTINCT dst_port) FILTER (WHERE (coalesce(tcp_flags, 0) & 18) = 2) FROM pk.packets WHERE src_ip = ? AND transport = 'tcp'", [ip]).fetchone()
        if not r or not r[0]:
            return None
        ans = db.execute(
            "SELECT src_port, count(*), count(DISTINCT src_ip) FROM pk.packets WHERE dst_ip = ? AND transport = 'tcp' AND (coalesce(tcp_flags, 0) & 18) = 18 "
            "GROUP BY 1 ORDER BY 2 DESC LIMIT 6", [ip]).fetchall()
        rst = db.execute("SELECT count(*) FROM pk.packets WHERE dst_ip = ? AND transport = 'tcp' AND (coalesce(tcp_flags, 0) & 4) = 4", [ip]).fetchone()[0]
    except Exception:
        return None
    d = {"ip": ip, "sessions": r[0], "peers": r[1], "ports": r[2], "with_data": None, "open_no_data": sum(n for _, n, _ in ans), "refused": rst,
         "noreply": None, "data_ports": [], "open_ports": [(int(p), h) for p, _, h in ans], "source": "pacchetti (senza Zeek non si distingue se sono passati dati)"}
    d["text"] = digest_text(d)
    return d


def digest_text(d: dict) -> str:
    bits = [f"{d['sessions']} tentativi di connessione TCP verso {d['peers']} host e {d['ports']} porte"]
    if d["with_data"] is not None:
        bits.append(f"{d['with_data']} stabilite CON scambio di dati")
        bits.append(f"{d['open_no_data']} stabilite senza dati (porta aperta trovata)")
        bits.append(f"{d['refused']} respinte, {d['noreply']} senza risposta")
    else:
        bits.append(f"{d['open_no_data']} SYN/ACK ricevuti (porte aperte), {d['refused']} RST ricevuti")
    text = f"{d['ip']} come client: " + "; ".join(bits)
    if d["data_ports"]:
        text += ". Servizi usati con dati: " + ", ".join(f"porta {p} ({n} sessioni su {h} host, {size(b)})" for p, n, h, b in d["data_ports"])
    if d["open_ports"]:
        text += ". Porte aperte trovate: " + ", ".join(f"{p} ({h} host)" for p, h in d["open_ports"])
    return text + f" [fonte: {d['source']}]"
