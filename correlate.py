"""Correlazione: dai problemi sparsi a incidenti con cronologia unica (log Zeek + pacchetti + payload web).

Tutto deterministico e senza IA: serve al report tecnico, alla chat e come materiale per l'analisi dell'IA, che così non
deve indovinare i collegamenti. I testi che arrivano dalla cattura restano dati non fidati (il report li neutralizza)."""
import behavior_story
import sessions
import timeline

SEV = ["critica", "alta", "media", "bassa"]
OK = ("SF", "S1", "S2", "S3", "RSTO", "RSTR")
BAD = ("S0", "REJ", "RSTOS0", "SH", "SHR", "RSTRH")
ORIG, RESP = "id.orig_h", "id.resp_h"
EVENT_TABLES = ("zeek_http", "zeek_dns", "zeek_ssl", "zeek_ssh", "zeek_ftp", "zeek_files", "zeek_notice", "zeek_weird")
PHASE_ORDER = ["Ricognizione", "Accesso", "Controllo e dati", "Impatto", "Altro"]
SCAN_WORDS = ("scansione", "scan")
PIVOT_CATEGORIES = {"Ricognizione", "Accessi", "Attacchi web", "Denial of service", "Possibile C2", "Esfiltrazione", "Credenziali"}


def tables_of(db) -> set:
    return {r[0] for r in db.execute("SHOW TABLES").fetchall()}


def has_pk(db) -> bool:
    try:
        return bool(db.execute("SELECT count(*) FROM duckdb_tables() WHERE database_name = 'pk' AND table_name = 'packets'").fetchone()[0])
    except Exception:
        return False


def has_webhits(db) -> bool:
    try:
        return bool(db.execute("SELECT count(*) FROM duckdb_tables() WHERE database_name = 'pk' AND table_name = 'webhits'").fetchone()[0])
    except Exception:
        return False


def human(n) -> str:
    return timeline.human(n)


def overview(db, job: dict | None = None) -> dict:
    """Fotografia della cattura: durata, volumi, servizi e host più attivi. Serve a dare contesto a chi legge (e all'IA)."""
    names = tables_of(db)
    out = {"packets": (job or {}).get("packets"), "tables": {}}
    if "zeek_conn" in names:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
        r = db.execute("SELECT count(*), min(ts), max(ts), count(DISTINCT \"id.orig_h\"), count(DISTINCT \"id.resp_h\") FROM zeek_conn").fetchone()
        out.update(connections=r[0], first=r[1], last=r[2], sources=r[3], destinations=r[4])
        if "conn_state" in cols:
            ok = ", ".join(f"'{s}'" for s in OK)
            bad = ", ".join(f"'{s}'" for s in BAD)
            out["established"], out["failed"] = db.execute(
                f"SELECT count(*) FILTER (WHERE conn_state IN ({ok})), count(*) FILTER (WHERE conn_state IN ({bad})) FROM zeek_conn").fetchone()
        if "service" in cols:
            out["services"] = [{"name": a, "n": n} for a, n in db.execute(
                "SELECT service, count(*) FROM zeek_conn WHERE service IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 8").fetchall()]
        out["ports"] = [{"port": a, "proto": b, "n": n} for a, b, n in db.execute(
            "SELECT \"id.resp_p\", proto, count(*) FROM zeek_conn WHERE \"id.resp_p\" IS NOT NULL GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 8").fetchall()]
        sent, recv = ("orig_ip_bytes" in cols), ("resp_ip_bytes" in cols)
        if sent and recv:
            out["talkers"] = [{"ip": a, "conns": n, "bytes": int(b or 0)} for a, n, b in db.execute(
                "SELECT ip, sum(n), sum(b) FROM (SELECT \"id.orig_h\" ip, count(*) n, sum(coalesce(orig_ip_bytes,0)+coalesce(resp_ip_bytes,0)) b FROM zeek_conn GROUP BY 1 "
                "UNION ALL SELECT \"id.resp_h\", count(*), sum(coalesce(orig_ip_bytes,0)+coalesce(resp_ip_bytes,0)) FROM zeek_conn GROUP BY 1) "
                "GROUP BY 1 ORDER BY 3 DESC LIMIT 6").fetchall()]
    for t in EVENT_TABLES + ("zeek_modbus", "zeek_dnp3"):
        if t in names:
            out["tables"][t[5:]] = db.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]
    if "zeek_http" in names:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_http").fetchall()}
        if "status_code" in cols:
            out["http_status"] = [{"code": a, "n": n} for a, n in db.execute(
                "SELECT status_code, count(*) FROM zeek_http WHERE status_code IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 6").fetchall()]
    if "zeek_dns" in names and "rcode_name" in {r[0] for r in db.execute("DESCRIBE zeek_dns").fetchall()}:
        out["dns_nxdomain"] = db.execute("SELECT count(*) FROM zeek_dns WHERE rcode_name = 'NXDOMAIN'").fetchone()[0]
    return out


def overview_text(o: dict) -> str:
    lines = []
    if o.get("first") is not None:
        lines.append(f"Cattura di {o['last'] - o['first']:.0f} s: {o.get('packets') or '?'} pacchetti, {o['connections']} connessioni, "
                     f"{o['sources']} host origine e {o['destinations']} destinazioni.")
    if o.get("established") is not None:
        lines.append(f"Connessioni stabilite: {o['established']}; fallite o senza risposta: {o['failed']}.")
    if o.get("services"):
        lines.append("Servizi: " + ", ".join(f"{s['name']} {s['n']}" for s in o["services"][:6]) + ".")
    if o.get("ports"):
        lines.append("Porte più usate: " + ", ".join(f"{p['proto']}/{p['port']} ({p['n']})" for p in o["ports"][:6]) + ".")
    if o.get("talkers"):
        lines.append("Host con più traffico: " + ", ".join(f"{t['ip']} ({human(t['bytes'])})" for t in o["talkers"][:5]) + ".")
    if o.get("http_status"):
        lines.append("Risposte HTTP: " + ", ".join(f"{s['code']} x{s['n']}" for s in o["http_status"]) + ".")
    if o.get("dns_nxdomain"):
        lines.append(f"Risposte DNS NXDOMAIN: {o['dns_nxdomain']}.")
    return " ".join(lines)


def group(items: list[dict]) -> list[list[dict]]:
    """Problemi che condividono un host finiscono nello stesso incidente. Gli host «hub» (presenti in gran parte dei problemi,
    come gateway o DNS) non uniscono nulla, altrimenti ogni cattura darebbe un unico incidente."""
    parent: dict[str, str] = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    seen: dict[str, int] = {}
    for f in items:
        for ip in {f.get("src"), f.get("dst")} - {None, ""}:
            seen[ip] = seen.get(ip, 0) + 1
    hub = {ip for ip, n in seen.items() if len(items) >= 10 and n > max(8, len(items) * 0.4)}
    for i, f in enumerate(items):
        key = f"f{i}"
        find(key)
        for ip in {f.get("src"), f.get("dst")} - {None, ""} - hub:
            find(ip)
            parent[find(key)] = find(ip)
    groups: dict[str, list] = {}
    for i, f in enumerate(items):
        groups.setdefault(find(f"f{i}"), []).append(f)
    out = list(groups.values())
    out.sort(key=lambda g: (min(SEV.index(f["severity"]) for f in g), -len(g)))
    return out


def pair_facts(db, src: str, dst: str, names: set) -> list[str]:
    """Cosa è successo davvero tra due host: connessioni, esito, HTTP, SSH/FTP, DNS, attacchi web."""
    facts = []
    if "zeek_conn" in names:
        ok = ", ".join(f"'{s}'" for s in OK)
        bad = ", ".join(f"'{s}'" for s in BAD)
        r = db.execute(f'SELECT count(*), count(*) FILTER (WHERE conn_state IN ({ok})), count(*) FILTER (WHERE conn_state IN ({bad})), '
                       f'count(DISTINCT "id.resp_p"), min(ts), max(ts) FROM zeek_conn WHERE "{ORIG}" = ? AND "{RESP}" = ?', [src, dst]).fetchone()
        if r and r[0]:
            ports = db.execute(f'SELECT "id.resp_p", proto, count(*) FROM zeek_conn WHERE "{ORIG}" = ? AND "{RESP}" = ? '
                               f'GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 4', [src, dst]).fetchall()
            facts.append(f"{src} → {dst}: {r[0]} connessioni ({r[1]} stabilite, {r[2]} fallite/senza risposta) su {r[3]} porte"
                         + (" (" + ", ".join(f"{p}/{pr} x{n}" for p, pr, n in ports) + ")" if ports else "") + ".")
    if "zeek_http" in names:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_http").fetchall()}
        if {ORIG, RESP, "uri"} <= cols:
            n, = db.execute(f'SELECT count(*) FROM zeek_http WHERE "{ORIG}" = ? AND "{RESP}" = ?', [src, dst]).fetchone()
            if n:
                codes = db.execute(f'SELECT {"status_code" if "status_code" in cols else "NULL"}, count(*) FROM zeek_http WHERE "{ORIG}" = ? AND "{RESP}" = ? '
                                   "GROUP BY 1 ORDER BY 2 DESC LIMIT 4", [src, dst]).fetchall()
                uris = db.execute(f'SELECT uri, count(*) FROM zeek_http WHERE "{ORIG}" = ? AND "{RESP}" = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 3',
                                  [src, dst]).fetchall()
                facts.append(f"HTTP {src} → {dst}: {n} richieste; esiti " + ", ".join(f"{c if c is not None else 'senza risposta'} x{k}" for c, k in codes)
                             + "; URI: " + ", ".join(f"{(u or '')[:80]} x{k}" for u, k in uris) + ".")
    for table, label in (("zeek_ssh", "SSH"), ("zeek_ftp", "FTP")):
        if table in names:
            cols = {r[0] for r in db.execute(f'DESCRIBE "{table}"').fetchall()}
            if {ORIG, RESP} <= cols:
                n, = db.execute(f'SELECT count(*) FROM "{table}" WHERE "{ORIG}" = ? AND "{RESP}" = ?', [src, dst]).fetchone()
                if n:
                    extra = ""
                    if "auth_success" in cols:
                        a, b = db.execute(f'SELECT count(*) FILTER (WHERE auth_success), count(*) FILTER (WHERE auth_success = false) FROM "{table}" '
                                          f'WHERE "{ORIG}" = ? AND "{RESP}" = ?', [src, dst]).fetchone()
                        extra = f" (accessi riusciti {a}, falliti {b})"
                    facts.append(f"{label} {src} → {dst}: {n} sessioni{extra}.")
    if has_webhits(db):
        rows = db.execute("SELECT kind, count(*), min(ts), any_value(sample) FROM pk.webhits WHERE src_ip = ? AND dst_ip = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 5",
                          [src, dst]).fetchall()
        for kind, n, _t, sample in rows:
            facts.append(f"Nel traffico {src} → {dst}: {n} richieste con firma «{kind}» (es. {sample}).")
    return facts


def host_facts(db, ip: str, names: set) -> list[str]:
    """Contesto di un host: DNS interrogati, user agent, file scambiati."""
    facts = []
    if "zeek_dns" in names:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_dns").fetchall()}
        if {ORIG, "query"} <= cols:
            q = db.execute(f'SELECT query, count(*) FROM zeek_dns WHERE "{ORIG}" = ? AND query IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 5', [ip]).fetchall()
            if q:
                facts.append(f"{ip} ha interrogato il DNS per: " + ", ".join(f"{a} x{n}" for a, n in q) + ".")
    if "zeek_http" in names:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_http").fetchall()}
        if {ORIG, "user_agent"} <= cols:
            ua = db.execute(f'SELECT user_agent, count(*) FROM zeek_http WHERE "{ORIG}" = ? AND user_agent IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 2', [ip]).fetchall()
            if ua:
                facts.append(f"User-Agent di {ip}: " + "; ".join(f"{a[:90]} x{n}" for a, n in ua) + ".")
    if "zeek_files" in names:
        cols = {r[0] for r in db.execute("DESCRIBE zeek_files").fetchall()}
        if "mime_type" in cols and "rx_hosts" in cols:
            pass
    return facts


def links(items: list[dict], roles: dict | None = None) -> list[str]:
    """Collegamenti fra problemi diversi: pivot, più sorgenti su un bersaglio, un attaccante su più bersagli, sequenza delle fasi."""
    out = []
    first_as_dst: dict[str, float] = {}
    for f in items:
        if f.get("dst") and f.get("first") is not None:
            first_as_dst[f["dst"]] = min(first_as_dst.get(f["dst"], f["first"]), f["first"])
    for f in sorted(items, key=lambda f: (f.get("first") is None, f.get("first") or 0)):
        src = f.get("src")
        if f.get("category") not in PIVOT_CATEGORIES or f["title"].startswith(("TTL", "ICMP")):  # TTL e risposte ICMP non sono azioni dell'host
            continue
        if src in first_as_dst and f.get("first") is not None and f["first"] > first_as_dst[src] and not f.get("reverse"):
            out.append(f"{src} compare prima come bersaglio e poi come sorgente di «{f['title'][:70]}» ({f['id']}): possibile compromissione o pivot.")
            first_as_dst.pop(src)
    targets: dict[str, set] = {}
    victims: dict[str, set] = {}
    for f in items:
        s, d = (f.get("dst"), f.get("src")) if f.get("reverse") else (f.get("src"), f.get("dst"))
        if s and d:
            targets.setdefault(s, set()).add(d)
            victims.setdefault(d, set()).add(s)
    for d, ss in sorted(victims.items(), key=lambda kv: -len(kv[1]))[:3]:
        if len(ss) >= 3:
            out.append(f"{d} è colpito da {len(ss)} sorgenti diverse ({', '.join(sorted(ss)[:4])}…).")
    for s, ds in sorted(targets.items(), key=lambda kv: -len(kv[1]))[:3]:
        if len(ds) >= 3:
            out.append(f"{s} agisce contro {len(ds)} bersagli diversi ({', '.join(sorted(ds)[:4])}…).")
    for f in items:
        if f.get("reverse"):
            out.append(f"{f['src']} (vittima) invia dati verso {f['dst']} (server dell'attaccante) — «{f['title'][:70]}» ({f['id']}).")
    return out[:10]


def sequence(group_items: list[dict], phase_of) -> str:
    seen = []
    for f in sorted(group_items, key=lambda f: (f.get("first") is None, f.get("first") or 0)):
        p = phase_of(f)
        if p != "Altro" and (not seen or seen[-1] != p):
            seen.append(p)
    return " → ".join(seen)


def events(db, ips: list[str], start, end, items: list[dict], names: set, classify=None, limit: int = 40, conn_limit: int = 12, per_table: int = 25,
           focus: bool = False) -> list[dict]:
    """Cronologia unica degli host indicati nell'intervallo: problemi, log applicativi, attacchi web e le connessioni che contano.
    focus=True (incidenti): solo il traffico FRA gli host dell'incidente (o verso di loro se è uno solo), per non annegare nel rumore."""
    if start is None or end is None:
        return []
    lo, hi = start - 30, end + 30
    ev = []
    for f in items:
        if (f.get("src") in ips or f.get("dst") in ips) and f.get("first") is not None:
            ev.append({"ts": f["first"], "type": "problema", "host": f.get("src") or f.get("dst"), "severity": f["severity"],
                       "text": f"{f['title']} ({f['id']})"})
    for table in EVENT_TABLES:
        if table not in names:
            continue
        cols = {r[0] for r in db.execute(f'DESCRIBE "{table}"').fetchall()}
        if ORIG not in cols or "ts" not in cols:
            continue
        marks = ", ".join("?" for _ in ips)
        both = focus and len(ips) >= 2 and RESP in cols and table not in ("zeek_notice", "zeek_weird")
        cond = (f'("{ORIG}" IN ({marks}) AND "{RESP}" IN ({marks}))' if both
                else f'("{ORIG}" IN ({marks})' + (f' OR "{RESP}" IN ({marks})' if RESP in cols else "") + ")")
        params = ips + (ips if RESP in cols else [])
        cur = db.execute(f'SELECT * FROM "{table}" WHERE ts BETWEEN ? AND ? AND {cond} ORDER BY ts LIMIT {per_table}', [lo, hi] + params)
        names_ = [d[0] for d in cur.description]
        for row in cur.fetchall():
            r = dict(zip(names_, row))
            host = r.get(ORIG) if r.get(ORIG) in ips else r.get(RESP)
            _, text = timeline.fmt(table, r, host, classify)
            ev.append({"ts": r["ts"], "type": table[5:], "host": host, "text": text})
    if has_webhits(db):
        marks = ", ".join("?" for _ in ips)
        for ts, src, dst, port, kind, sample in db.execute(
                f"SELECT ts, src_ip, dst_ip, dst_port, kind, sample FROM pk.webhits WHERE ts BETWEEN ? AND ? AND (src_ip IN ({marks}) OR dst_ip IN ({marks})) "
                f"ORDER BY ts LIMIT {per_table}", [lo, hi] + ips + ips).fetchall():
            ev.append({"ts": ts, "type": "payload", "host": src, "text": f"Richiesta {src} → {dst}:{port} con firma «{kind}»: {sample}"})
    if "zeek_conn" in names:  # solo le connessioni che aggiungono qualcosa: le prime stabilite e le prime fallite per coppia
        marks = ", ".join("?" for _ in ips)
        cond = (f'"{ORIG}" IN ({marks}) AND "{RESP}" IN ({marks})' if focus and len(ips) >= 2
                else (f'"{RESP}" IN ({marks})' if focus else f'"{ORIG}" IN ({marks})'))
        cur = db.execute(f'SELECT * FROM zeek_conn WHERE ts BETWEEN ? AND ? AND {cond} ORDER BY ts LIMIT {conn_limit}',
                         [lo, hi] + (ips * 2 if focus and len(ips) >= 2 else ips))
        names_ = [d[0] for d in cur.description]
        for row in cur.fetchall():
            r = dict(zip(names_, row))
            _, text = timeline.fmt("zeek_conn", r, r.get(ORIG), classify)
            ev.append({"ts": r["ts"], "type": "conn", "host": r.get(ORIG), "text": text})
    order = {"problema": 0, "payload": 1}
    ev.sort(key=lambda e: (e["ts"], order.get(e["type"], 2)))
    if len(ev) > limit:  # si tiene il più importante (problemi, payload, applicativi) e poche connessioni
        keep = [e for e in ev if e["type"] != "conn"][:limit - min(conn_limit, 6)] + [e for e in ev if e["type"] == "conn"][:min(conn_limit, 6)]
        ev = sorted(keep, key=lambda e: (e["ts"], order.get(e["type"], 2)))
    return ev


def build(db, items: list[dict], case: dict, phase_of, classify=None, max_incidents: int = 6, behav: dict | None = None) -> dict:
    """Storia della cattura: panoramica + incidenti (host, fasi, fatti, cronologia, raccomandazioni) + collegamenti."""
    names = tables_of(db)
    roles = {a["ip"]: a for a in (case or {}).get("actors", [])}
    out = {"links": links(items), "incidents": [], "total_findings": len(items)}
    for n, g in enumerate(group(items)[:max_incidents], 1):
        ips = sorted({ip for f in g for ip in (f.get("src"), f.get("dst")) if ip})
        firsts = [f["first"] for f in g if f.get("first") is not None]
        lasts = [f["last"] for f in g if f.get("last") is not None]
        start, end = (min(firsts), max(lasts or firsts)) if firsts else (None, None)
        sev = min((f["severity"] for f in g), key=SEV.index)
        pairs = []
        for f in sorted(g, key=lambda f: SEV.index(f["severity"])):
            s, d = f.get("src"), f.get("dst")  # direzione reale del traffico (anche per i problemi «reverse»)
            if s and d and (s, d) not in pairs:
                pairs.append((s, d))
        facts, sess = [], []
        for s, d in pairs[:4]:
            facts += pair_facts(db, s, d, names)
            try:
                sess += sessions.summarize(db, s, d, names, limit=3)
            except Exception:  # l'esito delle sessioni è un di più: l'incidente resta valido senza
                pass
        if {f.get("category") for f in g} & {"DNS", "Possibile C2", "Esfiltrazione", "Attacchi web", "File"}:
            for ip in ips[:3]:
                facts += host_facts(db, ip, names)
        order = sorted((ip for ip in ips if roles.get(ip, {}).get("role") in ("attaccante", "sospetto")), key=lambda ip: -roles[ip].get("score", 0))[:6]
        digests = []
        for ip in order:
            try:
                d = sessions.host_digest(db, ip, names)
            except Exception:
                d = None
            if d:
                digests.append(d)
        problem_lines = [f"{f['id']} [{f['severity']}] {f['title'][:110]} — {str(f.get('meaning') or '')[:170]}" for f in sorted(g, key=lambda f: SEV.index(f["severity"]))[:6]]
        actions, seen_a = [], set()
        for f in sorted(g, key=lambda f: SEV.index(f["severity"])):
            if f.get("action") and f["action"] not in seen_a:
                seen_a.add(f["action"])
                actions.append(f["action"])
        kinds = {}
        for f in g:
            kinds[f["title"].split(":")[0]] = kinds.get(f["title"].split(":")[0], 0) + 1
        out["incidents"].append({
            "n": n, "severity": sev, "ips": ips[:12], "problems": [f["id"] for f in g][:30], "count": len(g), "start": start, "end": end,
            "roles": {ip: roles[ip]["role"] for ip in ips if ip in roles},
            "why": {ip: roles[ip].get("why", [])[:2] for ip in ips if ip in roles},
            "net_roles": {ip: roles[ip]["net_role"] for ip in ips if roles.get(ip, {}).get("net_role")},
            "sessions": [sessions.compact(g) for g in sess[:8]], "behaviors": behavior_story.for_incident(behav, ips[:8]), "digests": [{k: v for k, v in d.items()} for d in digests],
            "outcome": outcome_text(digests, sess), "problem_lines": problem_lines, "sequence": sequence(g, phase_of),
            "kinds": sorted(kinds.items(), key=lambda kv: -kv[1])[:6], "facts": facts[:12],
            "events": events(db, ips[:6], start, end, g, names, classify, focus=True), "actions": actions[:6],
            "title": f"{max(g, key=lambda f: (-SEV.index(f['severity']), f.get('count') or 0))['title'][:90]}"
                     + (f" e altri {len(g) - 1} problemi" if len(g) > 1 else "")})
    return out


def outcome_text(digests: list[dict], sess: list[dict]) -> str:
    """Conclusione DETERMINISTICA sull'esito, da dare al modello (e al report) prima del resto: i modelli piccoli la ripetono invece di inventarla."""
    data = [d for d in digests if d.get("with_data")]
    opened = [d for d in digests if d.get("open_no_data") and not d.get("with_data")]
    parts = []
    if data:
        parts.append("ESITO: " + "; ".join(f"{d['ip']} ha sessioni stabilite CON scambio di dati ({d['with_data']}, porte " + ", ".join(str(p) for p, *_ in d["data_ports"][:4]) + ")" for d in data[:4])
                     + ": non è solo scansione, ha usato servizi del bersaglio (verificare che sia atteso).")
    if opened:
        parts.append("Hanno trovato porte aperte senza scambiare dati (tipico di una scansione riuscita): " + ", ".join(d["ip"] for d in opened[:6]) + ".")
    if digests and not data and not opened:
        parts.append("ESITO: nessuna sessione stabilita dagli host sospetti: finora solo tentativi respinti o senza risposta.")
    if not digests and sess:
        ok = [s for s in sess if s["established"] and (s["bytes_up"] or s["bytes_down"])]
        parts.append("ESITO: " + (f"{len(ok)} gruppi di sessioni stabilite con dati tra gli host dell'incidente." if ok else "nessuna sessione stabilita con scambio di dati tra gli host dell'incidente."))
    return " ".join(parts)


def fascicolo_text(role: str) -> str:
    return {"uscita": "host in uscita del perimetro dell'utente (es. proxy)", "server": "server esposto del perimetro dell'utente",
            "fidato": "host fidato dell'utente", "sospetto": "IP nella lista «IP sospetti» dell'utente"}.get(role, role)


def when(ts) -> str:
    from datetime import UTC, datetime
    return datetime.fromtimestamp(ts, UTC).strftime("%H:%M:%S") if ts is not None else "-"


def incident_text(inc: dict, roles: dict | None = None, events_limit: int = 18, facts_limit: int = 8) -> str:
    """Testo di un incidente per l'IA e per la chat."""
    names = {"attaccante": "attaccante probabile", "sospetto": "sospetto", "bersaglio": "bersaglio", "coinvolto": "coinvolto", "normale": "normale"}
    lines = [f"INCIDENTE {inc['n']} [{inc['severity']}] {inc['count']} {'problema' if inc['count'] == 1 else 'problemi'} ({', '.join(inc['problems'][:8])}); host: "
             + ", ".join(f"{ip} ({names.get(inc['roles'].get(ip), 'coinvolto')})" for ip in inc["ips"][:8])]
    if inc.get("outcome"):
        lines.append(inc["outcome"])
    lines += ["Esito per host attaccante: " + d["text"] for d in (inc.get("digests") or [])[:5]]
    if inc.get("problem_lines") and inc["count"] <= 6:
        lines += ["Problema: " + x for x in inc["problem_lines"]]
    for ip, nr in (inc.get("net_roles") or {}).items():
        if nr in ("uscita", "server", "fidato", "sospetto"):
            lines.append(f"Nota su {ip}: {fascicolo_text(nr)}. Per questi host conta l'ESITO delle sessioni, non il solo fatto di aver contattato o essere stato contattato.")
    shown = 0
    why = inc.get("why") or {}
    for ip in sorted(why, key=lambda i: (inc["roles"].get(i) not in ("attaccante", "sospetto"), i)):  # prima chi attacca, e non più di 8 righe
        if why[ip] and shown < 8:
            lines.append(f"Ruolo di {ip}: " + "; ".join(why[ip]))
            shown += 1
    if len([1 for r in why.values() if r]) > shown:
        lines.append(f"(altri {len([1 for r in why.values() if r]) - shown} host con ruolo non mostrati)")
    if inc.get("sequence"):
        lines.append("Fasi osservate: " + inc["sequence"])
    if inc.get("kinds"):
        lines.append("Tipi: " + ", ".join(f"{k} x{n}" for k, n in inc["kinds"]))
    if inc.get("sessions"):
        lines.append("Esito delle sessioni (verifica: risposta, handshake, dati, chiusura, cifratura):")
        lines += ["  " + s["text"] for s in inc["sessions"][:4]]
    if inc.get("behaviors"):
        lines.append("Comportamenti nel tempo (dai pacchetti: ripetizioni, ritmo, host in parallelo):")
        lines += ["  " + b for b in inc["behaviors"][:5]]
    lines += ["Fatto: " + f for f in inc["facts"][:facts_limit]]
    if inc["events"]:
        lines.append("Cronologia (UTC):")
        lines += [f"  {when(e['ts'])} [{e['type']}] {e['text']}"[:220] for e in inc["events"][:events_limit]]
    return "\n".join(lines)


def story_text(story: dict, overview_line: str = "", limit: int = 5000, per_incident: int = 1400) -> str:
    parts = [overview_line] if overview_line else []
    if story.get("behavior"):
        parts.append(behavior_story.story_text(story["behavior"], limit=1500, n=5))
    if story.get("links"):
        parts.append("Collegamenti: " + " ".join(story["links"][:6]))
    for inc in story["incidents"]:
        parts.append(incident_text(inc, events_limit=10, facts_limit=5)[:per_incident])
    return "\n".join(parts)[:limit]
