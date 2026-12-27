"""Orientamento dei flussi TCP/UDP dai pacchetti: chi è il CLIENT (inizia la sessione) e chi il SERVER.

Il verso «src → dst» di un pacchetto dice solo chi l'ha spedito, non chi ha aperto la sessione: una risposta del server ha come
porta sorgente quella del servizio (443 → 49980) e, se si guardasse solo il pacchetto, sembrerebbe lei a «contattare» la porta
49980 del client. Per questo le regole sulle scansioni devono contare solo i pacchetti CLIENT → SERVER.

Il verso di ogni flusso (5-tuple, in entrambe le direzioni) si decide con prove in ordine di affidabilità:
  1. syn     un SYN senza ACK è del client; il SYN/ACK è del server (cattura completa dell'handshake)
  2. hint    cosa dice l'utente: un «host in uscita» è sempre client; un server esposto (IP + porta) è server
  3. porta   la porta più «da servizio» è il server (note: 53, 80, 443…; <1024; registrate; effimere ≥32768 = client).
             Funziona anche per sessioni viste a metà (cattura iniziata dopo l'handshake): 443 → 49980 è una risposta, il flusso è 49980 → 443
  4. primo   a parità di porte, chi parla per primo (prova debole)

Il risultato è la tabella temporanea fdir(frame, c2s): per ogni pacchetto TCP/UDP, TRUE se va dal client al server.
La vista temporanea cpk contiene i pacchetti che le regole di scansione devono leggere: tutti quelli non TCP/UDP e quelli CLIENT → SERVER."""
from __future__ import annotations

PK = "pk.packets"

# Porte di servizio: lato server anche se numerate in alto (basi di dati, web alternativo, SCADA, VoIP, directory, …)
SERVICE_PORTS = frozenset({
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 162, 179, 389, 427, 443, 445, 464, 465,
    500, 514, 515, 543, 548, 554, 587, 593, 631, 636, 873, 989, 990, 993, 995, 1080, 1194, 1433, 1434, 1521, 1701, 1723, 1812, 1813,
    1883, 1900, 2049, 2181, 2375, 2376, 2404, 3000, 3128, 3268, 3269, 3306, 3389, 4443, 4500, 5000, 5060, 5061, 5222, 5353, 5355, 5432,
    5671, 5672, 5900, 5985, 5986, 6379, 6443, 6667, 8000, 8008, 8080, 8081, 8088, 8443, 8883, 8888, 9000, 9090, 9092, 9200, 9300,
    9443, 10000, 11211, 20000, 27017, 44818, 47808, 502, 102, 4840,
})
EVIDENCE = ("syn", "hint", "porta", "porta_debole", "primo")
EVIDENCE_NAME = {"syn": "handshake TCP visto (SYN / SYN-ACK)", "hint": "indicazione dell'utente (host in uscita / server esposto)",
                 "porta": "porte (servizio noto o <1024 contro porta effimera)", "porta_debole": "porte (differenza lieve)",
                 "primo": "primo pacchetto visto (prova debole: porte equivalenti e niente handshake)"}


def port_score(port) -> int:
    """Quanto una porta somiglia a quella di un servizio: 3 nota, 2 <1024, 1 registrata (<32768), 0 effimera."""
    if port is None:
        return 0
    port = int(port)
    if port in SERVICE_PORTS:
        return 3
    if port < 1024:
        return 2
    return 1 if port < 32768 else 0


def orient(sport, dport, *, syn=None, first_is_src=True, src_client_hint=False, dst_client_hint=False,
           src_server_hint=False, dst_server_hint=False) -> tuple[bool, str]:
    """Versione in Python della stessa decisione (usata dai test e dalle verifiche): (src_è_client, prova).
    syn: 'src' se il SYN viene da src, 'dst' se da dst, None se non visto."""
    if syn in ("src", "dst"):
        return syn == "src", "syn"
    a = src_client_hint or dst_server_hint
    b = dst_client_hint or src_server_hint
    if a != b:
        return a, "hint"
    sa, sb = port_score(sport), port_score(dport)
    if sa != sb:
        return sa < sb, "porta" if abs(sa - sb) >= 2 else "porta_debole"
    return first_is_src, "primo"


def _ips(db, pk) -> list[str]:
    return [r[0] for r in db.execute(
        f"SELECT src_ip FROM {pk} WHERE transport IN ('tcp','udp') AND src_ip IS NOT NULL AND dst_ip IS NOT NULL "
        f"GROUP BY 1 UNION SELECT dst_ip FROM {pk} WHERE transport IN ('tcp','udp') AND src_ip IS NOT NULL AND dst_ip IS NOT NULL GROUP BY 1").fetchall()]


def _hints(db, state, ips: list[str], pk) -> None:
    db.execute("CREATE OR REPLACE TEMP TABLE ipc(ip VARCHAR, mine BOOLEAN, ext BOOLEAN, out BOOLEAN, role VARCHAR, watch BOOLEAN)")
    if state is None:
        mine = ext = out = watch = [False] * len(ips)
        role = [""] * len(ips)
    else:
        mine, ext = [state.is_mine(i) for i in ips], [state.is_external(i) for i in ips]
        out = [bool(state.outbound) and state.outbound.contains(i) for i in ips]
        role, watch = [state.role(i) for i in ips], [state.is_watched(i) for i in ips]
    if ips:
        db.execute("INSERT INTO ipc SELECT unnest(?::VARCHAR[]), unnest(?::BOOLEAN[]), unnest(?::BOOLEAN[]), unnest(?::BOOLEAN[]), unnest(?::VARCHAR[]), unnest(?::BOOLEAN[])",
                   [ips, mine, ext, out, role, watch])
    db.execute("CREATE OR REPLACE TEMP TABLE srvhint(ip VARCHAR, port INTEGER)")
    if state is not None and getattr(state, "exposed", None):
        # solo gli IP dichiarati esposti con porte precise: «server esposto su tutte le porte» non dice quale porta sia il servizio
        cand = [i for i in ips if any(r and n.version == (6 if ":" in i else 4) and _in(n, i) for n, r, _ in state.exposed)]
        if cand:
            rows = db.execute(f"SELECT src_ip, src_port FROM {pk} WHERE transport IN ('tcp','udp') AND src_ip IN (SELECT unnest(?::VARCHAR[])) GROUP BY 1, 2 "
                              f"UNION SELECT dst_ip, dst_port FROM {pk} WHERE transport IN ('tcp','udp') AND dst_ip IN (SELECT unnest(?::VARCHAR[])) GROUP BY 1, 2 LIMIT 500000",
                              [cand, cand]).fetchall()
            good = [(i, p) for i, p in rows if p is not None and any(r for _, r, _ in state.exposed) and state.is_exposed(i, p) and _has_ports(state, i)]
            if good:
                db.execute("INSERT INTO srvhint SELECT unnest(?::VARCHAR[]), unnest(?::INTEGER[])", [[g[0] for g in good], [g[1] for g in good]])


def _in(net, ip) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def _has_ports(state, ip) -> bool:
    return any(r and _in(n, ip) for n, r, _ in state.exposed)


def ensure(db, state=None, pk: str = PK) -> bool:
    """Costruisce (una volta per connessione e per versione del perimetro) fdir, flow, ipc e la vista cpk. False se i pacchetti non bastano."""
    version = getattr(state, "version", "") if state is not None else ""
    try:
        have = db.execute("SELECT version FROM flowdir_meta").fetchone()
        if have and have[0] == version:
            return True
    except Exception:
        pass
    try:
        cols = {r[0] for r in db.execute(f"DESCRIBE {pk}").fetchall()}
        if not {"frame", "ts", "src_ip", "dst_ip", "src_port", "dst_port", "transport", "tcp_flags"} <= cols:
            return False
        _hints(db, state, _ips(db, pk), pk)
        known = ",".join(str(p) for p in sorted(SERVICE_PORTS))
        score = lambda c: f"(CASE WHEN {c} IN ({known}) THEN 3 WHEN {c} < 1024 THEN 2 WHEN {c} < 32768 THEN 1 ELSE 0 END)"  # noqa: E731
        db.execute(f"""
            CREATE OR REPLACE TEMP TABLE flow0 AS
            WITH p AS (SELECT frame, ts, length, transport, src_ip, coalesce(src_port, -1) sp, dst_ip, coalesce(dst_port, -1) dp, tcp_flags,
                              (src_ip < dst_ip OR (src_ip = dst_ip AND coalesce(src_port, -1) <= coalesce(dst_port, -1))) fwd
                       FROM {pk} WHERE transport IN ('tcp','udp') AND src_ip IS NOT NULL AND dst_ip IS NOT NULL)
            SELECT transport,
                   CASE WHEN fwd THEN src_ip ELSE dst_ip END a_ip, CASE WHEN fwd THEN sp ELSE dp END a_port,
                   CASE WHEN fwd THEN dst_ip ELSE src_ip END b_ip, CASE WHEN fwd THEN dp ELSE sp END b_port,
                   count(*) FILTER (WHERE fwd) a_pk, count(*) FILTER (WHERE NOT fwd) b_pk,
                   count(*) FILTER (WHERE fwd AND transport = 'tcp' AND (tcp_flags & 18) = 2) a_syn,
                   count(*) FILTER (WHERE NOT fwd AND transport = 'tcp' AND (tcp_flags & 18) = 2) b_syn,
                   count(*) FILTER (WHERE fwd AND transport = 'tcp' AND (tcp_flags & 18) = 18) a_sa,
                   count(*) FILTER (WHERE NOT fwd AND transport = 'tcp' AND (tcp_flags & 18) = 18) b_sa,
                   count(*) FILTER (WHERE fwd AND NOT (transport = 'tcp' AND (tcp_flags & 4) = 4)) a_ok,
                   count(*) FILTER (WHERE NOT fwd AND NOT (transport = 'tcp' AND (tcp_flags & 4) = 4)) b_ok,
                   sum(length) bytes, arg_min(fwd, frame) first_a, min(ts) t0, max(ts) t1
            FROM p GROUP BY ALL""")
        db.execute(f"""
            CREATE OR REPLACE TEMP TABLE flow AS
            WITH h AS (SELECT *, ({score('a_port')}) sa, ({score('b_port')}) sb,
                              (a_ip IN (SELECT ip FROM ipc WHERE out) OR (b_ip, b_port) IN (SELECT ip, port FROM srvhint)) ha,
                              (b_ip IN (SELECT ip FROM ipc WHERE out) OR (a_ip, a_port) IN (SELECT ip, port FROM srvhint)) hb FROM flow0)
            SELECT *,
              CASE WHEN a_syn > 0 AND b_syn = 0 THEN TRUE WHEN b_syn > 0 AND a_syn = 0 THEN FALSE
                   WHEN b_sa > 0 AND a_sa = 0 THEN TRUE WHEN a_sa > 0 AND b_sa = 0 THEN FALSE
                   WHEN ha AND NOT hb THEN TRUE WHEN hb AND NOT ha THEN FALSE
                   WHEN sa <> sb THEN sa < sb ELSE first_a END client_a,
              CASE WHEN (a_syn > 0) <> (b_syn > 0) OR (a_sa > 0) <> (b_sa > 0) THEN 'syn' WHEN ha <> hb THEN 'hint'
                   WHEN abs(sa - sb) >= 2 THEN 'porta' WHEN sa <> sb THEN 'porta_debole' ELSE 'primo' END evidence
            FROM h""")
        db.execute(f"""
            CREATE OR REPLACE TEMP TABLE fdir AS
            SELECT p.frame, (CASE WHEN p.fwd THEN f.client_a ELSE NOT f.client_a END) c2s
            FROM (SELECT frame, transport, src_ip, coalesce(src_port, -1) sp, dst_ip, coalesce(dst_port, -1) dp,
                         (src_ip < dst_ip OR (src_ip = dst_ip AND coalesce(src_port, -1) <= coalesce(dst_port, -1))) fwd
                  FROM {pk} WHERE transport IN ('tcp','udp') AND src_ip IS NOT NULL AND dst_ip IS NOT NULL) p
            JOIN flow f ON f.transport = p.transport AND f.a_ip = (CASE WHEN p.fwd THEN p.src_ip ELSE p.dst_ip END)
                 AND f.a_port = (CASE WHEN p.fwd THEN p.sp ELSE p.dp END) AND f.b_ip = (CASE WHEN p.fwd THEN p.dst_ip ELSE p.src_ip END)
                 AND f.b_port = (CASE WHEN p.fwd THEN p.dp ELSE p.sp END)""")
        db.execute(f"CREATE OR REPLACE TEMP VIEW cpk AS SELECT p.* FROM {pk} p LEFT JOIN fdir d ON d.frame = p.frame WHERE coalesce(d.c2s, TRUE)")
        db.execute("CREATE OR REPLACE TEMP TABLE flowdir_meta(version VARCHAR)")
        db.execute("INSERT INTO flowdir_meta VALUES (?)", [version])
        return True
    except Exception:
        return False


def quality(db, state=None, pk: str = PK) -> dict | None:
    """Con quali prove è stato deciso il verso dei flussi (e dei pacchetti). None se non ci sono pacchetti TCP/UDP."""
    if not ensure(db, state, pk):
        return None
    flows = {e: (n, pk) for e, n, pk in db.execute("SELECT evidence, count(*), sum(a_pk + b_pk) FROM flow GROUP BY 1").fetchall()}
    total = sum(n for n, _ in flows.values())
    if not total:
        return None
    pk_total = sum(int(p or 0) for _, p in flows.values())
    return {"flows": total, "packets": pk_total,
            "evidence": [{"id": e, "name": EVIDENCE_NAME[e], "flows": flows.get(e, (0, 0))[0], "packets": int(flows.get(e, (0, 0))[1] or 0)} for e in EVIDENCE],
            "weak_share": round(100 * (flows.get("primo", (0, 0))[0] + flows.get("porta_debole", (0, 0))[0]) / total, 1)}


def servers(db, state, limit: int = 400, pk: str = PK) -> list[dict]:
    """Server DENTRO il perimetro che hanno risposto a sessioni iniziate da client ESTERNI: (ip, porta, protocollo) con sessioni e sorgenti.
    Solo flussi in cui il server ha mandato qualcosa che non sia un RST (una porta chiusa risponde RST e non è un servizio)."""
    if not ensure(db, state, pk):
        return []
    rows = db.execute("""
        WITH f AS (SELECT transport, CASE WHEN client_a THEN b_ip ELSE a_ip END sip, CASE WHEN client_a THEN b_port ELSE a_port END sport,
                          CASE WHEN client_a THEN a_ip ELSE b_ip END cip, CASE WHEN client_a THEN b_ok ELSE a_ok END sok,
                          CASE WHEN client_a THEN a_ok ELSE b_ok END cok, evidence FROM flow)
        SELECT sip, sport, transport, count(*) n, count(DISTINCT cip) srcs, count(*) FILTER (WHERE evidence IN ('syn', 'hint')) sure
        FROM f JOIN ipc s ON s.ip = f.sip JOIN ipc c ON c.ip = f.cip
        WHERE s.mine AND c.ext AND f.sok > 0 AND f.cok > 0 AND f.sport > 0
        GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT ?""", [limit]).fetchall()
    return [{"ip": ip, "port": int(p), "proto": pr, "n": int(n), "sources": int(s), "sure": int(sure)} for ip, p, pr, n, s, sure in rows]


def outgoing(db, state, limit: int = 200, pk: str = PK) -> list[dict]:
    """Host DENTRO il perimetro che hanno aperto sessioni verso l'ESTERNO e hanno ricevuto risposta: candidati agli «host in uscita»."""
    if not ensure(db, state, pk):
        return []
    rows = db.execute("""
        WITH f AS (SELECT CASE WHEN client_a THEN a_ip ELSE b_ip END cip, CASE WHEN client_a THEN b_ip ELSE a_ip END sip,
                          a_pk + b_pk n, CASE WHEN client_a THEN b_ok ELSE a_ok END sok FROM flow)
        SELECT cip, count(*), count(DISTINCT sip) FROM f JOIN ipc c ON c.ip = f.cip JOIN ipc s ON s.ip = f.sip
        WHERE c.mine AND s.ext AND f.sok > 0 GROUP BY 1 ORDER BY 2 DESC LIMIT ?""", [limit]).fetchall()
    return [{"ip": ip, "n": int(n), "targets": int(t)} for ip, n, t in rows]


def directions(db, state, pk: str = PK) -> dict | None:
    """Pacchetti e byte TCP/UDP per direzione, con il verso CLIENT → SERVER del flusso (non quello del singolo pacchetto):
    una risposta del tuo server a un client esterno resta «inbound». Le etichette sono quelle di settings.State.direction."""
    if not ensure(db, state, pk):
        return None
    packets, size = {}, {}
    for cm, ce, sm, se, n, b in db.execute("""
            SELECT c.mine, c.ext, s.mine, s.ext, sum(a_pk + b_pk), sum(bytes) FROM (
              SELECT CASE WHEN client_a THEN a_ip ELSE b_ip END cip, CASE WHEN client_a THEN b_ip ELSE a_ip END sip, a_pk, b_pk, bytes FROM flow) f
            JOIN ipc c ON c.ip = f.cip JOIN ipc s ON s.ip = f.sip GROUP BY ALL""").fetchall():
        label = ("interna" if cm and sm else "outbound" if cm and se else "inbound" if ce and sm else "esterna" if ce and se else "altro")
        packets[label] = packets.get(label, 0) + int(n or 0)
        size[label] = size.get(label, 0) + int(b or 0)
    return {"packets": packets, "bytes": size}


def contacts(db, state, suspects, pk: str = PK, limit: int = 300) -> list[dict]:
    """Sessioni RISPOSTE tra un host con ruolo dichiarato (host in uscita, server esposto, fidato) e un IP sospetto (elenco `suspects` + «IP sospetti» dell'utente):
    - «in»: il sospetto è il client e un tuo host con ruolo gli ha risposto;
    - «out»: il tuo host con ruolo è il client e il sospetto ha risposto.
    Una porta chiusa (RST) non conta: serve che l'altro lato abbia mandato qualcosa che non sia un RST."""
    if not ensure(db, state, pk):
        return []
    db.execute("CREATE OR REPLACE TEMP TABLE susp(ip VARCHAR)")
    ips = sorted({i for i in suspects if i})
    if ips:
        db.execute("INSERT INTO susp SELECT unnest(?::VARCHAR[])", [ips])
    rows = db.execute("""
        WITH f AS (SELECT transport, CASE WHEN client_a THEN a_ip ELSE b_ip END cip, CASE WHEN client_a THEN b_ip ELSE a_ip END sip,
                          CASE WHEN client_a THEN b_port ELSE a_port END sport, CASE WHEN client_a THEN a_ok ELSE b_ok END cok,
                          CASE WHEN client_a THEN b_ok ELSE a_ok END sok, a_pk + b_pk n, bytes, t0, t1, evidence FROM flow)
        SELECT CASE WHEN c.ext AND (c.ip IN (SELECT ip FROM susp) OR c.watch) AND s.role <> '' THEN 'in' ELSE 'out' END d,
               f.cip, f.sip, count(*) sessions, sum(n), sum(bytes), min(t0), max(t1), list(DISTINCT sport ORDER BY sport)[1:6], any_value(transport), count(*) FILTER (WHERE evidence IN ('syn', 'hint'))
        FROM f JOIN ipc c ON c.ip = f.cip JOIN ipc s ON s.ip = f.sip
        WHERE f.cok > 0 AND f.sok > 0 AND f.sport > 0 AND (
              (c.ext AND (c.ip IN (SELECT ip FROM susp) OR c.watch) AND s.role <> '')
           OR (c.role <> '' AND s.ext AND (s.ip IN (SELECT ip FROM susp) OR s.watch)))
        GROUP BY 1, 2, 3 ORDER BY 5 DESC LIMIT ?""", [limit]).fetchall()
    return [{"dir": d, "client": c, "server": s, "sessions": int(n), "packets": int(p or 0), "bytes": int(b or 0), "start": t0, "end": t1, "ports": ports, "proto": pr, "sure": int(sure)}
            for d, c, s, n, p, b, t0, t1, ports, pr, sure in rows]


def external_ips(db, state, pk: str = PK) -> list[str]:
    """Gli IP ESTERNI visti nei flussi TCP/UDP (da confrontare con i feed di indicatori)."""
    if not ensure(db, state, pk):
        return []
    return [r[0] for r in db.execute("SELECT ip FROM ipc WHERE ext").fetchall()]


def ioc_flows(db, state, bad_ips, pk: str = PK, limit: int = 300) -> list[dict]:
    """Sessioni tra un tuo host SENZA ruolo dichiarato (quelli con ruolo li tratta `contacts`) e un IP presente in un feed di indicatori.
    `answered` = quante sessioni hanno avuto risposta (non solo RST): un tentativo senza risposta conta meno di una comunicazione avvenuta."""
    if not ensure(db, state, pk) or not bad_ips:
        return []
    db.execute("CREATE OR REPLACE TEMP TABLE iocip(ip VARCHAR)")
    db.execute("INSERT INTO iocip SELECT unnest(?::VARCHAR[])", [sorted(set(bad_ips))])
    rows = db.execute("""
        WITH f AS (SELECT transport, CASE WHEN client_a THEN a_ip ELSE b_ip END cip, CASE WHEN client_a THEN b_ip ELSE a_ip END sip,
                          CASE WHEN client_a THEN b_port ELSE a_port END sport, CASE WHEN client_a THEN a_ok ELSE b_ok END cok,
                          CASE WHEN client_a THEN b_ok ELSE a_ok END sok, a_pk + b_pk n, bytes, t0, t1 FROM flow)
        SELECT CASE WHEN s.ip IN (SELECT ip FROM iocip) THEN 'out' ELSE 'in' END d, f.cip, f.sip, count(*), count(*) FILTER (WHERE f.cok > 0 AND f.sok > 0),
               sum(n), sum(bytes), min(t0), max(t1), list(DISTINCT sport ORDER BY sport)[1:6], any_value(transport)
        FROM f JOIN ipc c ON c.ip = f.cip JOIN ipc s ON s.ip = f.sip
        WHERE (s.ip IN (SELECT ip FROM iocip) AND c.mine AND c.role = '') OR (c.ip IN (SELECT ip FROM iocip) AND s.mine AND s.role = '')
        GROUP BY 1, 2, 3 ORDER BY 5 DESC, 6 DESC LIMIT ?""", [limit]).fetchall()
    return [{"dir": d, "client": c, "server": s, "sessions": int(n), "answered": int(a), "packets": int(p or 0), "bytes": int(b or 0), "start": t0, "end": t1, "ports": ports, "proto": pr}
            for d, c, s, n, a, p, b, t0, t1, ports, pr in rows]
