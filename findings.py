"""Problemi rilevati dai log Zeek. Zeek non assegna una gravità: la stabiliscono queste regole."""
import hashlib
import re

import settings

SEVERITIES = ["critica", "alta", "media", "bassa"]
LOCAL = (r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|22[4-9]\.|23[0-9]\.|255\.|0\.|fe80|f[cd]|ff|::)")
SRC, DST, PORT = '"id.orig_h"', '"id.resp_h"', '"id.resp_p"'
FAILED = "conn_state IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR')"


PERIM = None  # State di settings.py se l'utente ha definito un perimetro (funzioni SQL is_mine/is_ext registrate dall'app)


DEFAULT_SCAN_MIN = 100  # porte (o host) distinti sotto i quali una scansione non viene segnalata; regolabile in Perimetro
SCAN_MIN = DEFAULT_SCAN_MIN
STATE = None  # settings.State corrente (server esposti, host in uscita)
SCAN_OUT = "lower"  # scansioni dai MIEI IP verso l'esterno: normal (come le altre) | lower (un livello in meno) | ignore (non segnalare)


def use_settings(state) -> None:
    global PERIM, SCAN_MIN, SCAN_OUT, STATE
    STATE = state
    PERIM = state if state is not None and state.custom else None
    SCAN_MIN = int((state.data.get("scan_min") if state is not None else None) or DEFAULT_SCAN_MIN)
    SCAN_OUT = (state.data.get("scan_out") if state is not None else None) or "lower"


def external(col):
    return settings.ext_sql(col) if PERIM else f"NOT regexp_matches({col}, '{LOCAL}')"


def internal(col):
    return settings.mine_sql(col) if PERIM else f"regexp_matches({col}, '{LOCAL}')"


def finding(severity, category, title, meaning, action, row, table):
    """row = (src, dst, count, first_ts, last_ts, uids)"""
    src, dst, count, first, last, uids = row
    uids = [u for u in (uids or []) if u][:5]
    return {"severity": severity, "category": category, "title": title, "meaning": meaning,
            "action": action, "src": src, "dst": dst, "count": count, "first": first,
            "last": last, "uids": uids, "table": table,
            "search": " ".join(x for x in (src, dst) if x) or (uids[0] if uids else "")}


def uids_of(db, table: str) -> str:
    """Zeek non scrive `uid` in tutti i log (weird/notice senza connessione, es. cattura Wi-Fi): senza colonna, nessun uid."""
    has = db.execute("SELECT count(*) FROM information_schema.columns WHERE table_name = ? AND column_name = 'uid'", [table]).fetchone()[0]
    return "list(DISTINCT uid)[1:5]" if has else "[]::VARCHAR[]"


def grouped(db, table, where, src=SRC, dst=DST, having="", count="count(*)"):
    cols = [x for x in (src, dst) if x]
    select = ", ".join((src or "NULL", dst or "NULL"))
    group = f"GROUP BY {', '.join(cols)}" if cols else ""
    return db.execute(
        f"SELECT {select}, {count}, min(ts), max(ts), {uids_of(db, table)} FROM {table} "
        f"WHERE {where} {group} {'HAVING ' + having if having else ''} ORDER BY 3 DESC LIMIT 50").fetchall()


ASCENDING = ["bassa", "media", "alta", "critica"]  # dal meno al più grave (indice = livello)


def tier(value: float, cuts: tuple) -> int:
    """0..3: quante soglie (crescenti) il valore raggiunge."""
    return sum(value >= c for c in cuts)


def scan_severity(ports: int, hosts: int, tries: int) -> str:
    """Gravità di una scansione dalla più alta delle tre dimensioni: porte provate, host toccati, tentativi falliti.
    Poche centinaia di porte su un solo host sono una scansione veloce; un centinaio di host o decine di migliaia di
    tentativi sono già una ricognizione estesa."""
    return ASCENDING[max(tier(ports, (500, 1000, 10000)), tier(hosts, (50, 100, 1000)), tier(tries, (1000, 10000, 50000)))]


def flood_severity(sources: int, packets: int, floor: int = 0) -> str:
    """Raffiche di SYN: pesano sia le sorgenti distinte (da 5 media, da 12 alta, da 50 critica) sia il volume
    (da 200 media, da 1000 alta, da 10000 critica). `floor` è la gravità minima (indice) per i casi già certi."""
    return ASCENDING[max(floor, tier(sources, (5, 12, 50)), tier(packets, (200, 1000, 10000)))]


def scans(db):
    """Un solo problema per ogni sorgente che scansiona (porte, rete o entrambe), con gravità proporzionale alla dimensione.
    Si segnala solo da SCAN_MIN porte (o host) distinti in su."""
    rows = db.execute(f"""
        WITH f AS (SELECT {SRC} s, {DST} d, {PORT} p, ts, uid, {internal(SRC)} ms, {external(DST)} ed FROM zeek_conn WHERE {FAILED} AND proto <> 'icmp'),
             pair AS (SELECT s, d, count(DISTINCT p) n FROM f GROUP BY 1, 2),
             port AS (SELECT s, p, count(DISTINCT d) n FROM f GROUP BY 1, 2),
             agg AS (SELECT s, count(DISTINCT d) hosts, count(DISTINCT p) ports, count(*) tries, min(ts) a, max(ts) b,
                            list(DISTINCT uid)[1:5] uids, bool_and(ms) src_mine,
                            count(DISTINCT d) FILTER (WHERE ed) ext_hosts FROM f GROUP BY 1)
        SELECT agg.s, hosts, ports, tries, a, b, uids,
               (SELECT max(n) FROM pair WHERE pair.s = agg.s) vert, (SELECT arg_max(d, n) FROM pair WHERE pair.s = agg.s) top_host,
               (SELECT max(n) FROM port WHERE port.s = agg.s) horiz, (SELECT arg_max(p, n) FROM port WHERE port.s = agg.s) top_port, src_mine, ext_hosts
        FROM agg WHERE (vert >= 20 OR horiz >= 20 OR (hosts >= 20 AND ports >= 50)) AND greatest(ports, hosts) >= ?
        ORDER BY ports DESC, hosts DESC LIMIT 100""", [SCAN_MIN]).fetchall()
    for src, hosts, ports, tries, a, b, uids, vert, top_host, horiz, top_port, src_mine, ext_hosts in rows:
        outbound = bool(src_mine) and ext_hosts == hosts  # un mio host che prova solo bersagli esterni
        if outbound and (SCAN_OUT == "ignore" or (STATE is not None and STATE.outbound.contains(src))):
            continue  # un host dichiarato «in uscita» non è uno scanner solo perché prova bersagli esterni
        if (vert >= 20 and horiz >= 20) or (hosts >= 20 and ports >= 50):  # molte porte su molti host: scansione a tappeto
            title = f"Scansione di porte: {ports} porte su {hosts} host"
            meaning = (f"Un host ha provato {ports} porte diverse su {hosts} bersagli ({tries} tentativi falliti): "
                       "una scansione estesa di porte e di rete.")
            row = (src, None, tries, a, b, uids)
        elif vert >= 20:
            title = f"Scansione di porte: {vert} porte provate su {hosts} host"
            meaning = "Un host ha tentato molte porte diverse dello stesso bersaglio senza riuscire a connettersi."
            row = (src, top_host, tries, a, b, uids)
            if hosts > 1:
                meaning += f" Ha provato anche altri {hosts - 1} host."
        else:
            title = f"Scansione di rete sulla porta {top_port}: {horiz} host"
            meaning = f"Un host ha cercato lo stesso servizio su molti indirizzi ({hosts} host, {ports} porte, {tries} tentativi falliti)."
            row = (src, None, tries, a, b, uids)
        severity = scan_severity(ports, hosts, tries)
        if outbound:
            meaning += " La sorgente è un tuo IP e i bersagli sono tutti esterni: spesso è traffico bloccato o servizi irraggiungibili, non per forza uno scanner."
            if SCAN_OUT == "lower":
                severity = ASCENDING[max(0, ASCENDING.index(severity) - 1)]
        yield finding(severity, "Ricognizione", title, meaning,
                      "Verifica se è uno scanner autorizzato; in caso contrario isola la sorgente e controlla quali bersagli hanno risposto.",
                      row, "zeek_conn")


def ssh_bruteforce(db):
    for r in grouped(db, "zeek_ssh", "auth_success = false", having="count(*) >= 10"):
        yield finding("alta", "Accessi", f"Possibile forza bruta SSH: {r[2]} tentativi falliti",
                      "Molti accessi SSH non riusciti (stima di Zeek) tra gli stessi due host.",
                      "Controlla se un accesso è poi riuscito e limita l'accesso SSH.", r, "zeek_ssh")


def ftp_bruteforce(db):
    for r in grouped(db, "zeek_ftp", "reply_code = 530", having="count(*) >= 10"):
        yield finding("alta", "Accessi", f"Possibile forza bruta FTP: {r[2]} rifiuti",
                      "Il server FTP ha rifiutato ripetutamente le credenziali.",
                      "Blocca la sorgente e controlla gli account bersaglio.", r, "zeek_ftp")


def cleartext(db, table, where, protocol):
    for r in grouped(db, table, where):
        yield finding("alta", "Credenziali", f"Credenziali in chiaro via {protocol}",
                      "Utente o password viaggiano senza cifratura e sono leggibili da chi intercetta il traffico.",
                      "Passa a un protocollo cifrato e cambia le credenziali esposte.", r, table)


def ftp_clear(db):
    yield from cleartext(db, "zeek_ftp", '"user" IS NOT NULL AND "user" NOT IN (\'anonymous\', \'<unknown>\')', "FTP")


def http_clear(db):
    yield from cleartext(db, "zeek_http", "username IS NOT NULL", "HTTP")


def telnet(db):
    for r in grouped(db, "zeek_conn", f"{PORT} = 23 AND proto = 'tcp' AND conn_state IN ('SF','S1','RSTO','RSTR')"):
        yield finding("media", "Protocolli insicuri", f"Sessioni Telnet: {r[2]}",
                      "Telnet trasmette tutto in chiaro.", "Sostituiscilo con SSH.", r, "zeek_conn")


SENSITIVE_PORTS = {21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 102, 502, 20000, 44818, 47808}


def unlisted_inbound(db):
    """Con l'elenco dei server esposti compilato: sessioni dall'esterno verso un IP/porta che non vi compare."""
    if STATE is None or not STATE.exposed:
        return
    where = f"{external(SRC)} AND {internal(DST)} AND proto IN ('tcp', 'udp') AND NOT ({FAILED}) AND {PORT} IS NOT NULL"
    for dst, port, n, sources, a, b, uids in db.execute(
            f"SELECT {DST}, {PORT}, count(*), count(DISTINCT {SRC}), min(ts), max(ts), list(DISTINCT uid)[1:5] FROM zeek_conn "
            f"WHERE {where} GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 1000").fetchall():
        if STATE.is_exposed(dst, port):
            continue
        yield finding("alta" if port in SENSITIVE_PORTS else "media", "Esposizione",
                      f"Sessioni dall'esterno verso {dst}:{port}, non nell'elenco dei server esposti ({n})",
                      f"{sources} indirizzi esterni hanno aperto sessioni verso un servizio che non hai dichiarato raggiungibile da fuori.",
                      "Se è voluto aggiungilo ai server esposti in Perimetro; altrimenti controlla firewall e NAT.",
                      (None, dst, n, a, b, uids), "zeek_conn")


def ot_exposed(db):
    where = (f"{PORT} IN (102, 502, 20000, 44818) AND conn_state IN ('SF','S1','RSTO','RSTR') "
             f"AND {external(SRC)} AND {internal(DST)}")
    for r in grouped(db, "zeek_conn", where):
        yield finding("critica", "Industriale (OT)", "Servizio industriale raggiunto da un IP pubblico",
                      "Un indirizzo esterno ha aperto sessioni verso una porta di controllo industriale.",
                      "Verifica subito l'esposizione su firewall e NAT.", r, "zeek_conn")


def modbus_write(db):
    for r in grouped(db, "zeek_modbus", "func LIKE 'WRITE%' AND func NOT LIKE '%EXCEPTION%'"):
        yield finding("alta", "Industriale (OT)", f"Comandi di scrittura Modbus: {r[2]} messaggi",
                      "Modifiche a registri o uscite di un dispositivo. Può essere normale esercizio.",
                      "Conferma che la sorgente sia una HMI o un PLC autorizzato a scrivere.", r, "zeek_modbus")


def modbus_errors(db):
    for r in grouped(db, "zeek_modbus", '"exception" IS NOT NULL', having="count(*) >= 5"):
        yield finding("media", "Industriale (OT)", f"Errori Modbus ripetuti: {r[2]}",
                      "Richieste rifiutate dal dispositivo: errata configurazione o esplorazione.",
                      "Controlla quali funzioni e registri vengono richiesti.", r, "zeek_modbus")


def dnp3_control(db):
    restart = "fc_request IN ('COLD_RESTART','WARM_RESTART','STOP_APPL')"
    control = "fc_request IN ('WRITE','SELECT','OPERATE','DIRECT_OPERATE','DIRECT_OPERATE_NR')"
    for severity, where, title in (("critica", restart, "Comando DNP3 di riavvio o arresto"),
                                   ("alta", control, "Comandi DNP3 di scrittura o controllo")):
        for r in grouped(db, "zeek_dnp3", where):
            yield finding(severity, "Industriale (OT)", title, "Comandi che cambiano lo stato di un dispositivo.",
                          "Verifica che siano previsti e provengano dal master autorizzato.", r, "zeek_dnp3")


def executables(db):
    # Il nome delle colonne host di files.log cambia tra le versioni di Zeek.
    cols = {r[0] for r in db.execute("DESCRIBE zeek_files").fetchall()}
    src, dst = (SRC, DST) if "id.orig_h" in cols else (None, None)
    for r in grouped(db, "zeek_files", "mime_type IN ('application/x-dosexec','application/x-executable')",
                     src=src, dst=dst):
        yield finding("alta", "File", f"File eseguibili trasferiti: {r[2]}",
                      "Un programma è passato sulla rete in un protocollo leggibile.",
                      "Recupera nome e origine da files.log e verifica che sia legittimo.", r, "zeek_files")


def large_upload(db):
    # orig_bytes di Zeek si basa sui numeri di sequenza TCP: con buchi o numeri anomali
    # può gonfiarsi di GB. Meglio i byte IP realmente visti (orig_ip_bytes).
    cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
    col = "orig_ip_bytes" if "orig_ip_bytes" in cols else "orig_bytes"
    for r in grouped(db, "zeek_conn", f"{internal(SRC)} AND {external(DST)}",
                     count=f"round(sum({col}) / 1e6, 1)", having=f"sum({col}) > 50e6"):
        yield finding("media", "Esfiltrazione", f"Invio voluminoso verso l'esterno: {r[2]} MB",
                      "Molti dati inviati da un host interno a un indirizzo pubblico.",
                      "Verifica che la destinazione e il trasferimento siano attesi.", r, "zeek_conn")


def beaconing(db):
    rows = db.execute(f"""
        WITH d AS (SELECT {SRC} s, {DST} d, ts, uid,
                          ts - lag(ts) OVER (PARTITION BY {SRC}, {DST}, {PORT} ORDER BY ts) gap, {PORT} p
                   FROM zeek_conn WHERE {internal(SRC)} AND {external(DST)})
        SELECT s, d, count(*), min(ts), max(ts), list(uid)[1:5] FROM d GROUP BY s, d, p
        HAVING count(*) >= 20 AND avg(gap) >= 10 AND stddev_pop(gap) / avg(gap) < 0.1
        ORDER BY 3 DESC LIMIT 50""").fetchall()
    for r in rows:
        yield finding("media", "Possibile C2", f"Connessioni a intervalli regolari: {r[2]}",
                      "Contatti periodici verso un IP pubblico: tipico di un beacon, ma anche di aggiornamenti o telemetria.",
                      "Identifica il destinatario e il processo che genera il traffico.", r, "zeek_conn")


SENSITIVE_PATHS = r"(\.git|\.svn|\.ssh|\.passwd|\.htpasswd|\.env|_vti_|\.bash_history|\.DS_Store|wp-config|backup|\.sql|phpinfo|etc/passwd)"


def http_enumeration(db):
    """Un client prova molti percorsi diversi sullo stesso server e quasi tutti falliscono (401/403/404): ricerca di pagine nascoste."""
    for r in db.execute(f"""
            SELECT {SRC}, {DST}, count(DISTINCT uri) AS uris, count(*) AS richieste, min(ts), max(ts), list(DISTINCT uid)[1:5],
                   count(DISTINCT CASE WHEN regexp_matches(lower(uri), '{SENSITIVE_PATHS}') THEN uri END) AS sensibili,
                   count(*) FILTER (WHERE status_code IN (401, 403, 404)) AS falliti
            FROM zeek_http WHERE uri IS NOT NULL AND status_code IS NOT NULL
            GROUP BY {SRC}, {DST}
            HAVING count(DISTINCT uri) >= 10 AND count(*) FILTER (WHERE status_code IN (401, 403, 404)) >= 0.8 * count(*)
            ORDER BY 3 DESC LIMIT 30""").fetchall():
        src, dst, uris, total, a, b, uids, sens, failed = r
        severity = "alta" if sens >= 3 or uris >= 100 else "media"
        yield finding(severity, "Ricognizione", f"Ricerca di percorsi web nascosti: {uris} URI diversi, {failed} su {total} respinti",
                      "Lo stesso client ha richiesto molti percorsi diversi e quasi tutte le risposte sono 401/403/404: enumerazione di directory (dirbuster, gobuster, nikto...)"
                      + (f"; {sens} percorsi sono tipici di file riservati (.git, .ssh, .passwd, _vti_bin, backup...)." if sens else "."),
                      "Verifica l'origine delle richieste, l'user-agent e se il server espone davvero qualcuno dei percorsi con risposta 200.",
                      (src, dst, total, a, b, uids), "zeek_http")


def long_dns(db):
    for r in grouped(db, "zeek_dns", 'length("query") > 60 AND "query" NOT LIKE \'%.arpa\' AND "query" NOT LIKE \'%.local\'',
                     dst=None, having="count(*) >= 20"):
        yield finding("media", "DNS", f"Molti nomi DNS lunghi: {r[2]}",
                      "Nomi molto lunghi e frequenti possono indicare tunneling DNS.",
                      "Esamina i domini richiesti in dns.log.", r, "zeek_dns")


def nxdomain(db):
    for r in grouped(db, "zeek_dns", "rcode_name = 'NXDOMAIN'", dst=None, having="count(*) >= 100"):
        yield finding("bassa", "DNS", f"Molte risoluzioni inesistenti: {r[2]}",
                      "Configurazione errata, oppure domini generati da malware.",
                      "Controlla i nomi richiesti.", r, "zeek_dns")


def notices(db):
    rows = db.execute(f"SELECT note, count(*), min(ts), max(ts), {uids_of(db, 'zeek_notice')}, any_value(msg) "
                      "FROM zeek_notice GROUP BY note").fetchall()
    for note, count, first, last, uids, msg in rows:
        high = any(k in note for k in ("Password_Guessing", "Scan", "SQL_Injection", "Malware", "Intel"))
        f = finding("alta" if high else "bassa" if note.startswith("SSL") else "media", "Avvisi Zeek",
                    f"{note}: {count}", str(msg), "Esamina le righe in notice.log.",
                    (None, None, count, first, last, uids), "zeek_notice")
        f["search"] = note
        yield f


def weird(db):
    """Un problema per tipo di anomalia di Zeek; nei Problemi sono raggruppati sotto «Anomalia di protocollo» (a tendina)."""
    for name, count, first, last, uids in db.execute(f"SELECT name, count(*), min(ts), max(ts), {uids_of(db, 'zeek_weird')} "
                                                      "FROM zeek_weird GROUP BY name ORDER BY 2 DESC LIMIT 100").fetchall():
        yield finding("bassa", "Anomalie di protocollo", f"Anomalia di protocollo: {name} ×{count}",
                      f"Zeek ha segnalato «{name}» {count} volte: comportamento inatteso (spesso catture parziali o stack non standard, raramente attacchi).",
                      "Apri «Log Zeek → weird» e controlla se si concentra su pochi host; ignorala se la cattura è parziale.",
                      (None, None, count, first, last, uids or []), "zeek_weird")


def icmp_sweep_zeek(db):
    """Come icmp_sweep, ma dai log di Zeek: serve quando l'indice dei pacchetti manca o è di una versione vecchia."""
    try:
        if "icmp_type" in {r[0] for r in db.execute("DESCRIBE pk.packets").fetchall()}:
            return  # ci pensa la regola sui pacchetti
    except Exception:
        pass
    for src, n, tries, a, b, uids in db.execute(
            f"SELECT {SRC}, count(DISTINCT {DST}), count(*), min(ts), max(ts), list(uid)[1:5] FROM zeek_conn WHERE proto = 'icmp' "
            f"AND NOT regexp_matches({DST}, '" + BROADCAST + f"') GROUP BY 1 HAVING count(DISTINCT {DST}) >= 200 ORDER BY 2 DESC LIMIT 20").fetchall():
        yield finding("alta" if n >= 1000 else "media", "Ricognizione", f"Ping verso {n} indirizzi diversi da {src}",
                      f"{src} ha aperto {tries} flussi ICMP verso {n} destinatari distinti: è lo schema di una scansione di rete (ping sweep), "
                      "oppure di traffico generato con indirizzi casuali.",
                      "Verifica se l'host è uno strumento di monitoraggio autorizzato; altrimenti isolalo e controllalo.",
                      (src, None, tries, a, b, uids), "zeek_conn")


RULES = [("zeek_conn", scans), ("zeek_conn", icmp_sweep_zeek), ("zeek_conn", unlisted_inbound), ("zeek_conn", telnet), ("zeek_conn", ot_exposed),
         ("zeek_conn", large_upload), ("zeek_conn", beaconing), ("zeek_ssh", ssh_bruteforce),
         ("zeek_ftp", ftp_bruteforce), ("zeek_ftp", ftp_clear), ("zeek_http", http_clear), ("zeek_http", http_enumeration),
         ("zeek_modbus", modbus_write), ("zeek_modbus", modbus_errors), ("zeek_dnp3", dnp3_control),
         ("zeek_files", executables), ("zeek_dns", long_dns), ("zeek_dns", nxdomain),
         ("zeek_notice", notices), ("zeek_weird", weird)]


BROADCAST = r"(\.255$|^255\.255\.255\.255$)"
PK = "pk.packets"


def pfinding(severity, category, title, meaning, action, row, **flt):
    f = finding(severity, category, title, meaning, action, row, "packets")
    f["packet_filter"] = {k: v for k, v in flt.items() if v is not None}
    return f


def smurf(db):
    """Molte risposte echo a un host che non ha mandato richieste proporzionate."""
    rows = db.execute(f"""
        WITH rep AS (SELECT dst_ip victim, count(*) replies, count(DISTINCT src_ip) hosts, min(ts) a, max(ts) b
                     FROM {PK} WHERE transport = 'icmp' AND icmp_type = 0 GROUP BY dst_ip),
             req AS (SELECT src_ip, count(*) sent FROM {PK} WHERE transport = 'icmp' AND icmp_type = 8 GROUP BY src_ip)
        SELECT victim, hosts, replies, a, b FROM rep LEFT JOIN req ON req.src_ip = rep.victim
        WHERE replies >= 50 AND hosts >= 10 AND replies > 5 * (coalesce(sent, 0) + 1)
        ORDER BY replies DESC LIMIT 20""").fetchall()
    for victim, hosts, replies, a, b in rows:
        yield pfinding("alta", "Denial of service", f"Possibile attacco smurf: {hosts} host rispondono a {victim}",
                       f"{replies} risposte echo ICMP da {hosts} host verso un'unica destinazione che non ha inviato "
                       "richieste in proporzione: è lo schema di uno smurf (richieste a un broadcast con sorgente falsificata).",
                       "Verifica sul router se i broadcast diretti sono abilitati e blocca le risposte non richieste.",
                       (None, victim, replies, a, b, []), ip=victim, proto="icmp", start=a - 1, end=b + 1)


def broadcast_echo(db):
    for src, dst, n, a, b in db.execute(
            f"SELECT src_ip, dst_ip, count(*), min(ts), max(ts) FROM {PK} WHERE transport = 'icmp' AND icmp_type = 8 "
            f"AND regexp_matches(dst_ip, '{BROADCAST}') GROUP BY src_ip, dst_ip HAVING count(*) >= 5 "
            "ORDER BY 3 DESC LIMIT 50").fetchall():
        yield pfinding("alta", "Denial of service", f"Echo ICMP verso un indirizzo di broadcast: {n}",
                       "Richieste di ping a un'intera rete. Se la sorgente è falsificata (l'IP della vittima) è la fase "
                       "iniziale di uno smurf; altrimenti è ricognizione. L'euristica .255 può sbagliare su reti più ampie di /24.",
                       "Controlla chi è la sorgente e se le risposte arrivano a un altro host.",
                       (src, dst, n, a, b, []), ip=src, peer=dst, proto="icmp")


def fraggle(db):
    for src, dst, n, a, b in db.execute(
            f"SELECT src_ip, dst_ip, count(*), min(ts), max(ts) FROM {PK} WHERE transport = 'udp' AND dst_port IN (7, 19) "
            f"AND regexp_matches(dst_ip, '{BROADCAST}') GROUP BY src_ip, dst_ip HAVING count(*) >= 5 "
            "ORDER BY 3 DESC LIMIT 50").fetchall():
        yield pfinding("alta", "Denial of service", f"Possibile attacco fraggle: {n} datagrammi",
                       "UDP verso le porte echo/chargen di un broadcast: variante UDP dello smurf.",
                       "Disabilita echo e chargen e blocca i broadcast diretti.",
                       (src, dst, n, a, b, []), ip=src, peer=dst, proto="udp")


def icmp_flood(db):
    """Almeno 100 echo request al secondo dallo stesso host verso lo stesso bersaglio, almeno 1000 in totale."""
    for src, dst, n, a, b in db.execute(
            f"WITH s AS (SELECT src_ip, dst_ip, floor(ts) sec, count(*) c, min(ts) a, max(ts) b FROM {PK} "
            "WHERE transport = 'icmp' AND icmp_type = 8 AND NOT regexp_matches(dst_ip, '" + BROADCAST + "') "
            "GROUP BY 1, 2, 3 HAVING count(*) >= 100) "
            "SELECT src_ip, dst_ip, sum(c), min(a), max(b) FROM s GROUP BY 1, 2 HAVING sum(c) >= 1000 "
            "ORDER BY 3 DESC LIMIT 50").fetchall():
        yield pfinding("media", "Denial of service", f"Possibile ICMP flood: {n} richieste echo",
                       "Moltissime richieste ping in poco tempo verso lo stesso host.",
                       "Verifica carico e disponibilità del bersaglio e limita ICMP sul perimetro.",
                       (src, dst, n, a, b, []), ip=src, peer=dst, proto="icmp")


def icmp_sweep(db):
    """Ping a moltissimi destinatari diversi (ricognizione di rete) o echo da moltissime sorgenti diverse verso un solo host
    (di solito sorgenti falsificate). Soglia: almeno 200 indirizzi distinti."""
    q = (f"SELECT {{a}}, count(DISTINCT {{b}}) n, count(*) pk, min(ts), max(ts) FROM {PK} WHERE transport = 'icmp' AND icmp_type = 8 "
         "AND NOT regexp_matches(dst_ip, '" + BROADCAST + "') GROUP BY 1 HAVING count(DISTINCT {b}) >= 200 ORDER BY 2 DESC LIMIT 20")
    for src, n, pk, a, b in db.execute(q.format(a="src_ip", b="dst_ip")).fetchall():
        yield pfinding("alta" if n >= 1000 else "media", "Ricognizione", f"Ping verso {n} indirizzi diversi da {src}",
                       f"{src} ha inviato {pk} richieste echo ICMP a {n} destinatari distinti: è lo schema di una scansione di rete (ping sweep), "
                       "oppure di traffico generato con indirizzi casuali.",
                       "Verifica se l'host è uno strumento di monitoraggio autorizzato; altrimenti isolalo e controllalo.",
                       (src, None, pk, a, b, []), ip=src, proto="icmp")
    for dst, n, pk, a, b in db.execute(q.format(a="dst_ip", b="src_ip")).fetchall():
        yield pfinding("media", "Denial of service", f"Echo ICMP da {n} sorgenti diverse verso {dst}",
                       f"{dst} riceve {pk} richieste echo da {n} indirizzi sorgente distinti: tipico di un flood con sorgenti falsificate (spoofing).",
                       "Verifica sul router il filtro anti-spoofing (BCP 38) e limita ICMP verso questo host.",
                       (None, dst, pk, a, b, []), ip=dst, proto="icmp")


def icmp_large(db):
    """Pacchetti ICMP grandi e ripetuti: i frammenti IP non hanno intestazione ICMP (tipo nullo) e vanno contati."""
    for src, dst, n, a, b, frag in db.execute(
            f"SELECT src_ip, dst_ip, count(*), min(ts), max(ts), count(*) FILTER (WHERE icmp_type IS NULL) FROM {PK} "
            "WHERE transport = 'icmp' AND (icmp_type IN (0, 8) OR icmp_type IS NULL) AND length > 800 "
            "GROUP BY src_ip, dst_ip HAVING count(*) >= 10 ORDER BY 3 DESC LIMIT 50").fetchall():
        yield pfinding("media", "Possibile C2", f"Echo ICMP con dati voluminosi: {n} pacchetti",
                       "Un ping normale porta pochi byte: pacchetti grandi e ripetuti possono nascondere un tunnel ICMP."
                       + (f" {frag} sono frammenti IP (continuazioni senza intestazione ICMP): i dati sono spezzati su più pacchetti."
                          if frag else ""),
                       "Esamina il contenuto dei pacchetti (Pacchetti → «Payload della conversazione») e confrontalo con il traffico atteso.",
                       (src, dst, n, a, b, []), ip=src, peer=dst, proto="icmp")


def arp_spoof(db):
    for ip, macs, n, a, b, names in db.execute(
            f"SELECT arp_spa, count(DISTINCT arp_sha), count(*), min(ts), max(ts), list(DISTINCT arp_sha)[1:4] FROM {PK} "
            "WHERE transport = 'arp' AND arp_op = 2 AND arp_spa <> '0.0.0.0' GROUP BY arp_spa "
            "HAVING count(DISTINCT arp_sha) >= 2 ORDER BY 2 DESC LIMIT 50").fetchall():
        yield pfinding("alta", "Livello 2", f"{ip} annunciato da {macs} MAC diversi (ARP spoofing?)",
                       f"Risposte ARP con MAC differenti per lo stesso IP ({', '.join(names)}): attacco man-in-the-middle, "
                       "oppure failover/VRRP o cambio di scheda.",
                       "Confronta i MAC con l'inventario e controlla la tabella ARP del gateway.",
                       (None, ip, n, a, b, []), ip=ip, proto="arp")


def arp_multi_ip(db):
    """Un MAC che risponde ARP per molti IP: avvelenamento verso più vittime o proxy ARP."""
    for mac, n, replies, a, b, ips in db.execute(
            f"SELECT arp_sha, count(DISTINCT arp_spa), count(*), min(ts), max(ts), list(DISTINCT arp_spa)[1:5] FROM {PK} "
            "WHERE transport = 'arp' AND arp_op = 2 AND arp_spa <> '0.0.0.0' GROUP BY arp_sha "
            "HAVING count(DISTINCT arp_spa) >= 4 ORDER BY 2 DESC LIMIT 20").fetchall():
        yield pfinding("media", "Livello 2", f"Il MAC {mac} risponde ARP per {n} IP diversi",
                       f"Risposte ARP dello stesso MAC per più indirizzi ({', '.join(ips)}…): router/proxy ARP legittimo, "
                       "oppure un host che si spaccia per più dispositivi (ARP poisoning).",
                       "Controlla se il MAC è il gateway o un firewall; altrimenti verifica la porta di rete e i MAC annunciati.",
                       (None, ips[0] if ips else None, replies, a, b, []), ip=ips[0] if ips else None, proto="arp")


def arp_scan(db):
    for src, n, a, b in db.execute(
            f"SELECT any_value(arp_spa), count(DISTINCT arp_tpa), min(ts), max(ts) FROM {PK} WHERE transport = 'arp' "
            "AND arp_op = 1 GROUP BY arp_sha HAVING count(DISTINCT arp_tpa) >= 50 ORDER BY 2 DESC LIMIT 20").fetchall():
        yield pfinding("media", "Ricognizione", f"Scansione ARP: {n} indirizzi interrogati",
                       "Un host ha chiesto il MAC di moltissimi indirizzi: mappatura della rete locale.",
                       "Verifica se è uno strumento di inventario autorizzato.",
                       (src, None, n, a, b, []), ip=src, proto="arp")


def syn_flood(db):
    """Almeno 100 SYN al secondo verso lo stesso servizio, per un totale di almeno 1000 SYN in quei secondi.
    La velocità si misura per secondo, non sull'intera cattura: un'ondata breve in una cattura lunga si vede comunque."""
    for dst, port, n, srcs, a, b in db.execute(
            f"WITH s AS (SELECT dst_ip, dst_port, floor(ts) sec, count(*) c, count(DISTINCT src_ip) srcs, min(ts) a, max(ts) b "
            f"FROM {PK} WHERE transport = 'tcp' AND (tcp_flags & 18) = 2 GROUP BY 1, 2, 3 HAVING count(*) >= 100) "
            "SELECT dst_ip, dst_port, sum(c), max(srcs), min(a), max(b) FROM s GROUP BY 1, 2 "
            "HAVING sum(c) >= 1000 ORDER BY 3 DESC LIMIT 20").fetchall():
        yield pfinding(flood_severity(srcs, n, floor=2), "Denial of service", f"Possibile SYN flood su {dst}:{port}: {n} SYN da {srcs} sorgenti",
                       "Moltissime richieste di connessione in poco tempo verso lo stesso servizio.",
                       "Controlla lo stato del servizio e attiva SYN cookies o limiti sul firewall.",
                       (None, dst, n, a, b, []), ip=dst, port=port, proto="tcp", start=a - 1, end=b + 1)


def odd_flags(db):
    for src, n, a, b in db.execute(
            f"SELECT src_ip, count(*), min(ts), max(ts) FROM {PK} WHERE transport = 'tcp' "
            "AND (tcp_flags = 0 OR (tcp_flags & 41) = 41) GROUP BY src_ip HAVING count(*) >= 10 "
            "ORDER BY 2 DESC LIMIT 50").fetchall():
        yield pfinding("media", "Ricognizione", f"Pacchetti TCP con flag anomali (NULL/Xmas): {n}",
                       "Combinazioni di flag che i programmi normali non usano: tipiche di scansioni evasive.",
                       "Identifica la sorgente e verifica quali porte ha sondato.",
                       (src, None, n, a, b, []), ip=src, proto="tcp")


def land_attack(db):
    """Pacchetti con sorgente = destinazione (e porte uguali): attacco Land, o sorgente falsificata."""
    loop = "NOT regexp_matches(src_ip, '^(127\\.|::1$)')"
    for ip, port, proto, n, a, b in db.execute(
            f"SELECT src_ip, src_port, transport, count(*), min(ts), max(ts) FROM {PK} WHERE transport IN ('tcp', 'udp') "
            f"AND src_ip = dst_ip AND src_port = dst_port AND {loop} GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 20").fetchall():
        yield pfinding("alta", "Denial of service", f"Possibile attacco Land su {ip}:{port}: {n} pacchetti {proto}",
                       "Pacchetti con indirizzo e porta di origine identici a quelli di destinazione: il bersaglio "
                       "risponde a sé stesso e vecchi stack di rete si bloccano. Quasi sempre è traffico costruito ad arte.",
                       "Blocca sul firewall i pacchetti con sorgente uguale alla destinazione e aggiorna il sistema bersaglio.",
                       (ip, ip, n, a, b, []), ip=ip, port=port, proto=proto, start=a - 1, end=b + 1)
    for ip, proto, n, a, b in db.execute(
            f"SELECT src_ip, transport, count(*), min(ts), max(ts) FROM {PK} WHERE src_ip = dst_ip AND {loop} "
            "AND NOT (transport IN ('tcp', 'udp') AND src_port = dst_port) AND transport IN ('tcp', 'udp', 'icmp') "
            "GROUP BY 1, 2 HAVING count(*) >= 5 ORDER BY 3 DESC LIMIT 20").fetchall():
        yield pfinding("media", "Anomalie", f"Pacchetti con sorgente uguale alla destinazione ({ip}): {n} {proto}",
                       "Un host non dovrebbe mandare pacchetti a sé stesso sulla rete: indica sorgenti falsificate o errori.",
                       "Verifica se il traffico è costruito ad arte e filtra gli indirizzi non validi.",
                       (ip, ip, n, a, b, []), ip=ip, proto=proto)


def syn_only(db):
    """Molti SYN verso un servizio e quasi nient'altro: l'handshake non si completa mai."""
    for dst, port, n, srcs, total, a, b in db.execute(
            f"""WITH s AS (SELECT dst_ip, dst_port, count(*) n, count(DISTINCT src_ip) srcs, min(ts) a, max(ts) b
                          FROM {PK} WHERE transport = 'tcp' AND (tcp_flags & 18) = 2 GROUP BY 1, 2 HAVING count(*) >= 50),
                     t AS (SELECT dst_ip, dst_port, count(*) total FROM {PK} WHERE transport = 'tcp' GROUP BY 1, 2)
                SELECT s.dst_ip, s.dst_port, n, srcs, total, a, b FROM s JOIN t USING (dst_ip, dst_port)
                WHERE n >= 0.9 * total ORDER BY n DESC LIMIT 20""").fetchall():
        if n >= 1000 and n / max(b - a, 1) >= 100:
            continue  # già coperto da syn_flood
        yield pfinding(flood_severity(srcs, n), "Denial of service", f"Raffica di SYN senza handshake su {dst}:{port}: {n} SYN da {srcs} sorgenti",
                       f"{n} richieste di connessione su {total} pacchetti TCP verso lo stesso servizio, quasi nessuna risposta o "
                       "completamento: è lo schema di un SYN flood o di una scansione ripetuta.",
                       "Controlla il servizio e le sorgenti; valuta SYN cookies o limiti di frequenza sul firewall.",
                       (None, dst, n, a, b, []), ip=dst, port=port, proto="tcp", start=a - 1, end=b + 1)


def web_attacks(db):
    """Tentativi di attacco web (XSS, SQLi, traversal, injection, Log4Shell...) trovati nei payload delle richieste."""
    if not db.execute("SELECT count(*) FROM duckdb_tables() WHERE database_name = 'pk' AND table_name = 'webhits'").fetchone()[0]:
        return
    import webattacks
    # un problema per ogni sorgente, bersaglio, porta e tipo: nei Problemi sono raggruppati per tipo in una tendina
    for src, dst, port, kind, n, a, b, sample in db.execute(
            "SELECT src_ip, dst_ip, dst_port, kind, count(*), min(ts), max(ts), any_value(sample) FROM pk.webhits GROUP BY 1, 2, 3, 4 "
            "ORDER BY 5 DESC, 1, 2, 3, 4 LIMIT 400").fetchall():
        name, base, what = webattacks.KIND[kind]
        level = ASCENDING.index(base) + (1 if n >= 40 else 0)
        exfil = kind == "cookieexfil"
        who = (f"{src} (probabile vittima: il suo browser ha eseguito uno script) invia dati a {dst}:{port} (probabile server dell'attaccante)"
               if exfil else f"{src} invia a {dst}:{port}")
        title = f"{name}: {n} richieste da {src} verso {dst}:{port}"
        f = pfinding(ASCENDING[min(level, 2)], "Attacchi web", title,
                       f"{who}: {what}. " + ("Un cookie che esce così indica che lo script iniettato è già girato; verifica se il cookie è stato poi riusato per accedere. "
                       if exfil else "Il rilevamento indica un tentativo, non che sia riuscito: controlla la risposta del server "
                       "(codice HTTP, contenuto riflesso) e i log dell'applicazione. ") + f"Esempio: «{sample}»",
                       "Apri i pacchetti di questa conversazione (Payload della conversazione), verifica se l'applicazione è vulnerabile e blocca la sorgente su WAF/firewall se non è un test autorizzato.",
                       (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto="tcp", start=a - 1, end=b + 1)
        if exfil:
            f["reverse"] = True  # src è la vittima, dst l'attaccante: il fascicolo inverte i ruoli
        yield f


def _has_l3(db) -> bool:
    """Le regole su TTL e ICMP leggono la tabella l3 della modalità a livelli (nell'indice completo il TTL non c'è)."""
    try:
        cols = {r[0] for r in db.execute("DESCRIBE pk.l3").fetchall()}
        return {"ttl", "icmp_type", "src_ip"} <= cols
    except Exception:
        return False


def ttl_anomaly(db):
    """TTL che tradiscono traceroute, sorgenti falsificate o più dispositivi dietro lo stesso IP (solo con il livello 3)."""
    if not _has_l3(db):
        return
    low = db.execute("SELECT l.src_ip, count(*), count(DISTINCT l.ttl), min(b.ts), max(b.ts) FROM pk.l3 l JOIN pk.base b USING (frame) "
                     "WHERE l.ttl BETWEEN 1 AND 8 AND l.src_ip IS NOT NULL GROUP BY 1 HAVING count(*) >= 10 AND count(DISTINCT l.ttl) >= 3 ORDER BY 2 DESC LIMIT 30").fetchall()
    for src, n, kinds, a, b in low:
        yield pfinding("media", "Ricognizione", f"TTL molto bassi da {src}: {n} pacchetti con {kinds} valori diversi",
                       "Pacchetti con TTL 1, 2, 3… in sequenza sono lo schema di un traceroute: chi lo fa sta mappando i router tra sé e il bersaglio.",
                       "Verifica se l'host è uno strumento di diagnostica autorizzato; altrimenti è ricognizione della rete.",
                       (src, None, n, a, b, []), ip=src)
    mixed = db.execute("""
        WITH t AS (SELECT l.src_ip, l.ttl, count(*) c, min(b.ts) a, max(b.ts) z FROM pk.l3 l JOIN pk.base b USING (frame)
                   WHERE l.ttl > 8 AND l.src_ip IS NOT NULL GROUP BY 1, 2)
        SELECT src_ip, count(*) kinds, max(ttl) - min(ttl) spread, sum(c) total, arg_max(ttl, c) main, arg_min(ttl, c) rare, min(c) rare_n, min(a), max(z)
        FROM t GROUP BY 1 HAVING count(*) >= 2 AND max(ttl) - min(ttl) > 20 ORDER BY sum(c) DESC LIMIT 30""").fetchall()
    for src, kinds, spread, total, main, rare, rare_n, a, b in mixed:  # nei Problemi sono raggruppati sotto «TTL incoerenti» (tendina)
        yield pfinding("bassa", "Anomalie", f"TTL incoerenti da {src}: TTL {main} e {rare}",
                       f"{src} manda pacchetti con TTL molto diversi ({main} per lo più, {rare} {rare_n} volte): un secondo dispositivo o sistema operativo dietro lo stesso indirizzo, "
                       "una sorgente falsificata o un percorso diverso. Spesso è innocuo (es. risposte generate dal router con TTL 255).",
                       "Guarda i pacchetti con il TTL raro e verifica se l'indirizzo è usato da più apparati.",
                       (src, None, total, a, b, []), ip=src)


def icmp_unusual(db):
    """ICMP che non dovrebbe comparire in una rete in ordine: redirect, timestamp, maschera, e molti «irraggiungibile» (segno di scansione)."""
    if not _has_l3(db):
        return
    names = {5: "redirect", 13: "richiesta timestamp", 14: "risposta timestamp", 17: "richiesta maschera di rete", 18: "risposta maschera di rete", 4: "source quench"}
    for src, t, n, hosts, dst, a, b in db.execute(
            "SELECT l.src_ip, l.icmp_type, count(*), 1, l.dst_ip, min(b.ts), max(b.ts) FROM pk.l3 l JOIN pk.base b USING (frame) "
            "WHERE l.transport = 'icmp' AND l.icmp_type IN (4, 5, 13, 14, 17, 18) GROUP BY 1, 2, 5 ORDER BY 3 DESC LIMIT 300").fetchall():
        red = t == 5
        yield pfinding("alta" if red else "bassa", "Anomalie" if not red else "Ricognizione",
                       f"ICMP {names[t]} da {src} verso {hosts} host: {n}" if hosts > 1 else f"ICMP {names[t]} da {src} verso {dst}: {n}",
                       ("Un redirect ICMP chiede a un host di cambiare router: è una tecnica di man-in-the-middle." if red else
                        "Messaggio ICMP raro, usato per ricognizione (orologio, maschera di rete) o ormai obsoleto."),
                       "Verifica se la sorgente è un router legittimo e se l'host ha poi cambiato percorso." if red else "Controlla se la sorgente è uno strumento di scansione.",
                       (src, dst if hosts == 1 else None, n, a, b, []), ip=src, peer=dst if hosts == 1 else None, proto="icmp")
    for src, n, hosts, a, b in db.execute(
            "SELECT l.src_ip, count(*), count(DISTINCT l.dst_ip), min(b.ts), max(b.ts) FROM pk.l3 l JOIN pk.base b USING (frame) "
            "WHERE l.transport = 'icmp' AND l.icmp_type = 3 AND l.src_ip IS NOT NULL GROUP BY 1 HAVING count(*) >= 100 ORDER BY 2 DESC LIMIT 20").fetchall():
        yield pfinding("media" if n < 1000 else "alta", "Ricognizione", f"{n} messaggi «destinazione irraggiungibile» da {src}",
                       f"{src} risponde molte volte con ICMP «irraggiungibile» a {hosts} host: tipico di chi riceve scansioni UDP/di porte su servizi chiusi, o di una destinazione sparita.",
                       "Cerca chi ha mandato i pacchetti originali (Pacchetti → ICMP tipo 3) e se sono scansioni.",
                       (src, None, n, a, b, []), ip=src, proto="icmp")


PACKET_RULES = [web_attacks, smurf, broadcast_echo, fraggle, icmp_flood, icmp_sweep, icmp_large, arp_spoof, arp_multi_ip, arp_scan, syn_flood, syn_only,
                land_attack, odd_flags, ttl_anomaly, icmp_unusual]


def stable_key(f) -> str:
    """Identificativo che resta uguale tra una rianalisi e l'altra (P1, P2... cambiano se cambiano le regole):
    serve a ritrovare la valutazione dell'analista (falso positivo, note)."""
    raw = "|".join(str(f.get(k) or "") for k in ("category", "title", "src", "dst", "table"))
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def kind(f) -> str:
    """Tipo di problema: il titolo senza i numeri (tutte le scansioni di porte sono un tipo solo)."""
    return re.sub(r"[\d.]+|\b[0-9a-f:]{3,}\b", "#", f["title"].split(":")[0]).strip()


def kinds(items) -> list[dict]:
    """Un riepilogo per tipo, dal più grave: così nessun tipo si perde dietro tanti problemi uguali."""
    out: dict[str, dict] = {}
    for f in items:
        k = out.setdefault(kind(f), {"kind": kind(f), "severity": f["severity"], "category": f["category"], "n": 0,
                                     "example": f["id"] if "id" in f else ""})
        k["n"] += 1
        if SEVERITIES.index(f["severity"]) < SEVERITIES.index(k["severity"]):
            k["severity"] = f["severity"]
    return sorted(out.values(), key=lambda k: (SEVERITIES.index(k["severity"]), -k["n"]))


def pick(items, n: int) -> list[dict]:
    """n problemi variati: prima il migliore di ogni tipo, poi il secondo di ognuno, e così via."""
    groups: dict[str, list] = {}
    for f in items:  # items è già ordinato per gravità
        groups.setdefault(kind(f), []).append(f)
    order = sorted(groups.values(), key=lambda g: (SEVERITIES.index(g[0]["severity"]), -g[0]["count"]))
    out, level = [], 0
    while len(out) < n and any(len(g) > level for g in order):
        out += [g[level] for g in order if len(g) > level][: n - len(out)]
        level += 1
    return out

# ---------- Wi-Fi (802.11): tabella `wifi` dell'indice dei pacchetti ----------
WIFI = "pk.wifi"
NETWORK = "kind IN ('beacon', 'probe_resp')"


def wfinding(severity, category, title, meaning, action, n, a, b, search, **flt):
    f = pfinding(severity, category, title, meaning, action, (None, None, n, a, b, []), **flt)
    f["search"] = search
    return f


def wifi_security(db):
    """Reti annunciate (beacon/probe response) con cifratura debole o assente."""
    for bssid, ssid, sec, ciphers, group, wps, n, a, b in db.execute(
            f"SELECT bssid, any_value(ssid), any_value(security), any_value(ciphers), any_value(group_cipher), max(wps), "
            f"count(*), min(ts), max(ts) FROM {WIFI} WHERE {NETWORK} GROUP BY bssid ORDER BY 7 DESC LIMIT 100").fetchall():
        name = f"«{ssid}»" if ssid else "(SSID nascosto)"
        where = f"Rete Wi-Fi {name} ({bssid})"
        kw = dict(mac=bssid)
        if sec == "aperta":
            yield wfinding("media", "Wi-Fi", f"{where}: rete aperta, senza cifratura",
                           "L'access point non richiede cifratura: chiunque nel raggio può leggere il traffico non protetto e collegarsi.",
                           "Verifica se la rete è autorizzata (ospiti?) e abilita WPA2/WPA3; in caso contrario può essere un access point abusivo.",
                           n, a, b, f"{ssid} {bssid}", **kw)
        elif sec and sec.startswith("WEP"):
            yield wfinding("alta", "Wi-Fi", f"{where}: cifratura WEP",
                           "WEP è rotto da anni: la chiave si ricava in pochi minuti dai pacchetti catturati.",
                           "Sostituisci con WPA2/WPA3 e considera compromessa la chiave in uso.", n, a, b, f"{ssid} {bssid}", **kw)
        elif sec == "WPA":
            yield wfinding("media", "Wi-Fi", f"{where}: solo WPA di prima generazione",
                           "La rete annuncia solo WPA (non WPA2), che usa TKIP, un cifrario deprecato e attaccabile.",
                           "Passa a WPA2-AES o WPA3.", n, a, b, f"{ssid} {bssid}", **kw)
        elif "TKIP" in (ciphers or "") or group == "TKIP":
            only = ciphers == "TKIP"
            yield wfinding("alta" if only else "media", "Wi-Fi", f"{where}: cifratura TKIP ({'solo TKIP' if only else 'modalità mista'})",
                           "TKIP è deprecato e ha vulnerabilità note (attacchi di tipo Beck-Tews, iniezione di pacchetti)."
                           + (" Il cifrario di gruppo è TKIP: i client AES-only dovrebbero comunque ricadere su TKIP per il traffico broadcast." if group == "TKIP" else "")
                           + f" Cifrari: {ciphers or '-'}, gruppo: {group or '-'}.",
                           "Imposta WPA2 con solo AES (CCMP) o WPA3 e disattiva TKIP sull'access point.", n, a, b, f"{ssid} {bssid} TKIP", **kw)
        if wps:
            yield wfinding("bassa", "Wi-Fi", f"{where}: WPS attivo",
                           "WPS con PIN è attaccabile con forza bruta (Reaver/Pixie Dust) e rivela la chiave della rete.",
                           "Disattiva WPS sull'access point.", n, a, b, f"{ssid} {bssid} WPS", **kw)


def wifi_deauth(db):
    """Raffiche di deautenticazione/disassociazione: espulsione dei client, tipica di attacchi per catturare l'handshake."""
    for sa, da, bssid, n, a, b, reasons in db.execute(
            f"SELECT sa, da, bssid, count(*), min(ts), max(ts), list(DISTINCT reason) FROM {WIFI} "
            "WHERE kind IN ('deauth', 'disassoc') GROUP BY sa, da, bssid HAVING count(*) >= 15 ORDER BY 4 DESC LIMIT 50").fetchall():
        broadcast = da == "ff:ff:ff:ff:ff:ff"
        yield wfinding("alta", "Denial of service", f"Possibile attacco di deautenticazione Wi-Fi: {n} frame ({bssid})",
                       f"{sa} ha mandato {n} frame di deautenticazione/disassociazione a {'tutti i client' if broadcast else da}. "
                       "Sono frame non protetti: chi li falsifica espelle i client dalla rete (disservizio) o li costringe a riconnettersi "
                       f"per catturare l'handshake WPA. Codici motivo: {', '.join(str(r) for r in reasons if r is not None) or '-'}.",
                       "Controlla se dopo la raffica compaiono frame EAPOL (handshake) e abilita PMF (802.11w) sull'access point.",
                       n, a, b, f"{sa} {da} {bssid} deauth", mac=sa, mac_peer=da)


def wifi_eviltwin(db):
    """Stesso SSID annunciato con sicurezza diversa da BSSID diversi: access point clonato (evil twin)."""
    for ssid, n, a, b, macs, secs in db.execute(
            f"SELECT ssid, count(*), min(ts), max(ts), list(DISTINCT bssid), list(DISTINCT security) FROM {WIFI} "
            f"WHERE {NETWORK} AND ssid <> '' GROUP BY ssid HAVING count(DISTINCT security) > 1 AND count(DISTINCT bssid) > 1 "
            "ORDER BY 2 DESC LIMIT 30").fetchall():
        yield wfinding("media", "Wi-Fi", f"SSID «{ssid}» annunciato con sicurezza diversa da più access point",
                       f"Lo stesso nome di rete compare con {len(macs)} BSSID e configurazioni diverse ({', '.join(secs)}): "
                       "può essere un access point clonato (evil twin) che attira i client.",
                       "Confronta i BSSID con quelli autorizzati e individua fisicamente l'access point sospetto.",
                       n, a, b, f"{ssid} " + " ".join(macs), mac=macs[0])


def wifi_karma(db):
    """Un access point che risponde a molti SSID diversi (Karma/MANA)."""
    for bssid, ssids, n, a, b in db.execute(
            f"SELECT bssid, count(DISTINCT ssid), count(*), min(ts), max(ts) FROM {WIFI} WHERE kind = 'probe_resp' AND ssid <> '' "
            "GROUP BY bssid HAVING count(DISTINCT ssid) >= 5 ORDER BY 2 DESC LIMIT 30").fetchall():
        yield wfinding("media", "Wi-Fi", f"Un access point risponde a {ssids} SSID diversi ({bssid})",
                       "Un access point normale annuncia pochi nomi di rete: rispondere a molti SSID diversi è il comportamento di un attacco "
                       "Karma/MANA, che si finge qualsiasi rete cercata dai client.",
                       "Verifica il dispositivo con quel BSSID e se i client vi si sono associati.", n, a, b, f"{bssid} karma", mac=bssid)


def wifi_handshake(db):
    """Scambi EAPOL: l'handshake WPA a 4 vie permette un attacco a dizionario offline sulla chiave PSK."""
    for bssid, n, a, b in db.execute(
            f"SELECT bssid, count(*), min(ts), max(ts) FROM {WIFI} WHERE kind = 'eapol' GROUP BY bssid HAVING count(*) >= 4 "
            "ORDER BY 2 DESC LIMIT 30").fetchall():
        yield wfinding("media", "Wi-Fi", f"Handshake WPA catturato: {n} frame EAPOL ({bssid})",
                       "Il pcap contiene lo scambio di chiavi WPA: con un dizionario (aircrack-ng, hashcat) si può provare a ricavare la password "
                       "della rete (PSK) offline, senza altri contatti con l'access point.",
                       "Se la cattura non è tua, trattala come sensibile; usa una passphrase lunga e casuale o WPA3.",
                       n, a, b, f"{bssid} eapol handshake", mac=bssid)


def wifi_wep_auth(db):
    for bssid, n, a, b in db.execute(f"SELECT bssid, count(*), min(ts), max(ts) FROM {WIFI} WHERE kind = 'auth' "
                                     "AND security LIKE 'WEP%' GROUP BY bssid ORDER BY 2 DESC LIMIT 30").fetchall():
        yield wfinding("alta", "Wi-Fi", f"Autenticazione WEP a chiave condivisa ({bssid})",
                       "L'autenticazione a chiave condivisa espone un flusso di chiave in chiaro e accelera la rottura di WEP.",
                       "Sostituisci con WPA2/WPA3.", n, a, b, f"{bssid} wep", mac=bssid)


WIFI_RULES = [wifi_security, wifi_deauth, wifi_eviltwin, wifi_karma, wifi_handshake, wifi_wep_auth]


# Zeek in JSON omette i campi vuoti: se la colonna manca, nessuna riga ha quel valore.
OPTIONAL = ("exception", "username", "user", "auth_success", "orig_bytes", "orig_ip_bytes", "mime_type",
            "rcode_name", "query", "reply_code", "fc_request", "func")


def detect(db, packets_path=None) -> dict:
    """packets_path: packets.duckdb, se l'indice è pronto (abilita le regole sui pacchetti)."""
    tables = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
    items, skipped = [], []
    if packets_path:
        try:
            db.execute(f"ATTACH '{str(packets_path).replace(chr(39), chr(39) * 2)}' AS pk (READ_ONLY)")
            if "icmp_type" not in {r[0] for r in db.execute("DESCRIBE pk.packets").fetchall()}:
                skipped.append("regole sui pacchetti: indice creato da una versione precedente, ricarica il PCAP")
            else:
                if not db.execute("SELECT count(*) FROM duckdb_tables() WHERE database_name = 'pk' AND table_name = 'webhits'").fetchone()[0]:
                    skipped.append("attacchi web (XSS, SQL injection…): indice creato da una versione precedente, ricarica il PCAP")
                has_wifi = db.execute("SELECT count(*) FROM duckdb_tables() WHERE database_name = 'pk' AND table_name = 'wifi'").fetchone()[0]
                for rule in PACKET_RULES + (WIFI_RULES if has_wifi else []):
                    try:
                        found = list(rule(db))
                        for f in found:
                            f.setdefault("rule", rule.__name__)
                        items += found
                    except Exception as exc:
                        skipped.append(f"{rule.__name__}: {str(exc).splitlines()[0]}")
        except Exception as exc:
            skipped.append(f"regole sui pacchetti: {str(exc).splitlines()[0]}")
    for table, rule in RULES:
        if table in tables:
            try:
                items += list(rule(db))
            except Exception as exc:  # un errore non deve fermare le altre regole
                if any(f'column "{c}" not found' in str(exc) for c in OPTIONAL):
                    continue
                skipped.append(f"{rule.__name__}: {str(exc).splitlines()[0]}")
    items.sort(key=lambda f: (SEVERITIES.index(f["severity"]), -f["count"]))
    for i, f in enumerate(items, 1):
        f["id"] = f"P{i}"
        f["key"] = stable_key(f)
    return {"items": items, "skipped": skipped,
            "counts": {s: sum(f["severity"] == s for f in items) for s in SEVERITIES}}
