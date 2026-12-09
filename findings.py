"""Problemi rilevati dai log Zeek. Zeek non assegna una gravità: la stabiliscono queste regole."""
import hashlib
import re

import settings

SEVERITIES = ["critica", "alta", "media", "bassa"]
LOCAL = (r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|22[4-9]\.|23[0-9]\.|255\.|0\.|fe80|f[cd]|ff|::)")
SRC, DST, PORT = '"id.orig_h"', '"id.resp_h"', '"id.resp_p"'
FAILED = "conn_state IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR')"


PERIM = None  # State di settings.py se l'utente ha definito un perimetro (funzioni SQL is_mine/is_ext registrate dall'app)


def use_settings(state) -> None:
    global PERIM
    PERIM = state if state is not None and state.custom else None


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


def grouped(db, table, where, src=SRC, dst=DST, having="", count="count(*)"):
    cols = [x for x in (src, dst) if x]
    select = ", ".join((src or "NULL", dst or "NULL"))
    group = f"GROUP BY {', '.join(cols)}" if cols else ""
    return db.execute(
        f"SELECT {select}, {count}, min(ts), max(ts), list(DISTINCT uid)[1:5] FROM {table} "
        f"WHERE {where} {group} {'HAVING ' + having if having else ''} ORDER BY 3 DESC LIMIT 50").fetchall()


def port_scan(db):
    for r in grouped(db, "zeek_conn", FAILED, having=f"count(DISTINCT {PORT}) >= 20",
                     count=f"count(DISTINCT {PORT})"):
        yield finding("alta", "Ricognizione", f"Scansione di porte: {r[2]} porte provate",
                      "Un host ha tentato molte porte diverse dello stesso bersaglio senza riuscire a connettersi.",
                      "Verifica se è uno scanner autorizzato; in caso contrario isola la sorgente.", r, "zeek_conn")


def host_scan(db):
    rows = db.execute(f"SELECT {SRC}, NULL, count(DISTINCT {DST}), min(ts), max(ts), "
                      f"list(DISTINCT uid)[1:5], {PORT} FROM zeek_conn WHERE {FAILED} AND proto <> 'icmp' "
                      f"GROUP BY {SRC}, {PORT} HAVING count(DISTINCT {DST}) >= 20 ORDER BY 3 DESC LIMIT 50").fetchall()
    for r in rows:
        yield finding("alta", "Ricognizione", f"Scansione di rete sulla porta {r[6]}: {r[2]} host",
                      "Un host ha cercato lo stesso servizio su molti indirizzi.",
                      "Identifica la sorgente e controlla quali bersagli hanno risposto.", r[:6], "zeek_conn")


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
    rows = db.execute("SELECT note, count(*), min(ts), max(ts), list(DISTINCT uid)[1:5], any_value(msg) "
                      "FROM zeek_notice GROUP BY note").fetchall()
    for note, count, first, last, uids, msg in rows:
        high = any(k in note for k in ("Password_Guessing", "Scan", "SQL_Injection", "Malware", "Intel"))
        f = finding("alta" if high else "bassa" if note.startswith("SSL") else "media", "Avvisi Zeek",
                    f"{note}: {count}", str(msg), "Esamina le righe in notice.log.",
                    (None, None, count, first, last, uids), "zeek_notice")
        f["search"] = note
        yield f


def weird(db):
    rows = db.execute("SELECT name, count(*), min(ts), max(ts), list(DISTINCT uid)[1:5] "
                      "FROM zeek_weird GROUP BY name ORDER BY 2 DESC").fetchall()
    for name, count, first, last, uids in rows:
        f = finding("bassa", "Anomalie di protocollo", f"{name}: {count}",
                    "Comportamento inatteso segnalato da Zeek; spesso dovuto a catture parziali o stack non standard.",
                    "Controlla se si concentra su pochi host.", (None, None, count, first, last, uids), "zeek_weird")
        f["search"] = name
        yield f


RULES = [("zeek_conn", port_scan), ("zeek_conn", host_scan), ("zeek_conn", telnet), ("zeek_conn", ot_exposed),
         ("zeek_conn", large_upload), ("zeek_conn", beaconing), ("zeek_ssh", ssh_bruteforce),
         ("zeek_ftp", ftp_bruteforce), ("zeek_ftp", ftp_clear), ("zeek_http", http_clear),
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
        yield pfinding("alta", "Denial of service", f"Possibile SYN flood su {dst}:{port}: {n} SYN da {srcs} sorgenti",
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
        sev = "alta" if srcs >= 10 else "media"
        yield pfinding(sev, "Denial of service", f"Raffica di SYN senza handshake su {dst}:{port}: {n} SYN da {srcs} sorgenti",
                       f"{n} richieste di connessione su {total} pacchetti TCP verso lo stesso servizio, quasi nessuna risposta o "
                       "completamento: è lo schema di un SYN flood o di una scansione ripetuta.",
                       "Controlla il servizio e le sorgenti; valuta SYN cookies o limiti di frequenza sul firewall.",
                       (None, dst, n, a, b, []), ip=dst, port=port, proto="tcp", start=a - 1, end=b + 1)


PACKET_RULES = [smurf, broadcast_echo, fraggle, icmp_flood, icmp_large, arp_spoof, arp_scan, syn_flood, syn_only,
                land_attack, odd_flags]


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
                for rule in PACKET_RULES:
                    try:
                        items += list(rule(db))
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
