"""Problemi rilevati dai log Zeek. Zeek non assegna una gravità: la stabiliscono queste regole."""
SEVERITIES = ["critica", "alta", "media", "bassa"]
LOCAL = (r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|22[4-9]\.|23[0-9]\.|255\.|0\.|fe80|f[cd]|ff|::)")
SRC, DST, PORT = '"id.orig_h"', '"id.resp_h"', '"id.resp_p"'
FAILED = "conn_state IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR')"


def external(col):
    return f"NOT regexp_matches({col}, '{LOCAL}')"


def internal(col):
    return f"regexp_matches({col}, '{LOCAL}')"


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
    for r in grouped(db, "zeek_conn", f"{internal(SRC)} AND {external(DST)}",
                     count="round(sum(orig_bytes) / 1e6, 1)", having="sum(orig_bytes) > 50e6"):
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


# Zeek in JSON omette i campi vuoti: se la colonna manca, nessuna riga ha quel valore.
OPTIONAL = ("exception", "username", "user", "auth_success", "orig_bytes", "mime_type",
            "rcode_name", "query", "reply_code", "fc_request", "func")


def detect(db) -> dict:
    tables = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
    items, skipped = [], []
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
    return {"items": items, "skipped": skipped,
            "counts": {s: sum(f["severity"] == s for f in items) for s in SEVERITIES}}
