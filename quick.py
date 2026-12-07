"""Domande rapide: risposte esatte calcolate con SQL sui log Zeek, senza IA (quindi senza invenzioni)."""
import findings


def byte_cols(cols: set) -> tuple[str, str] | None:
    """Byte per verso. Si usano i byte IP realmente visti: orig_bytes/resp_bytes di Zeek derivano dai
    numeri di sequenza TCP e con buchi o numeri anomali arrivano a GB falsi."""
    for pair in (("orig_ip_bytes", "resp_ip_bytes"), ("orig_bytes", "resp_bytes")):
        if set(pair) <= cols:
            return pair
    return None


def _b(c):
    o, r = byte_cols(c["zeek_conn"])
    return f"(coalesce({o}, 0) + coalesce({r}, 0))"


def _opt(c, table, col, alias, default="''"):
    return f'coalesce("{col}", {default}) AS {alias}' if col in c.get(table, ()) else f"{default} AS {alias}"


# (chiave, etichetta, tabella richiesta, colonne richieste, funzione SQL(c))
def _host_traffic(c):
    o, r = byte_cols(c["zeek_conn"])
    return (f'SELECT host, sum(sent) AS inviati, sum(received) AS ricevuti, sum(sent + received) AS totale FROM ('
            f'SELECT "id.orig_h" AS host, coalesce({o}, 0) AS sent, coalesce({r}, 0) AS received FROM zeek_conn '
            f'UNION ALL SELECT "id.resp_h", coalesce({r}, 0), coalesce({o}, 0) FROM zeek_conn) '
            "GROUP BY host ORDER BY totale DESC LIMIT 15")


def _flows_big(c):
    return (f'SELECT "id.orig_h" AS origine, "id.orig_p" AS porta_orig, "id.resp_h" AS destinazione, '
            f'"id.resp_p" AS porta_dest, proto, {_opt(c, "zeek_conn", "service", "servizio")}, {_b(c)} AS byte '
            "FROM zeek_conn ORDER BY byte DESC LIMIT 15")


QUESTIONS = [
    ("host_traffic", "Host con più traffico", "zeek_conn", ["id.orig_h", "id.resp_h"], _host_traffic, True),
    ("flows_big", "Connessioni più pesanti", "zeek_conn", ["id.orig_h", "id.resp_h"], _flows_big, True),
    ("flows_long", "Connessioni più lunghe", "zeek_conn", ["duration"],
     lambda c: 'SELECT "id.orig_h" AS origine, "id.resp_h" AS destinazione, "id.resp_p" AS porta_dest, proto, '
               'round(duration, 1) AS secondi FROM zeek_conn WHERE duration IS NOT NULL ORDER BY duration DESC LIMIT 15', False),
    ("ports_top", "Porte di destinazione più usate", "zeek_conn", ["id.resp_p"],
     lambda c: f'SELECT "id.resp_p" AS porta, proto, {_opt(c, "zeek_conn", "service", "servizio")}, count(*) AS connessioni, '
               'count(DISTINCT "id.orig_h") AS client FROM zeek_conn GROUP BY ALL ORDER BY connessioni DESC LIMIT 15', False),
    ("external_top", "Destinazioni esterne più contattate", "zeek_conn", ["id.resp_h"],
     lambda c: 'SELECT "id.resp_h" AS destinazione, count(*) AS connessioni, count(DISTINCT "id.orig_h") AS host_interni '
               "FROM zeek_conn WHERE NOT regexp_matches(\"id.resp_h\", '" + findings.LOCAL + "') "
               "GROUP BY 1 ORDER BY 2 DESC LIMIT 15", False),
    ("failed_top", "Host con più connessioni fallite", "zeek_conn", ["conn_state"],
     lambda c: 'SELECT "id.orig_h" AS origine, count(*) AS fallite, count(DISTINCT "id.resp_h") AS destinazioni, '
               'count(DISTINCT "id.resp_p") AS porte FROM zeek_conn '
               "WHERE conn_state IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR') GROUP BY 1 ORDER BY 2 DESC LIMIT 15", False),
    ("services", "Servizi riconosciuti", "zeek_conn", ["service"],
     lambda c: "SELECT service AS servizio, count(*) AS connessioni FROM zeek_conn WHERE service IS NOT NULL "
               "GROUP BY 1 ORDER BY 2 DESC LIMIT 20", False),
    ("dns_top", "Domini più richiesti (DNS)", "zeek_dns", ["query"],
     lambda c: 'SELECT query AS dominio, count(*) AS richieste, count(DISTINCT "id.orig_h") AS client FROM zeek_dns '
               "WHERE query IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15", False),
    ("dns_nx", "Domini inesistenti (NXDOMAIN)", "zeek_dns", ["query", "rcode_name"],
     lambda c: 'SELECT "id.orig_h" AS client, count(*) AS nxdomain, count(DISTINCT query) AS domini, any_value(query) AS esempio '
               "FROM zeek_dns WHERE rcode_name = 'NXDOMAIN' GROUP BY 1 ORDER BY 2 DESC LIMIT 15", False),
    ("http_top", "Pagine HTTP più richieste", "zeek_http", ["uri"],
     lambda c: f'SELECT {_opt(c, "zeek_http", "host", "host")}, uri, count(*) AS richieste FROM zeek_http '
               "GROUP BY ALL ORDER BY 3 DESC LIMIT 15", False),
    ("http_agents", "User agent HTTP", "zeek_http", ["user_agent"],
     lambda c: 'SELECT user_agent, count(*) AS richieste, count(DISTINCT "id.orig_h") AS client FROM zeek_http '
               "WHERE user_agent IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15", False),
    ("http_errors", "Risposte HTTP di errore (4xx/5xx)", "zeek_http", ["status_code"],
     lambda c: f'SELECT status_code AS codice, {_opt(c, "zeek_http", "host", "host")}, uri, count(*) AS volte FROM zeek_http '
               "WHERE status_code >= 400 GROUP BY ALL ORDER BY 4 DESC LIMIT 15", False),
    ("ssl_names", "Server TLS (nome)", "zeek_ssl", ["server_name"],
     lambda c: f'SELECT server_name, {_opt(c, "zeek_ssl", "version", "versione")}, count(*) AS connessioni FROM zeek_ssl '
               "WHERE server_name IS NOT NULL GROUP BY ALL ORDER BY 3 DESC LIMIT 15", False),
    ("ssh_pairs", "Connessioni SSH", "zeek_ssh", ["id.orig_h"],
     lambda c: 'SELECT "id.orig_h" AS origine, "id.resp_h" AS destinazione, count(*) AS connessioni, '
               f'{"count(*) FILTER (WHERE auth_success = false)" if "auth_success" in c["zeek_ssh"] else "NULL"} AS fallite '
               "FROM zeek_ssh GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 15", False),
    ("modbus_funcs", "Funzioni Modbus per host", "zeek_modbus", ["func"],
     lambda c: 'SELECT "id.orig_h" AS master, "id.resp_h" AS dispositivo, func AS funzione, count(*) AS richieste '
               "FROM zeek_modbus GROUP BY ALL ORDER BY 4 DESC LIMIT 20", False),
    ("weird_top", "Anomalie di protocollo (weird)", "zeek_weird", ["name"],
     lambda c: "SELECT name AS anomalia, count(*) AS volte, count(DISTINCT \"id.orig_h\") AS host FROM zeek_weird "
               "GROUP BY 1 ORDER BY 2 DESC LIMIT 15" if "id.orig_h" in c["zeek_weird"]
     else "SELECT name AS anomalia, count(*) AS volte FROM zeek_weird GROUP BY 1 ORDER BY 2 DESC LIMIT 15", False),
    ("files_types", "File trasferiti per tipo", "zeek_files", ["mime_type"],
     lambda c: "SELECT mime_type AS tipo, count(*) AS file FROM zeek_files WHERE mime_type IS NOT NULL "
               "GROUP BY 1 ORDER BY 2 DESC LIMIT 15", False),
    ("ftp_users", "Utenti FTP (senza password)", "zeek_ftp", ["user"],
     lambda c: 'SELECT user AS utente, "id.orig_h" AS origine, "id.resp_h" AS server, count(*) AS comandi FROM zeek_ftp '
               "WHERE user IS NOT NULL GROUP BY ALL ORDER BY 4 DESC LIMIT 15", False),
]

# Domande sull'indice pacchetti (pk.packets): funzionano anche quando Zeek non ha log utili.
def _pk(sql):
    return lambda c: sql


PK = "pk.packets"
FLAGS = ("CASE tcp_flags WHEN 2 THEN 'SYN' WHEN 18 THEN 'SYN-ACK' WHEN 16 THEN 'ACK' WHEN 24 THEN 'PSH-ACK' "
         "WHEN 25 THEN 'FIN-PSH-ACK' WHEN 17 THEN 'FIN-ACK' WHEN 4 THEN 'RST' WHEN 20 THEN 'RST-ACK' WHEN 0 THEN 'NESSUNO' "
         "ELSE 'altro (' || tcp_flags || ')' END")
PACKET_QUESTIONS = [
    ("pk_proto", "Protocolli (pacchetti e byte)", ["transport"],
     f"SELECT coalesce(transport, 'altro') AS protocollo, count(*) AS pacchetti, sum(length) AS byte FROM {PK} GROUP BY 1 ORDER BY 2 DESC"),
    ("pk_talkers", "Host più attivi (pacchetti inviati)", ["src_ip"],
     f"SELECT src_ip AS host, count(*) AS pacchetti, sum(length) AS byte, count(DISTINCT dst_ip) AS destinazioni FROM {PK} "
     "WHERE src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15"),
    ("pk_targets", "Destinazioni più colpite", ["dst_ip", "dst_port"],
     f"SELECT dst_ip AS destinazione, dst_port AS porta, transport AS proto, count(*) AS pacchetti, "
     f"count(DISTINCT src_ip) AS sorgenti FROM {PK} WHERE dst_ip IS NOT NULL GROUP BY ALL ORDER BY 4 DESC LIMIT 15"),
    ("pk_ports", "Porte di destinazione più usate (pacchetti)", ["dst_port"],
     f"SELECT dst_port AS porta, transport AS proto, count(*) AS pacchetti, count(DISTINCT src_ip) AS sorgenti FROM {PK} "
     "WHERE dst_port IS NOT NULL GROUP BY ALL ORDER BY 3 DESC LIMIT 15"),
    ("pk_flags", "Flag TCP (SYN, ACK, RST...)", ["tcp_flags"],
     f"SELECT {FLAGS} AS flag, count(*) AS pacchetti FROM {PK} WHERE transport = 'tcp' GROUP BY 1 ORDER BY 2 DESC"),
    ("pk_syn", "Chi invia più SYN", ["tcp_flags"],
     f"SELECT src_ip AS origine, count(*) AS syn, count(DISTINCT dst_ip) AS destinazioni, count(DISTINCT dst_port) AS porte, "
     f"round(min(ts), 3) AS inizio, round(max(ts), 3) AS fine FROM {PK} WHERE transport = 'tcp' AND (tcp_flags & 18) = 2 "
     "GROUP BY 1 ORDER BY 2 DESC LIMIT 15"),
    ("pk_icmp", "Tipi ICMP", ["icmp_type"],
     f"SELECT icmp_type AS tipo, icmp_code AS codice, count(*) AS pacchetti, count(DISTINCT src_ip) AS sorgenti FROM {PK} "
     "WHERE transport = 'icmp' GROUP BY ALL ORDER BY 3 DESC LIMIT 15"),
    ("pk_arp", "ARP: IP annunciati da più MAC", ["arp_spa", "arp_sha"],
     f"SELECT arp_spa AS ip, count(DISTINCT arp_sha) AS mac_diversi, count(*) AS annunci FROM {PK} WHERE arp_spa IS NOT NULL "
     "GROUP BY 1 ORDER BY 2 DESC, 3 DESC LIMIT 15"),
    ("pk_macs", "MAC più attivi", ["eth_src"],
     f"SELECT eth_src AS mac, count(*) AS pacchetti, count(DISTINCT src_ip) AS ip_diversi FROM {PK} "
     "WHERE eth_src IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15"),
    ("pk_broadcast", "Pacchetti verso broadcast/multicast", ["dst_ip"],
     f"SELECT src_ip AS origine, dst_ip AS destinazione, transport AS proto, count(*) AS pacchetti FROM {PK} "
     "WHERE regexp_matches(dst_ip, '(\\.255$|^255\\.255\\.255\\.255$|^22[4-9]\\.|^23[0-9]\\.|^ff)') GROUP BY ALL ORDER BY 4 DESC LIMIT 15"),
    ("pk_self", "Sorgente uguale alla destinazione", ["src_ip", "dst_ip"],
     f"SELECT src_ip AS ip, src_port AS porta_orig, dst_port AS porta_dest, transport AS proto, count(*) AS pacchetti FROM {PK} "
     "WHERE src_ip = dst_ip GROUP BY ALL ORDER BY 5 DESC LIMIT 15"),
    ("pk_big", "Pacchetti più grandi", ["length"],
     f"SELECT frame, src_ip AS origine, dst_ip AS destinazione, transport AS proto, length AS byte FROM {PK} "
     "ORDER BY length DESC LIMIT 15"),
    ("pk_minutes", "Minuti più trafficati", ["ts"],
     f"SELECT strftime(to_timestamp(floor(ts / 60) * 60), '%Y-%m-%d %H:%M') AS minuto_utc, count(*) AS pacchetti, "
     f"sum(length) AS byte FROM {PK} GROUP BY 1 ORDER BY 2 DESC LIMIT 15"),
    ("pk_nonip", "Traffico non IP (livello 2)", ["transport"],
     f"SELECT coalesce(transport, 'altro') AS tipo, count(*) AS pacchetti FROM {PK} WHERE src_ip IS NULL GROUP BY 1 ORDER BY 2 DESC"),
]
GROUPS = {"host_traffic": "Traffico", "flows_big": "Traffico", "flows_long": "Traffico", "ports_top": "Traffico",
          "external_top": "Traffico", "failed_top": "Sicurezza", "services": "Traffico", "dns_top": "DNS e web",
          "dns_nx": "DNS e web", "http_top": "DNS e web", "http_agents": "DNS e web", "http_errors": "DNS e web",
          "ssl_names": "DNS e web", "ssh_pairs": "Sicurezza", "modbus_funcs": "Industriale", "weird_top": "Sicurezza",
          "files_types": "DNS e web", "ftp_users": "Sicurezza", "pk_syn": "Sicurezza", "pk_arp": "Sicurezza",
          "pk_self": "Sicurezza", "pk_icmp": "Sicurezza", "pk_broadcast": "Sicurezza"}
INDEX = {q[0]: q for q in QUESTIONS}
PK_INDEX = {q[0]: q for q in PACKET_QUESTIONS}


def group_of(key: str) -> str:
    return GROUPS.get(key, "Pacchetti")


def has_packets(db) -> set | None:
    """Colonne di pk.packets se l'indice è collegato a questa connessione."""
    try:
        return {r[0] for r in db.execute("DESCRIBE pk.packets").fetchall()}
    except Exception:
        return None


def schema(db) -> dict[str, set]:
    """Tabelle zeek_* e relative colonne."""
    return {t: {r[0] for r in db.execute(f'DESCRIBE "{t}"').fetchall()}
            for (t,) in db.execute("SHOW TABLES").fetchall() if t.startswith("zeek_")}


def available(db) -> list[dict]:
    c = schema(db)
    out = []
    for key, label, table, cols, _, needs_bytes in QUESTIONS:
        ok = table in c and set(cols) <= c[table]
        if ok and needs_bytes:
            ok = byte_cols(c["zeek_conn"]) is not None
        out.append({"key": key, "label": label, "available": ok, "group": group_of(key)})
    pk = has_packets(db)
    for key, label, cols, _ in PACKET_QUESTIONS:
        out.append({"key": key, "label": label, "available": bool(pk) and set(cols) <= pk, "group": group_of(key)})
    return out


def run(db, key: str) -> dict:
    if key in PK_INDEX:
        _, label, cols, sql = PK_INDEX[key]
        pk = has_packets(db)
        if not pk or not set(cols) <= pk:
            return {"key": key, "title": label, "columns": [], "rows": [], "group": group_of(key),
                    "note": "Dati non disponibili: l'indice dei pacchetti non è pronto o non ha questi campi."}
        cur = db.execute(sql)
        return {"key": key, "title": label, "columns": [d[0] for d in cur.description], "group": group_of(key),
                "rows": [list(r) for r in cur.fetchall()], "note": ""}
    if key not in INDEX:
        raise KeyError(key)
    _, label, table, cols, build, needs_bytes = INDEX[key]
    c = schema(db)
    if table not in c or not set(cols) <= c[table] or (needs_bytes and byte_cols(c["zeek_conn"]) is None):
        return {"key": key, "title": label, "columns": [], "rows": [],
                "note": f"Dati non disponibili: nel pcap non ci sono i log o i campi necessari ({table})."}
    cur = db.execute(build(c))
    names = [d[0] for d in cur.description]
    return {"key": key, "title": label, "columns": names, "rows": [list(r) for r in cur.fetchall()], "note": ""}
