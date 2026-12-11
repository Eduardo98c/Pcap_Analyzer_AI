"""Protocolli industriali (ICS/OT): riconosciuti da Zeek (colonna `service`) oppure dedotti dalla porta di destinazione.

La deduzione dalla porta è solo un indizio (es. 502/tcp = Modbus): nell'interfaccia è sempre marcata «dedotto dalla porta».
"""
# (nome, parti del nome del servizio di Zeek, porte)
PROTOCOLS = [
    ("Modbus", ("modbus",), (502,)),
    ("S7comm (Siemens)", ("s7",), (102,)),
    ("EtherNet/IP (CIP)", ("enip", "cip"), (44818, 2222)),
    ("DNP3", ("dnp3",), (20000,)),
    ("BACnet", ("bacnet",), (47808,)),
    ("OPC UA", ("opcua",), (4840,)),
    ("IEC 60870-5-104", ("iec104", "iec60870"), (2404,)),
    ("PROFINET", ("profinet",), (34962, 34963, 34964)),
    ("Omron FINS", ("fins",), (9600,)),
    ("MELSEC (Mitsubishi)", ("melsec",), (5006, 5007)),
    ("GE SRTP", ("srtp",), (18245, 18246)),
    ("Niagara Fox", ("fox",), (1911, 4911)),
    ("CODESYS", ("codesys",), (1217, 2455)),
    ("PCWorx", ("pcworx",), (1962,)),
    ("Crimson (Red Lion)", ("crimson",), (789,)),
]
KEYS = {name: subs[0] for name, subs, _ in PROTOCOLS}
PORT_NAMES = {p: name for name, _, ports in PROTOCOLS for p in ports}


def by_service_sql(col: str = "service") -> str:
    parts = " ".join(f"WHEN lower({col}) LIKE '%{s}%' THEN '{name}'" for name, subs, _ in PROTOCOLS for s in subs)
    return f"CASE {parts} END"


def by_port_sql(col: str = '"id.resp_p"') -> str:
    parts = " ".join(f"WHEN {col} = {p} THEN '{name}'" for p, name in PORT_NAMES.items())
    return f"CASE {parts} END"


NO_DATA = ("'S0'", "'REJ'", "'RSTOS0'", "'RSTRH'", "'SH'", "'SHR'")
NO_DATA_LABEL = "(nessun dato: tentativi/scansioni)"


def has_data_sql(cols: set, size: str) -> str:
    """Vero se la connessione ha scambiato dati. I byte da soli non bastano: Zeek conta anche i byte IP (intestazioni di un SYN
    o di un RST), quindi una connessione S0/REJ ha «byte» ma nessun dato: lo stato della connessione ha la precedenza."""
    parts = []
    if size != "0":
        parts.append(f"({size} > 0)")
    if "conn_state" in cols:
        parts.append(f"(coalesce(conn_state, '') NOT IN ({', '.join(NO_DATA)}))")
    return "(" + " AND ".join(parts) + ")" if parts else "TRUE"


# Log di protocollo di Zeek che identificano il servizio di una connessione (tabella zeek_<nome>, collegata da uid).
SERVICE_LOGS = {"dns": "dns", "http": "http", "ssl": "ssl", "ssh": "ssh", "ftp": "ftp", "smtp": "smtp", "kerberos": "krb_tcp", "ldap": "ldap",
                "ntp": "ntp", "dhcp": "dhcp", "snmp": "snmp", "rdp": "rdp", "sip": "sip", "smb_mapping": "smb", "dce_rpc": "dce_rpc",
                "modbus": "modbus", "dnp3": "dnp3", "s7comm": "s7comm", "enip": "enip", "bacnet": "bacnet", "mysql": "mysql",
                "postgresql": "postgresql", "radius": "radius", "rfb": "rfb", "irc": "irc", "iec104": "iec104", "profinet": "profinet"}


def conn_rel(db, cols: set) -> str:
    """Relazione SQL con le connessioni in cui il `service` mancante è completato dai log di protocollo di Zeek: capita che
    Zeek scriva modbus.log o dnp3.log ma lasci vuota la colonna service di conn.log."""
    if "uid" not in cols:
        return "zeek_conn"
    tables = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
    parts = []
    for log, label in SERVICE_LOGS.items():
        if f"zeek_{log}" in tables and "uid" in {r[0] for r in db.execute(f"DESCRIBE zeek_{log}").fetchall()}:
            parts.append(f"SELECT uid, '{label}' AS s FROM zeek_{log}")
    if not parts:
        return "zeek_conn"
    logs = f"(SELECT uid, min(s) AS s FROM ({' UNION ALL '.join(parts)}) GROUP BY uid) l ON c.uid = l.uid"
    pick = "c.* REPLACE (coalesce(nullif(c.service, ''), l.s) AS service)" if "service" in cols else "c.*, l.s AS service"
    return f"(SELECT {pick} FROM zeek_conn c LEFT JOIN {logs}) AS zc"


def service_label_sql(cols: set, size: str = "0") -> str:
    """Etichetta del servizio per i grafici: quello di Zeek; senza servizio, il protocollo industriale dedotto dalla porta
    (solo se la connessione ha scambiato dati); senza dati scambiati «tentativi/scansioni»; altrimenti «non riconosciuto»."""
    data = has_data_sql(cols, size)
    port = f"CASE WHEN {data} THEN {by_port_sql()} || ' (da porta)' END" if "id.resp_p" in cols else "NULL"
    base = f"coalesce({port}, CASE WHEN {data} THEN '(non riconosciuto)' ELSE '{NO_DATA_LABEL}' END)"
    if "service" in cols:
        return f"coalesce(nullif(service, ''), {base})"
    return base if "proto" not in cols else f"coalesce({port}, proto)"
