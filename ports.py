"""Che cos'è una porta/protocollo: elenco integrato, elenco ufficiale IANA (scaricato solo su richiesta) e link di ricerca.

Nessuna richiesta parte da sola: l'unico accesso a internet è `update_iana()`, avviato dall'analista, verso iana.org.
Per i servizi sconosciuti l'interfaccia offre link di ricerca da aprire nel browser e la spiegazione dell'IA locale.
"""
import csv
import os
import urllib.parse
import urllib.request
from pathlib import Path

import ics

IANA_URL = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv"
IANA_FILE = Path(os.getenv("PORTS_DATA", Path(__file__).parent / "data")) / "iana_ports.csv"
MAX_BYTES = 12_000_000

# (nome, descrizione) per le porte più frequenti nelle analisi, soprattutto OT/ICS; vale per tcp e udp salvo indicazione.
BUILTIN = {
    20: ("ftp-data", "Dati FTP (modalità attiva)."), 21: ("ftp", "FTP: trasferimento file, credenziali in chiaro."),
    22: ("ssh", "SSH: accesso remoto cifrato; molti tentativi = brute force."), 23: ("telnet", "Telnet: accesso remoto in chiaro, da evitare."),
    25: ("smtp", "Posta in uscita."), 53: ("dns", "Risoluzione dei nomi."), 67: ("dhcp", "DHCP server."), 68: ("dhcp", "DHCP client."),
    80: ("http", "Web non cifrato."), 88: ("kerberos", "Autenticazione Kerberos (Active Directory)."), 102: ("s7comm", "Siemens S7 (ISO-TSAP): comunicazione con PLC Siemens."),
    110: ("pop3", "Posta in arrivo."), 111: ("rpcbind", "Portmapper RPC (NFS)."), 123: ("ntp", "Sincronizzazione oraria."),
    135: ("ms-rpc", "RPC di Windows."), 137: ("netbios-ns", "Nomi NetBIOS."), 138: ("netbios-dgm", "Datagrammi NetBIOS."),
    139: ("netbios-ssn", "Sessioni NetBIOS/SMB legacy."), 143: ("imap", "Posta IMAP."), 161: ("snmp", "Gestione dispositivi di rete."),
    162: ("snmp-trap", "Notifiche SNMP."), 389: ("ldap", "Directory (Active Directory)."), 443: ("https", "Web cifrato."),
    445: ("smb", "Condivisione file Windows; spesso usata per movimenti laterali."), 500: ("isakmp", "Negoziazione IPsec (IKE)."),
    502: ("modbus", "Modbus/TCP: controllo di PLC e sensori, nessuna autenticazione né cifratura."),
    514: ("syslog", "Log di sistema."), 515: ("lpd", "Stampa LPD."), 631: ("ipp", "Stampa IPP."), 789: ("crimson", "Red Lion Crimson (HMI/gateway industriale)."),
    1433: ("mssql", "Microsoft SQL Server."), 1900: ("ssdp", "Scoperta UPnP."), 1911: ("niagara-fox", "Niagara Fox (building automation)."),
    1962: ("pcworx", "PCWorx (Phoenix Contact, PLC)."), 2222: ("enip/ssh-alt", "EtherNet/IP I/O (UDP) oppure SSH alternativo (TCP)."),
    2404: ("iec104", "IEC 60870-5-104: telecontrollo di reti elettriche."), 3306: ("mysql", "MySQL."), 3389: ("rdp", "Desktop remoto di Windows."),
    3478: ("stun", "STUN/TURN (VoIP, WebRTC)."), 4000: ("alt", "Nessun servizio standard: spesso applicazioni proprietarie, SDK o strumenti di test."),
    4001: ("alt", "Nessun servizio standard: spesso gateway seriale/Ethernet, applicazioni proprietarie."),
    4500: ("ipsec-nat-t", "IPsec in NAT traversal."), 4840: ("opcua", "OPC UA: scambio dati industriale."),
    4911: ("niagara-fox-tls", "Niagara Fox cifrato."), 5001: ("alt", "Spesso iperf (test di banda) o applicazioni proprietarie."),
    5006: ("melsec", "Mitsubishi MELSEC."), 5007: ("melsec", "Mitsubishi MELSEC."), 5353: ("mdns", "DNS multicast (Bonjour/Avahi)."),
    5355: ("llmnr", "Risoluzione nomi locale di Windows: bersaglio di spoofing (Responder)."), 5432: ("postgres", "PostgreSQL."),
    5900: ("vnc", "Desktop remoto VNC."), 8080: ("http-alt", "Web alternativo/proxy."), 8443: ("https-alt", "Web cifrato alternativo."),
    9100: ("jetdirect", "Stampa raw HP JetDirect."), 9600: ("omron-fins", "Omron FINS: comunicazione con PLC Omron."),
    18245: ("ge-srtp", "GE SRTP: PLC General Electric."), 20000: ("dnp3", "DNP3: telecontrollo (elettrico, acqua)."),
    34962: ("profinet", "PROFINET I/O."), 34963: ("profinet", "PROFINET I/O."), 34964: ("profinet", "PROFINET I/O."),
    44818: ("enip", "EtherNet/IP (CIP): Rockwell/Allen-Bradley e altri."), 47808: ("bacnet", "BACnet: building automation (HVAC, accessi)."),
    1217: ("codesys", "CODESYS (runtime di PLC)."), 2455: ("codesys", "CODESYS (runtime di PLC)."), 1234: ("alt", "Nessun servizio standard: usata da molte applicazioni e strumenti di test."),
}

_iana: dict | None = None


def _load_iana() -> dict:
    global _iana
    if _iana is None:
        _iana = {}
        if IANA_FILE.exists():
            with IANA_FILE.open(encoding="utf-8", errors="replace", newline="") as fh:
                for row in csv.reader(fh):
                    if len(row) < 4 or not row[1].isdigit() or not row[0]:
                        continue
                    _iana.setdefault((row[2].lower(), int(row[1])), (row[0], row[3].strip() or "Nessuna descrizione IANA."))
    return _iana


def links(port: int, proto: str) -> list[dict]:
    """Ricerche da aprire nel browser: nessuna richiesta parte dal server."""
    q = urllib.parse.quote_plus(f"{proto} port {port}")
    return [{"label": "Cerca sul web", "url": f"https://duckduckgo.com/?q={q}"},
            {"label": "SpeedGuide", "url": f"https://www.speedguide.net/port.php?port={port}"},
            {"label": "Registro IANA", "url": f"https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search={port}"}]


def lookup(port: int, proto: str = "tcp") -> dict:
    proto = (proto or "tcp").lower()
    out = {"port": port, "proto": proto, "name": "", "description": "", "source": "", "links": links(port, proto),
           "iana_loaded": bool(_load_iana())}
    if port in BUILTIN:
        out.update(name=BUILTIN[port][0], description=BUILTIN[port][1], source="elenco integrato")
    elif (proto, port) in _load_iana() or ("tcp", port) in _load_iana():
        name, desc = _load_iana().get((proto, port)) or _load_iana()[("tcp", port)]
        out.update(name=name, description=desc, source="registro IANA")
    elif port in ics.PORT_NAMES:
        out.update(name=ics.PORT_NAMES[port], description="Protocollo industriale (porta tipica).", source="elenco integrato")
    elif port >= 49152:
        out.update(name="porta dinamica", description="Intervallo delle porte temporanee/dinamiche: di solito lato client o servizi senza porta fissa.", source="intervallo")
    return out


def update_iana(opener=urllib.request.urlopen) -> int:
    """Scarica l'elenco ufficiale IANA (solo su richiesta dell'analista). Restituisce il numero di porte caricate."""
    global _iana
    req = urllib.request.Request(IANA_URL, headers={"User-Agent": "Pcap_Analyzer_AI"})
    with opener(req, timeout=30) as res:
        data = res.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or not data.startswith(b"Service Name,Port Number"):
        raise ValueError("Risposta inattesa dal registro IANA")
    IANA_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = IANA_FILE.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(IANA_FILE)
    _iana = None
    return len(_load_iana())
