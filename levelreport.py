"""Analisi approfondita di UN livello alla volta (L2, L3, L4, L7, più Zeek se c'è) e correlazione fra i livelli.

Ogni analisi è deterministica (SQL sui dati, nessuna IA) e produce una struttura salvabile:
  {level, title, source, at, packets, stats:[{label,value}], sections:[{title, kind: table|bars|series|text, columns, rows, note}],
   findings:[{severity, title, detail, hosts, macs, ports}], peaks:[{from,to,n}], digest: testo compatto per l'IA}
I dati vengono da packets.duckdb se il livello (e il contesto che serve) è caricato; altrimenti da una scansione temporanea del solo livello richiesto
(`context_levels`), che si cancella a fine lavoro: nulla resta caricato. Il modulo non conosce HTTP: lo usa levelreport_api.py.
"""
from __future__ import annotations

import json
import math
import re
import shutil
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import duckdb

import layers
import ports

LEVELS = ["L2", "L3", "L4", "L7"]
TITLES = {"L2": "Livello 2 · Ethernet, VLAN, ARP", "L3": "Livello 3 · IP, TTL, ICMP", "L4": "Livello 4 · porte, flag TCP/UDP, flussi",
          "L7": "Livello 7 · payload e applicazioni", "ZEEK": "Zeek · log applicativi"}
# Livelli da leggere (oltre a quello richiesto) perché l'analisi abbia host e porte: L4 senza IP non dice chi, L7 senza IP e porte non dice dove.
CONTEXT = {"L2": ["L2"], "L3": ["L3"], "L4": ["L3", "L4"], "L7": ["L3", "L4", "L7"]}
SEV_ORDER = {"critica": 0, "alta": 1, "media": 2, "bassa": 3, "info": 4}
ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN 802.1Q", 0x88CC: "LLDP", 0x8809: "LACP", 0x88A8: "QinQ 802.1ad", 0x8847: "MPLS",
              0x8863: "PPPoE (scoperta)", 0x8864: "PPPoE (dati)", 0x88F7: "PTP", 0x8892: "PROFINET", 0x88E1: "HomePlug", 0x0842: "Wake-on-LAN", 0x22F0: "AVB",
              0x9100: "QinQ (vecchio)", 0x0600: "XNS", 0x6003: "DECnet", 0x8035: "RARP", 0x88B5: "Ethernet sperimentale", 0x9000: "Loopback"}
ICMP_TYPES = {0: "echo reply", 3: "destinazione irraggiungibile", 4: "source quench", 5: "redirect", 8: "echo request", 9: "router advertisement", 10: "router solicitation",
              11: "TTL scaduto", 12: "errore di parametro", 13: "timestamp request", 14: "timestamp reply", 17: "address mask request", 18: "address mask reply",
              128: "echo request (v6)", 129: "echo reply (v6)", 133: "router solicitation (v6)", 134: "router advertisement (v6)", 135: "neighbor solicitation (v6)",
              136: "neighbor advertisement (v6)", 137: "redirect (v6)", 1: "destinazione irraggiungibile (v6)", 2: "pacchetto troppo grande (v6)"}
FLAGS = [("FIN", 1), ("SYN", 2), ("RST", 4), ("PSH", 8), ("ACK", 16), ("URG", 32), ("ECE", 64), ("CWR", 128)]
CLEARTEXT = {21: "FTP", 23: "Telnet", 25: "SMTP", 69: "TFTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP", 389: "LDAP", 512: "rexec", 513: "rlogin", 514: "rsh", 1433: "MSSQL",
             3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
RISKY = {23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 27017: "MongoDB",
         9200: "Elasticsearch", 5985: "WinRM", 5986: "WinRM (TLS)", 2375: "Docker API", 11211: "memcached", 502: "Modbus", 102: "S7", 47808: "BACnet", 20000: "DNP3"}
BACKDOOR = {4444: "Metasploit (predefinita)", 31337: "Back Orifice / elite", 1337: "porta «elite»", 6666: "IRC/backdoor", 6667: "IRC", 12345: "NetBus", 5555: "ADB/backdoor",
            9001: "Tor/backdoor", 8888: "alternativa HTTP", 1234: "backdoor generica", 2222: "SSH alternativo", 4443: "TLS alternativo", 6000: "X11"}
BCAST = "ff:ff:ff:ff:ff:ff"


# ---------------------------------------------------------------- contesto di lavoro
class Ctx:
    """Connessione ai dati (packets.duckdb del caso o di una scansione temporanea) con piccoli aiuti: nessuna sezione deve poter fermare le altre."""

    def __init__(self, db, tabs: set, st, zeek=None, source: str = ""):
        self.db, self.tabs, self.st, self.zeek, self.source = db, tabs, st, zeek, source
        self.errors: list[str] = []

    def q(self, sql: str, params=None) -> list:
        try:
            return self.db.execute(sql, params or []).fetchall()
        except duckdb.Error as exc:
            self.errors.append(str(exc)[:160])
            return []

    def one(self, sql: str, params=None):
        rows = self.q(sql, params)
        return rows[0] if rows else None

    def has(self, *names) -> bool:
        return all(n in self.tabs for n in names)

    def zone(self, ip) -> str:
        if not ip:
            return ""
        if self.st.is_mine(ip):
            return "mio"
        return "esterno" if self.st.is_external(ip) else "altro"


def fmt_bytes(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return "-"


def hms(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) if ts else "-"


def table(title, columns, rows, note="") -> dict:
    return {"title": title, "kind": "table", "columns": columns, "rows": [[("" if v is None else v) for v in r] for r in rows], "note": note}


def bars(title, rows, note="", fmt="") -> dict:
    return {"title": title, "kind": "bars", "rows": [[str(a), int(b or 0)] for a, b in rows], "note": note, "fmt": fmt}


def finding(sev, title, detail, hosts=(), macs=(), ports_=()) -> dict:
    return {"severity": sev, "title": title, "detail": detail, "hosts": list(dict.fromkeys(hosts))[:8], "macs": list(dict.fromkeys(macs))[:6],
            "ports": sorted({int(p) for p in ports_ if p is not None})[:8]}


def peaks_of(c: Ctx, where: str = "TRUE", source: str = "base", ts_col: str = "base.ts", bins: int = 120) -> list[dict]:
    """Intervalli in cui l'attività supera media + 3 deviazioni standard (al massimo 4): servono a far coincidere i picchi dei diversi livelli."""
    span = c.one("SELECT min(ts), max(ts) FROM base")
    if not span or span[0] is None or span[1] is None or span[1] <= span[0]:
        return []
    lo, hi = span
    step = (hi - lo) / bins
    rows = c.q(f"SELECT least(floor(({ts_col} - ?) / ?), {bins - 1})::INT b, count(*) FROM {source} WHERE {where} GROUP BY 1", [lo, step])
    counts = [0] * bins
    for b, n in rows:
        counts[b] = n
    mean = sum(counts) / bins
    sd = math.sqrt(sum((x - mean) ** 2 for x in counts) / bins)
    if sd == 0:
        return []
    top = sorted(((n, i) for i, n in enumerate(counts) if n > mean + 3 * sd and n >= 20), reverse=True)[:4]
    return [{"from": lo + i * step, "to": lo + (i + 1) * step, "n": n, "factor": round(n / mean, 1) if mean else 0} for n, i in sorted(top, key=lambda t: t[1])]


def series_of(c: Ctx, title: str, where: str, source: str = "base", bins: int = 60) -> dict | None:
    span = c.one("SELECT min(ts), max(ts) FROM base")
    if not span or span[0] is None or span[1] is None:
        return None
    lo, hi = span
    step = max((hi - lo) / bins, 1e-6)
    counts = [0] * bins
    for b, n in c.q(f"SELECT least(floor((base.ts - ?) / ?), {bins - 1})::INT, count(*) FROM {source} WHERE {where} GROUP BY 1", [lo, step]):
        counts[b] = n
    if not any(counts):
        return None
    return {"title": title, "kind": "series", "start": lo, "step": step, "values": counts, "note": ""}


def finish(res: dict, c: Ctx) -> dict:
    res["findings"].sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    res["digest"] = digest(res)
    if c.errors:
        res["warnings"] = sorted(set(c.errors))[:5]
    return res


def digest(res: dict, limit: int = 5200) -> str:
    """Testo compatto per l'IA: statistiche, problemi trovati e le prime righe delle tabelle. Ogni riga è un fatto autonomo (IP, porta e servizio insieme)."""
    out = [f"{res['title']} · {res.get('packets', 0)} pacchetti · dati da: {res.get('source', '')}"]
    out += [f"- {s['label']}: {s['value']}" for s in res["stats"]]
    if res["findings"]:
        out.append("PROBLEMI TROVATI DALL'ANALISI:")
        out += [f"- [{f['severity']}] {f['title']}: {f['detail']}" for f in res["findings"][:18]]
    for sec in res["sections"]:
        if sec["kind"] == "table" and sec["rows"]:
            out.append(f"{sec['title'].upper()}:")
            out += ["- " + " | ".join(str(x) for x in r) for r in sec["rows"][:6]]
        elif sec["kind"] == "bars" and sec["rows"]:
            out.append(f"{sec['title'].upper()}: " + "; ".join(f"{a} {b}" for a, b in sec["rows"][:8]))
    if res.get("peaks"):
        out.append("PICCHI DI ATTIVITÀ: " + "; ".join(f"{hms(p['from'])[11:19]}–{hms(p['to'])[11:19]} ×{p['factor']}" for p in res["peaks"]))
    return "\n".join(out)[:limit]


def base_stats(c: Ctx, res: dict) -> None:
    r = c.one("SELECT count(*), min(ts), max(ts), sum(length) FROM base")
    if r and r[0]:
        res["packets"] = r[0]
        dur = (r[2] - r[1]) if r[1] is not None and r[2] is not None else 0
        res["stats"] += [{"label": "Pacchetti nel file", "value": f"{r[0]:,}".replace(",", ".")}, {"label": "Periodo", "value": f"{hms(r[1])} → {hms(r[2])} ({dur:.0f} s)"},
                         {"label": "Byte totali", "value": fmt_bytes(r[3])}]


# ---------------------------------------------------------------- livello 2
def level2(c: Ctx) -> dict:
    res = {"level": "L2", "title": TITLES["L2"], "stats": [], "sections": [], "findings": [], "peaks": [], "packets": 0}
    base_stats(c, res)
    if not c.has("l2"):
        res["findings"].append(finding("info", "Livello 2 non disponibile", "Nessun dato di livello 2 in questa cattura."))
        return finish(res, c)
    n, macs, bcast, mcast, vl, arp = c.one(
        f"SELECT count(*), count(DISTINCT eth_src), count(*) FILTER (WHERE eth_dst = '{BCAST}'), "
        "count(*) FILTER (WHERE eth_dst LIKE '01:%' OR eth_dst LIKE '33:33:%'), count(DISTINCT vlan), count(*) FILTER (WHERE arp_op IS NOT NULL) FROM l2") or (0,) * 6
    allmacs = (c.one("SELECT count(*) FROM (SELECT eth_src m FROM l2 UNION SELECT eth_dst FROM l2) WHERE m IS NOT NULL") or [0])[0]
    res["stats"] += [{"label": "Frame di livello 2", "value": f"{n:,}".replace(",", ".")}, {"label": "MAC distinti (mittenti / totali)", "value": f"{macs} / {allmacs}"},
                     {"label": "Broadcast", "value": f"{bcast:,} ({bcast * 100 // max(n, 1)}%)".replace(",", ".")}, {"label": "Multicast", "value": f"{mcast:,}".replace(",", ".")},
                     {"label": "VLAN distinte", "value": vl}, {"label": "Frame ARP", "value": f"{arp:,}".replace(",", ".")}]
    s = series_of(c, "Frame di livello 2 nel tempo", "TRUE", "l2 JOIN base ON base.frame = l2.frame")
    if s:
        res["sections"].append(s)
    res["peaks"] = peaks_of(c, "TRUE", "l2 JOIN base ON base.frame = l2.frame")
    rows = c.q("SELECT eth_src, count(*) n, sum(base.length) b, count(DISTINCT eth_dst) d, min(base.ts), max(base.ts) FROM l2 JOIN base ON base.frame = l2.frame "
               "WHERE eth_src IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15")
    local_bit = lambda m: "sì" if m and m[1] in "26ae" else ""  # noqa: E731 - bit «amministrato localmente»: indirizzo casuale/virtuale
    res["sections"].append(table("MAC più attivi come mittenti", ["MAC", "Frame", "Byte", "Destinatari", "Primo", "Ultimo", "Casuale/virtuale"],
                                 [(m, n, fmt_bytes(b), d, hms(lo)[11:19], hms(hi)[11:19], local_bit(m)) for m, n, b, d, lo, hi in rows]))
    rows = c.q("SELECT eth_dst, count(*) FROM l2 WHERE eth_dst IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10")
    res["sections"].append(table("MAC più contattati", ["MAC destinatario", "Frame"], rows))
    rows = c.q("SELECT ethertype, count(*) FROM l2 WHERE ethertype IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 14")
    if rows:
        res["sections"].append(bars("Protocolli di livello 2 (EtherType)", [(ETHERTYPES.get(a, f"0x{a:04x}"), b) for a, b in rows]))
        odd = [(a, b) for a, b in rows if a not in ETHERTYPES]
        if odd:
            res["findings"].append(finding("bassa", "EtherType sconosciuti", "Frame con tipi non comuni: " + ", ".join(f"0x{a:04x} ({b})" for a, b in odd[:5]) + ". Possono essere protocolli proprietari o traffico costruito."))
        for a, b in rows:
            if a in (0x88A8, 0x9100):
                res["findings"].append(finding("media", "VLAN impilate (QinQ)", f"{b} frame con doppia etichetta VLAN: normale tra provider, sospetto su una rete locale (VLAN hopping)."))
    rows = c.q("SELECT vlan, count(*), count(DISTINCT eth_src) FROM l2 WHERE vlan IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 20")
    if rows:
        res["sections"].append(table("VLAN", ["VLAN", "Frame", "MAC distinti"], rows))
    # ARP
    if arp:
        rq, rp, gr = c.one("SELECT count(*) FILTER (WHERE arp_op = 1), count(*) FILTER (WHERE arp_op = 2), count(*) FILTER (WHERE arp_spa = arp_tpa) FROM l2 WHERE arp_op IS NOT NULL") or (0, 0, 0)
        res["stats"].append({"label": "ARP richieste / risposte / gratuiti", "value": f"{rq} / {rp} / {gr}"})
        if rp > 20 and rq * 3 < rp:
            res["findings"].append(finding("alta", "Molte risposte ARP senza richieste", f"{rp} risposte contro {rq} richieste: tipico dell'ARP spoofing/poisoning (risposte non sollecitate)."))
        if gr > 50:
            res["findings"].append(finding("media", "Raffica di ARP gratuiti", f"{gr} annunci ARP gratuiti (mittente = destinazione): failover legittimo oppure tentativo di sostituirsi a un host."))
        scanners = c.q("SELECT arp_sha, count(DISTINCT arp_tpa) t, count(*) n, any_value(arp_spa) FROM l2 WHERE arp_op = 1 GROUP BY 1 HAVING count(DISTINCT arp_tpa) >= 30 ORDER BY 2 DESC LIMIT 8")
        if scanners:
            res["sections"].append(table("Chi chiede «chi ha» molti indirizzi (scansione ARP)", ["MAC", "IP richiesti", "Richieste", "IP del mittente"], scanners))
            for m, t, n, ip in scanners[:3]:
                res["findings"].append(finding("alta" if t >= 200 else "media", "Scansione ARP", f"{m} ({ip or 'IP n/d'}) ha chiesto {t} indirizzi diversi con {n} richieste: ricerca degli host attivi nella rete locale.",
                                               hosts=[ip] if ip else [], macs=[m]))
        multi = c.q("SELECT arp_spa, count(DISTINCT arp_sha) k, string_agg(DISTINCT arp_sha, ', ') FROM l2 WHERE arp_op IN (1, 2) AND arp_spa IS NOT NULL AND arp_spa <> '0.0.0.0' "
                    "GROUP BY 1 HAVING count(DISTINCT arp_sha) > 1 ORDER BY 2 DESC LIMIT 10")
        if multi:
            res["sections"].append(table("Indirizzi IP annunciati da più MAC (conflitto o spoofing)", ["IP", "MAC diversi", "MAC"], multi))
            for ip, k, ms in multi[:4]:
                res["findings"].append(finding("alta", "Un IP annunciato da più MAC", f"{ip} compare con {k} MAC diversi ({ms[:90]}): conflitto di indirizzi o ARP spoofing.", hosts=[ip], macs=ms.split(", ")))
        many = c.q("SELECT arp_sha, count(DISTINCT arp_spa) k, string_agg(DISTINCT arp_spa, ', ') FROM l2 WHERE arp_op = 2 AND arp_spa IS NOT NULL GROUP BY 1 HAVING count(DISTINCT arp_spa) > 3 "
                   "ORDER BY 2 DESC LIMIT 8")
        if many:
            res["sections"].append(table("MAC che rispondono per molti IP (router, proxy ARP o spoofing)", ["MAC", "IP annunciati", "Elenco"], [(m, k, ips[:80]) for m, k, ips in many]))
            for m, k, ips in many[:3]:
                res["findings"].append(finding("media", "Un MAC risponde per molti IP", f"{m} annuncia {k} indirizzi IP ({ips[:70]}): può essere il router o un proxy ARP, ma è anche la firma di un host che si finge altri.",
                                               macs=[m], hosts=ips.split(", ")[:4]))
        res["sections"].append(table("Associazioni IP–MAC viste in ARP", ["IP", "MAC", "Annunci"],
                                     c.q("SELECT arp_spa, arp_sha, count(*) FROM l2 WHERE arp_op IN (1, 2) AND arp_spa IS NOT NULL AND arp_spa <> '0.0.0.0' GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 25")))
    # inondazioni e anomalie
    if n and bcast * 100 // max(n, 1) >= 30 and bcast > 500:
        res["findings"].append(finding("media", "Quota alta di broadcast", f"{bcast} frame broadcast su {n} ({bcast * 100 // n}%): tempesta di broadcast, scoperta di rete molto attiva o scansione."))
    if macs > 1000:
        res["findings"].append(finding("alta", "Moltissimi MAC mittente", f"{macs} MAC mittenti diversi: possibile MAC flooding (saturazione della tabella dello switch) o cattura di una rete molto grande."))
    rnd = c.one("SELECT count(DISTINCT eth_src) FROM l2 WHERE substr(eth_src, 2, 1) IN ('2', '6', 'a', 'e')")
    if rnd and rnd[0]:
        res["stats"].append({"label": "MAC casuali o virtuali", "value": rnd[0]})
    for et, name, why in ((0x88CC, "LLDP", "annunci di dispositivi di rete: rivelano modelli e porte"), (0x8809, "LACP", "aggregazione di porte"), (0x88F7, "PTP", "sincronizzazione dell'orologio")):
        k = (c.one("SELECT count(*) FROM l2 WHERE ethertype = ?", [et]) or [0])[0]
        if k:
            res["findings"].append(finding("info", f"{name} presente", f"{k} frame {name}: {why}."))
    stp = (c.one("SELECT count(*) FROM l2 WHERE eth_dst = '01:80:c2:00:00:00'") or [0])[0]
    if stp:
        res["findings"].append(finding("info", "Spanning Tree (STP)", f"{stp} frame BPDU: cambi di topologia o root bridge non autorizzati si vedono qui."))
    wif = c.one("SELECT count(*) FROM wifi") if c.has("wifi") else None
    if wif and wif[0]:
        res["stats"].append({"label": "Frame Wi-Fi", "value": wif[0]})
        res["findings"].append(finding("info", "Cattura Wi-Fi", f"{wif[0]} frame 802.11: la scheda «Wi-Fi» mostra reti, client e deautenticazioni."))
    res["source"] = c.source
    return finish(res, c)


# ---------------------------------------------------------------- livello 3
def initial_ttl(t) -> int:
    return next((x for x in (32, 64, 128, 255) if t <= x), 255)


OS_OF = {64: "Linux/macOS/Android/IoT", 128: "Windows", 255: "router/apparati di rete", 32: "sistemi datati"}


def level3(c: Ctx) -> dict:
    res = {"level": "L3", "title": TITLES["L3"], "stats": [], "sections": [], "findings": [], "peaks": [], "packets": 0}
    base_stats(c, res)
    if not c.has("l3"):
        res["findings"].append(finding("info", "Livello 3 non disponibile", "Nessun dato IP in questa cattura."))
        return finish(res, c)
    j = "l3 JOIN base ON base.frame = l3.frame"
    n, hosts, b = c.one(f"SELECT count(*), count(DISTINCT src_ip), sum(base.length) FROM {j} WHERE src_ip IS NOT NULL") or (0, 0, 0)
    allh = (c.one("SELECT count(*) FROM (SELECT src_ip h FROM l3 UNION SELECT dst_ip FROM l3) WHERE h IS NOT NULL") or [0])[0]
    v6 = (c.one("SELECT count(*) FROM l3 WHERE src_ip LIKE '%:%'") or [0])[0]
    res["stats"] += [{"label": "Pacchetti IP", "value": f"{n:,}".replace(",", ".")}, {"label": "Byte IP", "value": fmt_bytes(b)}, {"label": "Host distinti (mittenti / totali)", "value": f"{hosts} / {allh}"},
                     {"label": "IPv6", "value": f"{v6:,} pacchetti".replace(",", ".")}]
    s = series_of(c, "Pacchetti IP nel tempo", "l3.src_ip IS NOT NULL", j)
    if s:
        res["sections"].append(s)
    res["peaks"] = peaks_of(c, "l3.src_ip IS NOT NULL", j)
    res["sections"].append(table("Protocolli IP", ["Protocollo", "Pacchetti", "Byte"],
                                 [(t, k, fmt_bytes(y)) for t, k, y in c.q(f"SELECT coalesce(transport, '?'), count(*), sum(base.length) FROM {j} WHERE src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12")]))
    # host principali
    rows = c.q(f"SELECT src_ip, count(*) n, sum(base.length) b, count(DISTINCT dst_ip) d, min(base.ts), max(base.ts) FROM {j} WHERE src_ip IS NOT NULL GROUP BY 1 ORDER BY 3 DESC LIMIT 15")
    recv = dict(c.q(f"SELECT dst_ip, sum(base.length) FROM {j} WHERE dst_ip IS NOT NULL GROUP BY 1"))
    res["sections"].append(table("Host che inviano più dati", ["IP", "Zona", "Pacchetti", "Byte inviati", "Byte ricevuti", "Destinatari", "Primo", "Ultimo"],
                                 [(ip, c.zone(ip), k, fmt_bytes(y), fmt_bytes(recv.get(ip, 0)), d, hms(lo)[11:19], hms(hi)[11:19]) for ip, k, y, d, lo, hi in rows]))
    for ip, k, y, d, lo, hi in rows[:6]:
        got = recv.get(ip, 0) or 0
        if c.zone(ip) == "mio" and y > 5_000_000 and y > 10 * max(got, 1):
            peers = c.q(f"SELECT dst_ip, sum(base.length) FROM {j} WHERE src_ip = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 3", [ip])
            ext = [p for p, _ in peers if c.zone(p) == "esterno"]
            if ext:
                res["findings"].append(finding("media", "Invio di dati molto sbilanciato verso l'esterno", f"{ip} ha inviato {fmt_bytes(y)} e ricevuto {fmt_bytes(got)}; destinatari principali: "
                                               + ", ".join(f"{p} ({fmt_bytes(x)})" for p, x in peers) + ". Può essere un backup o un'esfiltrazione: va verificato.", hosts=[ip, *ext]))
    res["sections"].append(table("Conversazioni principali", ["Da", "A", "Pacchetti", "Byte", "Protocollo"],
                                 [(a, b2, k, fmt_bytes(y), t) for a, b2, k, y, t in c.q(f"SELECT src_ip, dst_ip, count(*), sum(base.length), mode(transport) FROM {j} "
                                                                                       "WHERE src_ip IS NOT NULL GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 15")]))
    fan = c.q(f"SELECT src_ip, count(DISTINCT dst_ip) d, count(*) FROM {j} WHERE src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10")
    res["sections"].append(table("Host che contattano più destinazioni", ["IP", "Zona", "Destinazioni", "Pacchetti"], [(ip, c.zone(ip), d, k) for ip, d, k in fan]))
    for ip, d, k in fan[:5]:
        if d >= 100:
            res["findings"].append(finding("alta" if d >= 1000 else "media", "Un host contatta moltissimi indirizzi", f"{ip} ({c.zone(ip)}) ha inviato pacchetti a {d} indirizzi IP diversi: scansione di rete, worm o servizio di scoperta.", hosts=[ip]))
    fin = c.q(f"SELECT dst_ip, count(DISTINCT src_ip) s, count(*) FROM {j} WHERE dst_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 8")
    res["sections"].append(table("Host contattati da più mittenti", ["IP", "Zona", "Mittenti", "Pacchetti"], [(ip, c.zone(ip), s, k) for ip, s, k in fin]))
    ext = c.q(f"SELECT dst_ip, count(DISTINCT src_ip), count(*), sum(base.length) FROM {j} WHERE dst_ip IS NOT NULL GROUP BY 1 ORDER BY 4 DESC LIMIT 60")
    ext = [(ip, s, k, y) for ip, s, k, y in ext if c.zone(ip) == "esterno"][:10]
    res["sections"].append(table("Destinazioni esterne con più traffico", ["IP", "Interni che le contattano", "Pacchetti", "Byte"], [(ip, s, k, fmt_bytes(y)) for ip, s, k, y in ext]))
    # TTL
    ttl = c.q("SELECT src_ip, count(*) n, min(ttl), max(ttl), count(DISTINCT ttl), mode(ttl) FROM l3 WHERE ttl IS NOT NULL AND src_ip IS NOT NULL GROUP BY 1 HAVING count(*) >= 5 ORDER BY 2 DESC LIMIT 300")
    if ttl:
        fam: dict = {}
        odd = []
        for ip, k, lo, hi, dist, mo in ttl:
            guess = initial_ttl(mo)
            fam[guess] = fam.get(guess, 0) + 1
            if initial_ttl(lo) != initial_ttl(hi) or (dist > 6 and hi - lo > 8):
                odd.append((ip, k, lo, hi, dist, OS_OF.get(initial_ttl(lo), "?") + " / " + OS_OF.get(initial_ttl(hi), "?")))
        res["sections"].append(bars("Sistema probabile degli host (dal TTL iniziale)", [(f"{OS_OF.get(f, f)} (TTL {f})", n) for f, n in sorted(fam.items(), key=lambda t: -t[1])]))
        if odd:
            res["sections"].append(table("Host con TTL incoerente", ["IP", "Pacchetti", "TTL min", "TTL max", "Valori", "Famiglie"], odd[:12]))
            for ip, k, lo, hi, dist, fm in odd[:4]:
                res["findings"].append(finding("media", "TTL incoerente per lo stesso IP", f"{ip} invia pacchetti con TTL da {lo} a {hi} ({dist} valori, {fm}): più dispositivi dietro lo stesso IP, "
                                               "percorsi diversi o un indirizzo falsificato.", hosts=[ip]))
    low = c.q("SELECT src_ip, count(*) FROM l3 WHERE ttl IS NOT NULL AND ttl <= 5 AND src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 5")
    for ip, k in low:
        if k >= 20:
            res["findings"].append(finding("bassa", "Pacchetti con TTL molto basso", f"{k} pacchetti di {ip} con TTL ≤ 5: traceroute o prove di percorso.", hosts=[ip]))
    # ICMP
    icmp = c.q("SELECT icmp_type, icmp_code, count(*), count(DISTINCT src_ip), count(DISTINCT dst_ip) FROM l3 WHERE transport IN ('icmp', 'icmpv6') AND icmp_type IS NOT NULL GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 15")
    if icmp:
        res["sections"].append(table("ICMP", ["Tipo", "Descrizione", "Codice", "Pacchetti", "Mittenti", "Destinatari"], [(t, ICMP_TYPES.get(t, "altro"), cd, k, s, d) for t, cd, k, s, d in icmp]))
        sweep = c.q("SELECT src_ip, count(DISTINCT dst_ip) d, count(*) FROM l3 WHERE icmp_type IN (8, 128) GROUP BY 1 HAVING count(DISTINCT dst_ip) >= 20 ORDER BY 2 DESC LIMIT 5")
        for ip, d, k in sweep:
            res["findings"].append(finding("media" if d < 200 else "alta", "Ping sweep", f"{ip} ha inviato echo request a {d} indirizzi diversi ({k} pacchetti): ricerca degli host attivi.", hosts=[ip]))
        for ip, k in c.q("SELECT src_ip, count(*) FROM l3 WHERE icmp_type = 5 GROUP BY 1 ORDER BY 2 DESC LIMIT 3"):
            res["findings"].append(finding("media", "ICMP redirect", f"{ip} ha inviato {k} messaggi redirect: se non è il gateway può deviare il traffico (attacco man-in-the-middle).", hosts=[ip]))
        for ip, k in c.q("SELECT dst_ip, count(*) FROM l3 WHERE icmp_type = 3 GROUP BY 1 HAVING count(*) >= 100 ORDER BY 2 DESC LIMIT 3"):
            res["findings"].append(finding("bassa", "Molti «destinazione irraggiungibile»", f"{ip} ha ricevuto {k} messaggi ICMP «irraggiungibile»: ha contattato servizi o host che non rispondono (scansione o malfunzionamento).", hosts=[ip]))
        for ip, k in c.q("SELECT src_ip, count(*) FROM l3 WHERE icmp_type IN (13, 17) GROUP BY 1 ORDER BY 2 DESC LIMIT 3"):
            res["findings"].append(finding("bassa", "ICMP timestamp / address mask", f"{ip}: {k} richieste obsolete usate per profilare i sistemi.", hosts=[ip]))
    # indirizzi particolari
    apipa = c.q("SELECT src_ip, count(*) FROM l3 WHERE src_ip LIKE '169.254.%' GROUP BY 1 ORDER BY 2 DESC LIMIT 5")
    for ip, k in apipa:
        res["findings"].append(finding("bassa", "Indirizzo link-local (APIPA)", f"{ip} usa 169.254.x.x ({k} pacchetti): il DHCP non ha risposto a quell'host.", hosts=[ip]))
    bog = c.q("SELECT dst_ip, count(*) FROM l3 WHERE dst_ip IN ('0.0.0.0') OR dst_ip LIKE '240.%' OR dst_ip LIKE '198.18.%' OR dst_ip LIKE '192.0.2.%' GROUP BY 1 ORDER BY 2 DESC LIMIT 5")
    for ip, k in bog:
        res["findings"].append(finding("bassa", "Destinazione riservata o non instradabile", f"{k} pacchetti verso {ip}: configurazione errata o traffico costruito.", hosts=[ip]))
    spoof = c.q(f"SELECT src_ip, count(*) FROM {j} WHERE src_ip IS NOT NULL AND (src_ip = '0.0.0.0' OR src_ip LIKE '127.%' OR src_ip LIKE '224.%') AND dst_ip <> '255.255.255.255' GROUP BY 1 ORDER BY 2 DESC LIMIT 4")
    for ip, k in spoof:
        if ip != "0.0.0.0" or k > 50:
            res["findings"].append(finding("media", "Mittente impossibile", f"{k} pacchetti con mittente {ip} (loopback/multicast/non specificato): indirizzo falsificato.", hosts=[ip]))
    # host nuovi nel tempo
    newest = c.q("SELECT h, first FROM (SELECT src_ip h, min(base.ts) first FROM l3 JOIN base ON base.frame = l3.frame WHERE src_ip IS NOT NULL GROUP BY 1) ORDER BY 2 DESC LIMIT 8")
    if newest:
        res["sections"].append(table("Ultimi host comparsi", ["IP", "Zona", "Prima apparizione"], [(ip, c.zone(ip), hms(t)) for ip, t in newest]))
    res["source"] = c.source
    return finish(res, c)


# ---------------------------------------------------------------- livello 4
def flag_text(v) -> str:
    return "+".join(n for n, bit in FLAGS if int(v) & bit) or "NULL (nessun flag)"


def service(port, proto="tcp") -> str:
    info = ports.lookup(int(port), proto)
    return info.get("name") or ""


def level4(c: Ctx) -> dict:
    res = {"level": "L4", "title": TITLES["L4"], "stats": [], "sections": [], "findings": [], "peaks": [], "packets": 0}
    base_stats(c, res)
    if not c.has("packets") or not c.has("l4"):
        res["findings"].append(finding("info", "Livello 4 non disponibile", "Nessun dato di porte o flag in questa cattura."))
        return finish(res, c)
    p = "packets"
    tcp, udp, syn, synack, rst, fin = c.one(
        f"SELECT count(*) FILTER (WHERE transport = 'tcp'), count(*) FILTER (WHERE transport = 'udp'), count(*) FILTER (WHERE transport = 'tcp' AND (tcp_flags & 18) = 2), "
        f"count(*) FILTER (WHERE transport = 'tcp' AND (tcp_flags & 18) = 18), count(*) FILTER (WHERE transport = 'tcp' AND (tcp_flags & 4) = 4), "
        f"count(*) FILTER (WHERE transport = 'tcp' AND (tcp_flags & 1) = 1) FROM {p}") or (0,) * 6
    flows = (c.one("SELECT count(*) FROM flows WHERE transport IN ('tcp', 'udp')") or [0])[0] if c.has("flows") else 0
    res["stats"] += [{"label": "Pacchetti TCP / UDP", "value": f"{tcp:,} / {udp:,}".replace(",", ".")}, {"label": "Flussi (direzionali)", "value": f"{flows:,}".replace(",", ".")},
                     {"label": "SYN / SYN-ACK", "value": f"{syn:,} / {synack:,}".replace(",", ".")}, {"label": "RST / FIN", "value": f"{rst:,} / {fin:,}".replace(",", ".")}]
    if syn:
        res["stats"].append({"label": "Connessioni TCP riuscite (SYN-ACK su SYN)", "value": f"{min(100, synack * 100 // syn)}%"})
    s = series_of(c, "SYN nel tempo (tentativi di connessione)", "transport = 'tcp' AND (tcp_flags & 18) = 2", "packets JOIN base ON base.frame = packets.frame")
    if s:
        res["sections"].append(s)
    res["peaks"] = peaks_of(c, "transport IN ('tcp', 'udp')", "packets JOIN base ON base.frame = packets.frame")
    # porte
    rows = c.q(f"SELECT dst_port, transport, count(*) n, count(DISTINCT src_ip) s, count(DISTINCT dst_ip) d, sum(length) FROM {p} WHERE transport IN ('tcp', 'udp') AND dst_port IS NOT NULL "
               "GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 20")
    res["sections"].append(table("Porte di destinazione più usate", ["Porta", "Protocollo", "Servizio", "Pacchetti", "Client", "Server", "Byte"],
                                 [(po, t, service(po, t), n, s2, d, fmt_bytes(y)) for po, t, n, s2, d, y in rows]))
    flagrows = c.q(f"SELECT tcp_flags, count(*), count(DISTINCT src_ip) FROM {p} WHERE transport = 'tcp' AND tcp_flags IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 14")
    if flagrows:
        res["sections"].append(table("Combinazioni di flag TCP", ["Flag", "Valore", "Pacchetti", "Mittenti"], [(flag_text(f), f, k, s2) for f, k, s2 in flagrows]))
        for f, k, s2 in flagrows:
            if k >= 10 and (f == 0 or (f & 3) == 3 or (f & 41) == 41 or f in (1, 8)):
                name = {0: "NULL scan", 1: "FIN scan", 8: "PSH senza ACK"}.get(f, "XMAS scan" if (f & 41) == 41 else "SYN+FIN")
                who = [ip for ip, in c.q(f"SELECT src_ip FROM {p} WHERE tcp_flags = ? GROUP BY 1 ORDER BY count(*) DESC LIMIT 3", [f])]
                res["findings"].append(finding("alta", f"Flag anomali: {name}", f"{k} pacchetti con flag {flag_text(f)} da {s2} mittenti ({', '.join(who)}): combinazione che nessuna connessione normale produce; tipica di scansioni furtive.", hosts=who))
    # scansioni
    scans = c.q(f"SELECT src_ip, count(DISTINCT dst_port) np, count(DISTINCT dst_ip) nd, count(*) FILTER (WHERE (tcp_flags & 18) = 2) syns FROM {p} WHERE transport = 'tcp' AND src_ip IS NOT NULL "
                "GROUP BY 1 HAVING count(DISTINCT dst_port) >= 50 OR count(DISTINCT dst_ip) >= 50 ORDER BY 2 DESC LIMIT 10")
    if scans:
        res["sections"].append(table("Sorgenti che provano molte porte o host (TCP)", ["IP", "Zona", "Porte provate", "Host provati", "SYN"], [(ip, c.zone(ip), a, b, k) for ip, a, b, k in scans]))
        for ip, a, b, k in scans[:5]:
            kind = "verticale (molte porte su pochi host)" if a >= b else "orizzontale (poche porte su molti host)"
            res["findings"].append(finding("alta" if a >= 1000 or b >= 500 else "media", "Scansione di porte", f"{ip} ({c.zone(ip)}) ha provato {a} porte su {b} host con {k} SYN: scansione {kind}.", hosts=[ip]))
    udp_scan = c.q(f"SELECT src_ip, count(DISTINCT dst_port), count(DISTINCT dst_ip) FROM {p} WHERE transport = 'udp' AND src_ip IS NOT NULL GROUP BY 1 HAVING count(DISTINCT dst_port) >= 100 ORDER BY 2 DESC LIMIT 4")
    for ip, a, b in udp_scan:
        res["findings"].append(finding("media", "Scansione UDP", f"{ip} ha inviato UDP a {a} porte diverse su {b} host.", hosts=[ip]))
    # SYN flood e RST
    flood = c.q(f"SELECT dst_ip, dst_port, count(*) FILTER (WHERE (tcp_flags & 18) = 2) syn, count(*) FILTER (WHERE (tcp_flags & 18) = 18) sa, count(DISTINCT src_ip) FROM {p} WHERE transport = 'tcp' "
                "GROUP BY 1, 2 HAVING count(*) FILTER (WHERE (tcp_flags & 18) = 2) >= 500 ORDER BY 3 DESC LIMIT 5")
    for ip, po, sy, sa, srcs in flood:
        if sa * 4 < sy:
            res["findings"].append(finding("alta", "Possibile SYN flood", f"{ip}:{po} ({service(po)}) ha ricevuto {sy} SYN da {srcs} sorgenti e risposto a solo {sa}: saturazione delle connessioni o server che non risponde.", hosts=[ip], ports_=[po]))
    rsts = c.q(f"SELECT src_ip, count(*), count(DISTINCT dst_ip) FROM {p} WHERE transport = 'tcp' AND (tcp_flags & 4) = 4 AND src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 6")
    if rsts:
        res["sections"].append(table("Chi invia più RST (connessioni rifiutate o interrotte)", ["IP", "Zona", "RST", "Destinatari"], [(ip, c.zone(ip), k, d) for ip, k, d in rsts]))
        for ip, k, d in rsts[:2]:
            if k >= 500:
                res["findings"].append(finding("bassa", "Molti RST", f"{ip} ha inviato {k} RST a {d} destinatari: porte chiuse raggiunte da scansioni o servizio che rifiuta.", hosts=[ip]))
    # servizi
    ext_hit = c.q(f"SELECT dst_ip, dst_port, count(DISTINCT src_ip), count(*) FROM {p} WHERE transport = 'tcp' AND dst_port IN ({','.join(str(x) for x in RISKY)}) AND (tcp_flags & 18) = 2 "
                  "GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 200")
    exposed = []
    for ip, po, srcs, k in ext_hit:
        if c.zone(ip) == "mio":
            who = c.q(f"SELECT src_ip FROM {p} WHERE dst_ip = ? AND dst_port = ? AND transport = 'tcp' AND (tcp_flags & 18) = 2 GROUP BY 1 ORDER BY count(*) DESC LIMIT 20", [ip, po])
            outside = [s for s, in who if c.zone(s) == "esterno"]
            if outside:
                exposed.append((ip, po, RISKY[po], len(outside), k))
    if exposed:
        res["sections"].append(table("Servizi sensibili contattati da indirizzi esterni", ["Server", "Porta", "Servizio", "Client esterni", "SYN"], exposed[:12]))
        for ip, po, name, ne, k in exposed[:5]:
            res["findings"].append(finding("alta" if po in (3389, 445, 23, 5900, 2375, 6379, 27017, 9200) else "media", f"{name} raggiunto dall'esterno", f"{ip}:{po} ({name}) riceve connessioni da {ne} indirizzi esterni ({k} SYN): se non è voluto è un servizio esposto a Internet.", hosts=[ip], ports_=[po]))
    if c.q(f"SELECT 1 FROM {p} WHERE transport = 'tcp' LIMIT 1"):
        mine = c.q(f"SELECT src_port, count(*), count(DISTINCT src_ip) FROM {p} WHERE transport = 'tcp' AND src_port IN ({','.join(str(x) for x in CLEARTEXT)}) AND (tcp_flags & 18) = 18 GROUP BY 1 ORDER BY 2 DESC LIMIT 12")
        if mine:
            res["sections"].append(table("Servizi in chiaro che hanno risposto (SYN-ACK)", ["Porta", "Servizio", "Risposte", "Server"], [(po, CLEARTEXT.get(po, ""), k, d) for po, k, d in mine]))
            enc = [m for m in mine if m[0] in (21, 23, 25, 110, 143, 161, 389, 512, 513, 514, 5900, 69)]
            if enc:
                res["findings"].append(finding("media", "Protocolli senza cifratura in uso", "Servizi che trasportano credenziali o dati in chiaro: " + ", ".join(f"{CLEARTEXT[m[0]]} ({m[0]}, {m[2]} server)" for m in enc[:6]) + ".", ports_=[m[0] for m in enc]))
    bd = c.q(f"SELECT dst_ip, dst_port, count(*), count(DISTINCT src_ip) FROM {p} WHERE transport = 'tcp' AND dst_port IN ({','.join(str(x) for x in BACKDOOR)}) AND (tcp_flags & 18) = 2 GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 6")
    for ip, po, k, s2 in bd:
        if k >= 3:
            res["findings"].append(finding("media", "Porta tipica di backdoor", f"{k} tentativi verso {ip}:{po} ({BACKDOOR[po]}) da {s2} sorgenti: porta usata da strumenti di attacco; va confrontata con il servizio reale.", hosts=[ip], ports_=[po]))
    # flussi
    if c.has("flows"):
        rows = c.q("SELECT src_ip, dst_ip, src_port, dst_port, transport, packets, bytes, last_ts - first_ts FROM flows WHERE transport IN ('tcp', 'udp') ORDER BY bytes DESC LIMIT 15")
        res["sections"].append(table("Flussi più pesanti", ["Da", "A", "Porta d'origine", "Porta di destinazione", "Proto", "Pacchetti", "Byte", "Durata (s)"],
                                     [(a, b, sp, dp, t, k, fmt_bytes(y), round(d or 0)) for a, b, sp, dp, t, k, y, d in rows]))
        rows = c.q("SELECT src_ip, dst_ip, dst_port, transport, packets, last_ts - first_ts d FROM flows WHERE transport IN ('tcp', 'udp') AND last_ts - first_ts > 3600 ORDER BY d DESC LIMIT 8")
        if rows:
            res["sections"].append(table("Flussi di lunga durata (oltre un'ora)", ["Da", "A", "Porta", "Proto", "Pacchetti", "Durata (min)"], [(a, b, po, t, k, round(d / 60)) for a, b, po, t, k, d in rows]))
        # trasmissioni regolari: candidati beaconing
        keys = c.q(f"SELECT src_ip, dst_ip, dst_port, count(*) n FROM {p} WHERE transport IN ('tcp', 'udp') AND src_ip IS NOT NULL AND dst_port IS NOT NULL AND (transport = 'udp' OR (tcp_flags & 18) = 2 OR length < 200) "
                   "GROUP BY 1, 2, 3 HAVING count(*) BETWEEN 15 AND 20000 ORDER BY 4 DESC LIMIT 150")
        beacons = []
        for ip, dst, po, k in keys:
            if c.zone(ip) == "esterno":
                continue
            ts = [r[0] for r in c.q(f"SELECT ts FROM {p} WHERE src_ip = ? AND dst_ip = ? AND dst_port = ? ORDER BY ts LIMIT 400", [ip, dst, po])]
            gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
            if len(gaps) >= 14:
                m = sum(gaps) / len(gaps)
                sd = math.sqrt(sum((g - m) ** 2 for g in gaps) / len(gaps))
                if m >= 1 and sd / m < 0.15:
                    beacons.append((ip, dst, po, service(po), k, round(m, 1), round(sd / m, 2)))
        if beacons:
            res["sections"].append(table("Comunicazioni a intervalli regolari (possibile beaconing)", ["Da", "A", "Porta", "Servizio", "Pacchetti", "Intervallo (s)", "Variabilità"], beacons[:10]))
            for ip, dst, po, name, k, m, v in beacons[:3]:
                sev = "media" if c.zone(dst) == "esterno" else "bassa"
                res["findings"].append(finding(sev, "Comunicazione periodica", f"{ip} → {dst}:{po} ({name or 'servizio non noto'}) ogni {m} s con variabilità {v} ({k} pacchetti): ritmo da programma automatico, "
                                               + ("verso l'esterno: possibile comando e controllo." if sev == "media" else "interno: probabile polling di servizio."), hosts=[ip, dst], ports_=[po]))
    udp = c.q(f"SELECT dst_port, count(*), count(DISTINCT src_ip), count(DISTINCT dst_ip) FROM {p} WHERE transport = 'udp' AND dst_port IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12")
    if udp:
        res["sections"].append(table("Porte UDP più usate", ["Porta", "Servizio", "Pacchetti", "Client", "Server"], [(po, service(po, "udp"), k, s2, d) for po, k, s2, d in udp]))
    eph = c.one(f"SELECT count(*) FILTER (WHERE dst_port >= 49152 AND src_port >= 49152), count(*) FROM {p} WHERE transport IN ('tcp', 'udp') AND dst_port IS NOT NULL")
    if eph and eph[1] and eph[0] * 100 // eph[1] >= 30:
        res["findings"].append(finding("media", "Traffico tra porte alte", f"{eph[0] * 100 // eph[1]}% dei pacchetti va da una porta temporanea a un'altra porta temporanea: tipico di peer-to-peer, tunnel o servizi su porte non standard.", ))
    res["source"] = c.source
    return finish(res, c)


# ---------------------------------------------------------------- livello 7
PROTO_SQL = """CASE
  WHEN payload_head LIKE 'GET %' OR payload_head LIKE 'POST %' OR payload_head LIKE 'HEAD %' OR payload_head LIKE 'PUT %' OR payload_head LIKE 'DELETE %' OR payload_head LIKE 'OPTIONS %' THEN 'HTTP richiesta'
  WHEN payload_head LIKE 'HTTP/1.%' THEN 'HTTP risposta'
  WHEN payload_head LIKE 'SSH-%' THEN 'SSH (banner)'
  WHEN payload_head LIKE 'EHLO%' OR payload_head LIKE 'HELO%' OR payload_head LIKE 'MAIL FROM%' OR payload_head LIKE '220 %' THEN 'SMTP/FTP (saluto)'
  WHEN payload_head LIKE 'USER %' OR payload_head LIKE 'PASS %' THEN 'Credenziali in chiaro (FTP/POP3)'
  WHEN payload_head LIKE '+OK%' THEN 'POP3'
  WHEN payload_head LIKE '* OK%' THEN 'IMAP'
  WHEN payload_head LIKE 'INVITE sip:%' OR payload_head LIKE 'REGISTER sip:%' OR payload_head LIKE 'SIP/2.0%' THEN 'SIP'
  WHEN payload_head LIKE 'MZ%' THEN 'Eseguibile Windows (MZ)'
  WHEN payload_head LIKE '.ELF%' THEN 'Eseguibile Linux (ELF)'
  WHEN payload_head LIKE 'PK..%' THEN 'Archivio ZIP/Office'
  WHEN payload_head LIKE '%PDF-%' THEN 'PDF'
  WHEN payload_head LIKE '#!%' THEN 'Script con shebang'
  WHEN payload_head LIKE '-----BEGIN%' THEN 'Chiave o certificato PEM'
  WHEN payload_head LIKE '.SMB%' OR payload_head LIKE '%SMB%' THEN 'SMB'
  WHEN payload_head LIKE 'RFB 00%' THEN 'VNC'
  WHEN regexp_matches(payload_head, '^[A-Za-z0-9+/=]{48,}$') THEN 'Testo base64'
  ELSE NULL END"""
PLAIN_PORTS = (20, 21, 23, 25, 80, 110, 143, 161, 389, 8080, 8000)
WEB_PORTS = (80, 8080, 8000, 8008, 8888, 3128)


def level7(c: Ctx) -> dict:
    res = {"level": "L7", "title": TITLES["L7"], "stats": [], "sections": [], "findings": [], "peaks": [], "packets": 0}
    base_stats(c, res)
    if not c.has("l7"):
        res["findings"].append(finding("info", "Livello 7 non disponibile", "Nessun dato di payload in questa cattura."))
        return finish(res, c)
    have_ip = c.has("packets")
    ipcols = "src_ip, dst_ip," if have_ip else "'' AS src_ip, '' AS dst_ip,"
    j = "l7 JOIN base ON base.frame = l7.frame" + (" JOIN packets ON packets.frame = l7.frame" if have_ip else "")
    n, tot, avg, ent, pr = c.one("SELECT count(*) FILTER (WHERE payload_len > 0), sum(payload_len), avg(payload_len) FILTER (WHERE payload_len > 0), avg(entropy), avg(printable) FILTER (WHERE payload_len > 0) FROM l7") or (0,) * 5
    hi = (c.one("SELECT count(*) FROM l7 WHERE entropy >= 7.2") or [0])[0]
    uniq = (c.one("SELECT count(DISTINCT payload_sha) FROM l7 WHERE payload_len > 0") or [0])[0]
    res["stats"] += [{"label": "Pacchetti con payload", "value": f"{n:,}".replace(",", ".")}, {"label": "Byte di payload", "value": fmt_bytes(tot)},
                     {"label": "Lunghezza media", "value": f"{avg or 0:.0f} byte"}, {"label": "Entropia media (0-8)", "value": f"{ent or 0:.2f}"},
                     {"label": "Testo leggibile (media)", "value": f"{(pr or 0) * 100:.0f}%"}, {"label": "Alta entropia (≥7.2: cifrato o compresso)", "value": f"{hi:,} ({hi * 100 // max(n, 1)}%)".replace(",", ".")},
                     {"label": "Payload distinti", "value": f"{uniq:,}".replace(",", ".")}]
    s = series_of(c, "Byte di payload nel tempo (pacchetti con dati)", "l7.payload_len > 0", "l7 JOIN base ON base.frame = l7.frame")
    if s:
        res["sections"].append(s)
    res["peaks"] = peaks_of(c, "l7.payload_len > 0", "l7 JOIN base ON base.frame = l7.frame")
    res["sections"].append(bars("Dimensione del payload", [(lab, k) for lab, k in c.q(
        "SELECT CASE WHEN payload_len < 16 THEN '1-15' WHEN payload_len < 64 THEN '16-63' WHEN payload_len < 256 THEN '64-255' WHEN payload_len < 1024 THEN '256-1023' "
        "WHEN payload_len < 1400 THEN '1024-1399' ELSE '≥1400' END, count(*) FROM l7 WHERE payload_len > 0 GROUP BY 1 ORDER BY min(payload_len)")]))
    res["sections"].append(bars("Entropia del payload", [(lab, k) for lab, k in c.q(
        "SELECT CASE WHEN entropy < 2 THEN '0-2 (ripetitivo)' WHEN entropy < 4 THEN '2-4 (testo semplice)' WHEN entropy < 6 THEN '4-6 (testo/binario)' WHEN entropy < 7 THEN '6-7 (misto)' "
        "WHEN entropy < 7.5 THEN '7-7.5 (compresso)' ELSE '≥7.5 (cifrato)' END, count(*) FROM l7 WHERE entropy IS NOT NULL GROUP BY 1 ORDER BY min(entropy)")]))
    protos = c.q(f"SELECT proto, count(*), count(DISTINCT payload_sha) FROM (SELECT {PROTO_SQL} proto, payload_sha FROM l7 WHERE payload_len > 0) WHERE proto IS NOT NULL GROUP BY 1 ORDER BY 2 DESC")
    if protos:
        res["sections"].append(table("Protocolli e contenuti riconosciuti dai primi byte", ["Contenuto", "Pacchetti", "Payload distinti"], protos))
    if have_ip:
        rows = c.q(f"SELECT dst_port, transport, count(*) n, sum(payload_len) b, round(avg(entropy), 2), count(DISTINCT src_ip), count(DISTINCT dst_ip) FROM {j} WHERE payload_len > 0 AND dst_port IS NOT NULL "
                   "GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 15")
        res["sections"].append(table("Porte con più payload", ["Porta", "Proto", "Servizio", "Pacchetti", "Byte", "Entropia media", "Client", "Server"],
                                     [(po, t, service(po, t or "tcp"), k, fmt_bytes(b), e, s2, d) for po, t, k, b, e, s2, d in rows]))
        # alta entropia su porte in chiaro
        plain = c.q(f"SELECT src_ip, dst_ip, dst_port, count(*), round(avg(entropy), 2) FROM {j} WHERE payload_len >= 64 AND entropy >= 7.2 AND dst_port IN ({','.join(str(x) for x in PLAIN_PORTS)}) "
                    "GROUP BY 1, 2, 3 HAVING count(*) >= 5 ORDER BY 4 DESC LIMIT 8")
        for a, b, po, k, e in plain:
            res["findings"].append(finding("media", "Dati cifrati o compressi su una porta «in chiaro»", f"{a} → {b}:{po} ({service(po)}): {k} pacchetti con entropia {e}: contenuto cifrato/compresso su una porta normalmente leggibile, tipico di tunnel o malware che si camuffa.",
                                           hosts=[a, b], ports_=[po]))
        top = c.q(f"SELECT src_ip, dst_ip, dst_port, sum(payload_len) FROM {j} WHERE payload_len > 0 GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 10")
        res["sections"].append(table("Flussi con più payload", ["Da", "A", "Porta", "Servizio", "Byte di payload"], [(a, b, po, service(po) if po else "", fmt_bytes(y)) for a, b, po, y in top]))
        for a, b, po, y in top[:3]:
            if c.zone(a) == "mio" and c.zone(b) == "esterno" and y >= 50_000_000:
                res["findings"].append(finding("media", "Grande volume di dati verso l'esterno", f"{a} → {b}:{po} ({service(po) or 'porta non nota'}): {fmt_bytes(y)} di payload: verificare se è un invio legittimo.", hosts=[a, b], ports_=[po]))
        web = c.q(f"SELECT dst_ip, dst_port, count(*) FROM {j} WHERE payload_head LIKE 'GET %' OR payload_head LIKE 'POST %' GROUP BY 1, 2 HAVING dst_port NOT IN ({','.join(str(x) for x in WEB_PORTS)}, 443) ORDER BY 3 DESC LIMIT 5")
        for ip, po, k in web:
            res["findings"].append(finding("bassa", "HTTP su una porta non standard", f"{k} richieste HTTP verso {ip}:{po} ({service(po) or 'porta non nota'}): web su porta insolita (pannelli di gestione, proxy, tunnel o backdoor).", hosts=[ip], ports_=[po]))
    # contenuti
    req = c.q("SELECT substr(payload_head, 1, 48) h, count(*) FROM l7 WHERE payload_head LIKE 'GET %' OR payload_head LIKE 'POST %' GROUP BY 1 ORDER BY 2 DESC LIMIT 12")
    if req:
        res["sections"].append(table("Richieste HTTP più frequenti (prime parole)", ["Richiesta", "Pacchetti"], req))
    cred = c.q(f"SELECT {ipcols} substr(payload_head, 1, 40), count(*) FROM {j} WHERE payload_head LIKE 'USER %' OR payload_head LIKE 'PASS %' OR payload_head ILIKE '%authorization: basic%' "
               "OR payload_head ILIKE '%password=%' GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 10")
    if cred:
        res["sections"].append(table("Possibili credenziali in chiaro", ["Da", "A", "Primi byte", "Pacchetti"], [(a, b, re.sub(r"(?i)(pass(word)?[ =:]+)\S+", r"\1[oscurato]", t), k) for a, b, t, k in cred]))
        res["findings"].append(finding("alta", "Credenziali in chiaro", f"{sum(r[3] for r in cred)} pacchetti contengono USER/PASS, autenticazione Basic o parametri password: chi cattura la rete le legge. Primo caso: {cred[0][0]} → {cred[0][1]}.",
                                       hosts=[x for r in cred[:3] for x in r[:2] if x]))
    exe = c.q(f"SELECT {ipcols} {PROTO_SQL} k, count(*) FROM {j} WHERE payload_head LIKE 'MZ%' OR payload_head LIKE '.ELF%' OR payload_head LIKE '#!%' GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 8")
    if exe:
        res["sections"].append(table("Eseguibili e script trasferiti", ["Da", "A", "Tipo", "Pacchetti"], exe))
        for a, b, k, n2 in exe[:3]:
            res["findings"].append(finding("media" if c.zone(a) != "esterno" else "alta", "Trasferimento di un eseguibile", f"{a} → {b}: {n2} pacchetti che iniziano come {k}: possibile download di malware o strumenti.", hosts=[x for x in (a, b) if x]))
    rep = c.q(f"SELECT payload_sha, count(*) n, any_value(payload_len), any_value(substr(payload_head, 1, 30)), {'count(DISTINCT src_ip), count(DISTINCT dst_ip)' if have_ip else '0, 0'} FROM {j} "
              "WHERE payload_len >= 8 GROUP BY 1 HAVING count(*) >= 50 ORDER BY 2 DESC LIMIT 10")
    if rep:
        res["sections"].append(table("Payload identici ripetuti molte volte", ["Impronta", "Volte", "Lunghezza", "Inizio", "Mittenti", "Destinatari"], rep))
        for sha, k, ln, head, s2, d in rep[:3]:
            if k >= 200:
                res["findings"].append(finding("media", "Stesso payload ripetuto", f"Il payload {sha[:10]} ({ln} byte, inizia con «{head}») compare {k} volte da {s2} mittenti a {d} destinatari: flood, scansione con sonda fissa, beacon o replay.", ))
    wh = c.q("SELECT kind, count(*), count(DISTINCT src_ip), count(DISTINCT dst_ip), any_value(substr(sample, 1, 80)) FROM webhits GROUP BY 1 ORDER BY 2 DESC LIMIT 12") if c.has("webhits") else []
    if wh:
        res["sections"].append(table("Attacchi web trovati nei payload", ["Tipo", "Occorrenze", "Sorgenti", "Bersagli", "Esempio"], wh))
        top3 = c.q("SELECT src_ip, dst_ip, dst_port, kind, count(*) FROM webhits GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC LIMIT 6")
        for a, b, po, kind, k in top3[:4]:
            res["findings"].append(finding("alta", f"Attacco web: {kind}", f"{a} → {b}:{po}: {k} richieste con firma «{kind}».", hosts=[a, b], ports_=[po]))
    res["source"] = c.source
    return finish(res, c)


# ---------------------------------------------------------------- Zeek
ZEEK_TOPS = [("zeek_http", "host", "Siti web più richiesti"), ("zeek_http", "user_agent", "User-Agent"), ("zeek_dns", "query", "Nomi DNS più richiesti"), ("zeek_ssl", "server_name", "Nomi TLS (SNI)"),
             ("zeek_notice", "note", "Avvisi di Zeek"), ("zeek_weird", "name", "Anomalie di protocollo (weird)"), ("zeek_files", "mime_type", "Tipi di file"), ("zeek_conn", "service", "Servizi riconosciuti")]


def zeek_level(c: Ctx) -> dict:
    res = {"level": "ZEEK", "title": TITLES["ZEEK"], "stats": [], "sections": [], "findings": [], "peaks": [], "packets": 0, "source": "zeek.duckdb"}
    z = c.zeek
    if z is None:
        res["findings"].append(finding("info", "Zeek non disponibile", "Nessun log di Zeek per questa analisi."))
        return finish(res, c)
    zt = {r[0] for r in z.execute("SHOW TABLES").fetchall()}
    zc = Ctx(z, zt, c.st)
    zc.source = "log di Zeek"
    for t in sorted(t for t in zt if t.startswith("zeek_")):
        k = (zc.one(f'SELECT count(*) FROM "{t}"') or [0])[0]
        if k:
            res["stats"].append({"label": t.replace("zeek_", "log "), "value": f"{k:,}".replace(",", ".")})
    for table_name, col, title in ZEEK_TOPS:
        if table_name in zt:
            cols = {r[0] for r in z.execute(f'DESCRIBE "{table_name}"').fetchall()}
            if col in cols:
                rows = zc.q(f'SELECT "{col}", count(*) FROM "{table_name}" WHERE "{col}" IS NOT NULL AND "{col}" <> \'\' GROUP BY 1 ORDER BY 2 DESC LIMIT 10')
                if rows:
                    res["sections"].append(table(title, ["Valore", "Eventi"], [(str(a)[:90], b) for a, b in rows]))
    if "zeek_notice" in zt:
        for note, k, src in zc.q('SELECT note, count(*), any_value("src") FROM zeek_notice GROUP BY 1 ORDER BY 2 DESC LIMIT 8'):
            sev = "alta" if re.search(r"(?i)scan|brute|attack|exploit|heartbleed|sql|malware|c2|beacon", str(note)) else "media"
            res["findings"].append(finding(sev, f"Zeek: {note}", f"{k} avvisi «{note}»" + (f", per esempio da {src}" if src else "") + ".", hosts=[src] if src else []))
    if "zeek_dns" in zt:
        long_q = zc.q("SELECT query, count(*) FROM zeek_dns WHERE length(query) >= 52 GROUP BY 1 ORDER BY 2 DESC LIMIT 5")
        if long_q:
            res["findings"].append(finding("media", "Nomi DNS molto lunghi", f"{len(long_q)} nomi di oltre 52 caratteri (es. {long_q[0][0][:60]}…): tipici dei tunnel DNS."))
        nx = zc.q("SELECT \"id.orig_h\", count(*) FROM zeek_dns WHERE rcode_name = 'NXDOMAIN' GROUP BY 1 HAVING count(*) >= 100 ORDER BY 2 DESC LIMIT 3") if "rcode_name" in {r[0] for r in z.execute('DESCRIBE zeek_dns').fetchall()} else []
        for ip, k in nx:
            res["findings"].append(finding("media", "Molti NXDOMAIN", f"{ip} ha ricevuto {k} risposte «dominio inesistente»: algoritmo di generazione dei domini (malware) o configurazione errata.", hosts=[ip]))
    if "zeek_ssl" in zt:
        cols = {r[0] for r in z.execute('DESCRIBE zeek_ssl').fetchall()}
        if "validation_status" in cols:
            bad = zc.q("SELECT validation_status, count(*) FROM zeek_ssl WHERE validation_status IS NOT NULL AND validation_status <> 'ok' GROUP BY 1 ORDER BY 2 DESC LIMIT 4")
            for st_, k in bad:
                res["findings"].append(finding("bassa", "Certificati TLS non validi", f"{k} connessioni con certificato «{st_}»."))
    return finish(res, c)


ANALYZERS = {"L2": level2, "L3": level3, "L4": level4, "L7": level7}


# ---------------------------------------------------------------- sorgente dei dati
def loaded_ok(work: Path | None, level: str) -> bool:
    """True se il livello e il suo contesto sono già nel database dei livelli (si usa quello, senza leggere di nuovo il pcap)."""
    if work is None or not (work / "packets.duckdb").exists():
        return False
    have = set(layers.loaded(work))
    return all(lv in have for lv in CONTEXT[level])


@contextmanager
def open_data(job_folder: Path, work: Path | None, pcap: Path, levels: list[str], st, progress=lambda f: None, zeek_path: Path | None = None):
    """Dati per analizzare `levels`: il database dei livelli se contiene già tutto, altrimenti una scansione temporanea (cancellata all'uscita)."""
    need = sorted({lv for x in levels for lv in CONTEXT[x]}, key=layers.LEVELS.index)
    scratch = None
    try:
        if work is not None and all(loaded_ok(work, x) for x in levels):
            path, source = work / "packets.duckdb", "livelli già caricati"
        else:
            scratch = Path(tempfile.mkdtemp(prefix="_lvl_", dir=job_folder))
            layers.load(scratch, pcap, need, progress=progress)
            path = scratch / "packets.duckdb"
            source = "scansione temporanea del pcap (" + ", ".join(need) + "), nessun livello è stato caricato nel caso"
        db = duckdb.connect(str(path), read_only=True)
        zdb = duckdb.connect(str(zeek_path), read_only=True) if zeek_path and zeek_path.exists() and layers.zeek_real(zeek_path.parent) else None
        try:
            tabs = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
            yield Ctx(db, tabs, st, zdb, source)
        finally:
            db.close()
            if zdb is not None:
                zdb.close()
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)


def analyze(c: Ctx, level: str) -> dict:
    out = zeek_level(c) if level == "ZEEK" else ANALYZERS[level](c)
    out["at"] = time.time()
    out["source"] = out.get("source") or c.source
    return out


# ---------------------------------------------------------------- correlazione fra livelli
def correlate(results: dict, c: Ctx | None = None) -> dict:
    """Correla ciò che i livelli hanno trovato: host e MAC citati da più livelli, porte citate da più livelli, picchi di attività che coincidono nel tempo e,
    se i dati ci sono, legami IP–MAC (un IP con più MAC, un MAC con molti IP). Restituisce {items:[{severity,title,detail,levels,hosts}], text}."""
    items = []
    by_host: dict = {}
    by_port: dict = {}
    for lv, r in results.items():
        for f in r.get("findings", []):
            if f["severity"] == "info":
                continue
            for h in f.get("hosts", []):
                by_host.setdefault(h, {}).setdefault(lv, []).append(f)
            for p in f.get("ports", []):
                by_port.setdefault(p, {}).setdefault(lv, []).append(f)
    for h, per in sorted(by_host.items(), key=lambda kv: -len(kv[1])):
        if len(per) >= 2:
            sev = min((f["severity"] for fs in per.values() for f in fs), key=lambda s: SEV_ORDER.get(s, 9))
            items.append({"severity": sev, "title": f"{h} compare in {len(per)} livelli", "levels": sorted(per),
                          "detail": "; ".join(f"{lv}: {per[lv][0]['title']}" for lv in sorted(per)), "hosts": [h]})
    for p, per in sorted(by_port.items(), key=lambda kv: -len(kv[1])):
        if len(per) >= 2:
            items.append({"severity": "media", "title": f"Porta {p} ({service(p)}) citata in {len(per)} livelli", "levels": sorted(per),
                          "detail": "; ".join(f"{lv}: {per[lv][0]['title']}" for lv in sorted(per)), "hosts": []})
    peaks = [(lv, p) for lv, r in results.items() for p in r.get("peaks", [])]
    paired: dict = {}
    for i, (la, a) in enumerate(peaks):
        for lb, b in peaks[i + 1:]:
            if la != lb and a["from"] < b["to"] and b["from"] < a["to"] and paired.get(tuple(sorted((la, lb))), 0) < 2:
                paired[tuple(sorted((la, lb)))] = paired.get(tuple(sorted((la, lb))), 0) + 1
                items.append({"severity": "media", "title": f"Picchi simultanei in {la} e {lb}", "levels": sorted({la, lb}), "hosts": [],
                              "detail": f"Tra {hms(max(a['from'], b['from']))[11:19]} e {hms(min(a['to'], b['to']))[11:19]} l'attività sale insieme (×{a['factor']} in {la}, ×{b['factor']} in {lb}): "
                                        "gli eventi dei due livelli potrebbero appartenere allo stesso episodio."})
    if c is not None and c.has("packets", "l2"):
        rows = c.q("SELECT src_ip, count(DISTINCT eth_src), string_agg(DISTINCT eth_src, ', ') FROM packets WHERE src_ip IS NOT NULL AND eth_src IS NOT NULL AND transport IN ('tcp', 'udp') "
                   "AND src_ip NOT LIKE '%:%' GROUP BY 1 HAVING count(DISTINCT eth_src) > 1 ORDER BY 2 DESC LIMIT 20")
        rows = [r for r in rows if c.zone(r[0]) == "mio"][:6]
        for ip, k, ms in rows:
            items.append({"severity": "media", "title": f"{ip}: {k} MAC diversi nel traffico IP", "levels": ["L2", "L3"], "hosts": [ip],
                          "detail": f"Lo stesso IP interno trasmette da {k} MAC ({ms[:90]}): spoofing, due schede dietro lo stesso indirizzo o migrazione di un host."})
    items.sort(key=lambda i: (SEV_ORDER.get(i["severity"], 9), -len(i["levels"])))
    text = "\n".join(f"- [{i['severity']}] {i['title']}: {i['detail']}" for i in items[:25])
    return {"items": items[:40], "text": text}


# ---------------------------------------------------------------- archivio nel caso (come il fascicolo)
def store_path(folder: Path) -> Path:
    return folder / "level_reports.json"


def load(folder: Path) -> dict:
    try:
        return json.loads(store_path(folder).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save(folder: Path, data: dict) -> None:
    tmp = store_path(folder).with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, default=str), encoding="utf-8")
    tmp.replace(store_path(folder))


def put(folder: Path, key: str, value: dict) -> None:
    data = load(folder)
    data[key] = value
    save(folder, data)


def chat_text(folder: Path, limit: int = 1800) -> str:
    """Riassunto per l'assistente: i problemi più gravi trovati per livello e la correlazione, quando esistono."""
    data = load(folder)
    out = []
    for lv in (*LEVELS, "ZEEK"):
        r = data.get(lv)
        if r:
            top = [f for f in r.get("findings", []) if f["severity"] != "info"][:3]
            if top:
                out.append(f"ANALISI {lv}: " + "; ".join(f"[{f['severity']}] {f['title']}: {f['detail'][:140]}" for f in top))
    cor = (data.get("_report") or {}).get("correlation", {}).get("text") or ""
    if cor:
        out.append("CORRELAZIONE FRA LIVELLI: " + cor[:600].replace("\n", " "))
    return "\n".join(out)[:limit]
