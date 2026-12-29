"""Regole sui pacchetti per traffico anomalo NON coperto dalle altre: flussi periodici (beacon/tunnel) su UDP, TCP e ICMP,
porte di backdoor e di tunnel/VPN, protocolli IP di incapsulamento, amplificazione e flood UDP, DNS tunnelling senza Zeek,
DHCP/LLMNR abusivi, servizi rischiosi esposti, upload asimmetrici.
Le funzioni importano `findings` solo al momento dell'uso (findings importa questo modulo)."""
from __future__ import annotations

import statistics

UDP = "transport IN ('udp', 'ip/17')"
TCP = "transport IN ('tcp', 'ip/6')"
NOISE_UDP = {53, 67, 68, 123, 137, 138, 161, 162, 500, 514, 546, 547, 1900, 3702, 4500, 5353, 5355, 5683, 10001}
BROADCAST_OR_MCAST = r"(\.255$|^255\.255\.255\.255$|^2(2[4-9]|3\d)\.|^ff|^fe80)"
BACKDOOR = {1243: "SubSeven", 1337: "porta «elite» usata da backdoor", 2745: "Bagle", 3127: "MyDoom", 4444: "Metasploit/Blaster",
            5554: "Sasser", 9996: "Sasser", 12345: "NetBus", 12346: "NetBus", 20034: "NetBus 2", 27374: "SubSeven",
            31337: "Back Orifice", 31338: "Back Orifice", 54321: "Back Orifice 2000", 65000: "backdoor/DDoS (Stacheldraht)"}
TUNNEL_UDP = {1194: "OpenVPN", 51820: "WireGuard", 1701: "L2TP", 4789: "VXLAN", 6081: "Geneve", 3544: "Teredo"}
TUNNEL_TCP = {1194: "OpenVPN", 1723: "PPTP", 9001: "Tor (relay)", 9030: "Tor (directory)", 9050: "Tor (SOCKS)", 9150: "Tor Browser", 1080: "proxy SOCKS"}
IP_TUNNELS = {"ip/47": "GRE", "ip/4": "IP-in-IP", "ip/41": "IPv6 in IPv4 (6in4)", "ip/50": "IPsec ESP", "ip/51": "IPsec AH", "ip/94": "IP-in-IP (ipip)", "ip/115": "L2TP su IP"}
AMPLIFIERS = {53: "DNS", 123: "NTP", 161: "SNMP", 389: "CLDAP", 1900: "SSDP", 11211: "memcached", 19: "CHARGEN", 17: "QOTD", 5353: "mDNS", 1434: "SQL Browser", 3702: "WS-Discovery"}
RISKY_EXPOSED = {3389: "RDP", 5900: "VNC", 445: "SMB", 139: "NetBIOS", 23: "Telnet", 1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL",
                 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "memcached", 2375: "Docker API", 5984: "CouchDB", 135: "RPC"}


def _f():
    import findings
    return findings


def _q(ip) -> str:
    return "'" + str(ip).replace("'", "''") + "'"


def _in(ports) -> str:
    return "(" + ", ".join(str(int(p)) for p in ports) + ")"


def _is_reply(db, src, dst, sport, dport, first) -> bool:
    """Vero se il flusso src:sport → dst:dport è la RISPOSTA a un flusso opposto già iniziato (es. server DNS che risponde al client):
    una risposta ha la porta di destinazione alta solo perché è quella del client e non va letta come «traffico verso quella porta»."""
    if sport is None:
        return False
    F = _f()
    return db.execute(f"SELECT count(*) FROM {F.PK} WHERE src_ip = ? AND dst_ip = ? AND src_port = ? AND dst_port = ? AND ts <= ? AND {UDP}",
                      [dst, src, dport, sport, first]).fetchone()[0] > 0


def _period(ts: list[float]):
    """(periodo, quota di intervalli «regolari»). Prima il ritmo globale: intervalli entro ±50% della mediana. Se non basta, il ritmo LOCALE:
    un beacon che cambia cadenza nel tempo (10 s, poi 100 s, poi 120 s) è regolare a tratti, non rispetto a un'unica mediana."""
    gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if len(gaps) < 9:
        return None, 0.0
    med = statistics.median(gaps)
    if med <= 0:
        return None, 0.0
    ok = sum(1 for g in gaps if 0.5 * med <= g <= 1.5 * med)
    if ok / len(gaps) >= 0.8:
        return med, ok / len(gaps)
    loc = [g for p, g in zip(gaps, gaps[1:]) if 0.5 * p <= g <= 1.5 * p]  # intervalli simili al precedente
    if len(loc) >= 0.8 * (len(gaps) - 1) and len(loc) >= 9:
        return statistics.median(loc), len(loc) / (len(gaps) - 1)
    return med, ok / len(gaps)


def _dedupe_syn(rows) -> list[float]:
    """Una connessione TCP = un SYN: i SYN ripetuti con la STESSA porta sorgente entro 60 s sono ritrasmissioni (destinazione che non risponde), non nuovi contatti."""
    last: dict = {}
    out = []
    for ts, sp in rows:
        if sp is not None and ts - last.get(sp, -1e18) <= 60:
            last[sp] = ts
            continue
        last[sp] = ts
        out.append(ts)
    return out


def periodic_flows(db):
    """Beacon/keepalive/tunnel: pacchetti dello stesso flusso a intervalli quasi regolari (UDP, SYN TCP, echo ICMP)."""
    F = _f()
    PK = F.PK
    # Prefiltro IN SQL su TUTTI i flussi (non solo i 300 più numerosi): si tengono quelli con ritmo regolare (≥75% degli intervalli entro ±50% della mediana)
    keys = db.execute(f"""
        WITH s0 AS (
          SELECT src_ip, dst_ip, transport, dst_port, coalesce(dst_port, -1) AS dp, ts, length, src_port FROM {PK}
          WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL AND NOT regexp_matches(dst_ip, '{BROADCAST_OR_MCAST}')
            AND ((transport IN ('udp', 'ip/17')) OR (transport IN ('tcp', 'ip/6') AND tcp_flags IS NOT NULL AND (tcp_flags & 18) = 2)
                 OR (transport = 'icmp' AND icmp_type = 8))
            AND coalesce(dst_port, 0) NOT IN {_in(NOISE_UDP)}),
        s1 AS (SELECT *, ts - lag(ts) OVER (PARTITION BY src_ip, dst_ip, transport, dp, src_port ORDER BY ts) AS rg FROM s0),
        s AS (SELECT src_ip, dst_ip, transport, dst_port, dp, ts, length, src_port FROM s1
              WHERE transport NOT IN ('tcp', 'ip/6') OR rg IS NULL OR rg > 60),  -- SYN ritrasmessi (stessa porta sorgente) = un solo contatto
        a AS (SELECT src_ip, dst_ip, transport, dp, any_value(dst_port) AS dst_port, count(*) n, min(ts) t0, max(ts) t1, avg(length) avg_len,
                     coalesce(stddev_pop(length), 0) sd_len, min(src_port) sp0, max(src_port) sp1
              FROM s GROUP BY src_ip, dst_ip, transport, dp HAVING count(*) >= 10),
        g AS (SELECT s.src_ip, s.dst_ip, s.transport, s.dp, s.ts, s.ts - lag(s.ts) OVER (PARTITION BY s.src_ip, s.dst_ip, s.transport, s.dp ORDER BY s.ts) AS gap
              FROM s JOIN a ON a.src_ip = s.src_ip AND a.dst_ip = s.dst_ip AND a.transport = s.transport AND a.dp = s.dp),
        m AS (SELECT src_ip, dst_ip, transport, dp, median(gap) AS med FROM g WHERE gap > 0 GROUP BY ALL HAVING count(*) >= 9),
        g2 AS (SELECT *, lag(gap) OVER (PARTITION BY src_ip, dst_ip, transport, dp ORDER BY ts) AS pgap FROM g),
        r AS (SELECT g2.src_ip, g2.dst_ip, g2.transport, g2.dp, any_value(m.med) AS med, avg((g2.gap BETWEEN 0.5 * m.med AND 1.5 * m.med)::INT) AS share,
                     avg((g2.gap BETWEEN 0.5 * g2.pgap AND 1.5 * g2.pgap)::INT) FILTER (WHERE g2.pgap IS NOT NULL) AS loc
              FROM g2 JOIN m ON m.src_ip = g2.src_ip AND m.dst_ip = g2.dst_ip AND m.transport = g2.transport AND m.dp = g2.dp WHERE g2.gap > 0 GROUP BY ALL)
        SELECT a.src_ip, a.dst_ip, a.transport, a.dst_port, a.n, a.t0, a.t1, a.avg_len, a.sd_len, a.sp0, a.sp1
        FROM a JOIN r ON r.src_ip = a.src_ip AND r.dst_ip = a.dst_ip AND r.transport = a.transport AND r.dp = a.dp
        WHERE (r.share >= 0.75 OR r.loc >= 0.8) AND r.med BETWEEN 0.05 AND 3600 ORDER BY a.n DESC LIMIT 500""").fetchall()
    for src, dst, tr, port, n, a, b, avg_len, sd_len, sp0, sp1 in keys:
        udp = tr in ("udp", "ip/17")
        if udp and _is_reply(db, src, dst, sp0 if sp0 == sp1 else None, port, a):
            continue  # è la risposta di un server, non un flusso verso quella porta: si segnala solo chi inizia
        cond = {"udp": UDP, "ip/17": UDP, "icmp": "transport = 'icmp' AND icmp_type = 8"}.get(tr, f"{TCP} AND (tcp_flags & 18) = 2")
        rows = db.execute(
            f"SELECT ts, src_port FROM {PK} WHERE src_ip = ? AND dst_ip = ? AND {cond} AND coalesce(dst_port, -1) = ? ORDER BY ts LIMIT 20000",
            [src, dst, port if port is not None else -1]).fetchall()
        ts = _dedupe_syn(rows) if tr in ("tcp", "ip/6") else [r[0] for r in rows]
        n = len(ts)  # contatti veri (senza SYN ritrasmessi)
        if n < 10:
            continue
        med, share = _period(ts)
        if med is None or share < 0.8 or not (0.05 <= med <= 3600):
            continue
        back = db.execute(f"SELECT count(*) FROM {PK} WHERE src_ip = ? AND dst_ip = ? AND {UDP if udp else '1=1'}", [dst, src]).fetchone()[0]
        const = sd_len < 1.0
        name = {"udp": "UDP", "ip/17": "UDP", "icmp": "ICMP echo"}.get(tr, "connessioni TCP")
        where = f" verso la porta {port}" if port is not None and tr != "icmp" else ""
        ext = db.execute(f"SELECT {F.external(_q(dst))}").fetchone()[0]
        sev = "media" if ext and (n >= 30 or port in BACKDOOR) else "bassa"
        why = ("Un ritmo così costante non è umano: è tipico di beacon verso un C2, di un tunnel/keepalive o di un'applicazione di telemetria." if ext
               else "Tra host della stessa rete è di solito polling (monitoraggio, SCADA, heartbeat, aggiornamenti): verifica che sia atteso, soprattutto se la destinazione non è un server noto.")
        yield F.pfinding(sev, "Possibile C2" if ext else "Anomalie", f"Traffico {name} periodico{where}: {n} pacchetti ogni ~{med:.2f} s",
                         f"{src} → {dst}: {n} pacchetti{where} a intervalli regolari (~{med:.2f} s, {share:.0%} degli intervalli simili)"
                         f"{', tutti della stessa dimensione' if const else ''}"
                         f"{', senza alcuna risposta' if not back else ''}. {why}",
                         "Verifica quale processo sull'host genera il flusso e se la destinazione è attesa; esamina il contenuto (Pacchetti → Payload della conversazione).",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto=("udp" if udp else "icmp" if tr == "icmp" else "tcp"))


def udp_sustained(db):
    """Flusso UDP prolungato su una porta non standard (tunnel, backdoor, trasferimento nascosto)."""
    F = _f()
    for src, dst, port, n, a, b, nb, sp0, sp1, back in db.execute(f"""
        SELECT s.src_ip, s.dst_ip, s.dst_port, count(*), min(s.ts), max(s.ts), sum(s.length), min(s.src_port), max(s.src_port),
               (SELECT count(*) FROM {F.PK} r WHERE r.src_ip = s.dst_ip AND r.dst_ip = s.src_ip AND r.{UDP})
        FROM {F.PK} s WHERE s.{UDP} AND s.dst_port IS NOT NULL AND s.dst_port NOT IN {_in(NOISE_UDP)}
          AND NOT regexp_matches(s.dst_ip, '{BROADCAST_OR_MCAST}') AND s.dst_port >= 1024
        GROUP BY s.src_ip, s.dst_ip, s.dst_port HAVING count(*) >= 10 ORDER BY 4 DESC LIMIT 60""").fetchall():
        known = TUNNEL_UDP.get(port) or BACKDOOR.get(port)
        if known or _is_reply(db, src, dst, sp0 if sp0 == sp1 else None, port, a):
            continue  # già trattati da regole dedicate, oppure è la risposta di un server a un client
        ext = db.execute(f"SELECT {F.external(_q(dst))}").fetchone()[0]
        sev = "alta" if (n >= 200 and ext) else "media" if (ext or n >= 50) else "bassa"
        yield F.pfinding(sev, "Anomalie", f"Flusso UDP su porta non standard {port}: {n} datagrammi",
                         f"{src} → {dst}:{port} UDP, {n} datagrammi ({nb} byte){' senza risposte' if not back else f', {back} in risposta'}. "
                         "UDP su porte alte e non associate a servizi noti può essere un tunnel, un canale di controllo o un'applicazione personalizzata.",
                         "Identifica l'applicazione che usa la porta; se non è documentata, trattala come sospetta e ispeziona il payload.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto="udp")


def backdoor_ports(db):
    """Traffico verso porte tipiche di backdoor e trojan storici o di strumenti di attacco. Una scansione che prova tutte le porte non conta:
    TCP solo se la porta ha risposto (SYN/ACK = c'è davvero qualcosa in ascolto), UDP solo se la sorgente non sta scandendo le porte del bersaglio."""
    F = _f()
    for src, dst, tr, port, n, a, b in db.execute(f"""
        WITH scanners AS (SELECT src_ip s, dst_ip d FROM {F.PK} WHERE {UDP} GROUP BY 1, 2 HAVING count(DISTINCT dst_port) >= 20)
        SELECT p.src_ip, p.dst_ip, p.transport, p.dst_port, count(*), min(p.ts), max(p.ts) FROM {F.PK} p
        WHERE p.dst_port IN {_in(BACKDOOR)} AND (
              (p.transport IN ('udp', 'ip/17') AND NOT EXISTS (SELECT 1 FROM scanners x WHERE x.s = p.src_ip AND x.d = p.dst_ip))
           OR (p.transport IN ('tcp', 'ip/6') AND (p.tcp_flags & 18) = 2 AND EXISTS (
                 SELECT 1 FROM {F.PK} r WHERE r.src_ip = p.dst_ip AND r.dst_ip = p.src_ip AND r.src_port = p.dst_port AND r.dst_port = p.src_port
                 AND r.transport IN ('tcp', 'ip/6') AND (r.tcp_flags & 18) = 18)))
        GROUP BY ALL HAVING count(*) >= 3 ORDER BY 5 DESC LIMIT 60""").fetchall():
        udp = tr in ("udp", "ip/17")
        yield F.pfinding("alta" if n >= 10 else "media", "Possibile C2", f"Traffico verso la porta {port} ({BACKDOOR[port]}): {n} pacchetti",
                         f"{src} → {dst}:{port} {'UDP' if udp else 'TCP: la porta ha risposto (SYN/ACK), quindi qualcosa è in ascolto'}. La porta {port} è associata a {BACKDOOR[port]}; "
                         "non è una prova (può essere una porta scelta a caso) ma è una scelta tipica di backdoor e payload di test.",
                         "Controlla cosa è in ascolto su quell'host e porta e se il traffico ha un ritmo automatico (vedi anche i flussi periodici).",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto="udp" if udp else "tcp")


def tunnel_ports(db):
    """Protocolli di tunnel/VPN/anonimizzazione riconosciuti dalla porta."""
    F = _f()
    for src, dst, tr, port, n, a, b in db.execute(f"""
        SELECT src_ip, dst_ip, transport, dst_port, count(*), min(ts), max(ts) FROM {F.PK}
        WHERE ((transport IN ('udp', 'ip/17') AND dst_port IN {_in(TUNNEL_UDP)}) OR (transport IN ('tcp', 'ip/6') AND dst_port IN {_in(TUNNEL_TCP)}))
        GROUP BY ALL HAVING count(*) >= 20 ORDER BY 5 DESC LIMIT 40""").fetchall():
        udp = tr in ("udp", "ip/17")
        what = (TUNNEL_UDP if udp else TUNNEL_TCP)[port]
        ext = db.execute(f"SELECT {F.external(_q(dst))} AND {F.internal(_q(src))}").fetchone()[0]
        yield F.pfinding("media" if ext and n >= 200 else "bassa", "Anomalie", f"Tunnel/VPN probabile: {what} (porta {port}), {n} pacchetti",
                         f"{src} → {dst}:{port}: porta tipica di {what}. Un tunnel nasconde il contenuto del traffico e può aggirare i controlli del perimetro.",
                         "Verifica che il servizio sia autorizzato; altrimenti blocca la porta e identifica l'host.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto="udp" if udp else "tcp")


def ip_tunnels(db):
    """GRE, IP-in-IP, 6in4, ESP/AH e altri protocolli IP di incapsulamento (visibili come ip/N, o come trasporto nullo)."""
    F = _f()
    for src, dst, tr, n, a, b in db.execute(f"""
        SELECT src_ip, dst_ip, transport, count(*), min(ts), max(ts) FROM {F.PK}
        WHERE transport IN {"(" + ", ".join(repr(k) for k in IP_TUNNELS) + ")"} AND src_ip IS NOT NULL
        GROUP BY ALL HAVING count(*) >= 10 ORDER BY 4 DESC LIMIT 40""").fetchall():
        yield F.pfinding("media" if tr in ("ip/47", "ip/4", "ip/41", "ip/94") else "bassa", "Anomalie", f"Incapsulamento {IP_TUNNELS[tr]}: {n} pacchetti",
                         f"{src} → {dst}: {n} pacchetti {IP_TUNNELS[tr]}. Il traffico interno al tunnel non è visibile ai controlli sui livelli superiori.",
                         "Conferma che il tunnel sia previsto (VPN site-to-site, IPv6 transition) e apri il contenuto incapsulato.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, proto=tr.replace("ip/", "ip"))
    # modalità classica: i protocolli diversi da TCP/UDP/ICMP restano senza nome e con pacchetti grandi
    for src, dst, n, a, b, avg in db.execute(f"""
        SELECT src_ip, dst_ip, count(*), min(ts), max(ts), avg(length) FROM {F.PK}
        WHERE transport IS NULL AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
        GROUP BY src_ip, dst_ip HAVING count(*) >= 50 AND avg(length) > 100 ORDER BY 3 DESC LIMIT 30""").fetchall():
        yield F.pfinding("media", "Anomalie", f"Protocollo IP insolito con dati: {n} pacchetti",
                         f"{src} → {dst}: {n} pacchetti di un protocollo IP diverso da TCP, UDP e ICMP, lunghezza media {avg:.0f} byte: "
                         "può essere un tunnel (GRE, IP-in-IP, ESP) o un canale coperto su un protocollo raro.",
                         "Ricarica con il livello L4 o apri i pacchetti per vedere il numero di protocollo IP.",
                         (src, dst, n, a, b, []), ip=src, peer=dst)


def icmp_varying(db):
    """Echo ICMP con dimensioni molto variabili: dati che viaggiano nel payload (tunnel ICMP) anche sotto la soglia di icmp_large."""
    F = _f()
    for src, dst, n, a, b, sd, mx in db.execute(f"""
        SELECT src_ip, dst_ip, count(*), min(ts), max(ts), stddev_pop(length), max(length) FROM {F.PK}
        WHERE transport = 'icmp' AND icmp_type IN (0, 8) AND src_ip IS NOT NULL
        GROUP BY src_ip, dst_ip HAVING count(*) >= 30 AND stddev_pop(length) > 30 AND max(length) <= 800 ORDER BY 3 DESC LIMIT 30""").fetchall():
        yield F.pfinding("media", "Possibile C2", f"Echo ICMP di dimensione variabile: {n} pacchetti",
                         f"{src} ↔ {dst}: {n} echo con lunghezze molto diverse (deviazione ~{sd:.0f} byte, max {mx}). I ping reali hanno dimensione fissa: "
                         "una lunghezza che cambia suggerisce dati veri nel payload (tunnel ICMP).",
                         "Esamina il contenuto dei pacchetti ICMP e confrontalo con un ping normale.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, proto="icmp")


def udp_amplification(db):
    """Risposte UDP grandi da servizi amplificabili verso una vittima che non le ha richieste."""
    F = _f()
    for src, dst, port, n, a, b, avg, back in db.execute(f"""
        SELECT s.src_ip, s.dst_ip, s.src_port, count(*), min(s.ts), max(s.ts), avg(s.length),
               (SELECT count(*) FROM {F.PK} r WHERE r.src_ip = s.dst_ip AND r.dst_ip = s.src_ip AND r.{UDP})
        FROM {F.PK} s WHERE s.{UDP} AND s.src_port IN {_in(AMPLIFIERS)}
        GROUP BY s.src_ip, s.dst_ip, s.src_port HAVING count(*) >= 50 AND avg(s.length) >= 200 ORDER BY 4 DESC LIMIT 30""").fetchall():
        if back * 5 >= n:
            continue
        yield F.pfinding("alta", "Denial of service", f"Possibile riflessione/amplificazione UDP ({AMPLIFIERS[port]}): {n} risposte a {dst}",
                         f"{src}:{port} manda {n} risposte (~{avg:.0f} byte) a {dst}, che ne ha inviate solo {back} in senso inverso: schema di un attacco "
                         "di amplificazione con sorgente falsificata, o di un servizio esposto abusato.",
                         "Limita o chiudi il servizio esposto; sul bersaglio filtra le risposte non richieste.",
                         (src, dst, n, a, b, []), ip=dst, peer=src, port=port, proto="udp")


def udp_reflection_distributed(db):
    """Riflessione/amplificazione DISTRIBUITA: molti server diversi mandano poche risposte grandi alla stessa vittima (il caso tipico: ogni riflettore
    contribuisce con pochi pacchetti, quindi la regola per singola coppia non scatta). La vittima non ha mandato richieste in proporzione."""
    F = _f()
    for dst, port, srcs, n, a, b, avg in db.execute(f"""
        SELECT dst_ip, src_port, count(DISTINCT src_ip), count(*), min(ts), max(ts), avg(length) FROM {F.PK}
        WHERE {UDP} AND src_port IN {_in(AMPLIFIERS)} AND dst_ip IS NOT NULL AND src_ip IS NOT NULL AND length >= 200
        GROUP BY dst_ip, src_port HAVING count(DISTINCT src_ip) >= 20 AND count(*) >= 50 ORDER BY 4 DESC LIMIT 30""").fetchall():
        asked = db.execute(f"""SELECT count(*) FROM {F.PK} WHERE src_ip = ? AND dst_port = ? AND {UDP} AND dst_ip IN
                               (SELECT DISTINCT src_ip FROM {F.PK} WHERE dst_ip = ? AND src_port = ? AND length >= 200 AND {UDP})""", [dst, port, dst, port]).fetchone()[0]
        if asked * 5 >= n:  # le richieste ai server che poi rispondono con pacchetti grandi: se sono proporzionate non è riflessione
            continue
        yield F.pfinding("alta", "Denial of service", f"Possibile riflessione/amplificazione UDP ({AMPLIFIERS[port]}) su {dst}: {n} risposte da {srcs} server",
                         f"{dst} riceve {n} risposte grandi (~{avg:.0f} byte) dalla porta {port} di {srcs} server diversi e ne ha richieste solo {asked}: schema di un attacco "
                         "di riflessione DDoS, con la sorgente falsificata come vittima.",
                         "Contatta il provider per filtrare a monte e sul perimetro scarta le risposte non richieste.",
                         (None, dst, n, a, b, []), ip=dst, port=port, proto="udp")


def udp_flood(db):
    """Ritmo UDP molto alto da una sorgente verso una destinazione."""
    F = _f()
    for src, dst, n, a, b in db.execute(f"""
        SELECT src_ip, dst_ip, count(*), min(ts), max(ts) FROM {F.PK} WHERE {UDP} AND src_ip IS NOT NULL
          AND NOT regexp_matches(dst_ip, '{BROADCAST_OR_MCAST}')
        GROUP BY src_ip, dst_ip HAVING count(*) >= 2000 AND count(*) / greatest(max(ts) - min(ts), 1) >= 500 ORDER BY 3 DESC LIMIT 20""").fetchall():
        yield F.pfinding("alta", "Denial of service", f"Possibile UDP flood: {n} datagrammi da {src} a {dst}",
                         f"Più di 500 datagrammi al secondo ({n} in {b - a:.1f} s) dallo stesso host verso lo stesso bersaglio.",
                         "Verifica se è un trasferimento legittimo (streaming, backup) altrimenti limita il traffico alla sorgente.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, proto="udp", start=a - 1, end=b + 1)


def dns_tunnel_packets(db):
    """Senza Zeek: molte query DNS lunghe verso un solo server (dati nei nomi o nei TXT). Contano le query «lunghe» (≥100 byte di frame: nome ≥ ~55 caratteri),
    così il traffico DNS normale mescolato non diluisce il segnale."""
    F = _f()
    for src, dst, n, nlong, a, b, avg, mx in db.execute(f"""
        SELECT src_ip, dst_ip, count(*), count(*) FILTER (WHERE length >= 100), min(ts), max(ts), avg(length) FILTER (WHERE length >= 100), max(length) FROM {F.PK}
        WHERE {UDP} AND dst_port = 53 AND src_ip IS NOT NULL
        GROUP BY src_ip, dst_ip HAVING (count(*) FILTER (WHERE length >= 100) >= 30 AND count(*) FILTER (WHERE length >= 100) >= 0.25 * count(*)) OR (count(*) FILTER (WHERE length >= 100) >= 300 AND count(*) FILTER (WHERE length >= 100) >= 0.1 * count(*)) OR (count(*) >= 300 AND avg(length) >= 120) ORDER BY 4 DESC LIMIT 20""").fetchall():
        yield F.pfinding("media", "DNS", f"DNS con query lunghe e numerose: {nlong} richieste lunghe su {n}",
                         f"{src} → {dst}: {nlong} query DNS molto più lunghe del normale (≈50–90 byte; qui in media {avg or 0:.0f}, fino a {mx}) : possibile tunnel DNS (iodine, dnscat2) o esfiltrazione nei nomi.",
                         "Esamina i nomi interrogati (Pacchetti → DNS) e controlla se hanno sottodomini casuali sotto lo stesso dominio.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=53, proto="udp")


def rogue_dhcp(db):
    """Più server DHCP che rispondono sulla stessa rete."""
    F = _f()
    rows = db.execute(f"""
        SELECT src_ip, count(*), min(ts), max(ts) FROM {F.PK} WHERE {UDP} AND src_port = 67 AND dst_port = 68 AND src_ip <> '0.0.0.0'
        GROUP BY src_ip""").fetchall()
    if len(rows) >= 2:
        names = ", ".join(r[0] for r in rows[:5])
        n = sum(r[1] for r in rows)
        yield F.pfinding("alta", "Livello 2", f"{len(rows)} server DHCP diversi rispondono sulla stessa rete",
                         f"Risposte DHCP da {names}. Un secondo server non previsto (rogue DHCP) può distribuire gateway o DNS falsi e deviare il traffico; "
                         "può anche essere un relay o un failover legittimo.",
                         "Confronta con l'elenco dei server DHCP autorizzati e abilita DHCP snooping sugli switch.",
                         (rows[0][0], None, n, min(r[2] for r in rows), max(r[3] for r in rows), []), ip=rows[0][0], proto="udp", port=67)


def llmnr_responder(db):
    """Un host che risponde a molte richieste LLMNR/NBT-NS verso host diversi (Responder/Inveigh)."""
    F = _f()
    for src, hosts, n, a, b in db.execute(f"""
        SELECT src_ip, count(DISTINCT dst_ip), count(*), min(ts), max(ts) FROM {F.PK}
        WHERE {UDP} AND ((src_port = 5355 AND dst_port <> 5355))
          AND NOT regexp_matches(dst_ip, '{BROADCAST_OR_MCAST}')
        GROUP BY src_ip HAVING count(DISTINCT dst_ip) >= 5 AND count(*) >= 10 ORDER BY 3 DESC LIMIT 10""").fetchall():
        yield F.pfinding("alta", "Credenziali", f"{src} risponde a richieste LLMNR di {hosts} host (possibile Responder)",
                         f"{n} risposte LLMNR unicast verso {hosts} host diversi: gli strumenti di avvelenamento (Responder, Inveigh) rispondono a ogni "
                         "richiesta di nome per farsi inviare hash di credenziali.",
                         "Disabilita LLMNR e NBT-NS via GPO e isola l'host che risponde.",
                         (src, None, n, a, b, []), ip=src, proto="udp", port=5355)


def exposed_services(db):
    """Servizi sensibili raggiungibili dall'esterno: SYN da fuori seguito da SYN-ACK dal server."""
    F = _f()
    for srv, port, clients, n, a, b in db.execute(f"""
        SELECT s.dst_ip, s.dst_port, count(DISTINCT s.src_ip), count(*), min(s.ts), max(s.ts) FROM {F.PK} s
        WHERE s.{TCP} AND s.dst_port IN {_in(RISKY_EXPOSED)} AND (s.tcp_flags & 18) = 2 AND {F.external('s.src_ip')} AND {F.internal('s.dst_ip')}
          AND EXISTS (SELECT 1 FROM {F.PK} r WHERE r.src_ip = s.dst_ip AND r.dst_ip = s.src_ip AND r.src_port = s.dst_port
                      AND r.{TCP} AND (r.tcp_flags & 18) = 18)
        GROUP BY s.dst_ip, s.dst_port ORDER BY 4 DESC LIMIT 40""").fetchall():
        yield F.pfinding("alta", "Accessi", f"{RISKY_EXPOSED[port]} ({port}) di {srv} raggiungibile da Internet",
                         f"{clients} indirizzi esterni hanno aperto connessioni verso {srv}:{port} e il server ha risposto (SYN-ACK): il servizio {RISKY_EXPOSED[port]} è esposto. "
                         "È tra i servizi più attaccati (brute force, exploit, ransomware).",
                         "Rimuovi l'esposizione diretta: usa VPN o un gateway con autenticazione forte e limita gli indirizzi sorgente.",
                         (None, srv, n, a, b, []), ip=srv, port=port, proto="tcp")


def cleartext_external(db):
    """TFTP, syslog e SNMP verso l'esterno: protocolli non cifrati che non dovrebbero lasciare la rete."""
    F = _f()
    for src, dst, port, n, a, b in db.execute(f"""
        SELECT src_ip, dst_ip, dst_port, count(*), min(ts), max(ts) FROM {F.PK}
        WHERE {UDP} AND dst_port IN (69, 161, 162, 514) AND {F.internal('src_ip')} AND {F.external('dst_ip')} AND NOT regexp_matches(dst_ip, '{BROADCAST_OR_MCAST}')
        GROUP BY ALL HAVING count(*) >= 3 ORDER BY 4 DESC LIMIT 30""").fetchall():
        name = {69: "TFTP", 161: "SNMP", 162: "SNMP trap", 514: "syslog"}[port]
        yield F.pfinding("media", "Protocolli insicuri", f"{name} verso l'esterno: {src} → {dst}",
                         f"{n} pacchetti {name} (UDP {port}) verso un indirizzo pubblico, in chiaro. Può rivelare configurazioni, community SNMP o log, "
                         "oppure essere un canale di esfiltrazione.",
                         "Blocca il protocollo verso Internet salvo servizi documentati.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto="udp")


def asymmetric_upload(db):
    """Grande volume dall'interno all'esterno con quasi nulla in ritorno (esfiltrazione senza Zeek)."""
    F = _f()
    for src, dst, up, down, a, b in db.execute(f"""
        SELECT s.src_ip, s.dst_ip, sum(s.length), (SELECT coalesce(sum(r.length), 0) FROM {F.PK} r WHERE r.src_ip = s.dst_ip AND r.dst_ip = s.src_ip),
               min(s.ts), max(s.ts)
        FROM {F.PK} s WHERE {F.internal('s.src_ip')} AND {F.external('s.dst_ip')} AND s.transport IN ('tcp', 'udp', 'ip/6', 'ip/17')
        GROUP BY s.src_ip, s.dst_ip HAVING sum(s.length) >= 20000000 ORDER BY 3 DESC LIMIT 20""").fetchall():
        if down * 20 > up:
            continue
        yield F.pfinding("media", "Esfiltrazione", f"Upload asimmetrico: {up / 1e6:.0f} MB da {src} a {dst}",
                         f"{up / 1e6:.0f} MB inviati verso {dst} contro {down / 1e6:.2f} MB ricevuti: un rapporto sbilanciato di oltre 20 a 1 è tipico di un "
                         "caricamento di dati (backup, sincronizzazione o esfiltrazione).",
                         "Verifica che sia un servizio noto; altrimenti controlla i file e le sessioni di quell'host.",
                         (src, dst, up, a, b, []), ip=src, peer=dst)


LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 5985: "WinRM", 5986: "WinRM (TLS)"}


POOLED = {445, 1433, 3306, 5432}  # servizi per cui un client interno apre normalmente molte connessioni (file server, database): conta solo da fuori


def login_flood(db):
    """Senza Zeek: molte connessioni TCP dallo stesso host verso la stessa porta di accesso (SSH, RDP, FTP…) = possibile forza bruta;
    la stessa porta su molti host diversi, con risposta = password spraying / ricerca di accessi. Richiede che il server risponda (SYN/ACK).
    Gravità: «alta» da un indirizzo esterno, «media» fra host interni, «bassa» da un host interno verso l'esterno (git su SSH, automazioni).
    File server e database (445, 1433, 3306, 5432) contano solo da fuori: un client interno apre di norma molte connessioni."""
    F = _f()
    ports = _in(LOGIN_PORTS)
    ssh_zeek = _zeek_pairs(db)

    def sev(src, dst):
        if db.execute(f"SELECT {F.external(_q(src))}").fetchone()[0]:
            return "alta", True
        return ("bassa" if db.execute(f"SELECT {F.external(_q(dst))}").fetchone()[0] else "media"), False
    for src, dst, port, n, ports_n, a, b in db.execute(f"""
        SELECT src_ip, dst_ip, dst_port, count(*), count(DISTINCT src_port), min(ts), max(ts) FROM {F.PK}
        WHERE {TCP} AND tcp_flags IS NOT NULL AND (tcp_flags & 18) = 2 AND dst_port IN {ports} AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
          AND (dst_port NOT IN {_in(POOLED)} OR {F.external('src_ip')})
        GROUP BY src_ip, dst_ip, dst_port HAVING count(*) >= 20 AND count(DISTINCT src_port) >= 15 ORDER BY 4 DESC LIMIT 300""").fetchall():
        if port == 22 and (src, dst) in ssh_zeek:
            continue  # già segnalata da Zeek (tentativi falliti)
        answered = db.execute(f"SELECT count(*) FROM {F.PK} WHERE src_ip = ? AND dst_ip = ? AND src_port = ? AND {TCP} AND (tcp_flags & 18) = 18",
                              [dst, src, port]).fetchone()[0]
        if answered < 0.5 * n:
            continue  # il server non risponde alla maggior parte: scansione o porta chiusa, non tentativi di accesso
        severity, ext = sev(src, dst)
        if port in POOLED and not ext:
            continue
        name = LOGIN_PORTS[port]
        yield F.pfinding(severity, "Accessi", f"Possibile forza bruta {name}: {n} connessioni da {src} a {dst}:{port}",
                         f"{src} ha aperto {n} connessioni TCP verso {dst}:{port} ({name}) in {max(b - a, 0.001):.0f} s e il server ha risposto a {answered}: "
                         "tipico di tentativi di accesso ripetuti (forza bruta). Senza i log di Zeek non si vede l'esito dei tentativi."
                         + (" Da un host interno verso Internet può essere anche git/automazione su SSH." if severity == "bassa" else ""),
                         "Controlla i log di autenticazione del server, blocca o limita la sorgente (fail2ban, firewall) e verifica se un accesso è riuscito.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto="tcp")
    for src, port, hosts, n, a, b in db.execute(f"""
        SELECT src_ip, dst_port, count(DISTINCT dst_ip), count(*), min(ts), max(ts) FROM {F.PK}
        WHERE {TCP} AND tcp_flags IS NOT NULL AND (tcp_flags & 18) = 2 AND dst_port IN {ports} AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
        GROUP BY src_ip, dst_port HAVING count(DISTINCT dst_ip) >= 10 AND count(*) >= 20 ORDER BY 3 DESC LIMIT 30""").fetchall():
        replied = db.execute(f"SELECT count(DISTINCT src_ip) FROM {F.PK} WHERE dst_ip = ? AND src_port = ? AND {TCP} AND (tcp_flags & 18) = 18", [src, port]).fetchone()[0]
        if replied < 10 or replied < 0.5 * hosts:
            continue  # pochi rispondono: è una scansione, la segnalano altre regole
        severity = "alta" if db.execute(f"SELECT {F.external(_q(src))}").fetchone()[0] else "media"
        name = LOGIN_PORTS[port]
        yield F.pfinding(severity, "Accessi", f"Possibile password spraying {name}: {src} verso {replied} host sulla porta {port}",
                         f"{src} ha contattato {hosts} host sulla porta {port} ({name}) con {n} connessioni e {replied} hanno risposto: tentativi di accesso distribuiti "
                         "su molti bersagli (password spraying) oppure ricerca di servizi di accesso per il movimento laterale.",
                         "Verifica se la sorgente è uno strumento di amministrazione o un scanner autorizzato; altrimenti isolala e controlla i log di accesso dei bersagli.",
                         (src, None, n, a, b, []), ip=src, port=port, proto="tcp")


def cleartext_credentials(db):
    """Senza Zeek: comandi USER/PASS di FTP e POP3 nel payload (livello 7). Verso l'esterno «alta», fra host interni «media»."""
    F = _f()
    if not db.execute("SELECT count(*) FROM duckdb_tables() WHERE database_name = 'pk' AND table_name = 'l7'").fetchone()[0]:
        return  # livello 7 non caricato: la regola non può funzionare, e non è un errore
    for src, dst, port, n, a, b in db.execute(f"""
        SELECT p.src_ip, p.dst_ip, p.dst_port, count(*), min(p.ts), max(p.ts) FROM pk.l7 l JOIN {F.PK} p ON p.frame = l.frame
        WHERE p.dst_port IN (21, 110) AND p.src_ip IS NOT NULL AND (l.payload_head LIKE 'USER %' OR l.payload_head LIKE 'PASS %')
        GROUP BY ALL ORDER BY 4 DESC LIMIT 30""").fetchall():
        if _zeek_clear(db, src, dst):
            continue
        name = {21: "FTP", 110: "POP3"}[port]
        ext = db.execute(f"SELECT {F.external(_q(dst))}").fetchone()[0]
        yield F.pfinding("alta" if ext else "media", "Credenziali", f"Credenziali in chiaro via {name}: {src} → {dst}",
                         f"{src} ha inviato {n} comandi USER/PASS a {dst}:{port} senza cifratura: utente e password sono leggibili da chi intercetta il traffico.",
                         "Passa a un protocollo cifrato (SFTP/FTPS, POP3S) e cambia le credenziali esposte.",
                         (src, dst, n, a, b, []), ip=src, peer=dst, port=port, proto="tcp")


def _zeek_clear(db, src, dst) -> bool:
    try:
        return bool(db.execute('SELECT count(*) FROM zeek_ftp WHERE "id.orig_h" = ? AND "id.resp_h" = ? AND "user" IS NOT NULL', [src, dst]).fetchone()[0])
    except Exception:
        return False


def _zeek_pairs(db) -> set:
    """Coppie (client, server) per cui il rilevamento Zeek della forza bruta SSH ha già un risultato (tentativi falliti ≥ 10)."""
    try:
        return {(r[0], r[1]) for r in db.execute('SELECT "id.orig_h", "id.resp_h" FROM zeek_ssh WHERE auth_success = false GROUP BY 1, 2 HAVING count(*) >= 10').fetchall()}
    except Exception:
        return set()


RULES = [periodic_flows, login_flood, cleartext_credentials, udp_reflection_distributed, udp_sustained, backdoor_ports, tunnel_ports, ip_tunnels, icmp_varying, udp_amplification, udp_flood,
         dns_tunnel_packets, rogue_dhcp, llmnr_responder, exposed_services, cleartext_external, asymmetric_upload]
NEEDS = {r.__name__: ["L3", "L4"] for r in RULES}
NEEDS["icmp_varying"] = ["L3"]
NEEDS["cleartext_credentials"] = ["L3", "L4", "L7"]
