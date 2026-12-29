"""Generatore di pcap sintetici GRANDI e più realistici per `benchmark.py synth --size medio|grande`.

Differenze rispetto ai pcap piccoli:
  - traffico di fondo con volume e orari realistici (web, TLS, DNS con risposte, NTP, SMB, posta) da decine di client, per ore;
  - molti attacchi di tipo diverso, anche in versione DIFFICILE (lenta, con jitter, distribuita);
  - «falsi amici»: traffico legittimo che somiglia a un attacco (polling di monitoraggio, backup, git su SSH, nomi DNS lunghi di CDN);
  - soluzione esatta in benchmark/truth/<nome>.json (stesso formato dei pcap piccoli).
I pacchetti si scrivono a mano (struct) per essere veloci: checksum TCP/UDP a zero (Zeek parte con -C, il lettore del tool non li verifica);
checksum IP corretto. Nessuna dipendenza da scapy.
"""
from __future__ import annotations

import json
import random
import socket
import struct
from pathlib import Path

SIZES = {"medio": {"sessions": 22000, "hours": 2.0, "clients": 40}, "grande": {"sessions": 160000, "hours": 8.0, "clients": 120}}
T0 = 1_700_200_000.0


def _mac(ip: str) -> bytes:
    o = [int(x) for x in ip.split(".")]
    return bytes([0x02, 0x00, o[0] & 255, o[1] & 255, o[2] & 255, o[3] & 255])


def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Builder:
    def __init__(self, seed: int):
        self.rnd = random.Random(seed)
        self.pk: list[tuple[float, bytes]] = []
        self.ident = 1

    # ---- livelli
    def _ip(self, src: str, dst: str, proto: int, body: bytes, ttl: int = 64) -> bytes:
        self.ident = (self.ident + 1) & 0xFFFF
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), self.ident, 0x4000, ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
        h = h[:10] + struct.pack("!H", _csum(h)) + h[12:]
        return _mac(dst) + _mac(src) + b"\x08\x00" + h + body

    def tcp(self, t: float, src: str, dst: str, sport: int, dport: int, flags: int, seq: int = 1000, ack: int = 0, data: bytes = b"") -> None:
        body = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 64240, 0, 0) + data
        self.pk.append((t, self._ip(src, dst, 6, body)))

    def udp(self, t: float, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        self.pk.append((t, self._ip(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data)))

    def icmp(self, t: float, src: str, dst: str, typ: int, ident: int, seq: int, data: bytes = b"") -> None:
        body = struct.pack("!BBHHH", typ, 0, 0, ident, seq) + data
        body = body[:2] + struct.pack("!H", _csum(body)) + body[4:]
        self.pk.append((t, self._ip(src, dst, 1, body)))

    def arp(self, t: float, psrc: str, hwsrc: bytes, pdst: str, hwdst: bytes) -> None:
        f = hwdst + hwsrc + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + hwsrc + socket.inet_aton(psrc) + hwdst + socket.inet_aton(pdst)
        self.pk.append((t, f))

    # ---- scambi
    def session(self, t: float, c: str, s: str, sport: int, dport: int, req: bytes = b"", resp: bytes = b"", rtt: float = 0.02, close: bool = True, answer: bool = True) -> float:
        """Connessione TCP completa; restituisce l'istante dell'ultimo pacchetto."""
        self.tcp(t, c, s, sport, dport, 0x02, 1000)
        if not answer:
            self.tcp(t + rtt, s, c, dport, sport, 0x14, 0, 1001)  # RST/ACK: porta chiusa
            return t + rtt
        self.tcp(t + rtt, s, c, dport, sport, 0x12, 5000, 1001)
        self.tcp(t + 2 * rtt, c, s, sport, dport, 0x10, 1001, 5001)
        tt, cs, ss = t + 3 * rtt, 1001, 5001
        for i in range(0, len(req), 1400) if req else []:
            chunk = req[i:i + 1400]
            self.tcp(tt, c, s, sport, dport, 0x18, cs, ss, chunk)
            cs += len(chunk)
            tt += rtt
            self.tcp(tt, s, c, dport, sport, 0x10, ss, cs)
        for i in range(0, len(resp), 1400) if resp else []:
            chunk = resp[i:i + 1400]
            self.tcp(tt, s, c, dport, sport, 0x18, ss, cs, chunk)
            ss += len(chunk)
            tt += rtt / 2
            self.tcp(tt, c, s, sport, dport, 0x10, cs, ss)
        if close:
            self.tcp(tt + rtt, c, s, sport, dport, 0x11, cs, ss)
            self.tcp(tt + 2 * rtt, s, c, dport, sport, 0x11, ss, cs + 1)
            self.tcp(tt + 3 * rtt, c, s, sport, dport, 0x10, cs + 1, ss + 1)
            tt += 3 * rtt
        return tt

    def dns_name(self, name: str, qid: int) -> bytes:
        q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
        return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q

    def dns(self, t: float, c: str, server: str, name: str, answer: bool = True, rcode: int = 0, ip: str = "93.184.216.34") -> None:
        qid = self.rnd.randint(0, 65535)
        sport = self.rnd.randint(1025, 65000)
        q = self.dns_name(name, qid)
        self.udp(t, c, server, sport, 53, q)
        if answer:
            qpart = q[12:]
            if rcode == 0:
                r = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + qpart + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
            else:
                r = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, 0, 0, 0) + qpart
            self.udp(t + 0.015, server, c, 53, sport, r)

    def write(self, path: Path) -> int:
        self.pk.sort(key=lambda x: x[0])
        with path.open("wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, fr in self.pk:
                sec = int(ts)
                f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(fr), len(fr)))
                f.write(fr)
        return len(self.pk)


def generate(size: str, seed: int, pcaps: Path, truth_dir: Path) -> tuple[Path, int]:
    cfg = SIZES[size]
    b = Builder(seed)
    rnd = b.rnd
    hours = cfg["hours"]
    span = hours * 3600
    GW, DNS_S, WEB, FILE, MAIL, DB = "10.20.0.1", "10.20.0.2", "10.20.1.10", "10.20.1.11", "10.20.1.12", "10.20.1.13"
    clients = [f"10.20.2.{10 + i}" for i in range(cfg["clients"])]
    servers_int = [WEB, FILE, MAIL, DB]
    ext_web = [f"{rnd.choice([23, 34, 52, 104, 142, 151, 172])}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(2, 250)}" for _ in range(60)]
    domains = ["www.example.com", "cdn.shop.test", "mail.corp.test", "update.vendor.test", "api.social.test", "video.stream.test", "static.news.test", "login.cloud.test"]
    truth_attacks: list[dict] = []
    bad_ips: list[str] = []
    bad_domains: list[str] = []

    def when(frac: float | None = None) -> float:
        return T0 + span * (frac if frac is not None else rnd.random())

    # ---------------------------------------------------------------- traffico di fondo (diurno: più attività a metà periodo)
    for _ in range(cfg["sessions"]):
        t = T0 + span * min(0.999, max(0.0, rnd.gauss(0.5, 0.28)))
        c = rnd.choice(clients)
        kind = rnd.random()
        sport = rnd.randint(1025, 65000)
        if kind < 0.45:  # web https: richiesta piccola, risposta variabile
            name = rnd.choice(domains)
            b.dns(t, c, DNS_S, name)
            b.session(t + 0.05, c, rnd.choice(ext_web), sport, 443, bytes(rnd.getrandbits(8) for _ in range(rnd.randint(150, 600))),
                      bytes(rnd.getrandbits(8) for _ in range(int(rnd.lognormvariate(7.5, 1.3)) % 40000 + 200)))
        elif kind < 0.65:  # web http in chiaro
            b.session(t, c, rnd.choice(ext_web), sport, 80, f"GET /{rnd.randint(1, 9999)}.html HTTP/1.1\r\nHost: {rnd.choice(domains)}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode(),
                      b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + b"x" * rnd.randint(300, 6000))
        elif kind < 0.78:  # solo DNS
            b.dns(t, c, DNS_S, rnd.choice(domains + [f"{rnd.randint(1, 99)}.cdn.shop.test"]))
        elif kind < 0.86:  # file server interno
            b.session(t, c, FILE, sport, 445, bytes(rnd.getrandbits(8) for _ in range(300)), bytes(rnd.getrandbits(8) for _ in range(rnd.randint(500, 30000))))
        elif kind < 0.92:  # posta
            b.session(t, c, MAIL, sport, 587, b"EHLO client\r\n" + b"x" * rnd.randint(200, 3000), b"250 OK\r\n")
        elif kind < 0.96:  # database interno
            b.session(t, c, DB, sport, 5432, bytes(rnd.getrandbits(8) for _ in range(200)), bytes(rnd.getrandbits(8) for _ in range(rnd.randint(300, 9000))))
        else:  # NTP
            b.udp(t, c, "162.159.200.1", 123, 123, b"\x1b" + b"\0" * 47)
            b.udp(t + 0.03, "162.159.200.1", c, 123, 123, b"\x1c" + b"\0" * 47)

    # ---------------------------------------------------------------- «falsi amici»: legittimo ma sembra un attacco (NON devono essere segnalati)
    mon = "10.20.0.50"  # monitoraggio: interroga ogni server ogni 60 s (periodico interno)
    for k in range(int(span // 60)):
        for srv in servers_int:
            b.session(T0 + k * 60 + rnd.uniform(0, 0.4), mon, srv, rnd.randint(30000, 60000), 443, b"GET /health HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\nok")
    bk, nas = "10.20.1.30", "10.20.1.40"  # backup notturno: grande upload verso un NAS interno
    for k in range(200):
        b.session(when(0.9) + k * 0.5, bk, nas, 40000 + k, 445, b"x" * 60000, b"ok", rtt=0.002)
    dev = clients[3]  # sviluppatore: molte connessioni brevi a github via SSH (come git/ansible)
    for k in range(40):
        b.session(when(0.45) + k * rnd.uniform(2, 25), dev, "140.82.112.4", 41000 + k, 22, b"SSH-2.0-OpenSSH_9.0\r\n", b"SSH-2.0-babeld\r\n")
    for k in range(40):  # nomi CDN lunghi ma legittimi (pochi)
        b.dns(when(0.3), clients[5], DNS_S, f"d{rnd.getrandbits(50):x}.cloudfront.test" if k % 8 else f"e{rnd.getrandbits(100):x}.dscb.akamaiedge.test")

    # ---------------------------------------------------------------- attacchi (A = attaccante esterno)
    A = {k: f"45.33.{10 + i}.{rnd.randint(2, 250)}" for i, k in enumerate("scan slow horiz ssh lowslow rdp web syn exfil ftp".split())}
    A["amp"] = "185.220.101.5"

    victims: list[str] = []

    def attack(desc: str, match: str, ips: list[str], hard: bool = False, targets: list[str] | None = None) -> None:
        victims.extend(targets or [])
        truth_attacks.append({"match": match, "desc": desc + (" [difficile]" if hard else ""), "ips": ips})
        bad_ips.extend(i for i in ips if i not in bad_ips)

    # 1) scansione porte veloce 1-1024 verso il web server
    t = when(0.2)
    for port in range(1, 1025):
        t += 0.002
        b.tcp(t, A["scan"], WEB, 44444, port, 0x02)
        if port in (22, 80, 443):
            b.tcp(t + 0.001, WEB, A["scan"], port, 44444, 0x12, 5000, 1001)
        else:
            b.tcp(t + 0.001, WEB, A["scan"], port, 44444, 0x14, 0, 1001)
    attack("scansione di 1024 porte", r"(?i)scansion\w*.*porte|port ?scan|ricognizione", [A["scan"]])
    # 2) scansione LENTA: una porta ogni ~25 s per 80 porte
    t = when(0.1)
    for i in range(80):
        t += rnd.uniform(15, 35)
        b.tcp(t, A["slow"], FILE, 40000 + i, 1000 + i * 17, 0x02)
        b.tcp(t + 0.001, FILE, A["slow"], 1000 + i * 17, 40000 + i, 0x14, 0, 1001)
    attack("scansione lenta di porte (1 porta ogni ~25 s)", r"(?i)scansion|port ?scan|ricognizione|lent", [A["slow"]], hard=True)
    # 3) scansione orizzontale SMB su 250 host
    t = when(0.55)
    for h in range(1, 251):
        t += 0.01
        b.tcp(t, A["horiz"], f"10.20.3.{h}", 50000, 445, 0x02)
    attack("scansione orizzontale della porta 445 su 250 host", r"(?i)scansion|ricognizione|445|sweep", [A["horiz"]])
    # 4) forza bruta SSH veloce
    t = when(0.6)
    for i in range(120):
        t = b.session(t + 0.3, A["ssh"], WEB, 30000 + i, 22, b"SSH-2.0-libssh_0.9\r\n" + bytes(rnd.getrandbits(8) for _ in range(60)), b"SSH-2.0-OpenSSH_8\r\n")
    attack("forza bruta SSH (120 tentativi in pochi minuti)", r"(?i)forza bruta|brute|ssh", [A["ssh"]])
    # 5) forza bruta SSH LENTA: un tentativo ogni 30-60 s per 3 ore (low and slow)
    t = when(0.05)
    for i in range(70):
        t = b.session(t + rnd.uniform(30, 60), A["lowslow"], WEB, 31000 + i, 22, b"SSH-2.0-libssh_0.9\r\n" + b"x" * 60, b"SSH-2.0-OpenSSH_8\r\n")
    attack("forza bruta SSH lenta (1 tentativo ogni 30-60 s)", r"(?i)forza bruta|brute|ssh", [A["lowslow"]], hard=True)
    # 6) password spraying RDP: 2 tentativi su 30 host
    t = when(0.7)
    for h in range(30):
        for k in range(3):
            t = b.session(t + 1.0, A["rdp"], f"10.20.4.{h + 1}", 32000 + h * 3 + k, 3389, b"\x03\x00\x00\x2a" + b"x" * 40, b"\x03\x00\x00\x13" + b"y" * 10)
    attack("password spraying RDP su 30 host (3 tentativi ciascuno)", r"(?i)rdp|3389|spray|forza bruta|ricognizione|scansion", [A["rdp"]], hard=True, targets=[f"10.20.4.{h + 1}" for h in range(30)])
    # 7) beaconing HTTPS con jitter 20% ogni 60 s per 2 ore
    C2, C2B = "203.0.113.50", "198.51.100.200"
    t, c = when(0.02), clients[7]
    for i in range(110):
        t = b.session(t, c, C2, 52000 + i, 443, bytes(rnd.getrandbits(8) for _ in range(140)), bytes(rnd.getrandbits(8) for _ in range(90)))
        t += 60 * rnd.uniform(0.8, 1.2)
    attack("beaconing HTTPS ogni ~60 s (jitter 20%)", r"(?i)beacon|periodic|regolar|c2", [C2])
    # 8) beaconing con jitter ALTO (±50%) ogni 300 s
    t, c = when(0.03), clients[9]
    for i in range(40):
        t = b.session(t, c, C2B, 53000 + i, 8443, b"POST /gate.php HTTP/1.1\r\nHost: c2.bad-domain.test\r\nContent-Length: 4\r\n\r\nping", b"HTTP/1.1 200 OK\r\n\r\nok")
        t += 300 * rnd.uniform(0.5, 1.5)
    attack("beaconing con jitter alto (±50%, ogni ~300 s)", r"(?i)beacon|periodic|regolar|c2", [C2B], hard=True)
    bad_domains.append("c2.bad-domain.test")
    # 9) tunnel DNS: 300 query lunghe e casuali
    tun = clients[11]
    for i in range(300):
        label = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(50))
        b.dns(T0 + span * 0.4 + i * 1.5, tun, DNS_S, f"{label}.t.tunnel-evil.test")
    attack("tunnel DNS (300 query con nomi casuali lunghi)", r"(?i)tunnel|dns", [tun])
    bad_domains.append("tunnel-evil.test")
    # 10) DGA: 200 domini casuali brevi senza risposta (NXDOMAIN)
    dga = clients[13]
    for i in range(200):
        name = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rnd.randint(10, 16))) + ".com"
        b.dns(T0 + span * 0.65 + i * 4, dga, DNS_S, name, rcode=3)
    attack("DGA: 200 nomi casuali non esistenti (NXDOMAIN)", r"(?i)dga|nxdomain|inesistent|dns", [dga], hard=True)
    # 11) tunnel ICMP
    ic = clients[15]
    for i in range(400):
        b.icmp(T0 + span * 0.5 + i * 0.05, ic, C2, 8, 7, i, bytes(rnd.getrandbits(8) for _ in range(rnd.randint(600, 1000))))
    attack("tunnel ICMP (400 echo con payload grandi)", r"(?i)icmp", [C2])
    # 12) ARP spoofing
    evil = bytes.fromhex("02aabbccdd01")
    for i in range(60):
        b.arp(T0 + span * 0.3 + i * 0.4, GW, evil, clients[17], _mac(clients[17]))
    b.arp(T0 + span * 0.3 - 5, GW, _mac(GW), clients[17], _mac(clients[17]))
    attack("ARP spoofing del gateway", r"(?i)arp", [GW])
    # 13) attacchi web: SQLi, XSS, path traversal, shellshock
    payloads = [b"GET /item.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1", b"GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1",
                b"GET /download?f=../../../../etc/passwd HTTP/1.1", b"GET /cgi-bin/x.cgi HTTP/1.1\r\nUser-Agent: () { :; }; /bin/bash -c 'cat /etc/passwd'"]
    t = when(0.75)
    for i in range(60):
        t = b.session(t + 2, A["web"], WEB, 33000 + i, 80, rnd.choice(payloads) + b"\r\nHost: shop.test\r\n\r\n", b"HTTP/1.1 404 Not Found\r\n\r\n")
    attack("attacchi web (SQLi, XSS, path traversal, shellshock)", r"(?i)sql|injection|xss|web|traversal|shellshock|attacc", [A["web"]])
    # 14) SYN flood da molti IP spoofati verso il web server
    t = when(0.8)
    for i in range(6000):
        t += 0.0005
        b.tcp(t, f"{rnd.randint(11, 220)}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(2, 250)}", WEB, rnd.randint(1025, 65000), 80, 0x02)
    attack("SYN flood (6000 SYN da IP diversi)", r"(?i)syn|flood|dos|denial", [])
    # 15) esfiltrazione: grande upload verso un IP esterno (notte)
    t = when(0.93)
    ex, EXT_X = clients[19], "91.134.20.7"
    t = b.session(t, ex, EXT_X, 45000, 443, b"x" * (25_000_000 if size == "medio" else 60_000_000), b"ok", rtt=0.004)
    attack("esfiltrazione: grande upload verso un IP esterno", r"(?i)upload|esfiltr|asimmetr|trasferimento|dati", [EXT_X])
    # 16) FTP con credenziali in chiaro verso l'esterno
    for i in range(3):
        b.session(when(0.5) + i, clients[21], "45.60.1.80", 46000 + i, 21, b"USER admin\r\nPASS Sup3rS3cret\r\n", b"230 Login successful\r\n")
    attack("FTP con credenziali in chiaro", r"(?i)ftp|chiaro|cleartext|credenzial", [clients[21]])
    # 17) amplificazione DNS verso una vittima (risposte grandi non richieste da molti server)
    t = when(0.85)
    victim = clients[23]
    for i in range(300):
        t += 0.01
        b.udp(t, f"{rnd.randint(60, 90)}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(2, 250)}", victim, 53, rnd.randint(1025, 60000), bytes(rnd.getrandbits(8) for _ in range(1200)))
    attack("amplificazione DNS: 300 risposte grandi non richieste", r"(?i)amplific|reflection|udp|flood", [victim])
    # 18) movimento laterale: un host interno apre SMB verso molti host interni
    lat = clients[25]
    t = when(0.88)
    for h in range(1, 120):
        t = b.session(t + 0.2, lat, f"10.20.2.{200 + h % 50}", 47000 + h, 445, b"x" * 200, b"y" * 100)
    attack("movimento laterale: SMB verso ~50 host interni", r"(?i)smb|445|laterale|scansion|ricognizione|spraying", [lat], hard=True, targets=[f"10.20.2.{200 + h % 50}" for h in range(1, 120)])
    # 19) connessione a un relay Tor
    for i in range(5):
        b.session(when(0.6) + i * 30, clients[27], "171.25.193.9", 48000 + i, 9001, b"x" * 400, b"y" * 400)
    attack("connessioni a un relay Tor (9001)", r"(?i)tor|anonim|tunnel|9001", [clients[27]], hard=True)

    name = f"synth_{size}"
    n = b.write(pcaps / f"{name}.pcap")
    truth = {"kind": "synthetic", "complete": True, "ips": bad_ips, "domains": bad_domains, "urls": [], "hashes": [], "ok_hosts": sorted(set(victims)), "attacks": truth_attacks,
             "note": "falsi amici (non devono comparire): monitoraggio 10.20.0.50, backup 10.20.1.30→10.20.1.40, git SSH di " + dev + ", nomi DNS lunghi CDN di " + clients[5]}
    (truth_dir / f"{name}.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")
    return pcaps / f"{name}.pcap", n


def generate_sweep(seed: int, pcaps: Path, truth_dir: Path) -> tuple[Path, int]:
    """Pcap «a soglie»: ogni famiglia di attacco è ripetuta a intensità crescente (ognuna con un attaccante diverso).
    Il rapporto mostra, per famiglia, da quale intensità in su il tool la vede: è la curva di sensibilità, non un voto unico."""
    b = Builder(seed)
    rnd = b.rnd
    span = 2 * 3600
    DNS_S, WEB, FILE = "10.20.0.2", "10.20.1.10", "10.20.1.11"
    clients = [f"10.20.2.{10 + i}" for i in range(60)]
    ext = [f"{rnd.choice([23, 34, 52, 104, 142, 151, 172])}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(2, 250)}" for _ in range(40)]
    for _ in range(20000):  # fondo: web, DNS, file server
        t = T0 + span * min(0.999, max(0.0, rnd.gauss(0.5, 0.28)))
        c, sp = rnd.choice(clients), rnd.randint(1025, 65000)
        k = rnd.random()
        if k < 0.5:
            b.dns(t, c, DNS_S, rnd.choice(["www.example.com", "cdn.shop.test", "api.social.test"]))
            b.session(t + 0.05, c, rnd.choice(ext), sp, 443, bytes(rnd.getrandbits(8) for _ in range(300)), bytes(rnd.getrandbits(8) for _ in range(int(rnd.lognormvariate(7.5, 1.2)) % 20000 + 200)))
        elif k < 0.8:
            b.dns(t, c, DNS_S, rnd.choice(["www.example.com", "mail.corp.test"]))
        else:
            b.session(t, c, FILE, sp, 445, b"x" * 300, bytes(rnd.getrandbits(8) for _ in range(rnd.randint(500, 9000))))
    attacks: list[dict] = []
    ips: list[str] = []
    victims: list[str] = []
    counter = [0]

    def attacker() -> str:
        counter[0] += 1
        ip = f"45.{40 + counter[0] // 250}.{counter[0] % 250}.{rnd.randint(2, 250)}"
        ips.append(ip)
        return ip

    def add(family: str, label: str, param: str, match: str, who: list[str], order: int) -> None:
        attacks.append({"match": match, "desc": f"{label} · {param}", "ips": who, "family": label, "param": param, "order": order})

    for order, n in enumerate([5, 10, 15, 20, 30, 60]):  # forza bruta SSH
        a, t = attacker(), T0 + rnd.uniform(0.1, 0.9) * span
        for i in range(n):
            t = b.session(t + 2, a, WEB, 30000 + i, 22, b"SSH-2.0-libssh_0.9\r\n" + b"x" * 60, b"SSH-2.0-OpenSSH_8\r\n")
        add("ssh", "forza bruta SSH (tentativi)", str(n), r"(?i)forza bruta|brute|ssh", [a], order)
    for order, n in enumerate([5, 10, 20, 50, 200, 1000]):  # scansione porte
        a, t = attacker(), T0 + rnd.uniform(0.1, 0.9) * span
        for i in range(n):
            t += 0.01
            b.tcp(t, a, FILE, 44444, 1 + i * (1000 // n or 1), 0x02)
            b.tcp(t + 0.001, FILE, a, 1 + i * (1000 // n or 1), 44444, 0x14, 0, 1001)
        add("scan", "scansione porte (porte provate)", str(n), r"(?i)scansion|port ?scan|ricognizione", [a], order)
    order = 0
    for count in (8, 12, 20, 50):  # beaconing: numero di contatti × jitter
        for jit in (0.0, 0.2, 0.5, 0.8):
            c2, c, t = attacker(), rnd.choice(clients), T0 + rnd.uniform(0.02, 0.4) * span
            for i in range(count):
                t = b.session(t, c, c2, 52000 + i, 443, bytes(rnd.getrandbits(8) for _ in range(120)), bytes(rnd.getrandbits(8) for _ in range(80)))
                t += 60 * (1 + rnd.uniform(-jit, jit))
            add("beacon", "beaconing ogni 60 s (contatti / jitter)", f"{count} / ±{int(jit * 100)}%", r"(?i)beacon|periodic|regolar|c2", [c2], order)
            order += 1
    for order, mb in enumerate([2, 10, 20, 40]):  # esfiltrazione
        a, c = attacker(), rnd.choice(clients)
        b.session(T0 + rnd.uniform(0.7, 0.95) * span, c, a, 45000 + order, 443, b"x" * (mb * 1_000_000), b"ok", rtt=0.004)
        add("exfil", "upload verso l'esterno (MB)", str(mb), r"(?i)upload|esfiltr|asimmetr|trasferimento|dati", [a], order)
    for order, n in enumerate([10, 30, 60, 150, 300]):  # tunnel DNS
        c, t = rnd.choice(clients), T0 + rnd.uniform(0.1, 0.8) * span
        for i in range(n):
            b.dns(t + i * 1.5, c, DNS_S, "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(50)) + f".t.tun{order}-evil.test")
            b.dns(t + i * 1.5 + 0.7, c, DNS_S, "www.example.com")  # e DNS normale dello stesso client
        add("dnstun", "tunnel DNS (query lunghe)", str(n), r"(?i)tunnel|dns", [c], order)
    for order, n in enumerate([10, 30, 100, 400]):  # tunnel ICMP
        a, c = attacker(), rnd.choice(clients)
        t = T0 + rnd.uniform(0.1, 0.8) * span
        for i in range(n):
            b.icmp(t + i * 0.1, c, a, 8, 9, i, bytes(rnd.getrandbits(8) for _ in range(800)))
        add("icmp", "tunnel ICMP (echo con payload grande)", str(n), r"(?i)icmp", [a], order)
    for order, n in enumerate([1, 3, 10, 40]):  # attacchi web
        a, t = attacker(), T0 + rnd.uniform(0.1, 0.9) * span
        for i in range(n):
            t = b.session(t + 2, a, WEB, 33000 + i, 80, b"GET /item.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\r\nHost: shop.test\r\n\r\n", b"HTTP/1.1 404 Not Found\r\n\r\n")
        add("web", "SQL injection (richieste)", str(n), r"(?i)sql|injection|web|attacc", [a], order)
    for order, n in enumerate([100, 500, 2000, 8000]):  # SYN flood
        t = T0 + rnd.uniform(0.1, 0.9) * span
        for i in range(n):
            t += 0.0005
            b.tcp(t, f"{rnd.randint(11, 44)}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(2, 250)}", f"10.20.1.{200 + order}", rnd.randint(1025, 65000), 80, 0x02)
        victims.append(f"10.20.1.{200 + order}")
        add("synflood", "SYN flood (SYN)", str(n), r"(?i)syn|flood|dos", [], order)
    for order, hosts in enumerate([3, 6, 10, 20, 40]):  # password spraying RDP
        a, t = attacker(), T0 + rnd.uniform(0.1, 0.9) * span
        for h in range(hosts):
            for k in range(3):
                t = b.session(t + 1, a, f"10.20.{50 + order}.{h + 1}", 32000 + h * 3 + k, 3389, b"\x03\x00\x00\x2a" + b"x" * 40, b"\x03\x00\x00\x13" + b"y" * 10)
            victims.append(f"10.20.{50 + order}.{h + 1}")
        add("spray", "password spraying RDP (host)", str(hosts), r"(?i)rdp|3389|spray|forza bruta|ricognizione|scansion", [a], order)
    for order, hosts in enumerate([3, 8, 15, 40]):  # movimento laterale SMB
        c, t = clients[40 + order], T0 + rnd.uniform(0.1, 0.9) * span
        for h in range(hosts):
            t = b.session(t + 0.5, c, f"10.20.{70 + order}.{h + 1}", 47000 + h, 445, b"x" * 200, b"y" * 100)
            victims.append(f"10.20.{70 + order}.{h + 1}")
        add("lateral", "movimento laterale SMB (host)", str(hosts), r"(?i)smb|445|laterale|scansion|ricognizione|spraying", [c], order)

    n = b.write(pcaps / "synth_soglie.pcap")
    truth = {"kind": "synthetic", "complete": True, "sweep": True, "ips": ips, "domains": [], "urls": [], "hashes": [], "ok_hosts": sorted(set(victims)), "attacks": attacks,
             "note": "pcap a soglie: ogni famiglia a intensità crescente; guarda la sezione «Soglie di rilevamento» del rapporto"}
    (truth_dir / "synth_soglie.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")
    return pcaps / "synth_soglie.pcap", n
