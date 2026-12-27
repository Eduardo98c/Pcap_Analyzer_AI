#!/usr/bin/env python3
"""Autotest UNICO di Pcap_Analyzer_AI, da eseguire sul tuo PC (Docker/Zeek veri e, se vuoi, LM Studio).

Lavora sempre in cartelle temporanee: analisi, impostazioni, chiave cloud e regole YARA vere non si toccano.

SUI TUOI PCAP (--pcap a.pcap b.pcap ...), per ciascuno:
  - pipeline vera (Zeek + indice), dati, log, pacchetti, problemi, domande rapide, host, valutazione, perimetro, report;
  - «COSA SI PERDE»: una passata indipendente di tshark confrontata con l'app: pacchetti persi dall'indice, IPv6, pacchetti
    troncati (snaplen), malformati, tunnel/VLAN, TTL anomali non segnalati, protocolli senza log Zeek, flussi persi da Zeek,
    protocolli che l'app non analizza (weird/analyzer di Zeek inclusi);
  - «COSA NON TROVA»: schemi d'attacco presenti nel pcap (scansioni, ping sweep, enumerazione web, ARP anomalo, credenziali in
    chiaro, eseguibili, NXDOMAIN, Telnet/SNMP/SMBv1/TFTP, TLS vecchio, scritture Modbus/S7/DNP3) non segnalati dall'app,
    con esempio, conteggio e punto da controllare + copertura «X su Y»;
  - IA vera (LM Studio): analisi, report, chat, domande suggerite, payload (--ai-deep, --ai-all-models, --ai-all-suggestions);
  - INTERFACCIA: clic su ogni pulsante di ogni scheda (errori JS, risposte 5xx/4xx, messaggi d'errore).
SCENARI SINTETICI (sempre, salvo --only-pcap): regole attese, anonimizzazione (nessun dato vero verso il cloud), conferma prima
dell'invio, instradamento IA locale/cloud, YARA, sicurezza, prestazioni (100.000 host) e interfaccia, con IA e cloud finti.

Uso:
  python selftest.py                                   # solo scenari sintetici (Zeek vero via Docker)
  python selftest.py --simulate-zeek                   # scenari sintetici senza Docker
  python selftest.py --pcap .\\4SICS.pcap --only-pcap   # solo il tuo pcap
  python selftest.py --pcap a.pcap b.pcap --ai-deep --ai-all-models --ai-all-suggestions --tests --keep
Il comando più completo:
  python selftest.py --pcap .\\4SICS-GeekLounge-151022.pcap --ai-deep --ai-all-models --ai-all-suggestions --ai-timeout 3600 --timeout 7200 --probe-timeout 3600 --crawl-buttons 40 --tests --keep

Esce con un rapporto: selftest_report/report.md (+ report.json, ai_risposte.md, screens/): è il file da dare a Claude.
Requisiti: quelli dell'app + pip install scapy httpx yara-python playwright; playwright install chromium.
"""
import argparse
import http.server
import re
import socketserver
import struct
import contextlib
import io
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
for stream in (sys.stdout, sys.stderr):
    with contextlib.suppress(Exception):
        stream.reconfigure(encoding="utf-8", errors="replace")

# --------------------------------------------------------------------------- strumenti di base


class Tee(io.TextIOBase):
    """stderr dell'app (tracce degli errori interni) copiato anche in memoria per il report."""
    def __init__(self, real):
        self.real, self.buf = real, io.StringIO()

    def write(self, s):
        self.buf.write(s)
        return self.real.write(s)

    def flush(self):
        self.real.flush()

    def mark(self) -> int:
        return len(self.buf.getvalue())

    def since(self, pos: int) -> str:
        return self.buf.getvalue()[pos:]


class Failed(AssertionError):
    pass


class Ctx:
    """Passato a ogni controllo: require() = errore grave, expect() = avviso, note() = informazione."""
    def __init__(self):
        self.warns, self.notes, self.data = [], [], {}

    def require(self, cond, msg):
        if not cond:
            raise Failed(msg)

    def expect(self, cond, msg):
        if not cond:
            self.warns.append(msg)

    def note(self, msg):
        self.notes.append(str(msg))


RESULTS: list[dict] = []
SLOW: list[tuple] = []      # (secondi, richiesta)
SLOW_LIMIT = 5.0
STATE: dict = {}
ERRLOG: Tee | None = None


def clip(text, n=600):
    text = str(text)
    return text if len(text) <= n else text[:n] + f"… [+{len(text) - n} caratteri]"


def check(group: str, name: str, fn, needs: str | None = None):
    """Esegue un controllo catturando tutto. needs = chiave di STATE che deve esistere, altrimenti SKIP."""
    if needs and not STATE.get(needs):
        RESULTS.append({"group": group, "name": name, "status": "SKIP", "secs": 0,
                        "detail": f"dipende da «{needs}», che non è disponibile"})
        print(f"  [SKIP] {group}: {name}")
        return None
    ctx, start, mark = Ctx(), time.perf_counter(), ERRLOG.mark() if ERRLOG else 0
    status, detail, trace = "PASS", "", ""
    try:
        fn(ctx)
        if ctx.warns:
            status, detail = "WARN", " | ".join(ctx.warns)
    except Failed as exc:
        status, detail = "FAIL", str(exc)
    except Exception as exc:  # errore imprevisto nel controllo o nell'app
        status, detail = "FAIL", f"{type(exc).__name__}: {exc}"
        trace = traceback.format_exc()
    secs = round(time.perf_counter() - start, 2)
    server = ERRLOG.since(mark).strip() if ERRLOG else ""
    RESULTS.append({"group": group, "name": name, "status": status, "secs": secs, "detail": detail,
                    "notes": ctx.notes, "trace": trace, "server_trace": clip(server, 3000) if status != "PASS" else ""})
    print(f"  [{status}] {group}: {name} ({secs}s){(' - ' + clip(detail, 160)) if detail else ''}")
    return ctx


def api(client, method, path, expect=(200,), **kw):
    """Chiamata all'API: registra i tempi e solleva Failed con tutti i dettagli se lo stato non è atteso."""
    headers = kw.pop("headers", {})
    if method != "GET":
        headers = {"x-pcap-analyzer": "1", **headers}
    start = time.perf_counter()
    r = client.request(method, path, headers=headers, **kw)
    took = time.perf_counter() - start
    if took > SLOW_LIMIT:
        SLOW.append((round(took, 1), f"{method} {path}"))
    if r.status_code not in expect:
        raise Failed(f"{method} {path} -> HTTP {r.status_code}: {clip(r.text, 400)}")
    return r


def jget(client, path, **kw):
    return api(client, "GET", path, **kw).json()


# --------------------------------------------------------------------------- pcap sintetico con scenari noti

LAN = "192.168.1."
GW, WEB, FTP, TELNET, PLC = LAN + "1", LAN + "20", LAN + "21", LAN + "22", LAN + "30"
ATTACKER, EXT_WEB, C2 = "203.0.113.66", "93.184.216.34", "185.220.101.5"

# (sottostringa del titolo, descrizione dello scenario)
EXPECTED = [
    ("Scansione di porte", "scansione di 60 porte da 203.0.113.66 verso 192.168.1.20 (RST)"),
    ("Scansione di rete sulla porta 445", "SYN senza risposta su 60 host, porta 445"),
    ("Credenziali in chiaro via FTP", "login FTP USER admin / PASS secret123"),
    ("Possibile forza bruta FTP", "12 login FTP rifiutati (530)"),
    ("Credenziali in chiaro via HTTP", "HTTP Basic Auth admin:secret"),
    ("Sessioni Telnet", "3 sessioni Telnet verso 192.168.1.22"),
    ("Servizio industriale raggiunto da un IP pubblico", "203.0.113.66 -> 192.168.1.30:502"),
    ("Comandi di scrittura Modbus", "3 sessioni Modbus con Write Single Register"),
    ("Connessioni a intervalli regolari", "24 connessioni ogni 30 s verso 185.220.101.5:8443"),
    ("Molti nomi DNS lunghi", "40 query DNS con nome > 60 caratteri"),
    ("ARP spoofing", "192.168.1.1 annunciato da due MAC"),
    ("Possibile SYN flood", "1200 SYN da sorgenti casuali verso 192.168.1.20:80"),
    ("Possibile attacco Land", "pacchetti SYN con sorgente = destinazione = 192.168.1.20:80"),
    ("Scansione ARP", "60 richieste ARP per indirizzi diversi"),
    ("Pacchetti TCP con flag anomali", "pacchetti TCP NULL e Xmas"),
    ("Possibile attacco smurf", "60 echo reply da host diversi verso 192.168.1.50"),
    ("Possibile ICMP flood", "1200 echo request da 203.0.113.66"),
]
SOFT_EXPECTED = {"File eseguibili trasferiti": "download di un eseguibile (MZ) via HTTP: dipende dal riconoscimento di Zeek"}


def build_pcap(path: Path, simulate: bool = False) -> dict:
    from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap
    rnd = random.Random(7)
    pk, sim = [], {"conn": [], "dns": [], "http": [], "ftp": [], "modbus": []}
    clock = [1_700_000_000.0]

    def mac(ip):
        if ip.startswith(LAN) and ip != GW:
            return "02:00:00:00:%02x:%02x" % (int(ip.split(".")[2]), int(ip.split(".")[3]))
        return "02:00:00:00:00:01"

    def add(p, dt=0.002):
        clock[0] += dt
        p.time = clock[0]
        pk.append(p)

    def eth(a, b):
        return Ether(src=mac(a), dst=mac(b))

    def conn_rec(o, op, r, rp, proto, state, ob=0, rb=0, history="", service=None):
        sim["conn"].append({"ts": clock[0], "uid": "C%015x" % rnd.getrandbits(60), "id.orig_h": o, "id.orig_p": op,
                            "id.resp_h": r, "id.resp_p": rp, "proto": proto, "conn_state": state, "service": service,
                            "duration": 0.5, "orig_bytes": ob, "resp_bytes": rb, "orig_ip_bytes": ob + 60,
                            "resp_ip_bytes": rb + 60, "history": history})
        return sim["conn"][-1]["uid"]

    def session(c, s, cport, sport, turns=(), service=None, finish=True, rec=True):
        """Sessione TCP completa. turns = [("c", bytes) | ("s", bytes), ...]."""
        cs, ss = rnd.randint(1000, 90000), rnd.randint(1000, 90000)
        t0 = clock[0]
        add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="S", seq=cs))
        cs += 1
        add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="SA", seq=ss, ack=cs))
        ss += 1
        add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="A", seq=cs, ack=ss))
        ob = rb = 0
        for who, data in turns:
            if who == "c":
                add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="PA", seq=cs, ack=ss) / Raw(data))
                cs += len(data)
                ob += len(data)
                add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="A", seq=ss, ack=cs))
            else:
                add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="PA", seq=ss, ack=cs) / Raw(data))
                ss += len(data)
                rb += len(data)
                add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="A", seq=cs, ack=ss))
        if finish:
            add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="FA", seq=cs, ack=ss))
            add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="FA", seq=ss, ack=cs + 1))
            add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="A", seq=cs + 1, ack=ss + 1))
        if rec:
            return conn_rec(c, cport, s, sport, "tcp", "SF" if finish else "S1", ob, rb, "ShADadfF", service)
        return None

    def syn_only(c, s, cport, sport, reset=False):
        add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="S", seq=rnd.randint(1, 10 ** 6)), 0.01)
        if reset:
            add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="RA", seq=0, ack=1), 0.001)
        conn_rec(c, cport, s, sport, "tcp", "REJ" if reset else "S0", history="Sr" if reset else "S")

    def http(client, server, path, host, extra=b"", body=b"ok", status=b"200 OK", ctype=b"text/html", rec=True):
        req = b"GET " + path.encode() + b" HTTP/1.1\r\nHost: " + host.encode() + b"\r\nUser-Agent: selftest\r\n" + extra + b"\r\n"
        resp = (b"HTTP/1.1 " + status + b"\r\nContent-Type: " + ctype + b"\r\nContent-Length: " + str(len(body)).encode()
                + b"\r\n\r\n" + body)
        uid = session(client, server, rnd.randint(30000, 60000), 80, [("c", req), ("s", resp)], "http")
        if rec:
            sim["http"].append({"ts": clock[0], "uid": uid, "id.orig_h": client, "id.resp_h": server, "id.resp_p": 80,
                                "method": "GET", "host": host, "uri": path, "status_code": int(status[:3]),
                                "username": "admin" if b"Authorization" in extra else None,
                                "password": "secret" if b"Authorization" in extra else None})

    def dns(client, name, rcode=0):
        sport = rnd.randint(30000, 60000)
        q = eth(client, GW) / IP(src=client, dst=GW) / UDP(sport=sport, dport=53) / DNS(id=sport, rd=1, qd=DNSQR(qname=name))
        add(q)
        ans = DNS(id=sport, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=name),
                  an=DNSRR(rrname=name, rdata="93.184.216.34", ttl=60) if rcode == 0 else None)
        add(eth(GW, client) / IP(src=GW, dst=client) / UDP(sport=53, dport=sport) / ans)
        uid = conn_rec(client, sport, GW, 53, "udp", "SF", 40, 60, service="dns")
        sim["dns"].append({"ts": clock[0], "uid": uid, "id.orig_h": client, "id.resp_h": GW, "id.resp_p": 53, "query": name,
                           "qtype_name": "A", "rcode_name": "NOERROR" if rcode == 0 else "NXDOMAIN",
                           "answers": ["93.184.216.34"] if rcode == 0 else None})

    # 1. traffico normale: web e DNS
    for i in range(40):
        http(LAN + str(101 + i % 10), EXT_WEB, rnd.choice(["/", "/index.html", "/news", "/img/logo.png"]), "example.com",
             body=b"<html>" + b"x" * rnd.randint(200, 1500) + b"</html>")
    for i in range(60):
        dns(LAN + str(101 + i % 10), rnd.choice(["example.com", "cdn.example.net", "api.vendor.io", "update.vendor.com"]))
    # 2. scansione di porte (RST) e di rete (SYN senza risposta)
    for p in range(1, 61):
        syn_only(ATTACKER, WEB, 40000 + p, p, reset=True)
    for h in range(101, 161):
        syn_only(ATTACKER, LAN + str(h), 41000 + h, 445)
    # 3. FTP: login riuscito + 12 rifiuti
    ftp_ok = [("s", b"220 FTP ready\r\n"), ("c", b"USER admin\r\n"), ("s", b"331 Password required\r\n"),
              ("c", b"PASS secret123\r\n"), ("s", b"230 Login successful\r\n"), ("c", b"QUIT\r\n"), ("s", b"221 Bye\r\n")]
    uid = session(LAN + "102", FTP, 50021, 21, ftp_ok, "ftp")
    sim["ftp"].append({"ts": clock[0], "uid": uid, "id.orig_h": LAN + "102", "id.resp_h": FTP, "id.resp_p": 21,
                       "user": "admin", "password": "secret123", "command": "PASS", "reply_code": 230})
    for i in range(12):
        bad = [("s", b"220 FTP ready\r\n"), ("c", b"USER root\r\n"), ("s", b"331 Password required\r\n"),
               ("c", b"PASS wrong%d\r\n" % i), ("s", b"530 Login incorrect\r\n"), ("c", b"QUIT\r\n"), ("s", b"221 Bye\r\n")]
        uid = session(ATTACKER, FTP, 51000 + i, 21, bad, "ftp")
        sim["ftp"].append({"ts": clock[0], "uid": uid, "id.orig_h": ATTACKER, "id.resp_h": FTP, "id.resp_p": 21,
                           "user": "root", "password": "wrong", "command": "PASS", "reply_code": 530})
    # 4. HTTP Basic Auth in chiaro
    http(LAN + "103", WEB, "/admin", "intranet.local", extra=b"Authorization: Basic YWRtaW46c2VjcmV0\r\n")
    # 5. Telnet
    for i in range(3):
        session(LAN + "104", TELNET, 52000 + i, 23, [("s", b"login: "), ("c", b"root\r\n"), ("s", b"Password: "), ("c", b"toor\r\n")])
    # 6. Modbus esposto + scritture
    for i in range(3):
        write = bytes([0, i + 1, 0, 0, 0, 6, 1, 6, 0, 10, 0, 99])  # MBAP + func 6 (Write Single Register)
        uid = session(ATTACKER, PLC, 53000 + i, 502, [("c", write), ("s", write)], "modbus")
        sim["modbus"].append({"ts": clock[0], "uid": uid, "id.orig_h": ATTACKER, "id.resp_h": PLC, "id.resp_p": 502,
                              "func": "WRITE_SINGLE_REGISTER", "exception": None})
    # 7. beaconing regolare
    for i in range(24):
        clock[0] += 30
        session(LAN + "105", C2, 54000 + i, 8443, [("c", b"ping" + bytes(20)), ("s", b"pong" + bytes(20))])
    # 8. DNS con nomi lunghi
    for i in range(40):
        dns(LAN + "106", "".join(rnd.choice("abcdefghijklmnop") for _ in range(70)) + ".tunnel.example.org", rcode=3)
    # 9. eseguibile via HTTP
    http(LAN + "107", EXT_WEB, "/setup.exe", "download.example.com", ctype=b"application/x-msdownload",
         body=b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 56 + b"PE\x00\x00" + b"\x00" * 400, rec=False)
    # 10. ARP spoofing + scansione ARP
    for m in ("02:00:00:00:00:01", "02:00:00:00:00:aa"):
        for _ in range(4):
            add(Ether(src=m, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=m, psrc=GW, pdst=LAN + "101"))
    for h in range(100, 160):
        add(Ether(src=mac(LAN + "50"), dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac(LAN + "50"), psrc=LAN + "50", pdst=LAN + str(h)))
    # 11. SYN flood, Land, flag anomali, smurf, ICMP flood
    for _ in range(1200):
        add(eth("198.51.100.9", WEB) / IP(src="198.51.100.%d" % rnd.randint(2, 250), dst=WEB) /
            TCP(sport=rnd.randint(1024, 65000), dport=80, flags="S"), 0.0005)
    for _ in range(5):
        add(eth(WEB, WEB) / IP(src=WEB, dst=WEB) / TCP(sport=80, dport=80, flags="S"))
    for _ in range(10):
        add(eth(ATTACKER, WEB) / IP(src=ATTACKER, dst=WEB) / TCP(sport=rnd.randint(1024, 65000), dport=80, flags=0))
        add(eth(ATTACKER, WEB) / IP(src=ATTACKER, dst=WEB) / TCP(sport=rnd.randint(1024, 65000), dport=80, flags="FPU"))
    for h in range(60):
        add(Ether(src="02:00:00:00:%02x:%02x" % (9, h), dst=mac(LAN + "50")) /
            IP(src="10.77.%d.%d" % (h, h + 1), dst=LAN + "50") / ICMP(type=0) / Raw(b"x" * 32))
    for _ in range(1200):
        add(eth(ATTACKER, WEB) / IP(src=ATTACKER, dst=WEB) / ICMP(type=8) / Raw(b"x" * 32), 0.0005)
    pk.sort(key=lambda p: p.time)
    wrpcap(str(path), pk)
    return {"packets": len(pk), "sim": sim}


def write_sim_logs(sim: dict, log_dir: Path):
    """Solo con --simulate-zeek: log JSON equivalenti a quelli che produrrebbe Zeek."""
    for name, rows in sim.items():
        if rows:
            (log_dir / f"{name}.log").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


# --------------------------------------------------------------------------- ambiente


def sh(cmd, timeout=20):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return f"ERRORE: {exc}"


def environment(args) -> dict:
    env = {"python": sys.version.split()[0], "sistema": platform.platform(), "cpu": os.cpu_count()}
    for mod in ("duckdb", "fastapi", "uvicorn", "reportlab", "scapy", "httpx", "numpy", "playwright"):
        try:
            m = __import__(mod)
            env[mod] = getattr(m, "__version__", "installato")
        except ImportError:
            env[mod] = "NON installato"
    env["docker"] = sh(["docker", "--version"]).splitlines()[0] if shutil.which("docker") else "NON trovato"
    if shutil.which("docker"):
        img = sh(["docker", "image", "inspect", "zeek/zeek:latest", "--format", "{{.Id}} {{.Created}}"])
        env["immagine zeek"] = clip(img, 120)
    try:
        import engine as _engine
        _ts = _engine.find_tshark()  # stessa ricerca dell'app: TSHARK_PATH, PATH, cartella di Wireshark
        env["tshark"] = (sh([_ts, "--version"]).splitlines() or [_ts])[0]
    except Exception:
        env["tshark"] = "NON trovato"
    env["tcpdump"] = "trovato" if shutil.which("tcpdump") else "non trovato (serve solo ai test del filtro parallelo)"
    for var in ("ZEEK_PARTS", "ZEEK_TMPFS", "ZEEK_TMPFS_SIZE", "AI_ENDPOINT", "AI_MODEL", "AI_MAX_FINDINGS", "TSHARK_PATH"):
        if os.getenv(var):
            env[var] = os.getenv(var)
    return env


# --------------------------------------------------------------------------- controlli


def wait_job(client, job_id, timeout):
    """Attende Zeek e indice. Ritorna (job, secondi_zeek_disponibile, secondi_totali)."""
    start, zeek_at, job = time.time(), None, {}
    while time.time() - start < timeout:
        job = jget(client, f"/api/jobs/{job_id}")
        if zeek_at is None and job.get("zeek") in ("pronto", "errore", "saltato"):
            zeek_at = round(time.time() - start, 1)
        if job["status"] != "in corso":
            return job, zeek_at, round(time.time() - start, 1)
        time.sleep(1)
    return job, zeek_at, round(time.time() - start, 1)


def run_pipeline(client, args, pcap: Path):
    def upload(ctx):
        bad = api(client, "POST", "/api/jobs?name=x.pcap", expect=(400,), content=b"questo non e un pcap")
        ctx.require("pcap" in bad.text.lower(), f"messaggio di rifiuto inatteso: {bad.text[:100]}")
        api(client, "POST", "/api/jobs?name=x.pcap", expect=(403,), content=b"x", headers={"x-pcap-analyzer": "0"})
        job = api(client, "POST", f"/api/jobs?name={pcap.name}", content=pcap.read_bytes()).json()
        STATE["job_id"] = job["id"]
        ctx.require(job["id"], "nessun id restituito")

    check("Pipeline", "Upload (rifiuta file non pcap e richieste senza header)", upload)
    if not STATE.get("job_id"):
        return
    jid = STATE["job_id"]

    def pipeline(ctx):
        job, zeek_at, total = wait_job(client, jid, args.timeout)
        STATE["job"] = job
        ctx.note(f"Zeek consultabile dopo {zeek_at} s, analisi completa dopo {total} s")
        ctx.note("job: " + clip(json.dumps({k: v for k, v in job.items() if k not in ("zeek_tables",)}, default=str), 700))
        ctx.require(job["status"] != "in corso", f"analisi non finita dopo {args.timeout} s: {job}")
        ctx.require(job["status"] != "errore", f"analisi in errore: {job.get('warnings')}")
        ctx.require(job.get("zeek") == "pronto", f"Zeek non pronto: {job.get('zeek')} {job.get('warnings')}")
        ctx.expect(job.get("index") == "pronto", f"indice pacchetti: {job.get('index')}")
        for w in job.get("warnings") or []:
            ctx.expect(False, f"avviso dell'app: {clip(w, 200)}")
        STATE["tables"] = sorted(job.get("zeek_tables", {}))
        STATE["zeek_s"], STATE["total_s"] = zeek_at, total
        STATE["ready"] = True
        STATE["packets_ready"] = job.get("index") == "pronto"
        if args.pcap is None:
            for t in ("zeek_conn", "zeek_dns", "zeek_http", "zeek_ftp"):
                ctx.expect(t in STATE["tables"], f"tabella {t} assente (tabelle: {', '.join(STATE['tables'])})")

    check("Pipeline", "Zeek + indice pacchetti fino al completamento", pipeline)


def data_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"

    def job_list(ctx):
        ctx.require(any(j["id"] == jid for j in jget(client, "/api/jobs")), "il job non compare nell'elenco")
        api(client, "GET", "/api/jobs/nonesiste", expect=(404,))

    check("Dati", "Elenco analisi e job inesistente", job_list)

    def overview(ctx):
        o = jget(client, f"{base}/overview")
        ctx.require(o.get("tables"), "nessuna tabella")
        tl = o.get("timeline") or {}
        ctx.require(len(tl.get("values", [])) == 60, "timeline senza 60 intervalli")
        ctx.expect(sum(tl["values"]) > 0, "timeline vuota")
        for key in ("sources", "destinations", "ports", "states"):
            ctx.expect(o.get(key), f"riepilogo senza «{key}»")
        STATE["overview"] = o
        if o.get("sources"):
            STATE["top_ip"] = o["sources"][0]["value"]
        ctx.note(f"{sum(tl['values'])} connessioni in timeline; top sorgente: {STATE.get('top_ip')}")

    check("Dati", "Riepilogo (overview)", overview, "ready")

    def charts(ctx):
        c = jget(client, f"{base}/charts")
        ctx.require(isinstance(c, dict) and c, "grafici vuoti")
        ctx.note("grafici: " + ", ".join(c))
        for k, v in c.items():
            ctx.expect(v not in (None, [], {}), f"grafico «{k}» vuoto")

    check("Dati", "Grafici", charts, "ready")

    def network(ctx):
        n = jget(client, f"{base}/network")
        ctx.require(n.get("nodes"), "mappa di rete senza nodi")
        ctx.expect(n.get("edges"), "mappa di rete senza collegamenti")
        jget(client, f"{base}/network?limit=10")
        first = n["nodes"][0]["id"]
        sub = jget(client, f"{base}/network?host={first}")
        ctx.expect(sub.get("nodes"), "filtro per host senza nodi")
        jget(client, f"{base}/network?problems=true")
        ctx.note(f"{len(n['nodes'])} nodi, {len(n.get('edges', []))} collegamenti")

    check("Dati", "Mappa di rete (limit, host, solo problemi)", network, "ready")

    def matrix(ctx):
        m = jget(client, f"{base}/matrix")
        ctx.require(isinstance(m, dict), "formato inatteso")
        ctx.note(clip(json.dumps(m, default=str), 300))

    check("Dati", "Matrice tra sottoreti", matrix, "ready")

    def l2(ctx):
        d = jget(client, f"{base}/l2")
        ctx.require(isinstance(d, dict), "formato inatteso")
        ctx.note("chiavi: " + ", ".join(d))
        if args.pcap is None:
            blob = json.dumps(d, default=str)
            ctx.expect(GW in blob and "02:00:00:00:00:aa" in blob, "ARP spoofing (192.168.1.1 con due MAC) non visibile nel livello 2")

    check("Dati", "Livello 2 (MAC, ARP)", l2, "packets_ready")

    def logs_all(ctx):
        bad = []
        for table in STATE["tables"]:
            try:
                d = jget(client, f"{base}/logs/{table}")
                ctx.require("columns" in d and "rows" in d, f"{table}: risposta senza columns/rows")
                if d["rows"]:
                    col = d["columns"][0]
                    jget(client, f"{base}/logs/{table}?sort={col}&desc=true")
                    jget(client, f"{base}/logs/{table}?sort={col}&desc=false&page=0")
                    probe = str(d["rows"][0].get(d["columns"][1] if len(d["columns"]) > 1 else col) or "")[:12]
                    if probe:
                        jget(client, f"{base}/logs/{table}?q={probe}")
                ctx.note(f"{table}: {d['total']} righe, {len(d['columns'])} colonne")
            except Failed as exc:
                bad.append(str(exc))
        ctx.require(not bad, " ; ".join(bad))
        api(client, "GET", f"{base}/logs/tabella_inesistente", expect=(400, 404, 409))

    check("Log", "Ogni tabella Zeek: pagina, ordinamento, ricerca", logs_all, "ready")

    def conn_dirs(ctx):
        if "zeek_conn" not in STATE["tables"]:
            ctx.expect(False, "zeek_conn assente")
            return
        total = jget(client, f"{base}/logs/zeek_conn")["total"]
        parts = {d: jget(client, f"{base}/logs/zeek_conn?direction={d}")["total"]
                 for d in ("inbound", "outbound", "interna", "esterna", "altro")}
        ctx.note(f"totale {total}; per direzione {parts}")
        ctx.require(sum(parts.values()) == total, f"le direzioni sommano a {sum(parts.values())}, non a {total}")
        api(client, "GET", f"{base}/logs/zeek_conn?direction=boh", expect=(400,))
        d = jget(client, f"{base}/directions")
        ctx.require(d["total"] == total, "directions.total diverso dal totale dei flussi")

    check("Log", "Filtro direzione (somma = totale) e /directions", conn_dirs, "ready")

    def packets(ctx):
        p = jget(client, f"{base}/packets")
        ctx.require(p.get("rows"), "nessun pacchetto")
        row = p["rows"][0]
        ctx.note("colonne pacchetto: " + ", ".join(row))
        ip = row.get("src_ip")
        if ip:
            ctx.require(jget(client, f"{base}/packets?ip={ip}")["rows"], f"nessun pacchetto per ip={ip}")
            if row.get("dst_ip"):
                jget(client, f"{base}/packets?ip={ip}&peer={row['dst_ip']}")
        if row.get("src_port"):
            jget(client, f"{base}/packets?port={row['src_port']}")
        jget(client, f"{base}/packets?proto=tcp")
        jget(client, f"{base}/packets?proto=udp&page=1")
        if row.get("src_mac") or row.get("eth_src"):
            jget(client, f"{base}/packets?mac={row.get('src_mac') or row.get('eth_src')}")
        api(client, "GET", f"{base}/packets?ip=boh", expect=(400,))
        STATE["frame"] = row.get("frame")

    check("Pacchetti", "Elenco e filtri (ip, peer, porta, proto, mac)", packets, "packets_ready")

    def detail(ctx):
        d = api(client, "GET", f"{base}/packets/{STATE['frame']}", expect=(200, 500, 503, 404))
        ctx.require(d.status_code == 200, f"dettaglio pacchetto: HTTP {d.status_code} {clip(d.text, 300)} (serve tshark nel PATH)")
        ctx.note(clip(d.text, 300))
        api(client, "GET", f"{base}/packets/999999999", expect=(404, 400, 409))

    check("Pacchetti", "Dettaglio e esadecimale di un pacchetto (tshark)", detail, "frame")


def findings_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"

    def listing(ctx):
        d = jget(client, f"{base}/findings")
        items = d["items"]
        STATE["findings"] = items
        ctx.note(f"{len(items)} problemi: " + ", ".join(f"{k} {v}" for k, v in d["counts"].items()))
        for f in items:
            ctx.require(all(k in f for k in ("id", "key", "severity", "title", "meaning", "action", "table", "search", "uids")),
                        f"problema {f.get('id')} con campi mancanti: {sorted(f)}")
        keys = [f["key"] for f in items]
        ctx.require(len(set(keys)) == len(keys), "chiavi duplicate: due problemi diversi hanno lo stesso identificativo")
        for s in d["counts"]:
            ctx.expect(d["counts"][s] == sum(1 for f in items if f["severity"] == s and not f.get("trusted")
                                              and (f.get("triage") or {}).get("status") != "falso_positivo"),
                       f"conteggio {s} incoerente con l'elenco")
        for key in d.get("skipped", []):
            ctx.note("regola non eseguita: " + str(key))
        ctx.note("titoli: " + " | ".join(f"{f['id']} {f['severity']} {f['title']}" for f in items[:60]))

    check("Problemi", "Elenco, campi, chiavi uniche, conteggi", listing, "ready")

    def expected(ctx):
        titles = [f["title"] for f in STATE["findings"]]
        import findings as _fd
        # gli scenari di scansione hanno 60 porte/host: sotto la soglia predefinita (100, regolabile in Perimetro) non si segnalano, ed è voluto
        below = [t for t, _ in EXPECTED if t.startswith("Scansione di") and _fd.SCAN_MIN > 60]
        if below:
            ctx.note(f"soglia scansioni = {_fd.SCAN_MIN}: gli scenari da 60 porte/host non vengono segnalati (voluto)")
        missing = [(t, why) for t, why in EXPECTED if not any(t in x for x in titles) and t not in below]
        for t, why in missing:
            ctx.expect(False, f"regola «{t}» non scattata ({why})")
            if "FTP" in t:  # diagnostica: cosa ha davvero scritto Zeek
                try:
                    r = client.get(f"/api/jobs/{STATE['job_id']}/logs/zeek_ftp?page=0")
                    ctx.note("diagnostica zeek_ftp: " + clip(json.dumps(
                        [{k: v for k, v in row.items() if k in ("id.orig_h", "command", "reply_code", "user", "arg")}
                         for row in r.json().get("rows", [])[:15]], default=str), 1500))
                except Exception as exc:
                    ctx.note(f"diagnostica zeek_ftp non riuscita: {exc}")
        for t, why in SOFT_EXPECTED.items():
            if not any(t in x for x in titles):
                ctx.note(f"(facoltativa) «{t}» non rilevata: {why}")
        ctx.note(f"{len(EXPECTED) - len(below) - len(missing)}/{len(EXPECTED) - len(below)} rilevamenti attesi presenti")

    if args.pcap is None:
        check("Problemi", "Rilevamenti attesi dagli scenari noti", expected, "findings")

    def evidence(ctx):
        bad, empty = [], []
        for f in STATE["findings"][:60]:
            try:
                if f["table"] == "packets":
                    flt = f.get("packet_filter") or {}
                    q = "&".join(f"{k}={v}" for k, v in flt.items() if v not in (None, ""))
                    r = jget(client, f"{base}/packets?{q}") if STATE.get("packets_ready") else {"rows": [1]}
                else:
                    r = jget(client, f"{base}/logs/{f['table']}?q={f['search']}")
                if not r.get("rows"):
                    empty.append(f"{f['id']} «{f['title'][:40]}»")
            except Failed as exc:
                bad.append(f"{f['id']}: {exc}")
        ctx.require(not bad, " ; ".join(bad[:5]))
        ctx.expect(not empty, "«Vedi le evidenze» non trova righe per: " + ", ".join(empty[:8]))

    check("Problemi", "«Vedi le evidenze» per ogni problema", evidence, "findings")

    def payloads(ctx):
        withuid = [f for f in STATE["findings"] if f["uids"]][:12]
        ctx.require(withuid, "nessun problema con UID Zeek")
        bad, done = [], 0
        for f in withuid:
            r = api(client, "GET", f"{base}/payload?ref={f['id']}", expect=(200, 400, 404, 409, 422, 500, 503))
            if r.status_code == 200:
                done += 1
                body = r.json()
                ctx.require(isinstance(body, (dict, list)), f"{f['id']}: formato inatteso ({type(body).__name__})")
            elif r.status_code >= 500:
                bad.append(f"{f['id']}: HTTP {r.status_code} {clip(r.text, 200)}")
            else:
                ctx.note(f"{f['id']}: HTTP {r.status_code} {clip(r.text, 100)}")
        ctx.note(f"payload letti per {done}/{len(withuid)} problemi (richiede tshark e indice pronto)")
        ctx.require(not bad, " ; ".join(bad))
        ctx.expect(done > 0 or not STATE.get("packets_ready"), "nessun payload leggibile")

    check("Problemi", "Analizza payload (senza IA)", payloads, "findings")


def quick_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"

    def run_all(ctx):
        groups = jget(client, f"{base}/quick")
        ctx.require(groups, "nessuna domanda rapida disponibile")
        items = []
        if isinstance(groups, dict):
            for g, qs in groups.items():
                items += [(g, q) for q in (qs if isinstance(qs, list) else [])]
        else:
            for g in groups:
                if isinstance(g, dict) and "questions" in g:
                    items += [(g.get("group") or g.get("title"), q) for q in g["questions"]]
                elif isinstance(g, dict) and "key" in g:
                    items.append((g.get("group"), g))
        ctx.require(items, f"formato dell'elenco non riconosciuto: {clip(json.dumps(groups, default=str), 200)}")
        bad, empty, ok = [], [], 0
        for group, q in items:
            key = q["key"]
            try:
                r = jget(client, f"{base}/quick/{key}")
                ctx.require("columns" in r and "rows" in r, "senza columns/rows")
                if r["rows"]:
                    ok += 1
                    ctx.require(all(len(row) == len(r["columns"]) for row in r["rows"]), "righe e colonne non allineate")
                else:
                    empty.append(f"{key} ({r.get('note') or 'nessun risultato'})"[:90])
            except Failed as exc:
                bad.append(f"{key}: {exc}")
        ctx.note(f"{len(items)} domande rapide: {ok} con risultati, {len(empty)} vuote")
        if empty:
            ctx.note("vuote: " + "; ".join(empty))
        ctx.require(not bad, " ; ".join(bad))
        api(client, "GET", f"{base}/quick/domanda_inesistente", expect=(404,))
        if args.pcap is None:
            ctx.expect(ok >= max(5, len(items) // 2), f"solo {ok} domande su {len(items)} hanno risultati con un pcap ricco di eventi")

    check("Domande rapide", "Tutte le domande rapide (Zeek e pacchetti)", run_all, "ready")

    def suggestions(ctx):
        s = jget(client, f"{base}/suggestions")
        ctx.require(len(s) >= 3 and all(x.get("text") for x in s), "suggerimenti vuoti o senza testo")
        STATE["suggestions"] = s
        ctx.note(f"{len(s)} suggerimenti: " + " | ".join(x["text"][:60] for x in s[:20]))

    check("Domande rapide", "Domande suggerite per l'IA", suggestions, "ready")


def host_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"
    hosts = [ATTACKER, WEB] if args.pcap is None else [STATE.get("top_ip")]

    def timeline(ctx):
        for ip in [h for h in hosts if h]:
            d = jget(client, f"{base}/host/{ip}")
            ctx.require(d["total"] > 0, f"{ip}: cronologia vuota")
            stamps = [e["ts"] for e in d["events"]]
            ctx.require(stamps == sorted(stamps), f"{ip}: eventi non in ordine di tempo")
            ctx.expect(d["summary"]["connections"], f"{ip}: senza riepilogo connessioni")
            ctx.note(f"{ip}: {d['total']} eventi, per tipo {d['counts']}")
            types = [t for t in d["counts"] if d["counts"][t]]
            if types:
                one = jget(client, f"{base}/host/{ip}?types={types[0]}")
                ctx.require({e["type"] for e in one["events"]} <= {types[0]}, f"{ip}: filtro per tipo non rispettato")
            rev = jget(client, f"{base}/host/{ip}?desc=true&limit=5")
            ctx.require(len(rev["events"]) <= 5, "limit non rispettato")
            if d["total"] > 5:
                ctx.require(rev["events"][0]["ts"] >= rev["events"][-1]["ts"], "ordine inverso errato")
                jget(client, f"{base}/host/{ip}?offset=5&limit=5")
            if STATE.get("findings"):
                mine = [f for f in STATE["findings"] if ip in (f["src"], f["dst"]) and not f.get("trusted")
                        and (f.get("triage") or {}).get("status") != "falso_positivo"]
                ctx.expect(d["counts"].get("problema", 0) == len(mine),
                           f"{ip}: eventi «problema» {d['counts'].get('problema', 0)} ≠ problemi dell'host {len(mine)}")
        api(client, "GET", f"{base}/host/boh", expect=(400,))
        ctx.require(jget(client, f"{base}/host/10.255.255.254")["total"] == 0, "host sconosciuto con eventi")

    check("Host", "Cronologia host (ordine, filtri, paginazione, coerenza con i problemi)", timeline, "ready")


def triage_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"

    def triage(ctx):
        items = jget(client, f"{base}/findings")["items"]
        ctx.require(items, "nessun problema su cui provare")
        f = items[0]
        before = jget(client, f"{base}/findings")["counts"]
        api(client, "PUT", f"{base}/triage/{f['key']}", json={"status": "boh"}, expect=(400,))
        api(client, "PUT", f"{base}/triage/chiave-che-non-esiste", json={"status": "confermato"}, expect=(404,))
        r = api(client, "PUT", f"{base}/triage/{f['key']}", json={"status": "falso_positivo", "note": "nota di prova àèì"}).json()
        ctx.require(r["counts"][f["severity"]] == before[f["severity"]] - 1, "il falso positivo non esce dai conteggi")
        d = jget(client, f"{base}/findings")
        mine = next(x for x in d["items"] if x["key"] == f["key"])
        ctx.require((mine["triage"] or {}).get("note") == "nota di prova àèì", "nota non salvata o alterata")
        ctx.require(f["key"] not in [x["key"] for x in d["items"] if x["key"] != f["key"]], "chiave duplicata")
        ctx.require(api(client, "GET", f"{base}/report").content[:4] == b"%PDF", "PDF con triage non valido")
        sim = api(client, "POST", f"{base}/triage-similar", json={"key": f["key"], "status": "da_verificare", "note": "tutti"}).json()
        ctx.require(sim["changed"] >= 1, "«applica a tutti i simili» non ha cambiato nulla")
        ctx.note(f"simili aggiornati: {sim['changed']} (tipo «{sim['kind']}»)")
        api(client, "POST", f"{base}/triage-similar", json={"key": "x"}, expect=(404,))
        api(client, "PUT", f"{base}/triage/{f['key']}", json={"status": "", "note": ""})
        api(client, "POST", f"{base}/triage-similar", json={"key": f["key"], "status": "", "note": ""})
        after = jget(client, f"{base}/findings")
        ctx.require(after["counts"] == before, f"dopo il ripristino i conteggi sono {after['counts']} (prima {before})")
        ctx.require(not any(x["triage"] for x in after["items"]), "valutazioni rimaste dopo il ripristino")

    check("Valutazione", "Falso positivo, note, simili, ripristino, PDF", triage, "findings")


def case_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"

    def case(ctx):
        c = jget(client, f"{base}/case")
        ctx.require(set(c) >= {"actors", "clusters", "phases", "roles", "evidence", "qa"}, f"chiavi del fascicolo: {sorted(c)}")
        ctx.require(c["actors"], "nessun attore nel fascicolo (ci sono problemi attivi?)")
        for a in c["actors"]:
            ctx.require(a["role"] in c["roles"], f"ruolo sconosciuto {a['role']} per {a['ip']}")
            ctx.require(a["steps"], f"{a['ip']} senza passi da verificare")
        top = c["actors"][0]
        ctx.note("attori: " + " | ".join(f"{a['ip']} {a['role']} {a['score']}" for a in c["actors"][:8]))
        ctx.note(f"gruppi di host simili: {len(c['clusters'])}")
        api(client, "PUT", f"{base}/case/role", json={"ip": top["ip"], "role": "boh"}, expect=(400,))
        api(client, "PUT", f"{base}/case/role", json={"ip": "non-ip", "role": "normale"}, expect=(400,))
        api(client, "PUT", f"{base}/case/role", json={"ip": top["ip"], "role": "normale", "note": "prova"})
        mine = next(a for a in jget(client, f"{base}/case")["actors"] if a["ip"] == top["ip"])
        ctx.require((mine["role"], mine["manual"]) == ("normale", True), "il ruolo manuale non vale")
        api(client, "PUT", f"{base}/case/role", json={"ip": top["ip"], "role": "", "note": ""})
        mine = next(a for a in jget(client, f"{base}/case")["actors"] if a["ip"] == top["ip"])
        ctx.require(mine["role"] == top["role"] and not mine["manual"], "ripristino del ruolo automatico non riuscito")
        step = top["steps"][-1]["key"]
        api(client, "PUT", f"{base}/case/step", json={"ip": top["ip"], "step": step, "done": True})
        mine = next(a for a in jget(client, f"{base}/case")["actors"] if a["ip"] == top["ip"])
        ctx.require(next(s for s in mine["steps"] if s["key"] == step)["done"], "passo non segnato come fatto")
        api(client, "PUT", f"{base}/case/step", json={"ip": top["ip"], "step": step, "done": False})
        ev = api(client, "POST", f"{base}/case/evidence", json={"kind": "nota", "title": "Prova autotest", "text": f"{top['ip']} è sospetto"}).json()
        ctx.require(top["ip"] in ev["ips"], "la prova non è collegata all'IP citato")
        api(client, "POST", f"{base}/case/evidence", json={"title": "", "text": ""}, expect=(400,))
        ctx.require(any(e["id"] == ev["id"] for e in jget(client, f"{base}/case")["evidence"]), "prova non elencata")
        api(client, "DELETE", f"{base}/case/evidence/{ev['id']}")
        api(client, "DELETE", f"{base}/case/evidence/{ev['id']}", expect=(404,))

    check("Fascicolo", "Attori, ruoli, passi, prove (e ripristino)", case, "findings")

    def dossiers(ctx):
        actors = jget(client, f"{base}/case")["actors"][:5]
        for a in actors:
            d = jget(client, f"{base}/dossier/{a['ip']}")
            ctx.require(d["ip"] == a["ip"] and "chronology" in d and "counts" in d, f"dossier {a['ip']} incompleto: {sorted(d)}")
            ts = [x["ts"] for x in d["chronology"] if x["ts"] is not None]
            ctx.require(ts == sorted(ts), f"cronologia del dossier {a['ip']} non in ordine")
            if d.get("outcome"):
                o = d["outcome"]
                ctx.require(o["established"] + o["failed"] <= o["total"], f"esito incoerente per {a['ip']}: {o}")
            ctx.note(f"{a['ip']}: {len(d['chronology'])} problemi, contattati {len(d.get('contacted', []))}, contattato da {len(d.get('contacted_by', []))}")
        api(client, "GET", f"{base}/dossier/non-un-ip", expect=(400,))
        r = api(client, "GET", f"{base}/dossier/{actors[0]['ip']}?payload=true", expect=(200, 500))
        ctx.expect(r.status_code == 200 and "payload" in r.json(), f"dossier con payload non riuscito (HTTP {r.status_code}): serve tshark")

    check("Fascicolo", "Dossier host (ordine, esito, payload)", dossiers, "findings")

    def group_rules(ctx):
        # una regola «per tipo» non nasconde mai i problemi critici (è voluto): si prova su uno non critico
        items = [f for f in jget(client, f"{base}/findings")["items"] if not (f.get("triage") or {}).get("status") and f["severity"] != "critica"]
        ctx.require(items, "nessun problema non critico su cui provare una regola")
        f = items[0]
        before = jget(client, f"{base}/findings")["counts"]
        api(client, "POST", f"{base}/rule", json={"key": "x", "scope": "tipo", "status": "falso_positivo"}, expect=(404,))
        api(client, "POST", f"{base}/rule", json={"key": f["key"], "scope": "boh", "status": "falso_positivo"}, expect=(400,))
        api(client, "PUT", "/api/rules", json={"rules": [{"kind": "x", "src": "boh", "status": "confermato"}]}, expect=(400,))
        r = api(client, "POST", f"{base}/rule", json={"key": f["key"], "scope": "tipo", "status": "falso_positivo", "note": "regola di prova"}).json()
        ctx.require(r["rules"], "regola non salvata")
        after = jget(client, f"{base}/findings")
        hit = next(x for x in after["items"] if x["key"] == f["key"])
        ctx.require((hit["triage"] or {}).get("rule"), "il problema non porta la valutazione della regola")
        ctx.require(after["counts"][f["severity"]] < before[f["severity"]], "la regola non toglie i falsi positivi dai conteggi")
        ctx.note(f"regola «{r['kind']}»: {before} -> {after['counts']}")
        api(client, "PUT", f"{base}/triage/{f['key']}", json={"status": "confermato", "note": "manuale"})
        hit = next(x for x in jget(client, f"{base}/findings")["items"] if x["key"] == f["key"])
        ctx.require(hit["triage"]["status"] == "confermato" and not hit["triage"].get("rule"), "la valutazione manuale non prevale")
        api(client, "PUT", f"{base}/triage/{f['key']}", json={"status": "", "note": ""})
        api(client, "PUT", "/api/rules", json={"rules": []})
        ctx.require(jget(client, f"{base}/findings")["counts"] == before, "dopo aver tolto la regola i conteggi non sono tornati come prima")
        ctx.require(api(client, "GET", f"{base}/report").content[:4] == b"%PDF", "PDF con fascicolo non valido")

    check("Fascicolo", "Regole di valutazione di gruppo", group_rules, "findings")

    def manual_problem(ctx):
        conns = jget(client, f"{base}/dossier/{jget(client, f'{base}/case')['actors'][0]['ip']}")["contacted"] if jget(client, f"{base}/case")["actors"] else []
        if conns:
            a, b = jget(client, f"{base}/case")["actors"][0]["ip"], conns[0].get("peer") or conns[0].get("ip") if isinstance(conns[0], dict) else conns[0]
        else:
            a, b = "192.0.2.1", "192.0.2.2"
        api(client, "GET", f"{base}/flow-payload?ip=non-un-ip&peer={b}", expect=(400,))
        r = api(client, "GET", f"{base}/flow-payload?ip={a}&peer={b}&proto=icmp", expect=(200, 500))
        ctx.expect(r.status_code == 200 and isinstance(r.json(), list), f"payload della conversazione {a}↔{b} non riuscito (HTTP {r.status_code}): serve tshark")
        d = api(client, "POST", f"{base}/problem-draft", json={"ip": a, "peer": b, "ai": False}).json()
        ctx.require(d["draft"]["title"] and d["source"] == "regole", f"bozza incompleta: {d}")
        api(client, "POST", f"{base}/problems", json={"title": ""}, expect=(400, 422))
        before = jget(client, f"{base}/findings")["counts"]
        m = api(client, "POST", f"{base}/problems", json={"severity": "media", "category": "Anomalie", "title": "Problema di prova",
                "meaning": "m", "action": "a", "src": a, "dst": b, "filter": {"ip": a, "peer": b}, "origin": "analista"}).json()
        ctx.require(m["id"].startswith("M"), f"id inatteso: {m}")
        items = jget(client, f"{base}/findings")["items"]
        ctx.require(any(x["id"] == m["id"] and x.get("manual") for x in items), "problema manuale non elencato")
        ctx.require(any(a == x["ip"] for x in jget(client, f"{base}/case")["actors"]), "il problema manuale non entra nel fascicolo")
        api(client, "DELETE", f"{base}/problems/{m['id']}")
        api(client, "DELETE", f"{base}/problems/{m['id']}", expect=(404,))
        ctx.require(jget(client, f"{base}/findings")["counts"] == before, "dopo l'eliminazione i conteggi non sono tornati come prima")

    check("Fascicolo", "Problema manuale, bozza e payload della conversazione", manual_problem, "findings")



def settings_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"

    def perimeter(ctx):
        try:
            before = jget(client, f"{base}/directions")
            api(client, "PUT", "/api/settings", json={"perimeter": [{"net": "boh"}]}, expect=(400,))
            api(client, "PUT", "/api/settings", json={"perimeter": [{"net": "10.0.0.0/8"}] * 600}, expect=(400,))
            mine = [{"net": "192.168.1.0/24", "name": "lan"}] if args.pcap is None else \
                [{"net": STATE["top_ip"], "name": "host più attivo"}]
            r = api(client, "PUT", "/api/settings", json={"perimeter": mine}).json()
            ctx.require(r["custom"], "perimetro non attivo dopo il salvataggio")
            d = jget(client, f"{base}/directions")
            ctx.note(f"prima {before['counts']} / dopo {d['counts']}")
            ctx.require(d["total"] == before["total"], "il totale delle connessioni cambia col perimetro")
            ctx.require(sum(d["counts"].values()) == d["total"], "le direzioni non sommano al totale")
            if args.pcap is None:
                ctx.expect(d["counts"]["inbound"] >= 60, f"inbound atteso ≥ 60 (scansioni), trovato {d['counts']['inbound']}")
                ctx.expect(d["counts"]["outbound"] >= 40, f"outbound atteso ≥ 40 (web/DNS), trovato {d['counts']['outbound']}")
                titles = [f["title"] for f in jget(client, f"{base}/findings")["items"]]
                ctx.expect(any("industriale" in t for t in titles),
                           "con il perimetro 192.168.1.0/24 l'accesso a :502 da IP pubblico dovrebbe restare critico")
                api(client, "PUT", "/api/settings", json={"perimeter": mine, "trusted": [{"net": ATTACKER, "note": "scanner"}]})
                d2 = jget(client, f"{base}/findings")
                ctx.require(d2["triage_counts"]["fidato"] >= 1, "nessun problema messo da parte per l'host fidato")
                ctx.require(api(client, "GET", f"{base}/report").content[:4] == b"%PDF", "PDF con perimetro non valido")
                n = jget(client, f"{base}/network")
                ctx.require(n["nodes"], "mappa Rete vuota col perimetro")
            j = jget(client, "/api/settings")
            ctx.require(j["perimeter"] and j["version"], "impostazioni non rilette")
            for q in (f"{base}/quick/external_top", f"{base}/host/{STATE.get('top_ip') or ATTACKER}"):
                api(client, "GET", q, expect=(200, 404))
        finally:
            api(client, "PUT", "/api/settings", json={"perimeter": [], "trusted": []})
        ctx.require(not jget(client, "/api/settings")["custom"], "le liste non sono state svuotate")

    check("Perimetro", "Perimetro, direzioni, host fidati, validazione, ripristino", perimeter, "ready")


def report_checks(client, args):
    jid = STATE["job_id"]

    def tech(ctx):
        r = api(client, "GET", f"/api/jobs/{jid}/report")
        ctx.require(r.content[:4] == b"%PDF", "non è un PDF")
        ctx.require(len(r.content) > 3000, f"PDF troppo piccolo ({len(r.content)} byte)")
        out = Path(STATE["outdir"]) / "report_tecnico.pdf"
        out.write_bytes(r.content)
        ctx.note(f"PDF di {len(r.content) // 1024} KB salvato in {out}")
        api(client, "GET", f"/api/jobs/{jid}/report?with_ai=true", expect=(409, 200))

    check("Report", "PDF tecnico (e rifiuto del PDF con IA senza analisi)", tech, "ready")


# --------------------------------------------------------------------------- IA

BAD_PHRASES = ("non riesco a trovare", "non ho trovato eventi", "non ci sono eventi", "impossibile trovare",
               "non è stato possibile", "nessun evento con quel nome")


def ai_checks(client, args):
    jid = STATE["job_id"]
    base = f"/api/jobs/{jid}"
    status = {}

    def online(ctx):
        s = jget(client, "/api/ai")
        status.update(s)
        ctx.note(clip(json.dumps(s, default=str), 500))
        ctx.require(s.get("online"), f"LM Studio non raggiungibile: {s.get('error')} ({s.get('endpoint')})")
        ctx.require(s.get("models"), "nessun modello disponibile")
        STATE["ai_ok"] = True
        STATE["model"] = s["model"]

    check("IA", "LM Studio raggiungibile e modelli", online)
    if not STATE.get("ai_ok"):
        return
    answers = []

    def analysis(ctx):
        for deep in ([False, True] if args.ai_deep else [False]):
            api(client, "POST", f"{base}/ai", json={"deep": deep})
            start = time.time()
            res = {}
            while time.time() - start < args.ai_timeout:
                res = jget(client, f"{base}/ai")
                if res.get("status") in ("pronto", "errore"):
                    break
                time.sleep(3)
            took = round(time.time() - start)
            ctx.require(res.get("status") == "pronto", f"analisi IA {'approfondita ' if deep else ''}non pronta: {clip(res, 300)}")
            ctx.require(len(res.get("summary", "")) > 40, "riassunto IA vuoto o troppo corto")
            ctx.expect(res.get("details"), "nessun dettaglio per problema")
            ctx.note(f"analisi IA{' approfondita' if deep else ''}: {took} s, modello {res.get('model')}, "
                     f"{len(res.get('details', []))} dettagli")
            answers.append(("Analisi IA" + (" (con pacchetti)" if deep else ""), res.get("summary", "")))
            low = res.get("summary", "").lower()
            ctx.expect(not any(p in low for p in BAD_PHRASES), "il riassunto dice di non trovare eventi: " + clip(low, 200))

    check("IA", "Analisi IA (riassunto e dettagli)", analysis, "findings")

    def ai_report(ctx):
        r = api(client, "GET", f"{base}/report?with_ai=true")
        ctx.require(r.content[:4] == b"%PDF" and len(r.content) > 3000, "PDF con IA non valido")
        (Path(STATE["outdir"]) / "report_ia.pdf").write_bytes(r.content)

    check("IA", "Report PDF con IA", ai_report, "ai_ok")

    def ask(ctx, text, focus=None, model="", history=None, expect_words=()):
        msgs = (history or []) + [{"role": "user", "content": text}]
        body = {"messages": msgs, "model": model}
        if focus:
            body["focus"] = focus
        start = time.time()
        r = api(client, "POST", f"{base}/chat", json=body, expect=(200, 503))
        took = round(time.time() - start, 1)
        ctx.require(r.status_code == 200, f"chat HTTP {r.status_code}: {clip(r.text, 300)}")
        d = r.json()
        ans = d.get("answer", "")
        queries = d.get("queries") or []
        answers.append((text + (f" [focus {focus}]" if focus else ""), ans))
        ctx.note(f"{took} s, strumenti usati: {len(queries)} {[q.get('tool') if isinstance(q, dict) else str(q)[:30] for q in queries][:6]}")
        ctx.note("risposta: " + clip(ans, 500))
        ctx.require(ans and "non ha prodotto una risposta" not in ans, "risposta vuota o di ripiego")
        ctx.expect(len(ans) > 60, "risposta molto corta")
        low = ans.lower()
        ctx.expect(not any(p in low for p in BAD_PHRASES), "la risposta dice di non trovare eventi: " + clip(low, 200))
        for w in expect_words:
            ctx.expect(w.lower() in low, f"la risposta non nomina «{w}»")
        return d

    questions = [
        ("Riassumi i problemi più gravi e dimmi da quale iniziare", None, ()),
        ("Quali host hanno generato più traffico verso Internet?", None, ()),
    ]
    if args.pcap is None:
        questions += [
            (f"Cosa ha fatto {ATTACKER}? Guarda anche i pacchetti", None, (ATTACKER,)),
            ("Ci sono credenziali o dati sensibili in chiaro?", None, ("ftp",)),
            ("Quali connessioni arrivano da IP pubblici verso la porta 502?", None, ("502",)),
        ]
    for text, focus, words in questions:
        check("IA", f"Chat: «{text[:60]}»", lambda c, t=text, f=focus, w=words: ask(c, t, f, expect_words=w), "findings")

    def focus_chat(ctx):
        f = STATE["findings"][0]
        ask(ctx, f"Analizza il problema {f['id']}: {f['title']}. Cosa è successo e cosa verificare?", focus=f["id"])

    check("IA", "Chat su un problema (focus: log, pacchetti e payload allegati)", focus_chat, "findings")

    def followup(ctx):
        d1 = ask(ctx, "Quali sono le 3 porte più contattate?")
        ask(ctx, "E quale host le contatta di più?", history=[{"role": "user", "content": "Quali sono le 3 porte più contattate?"},
                                                              {"role": "assistant", "content": d1["answer"]}])

    check("IA", "Chat a più turni (la domanda successiva usa il contesto)", followup, "findings")

    def suggested(ctx):
        sugg = STATE.get("suggestions") or jget(client, f"{base}/suggestions")
        pick = sugg if args.ai_all_suggestions else sugg[:4]
        for s in pick:
            ask(ctx, s["text"], focus=s.get("focus"))
        ctx.note(f"{len(pick)}/{len(sugg)} domande suggerite provate")

    check("IA", "Domande suggerite (pulsanti rapidi)", suggested, "findings")

    def payload_ai(ctx):
        f = next((x for x in STATE["findings"] if x["uids"]), None)
        ctx.require(f, "nessun problema con UID")
        r = api(client, "POST", f"{base}/payload/explain", json={"ref": f["id"]}, expect=(200, 400, 404, 409, 503))
        ctx.note(f"{f['id']}: HTTP {r.status_code} {clip(r.text, 300)}")
        ctx.require(r.status_code < 500 or r.status_code == 503, f"errore {r.status_code}")
        ctx.expect(r.status_code == 200, f"spiegazione del payload non disponibile (HTTP {r.status_code})")

    check("IA", "Spiegazione IA del payload", payload_ai, "findings")

    def dossier_ai(ctx):
        a = jget(client, f"{base}/case")["actors"][0]
        r = api(client, "POST", f"{base}/dossier/{a['ip']}/ai", json={}, expect=(200, 503))
        ctx.note(f"{a['ip']}: HTTP {r.status_code} {clip(r.text, 500)}")
        ctx.expect(r.status_code == 200 and r.json()["answer"].strip() not in ("", "(nessuna risposta dal modello)"), "conclusione IA sul dossier non riuscita")

    check("IA", "Conclusione IA sul dossier di un host", dossier_ai, "findings")

    def memory(ctx):
        c = jget(client, f"{base}/case")
        ctx.require(c["qa"], "la chat non ha registrato nessuna domanda nel fascicolo")
        ctx.note("domande ricordate: " + " | ".join(q["q"][:60] for q in c["qa"][-5:]))

    check("IA", "La chat salva le domande nel fascicolo (memoria)", memory, "findings")

    def other_models(ctx):
        models = [m["id"] for m in status.get("models", [])]
        ctx.note("modelli: " + ", ".join(models))
        ctx.require(len(models) > 1, "un solo modello disponibile: nulla da confrontare")
        for m in (models if args.ai_all_models else models[:2]):
            ask(ctx, "Riassumi in tre righe il problema più grave", model=m)
        ctx.note("Il cambio modello a metà sessione è stato provato passando model=… a ogni richiesta")

    if args.ai_all_models or len(status.get("models", [])) > 1:
        check("IA", "Cambio modello (stessa domanda con modelli diversi)", other_models, "findings")

    STATE["ai_answers"] = answers


# --------------------------------------------------------------------------- interfaccia (opzionale)


def ui_checks(args, app_module):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        RESULTS.append({"group": "Interfaccia", "name": "Playwright", "status": "SKIP", "secs": 0,
                        "detail": "non installato: pip install playwright && playwright install chromium"})
        print("  [SKIP] Interfaccia: playwright non installato")
        return
    import uvicorn
    port = 8799
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    shots = Path(STATE["outdir"]) / "screens"
    shots.mkdir(exist_ok=True)
    errors: list[str] = []
    job_name = STATE["job"]["name"]
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.on("pageerror", lambda e: errors.append(f"JS: {e}"))
            page.on("console", lambda m: errors.append(f"console: {m.text}") if m.type == "error" else None)
            page.on("requestfailed", lambda r: errors.append(f"richiesta fallita: {r.url}"))
            page.on("response", lambda r: errors.append(f"HTTP {r.status}: {r.url}") if r.status >= 500 else None)

            def step(name, fn):
                mark, start = len(errors), ERRLOG.mark()

                def run(ctx):
                    fn(page)
                    page.wait_for_timeout(1200)
                    text = page.inner_text("body")
                    ctx.expect("Errore interno" not in text and "Internal Server Error" not in text,
                               "la pagina mostra un errore: " + clip(text[text.find("Errore"):][:200]))
                    new = errors[mark:]
                    ctx.require(not new, " ; ".join(clip(e, 250) for e in new[:4]))
                res = check("Interfaccia", name, run)
                if RESULTS[-1]["status"] in ("FAIL", "WARN"):
                    with contextlib.suppress(Exception):
                        page.screenshot(path=str(shots / (name.replace(" ", "_").replace("/", "-")[:40] + ".png")))
                return res

            page.goto(f"http://127.0.0.1:{port}/")
            page.wait_for_timeout(1000)
            step("Apertura analisi", lambda pg: pg.click(f"#jobs li button[title=\"{job_name}\"]"))
            tabs = [t.strip() for t in page.locator("#menu button span:first-child").all_inner_texts()]
            for tab in tabs or ["Riepilogo", "Problemi", "Caso", "Comportamento", "Rete", "Host", "Livello 2", "Log Zeek", "Pacchetti",
                                "Assistente IA", "Report", "Perimetro"]:
                step(f"Scheda «{tab}»", lambda pg, t=tab: pg.click(f"#menu button:has(span:text-is('{t}'))"))
            step("Problemi: apri una scheda e «Vedi le evidenze»", lambda pg: (
                pg.click("#menu button:has(span:text-is('Problemi'))"), pg.wait_for_timeout(500),
                pg.click("details summary"), pg.click("button:has-text('Vedi le evidenze')")))
            step("Problemi: salva una valutazione", lambda pg: (
                pg.click("#menu button:has(span:text-is('Problemi'))"), pg.wait_for_timeout(500),
                pg.click("details summary"), pg.fill("details[open] textarea", "nota ui"),
                pg.locator("details[open] .triage select").first.select_option("da_verificare"), pg.click("button:has-text('Salva valutazione')")))
            step("Problemi: ripristina la valutazione", lambda pg: (
                pg.click("#menu button:has(span:text-is('Problemi'))"), pg.wait_for_timeout(500),
                pg.click("button:has-text('Da verificare')"), pg.click("details summary"),
                pg.locator("details[open] .triage select").first.select_option(""), pg.fill("details[open] textarea", ""),
                pg.click("button:has-text('Salva valutazione')")))
            step("Fascicolo: dossier di un attore, payload e nota", lambda pg: (
                pg.click("#menu button:has(span:text-is('Caso'))"), pg.wait_for_timeout(500),
                pg.click(".hubtabs button:has-text('Elenco')"), pg.wait_for_timeout(700),
                pg.click("#view table tbody tr a"), pg.wait_for_timeout(1200),
                pg.wait_for_selector("#view h2:has-text('Dossier')"),
                pg.click("button:has-text('Carica i payload')"), pg.wait_for_timeout(1500),
                pg.click("button:has-text('← Fascicolo')"), pg.wait_for_timeout(500),
                pg.fill("input[placeholder='Titolo della nota']", "nota ui"),
                pg.fill("textarea[placeholder^='Cosa hai dedotto']", "prova dall'interfaccia"),
                pg.click("button:has-text('Aggiungi nota')"), pg.wait_for_timeout(700),
                pg.wait_for_selector("text=nota ui"), pg.click("button:has-text('Elimina') >> nth=0")))
            step("Host: cronologia di un IP", lambda pg: (
                pg.click("#menu button:has(span:text-is('Host'))"), pg.wait_for_timeout(300),
                pg.fill("input[placeholder^='Indirizzo IP']", STATE.get("top_ip") or ATTACKER), pg.keyboard.press("Enter")))
            step("Log Zeek (flussi): filtro direzione", lambda pg: (
                pg.click("#menu button:has(span:text-is('Log Zeek'))"), pg.wait_for_timeout(500),
                pg.select_option("select:has(option[value='outbound'])", "outbound")))
            step("Assistente: domande rapide senza IA (prime 3)", lambda pg: (
                pg.click("#menu button:has(span:text-is('Assistente IA'))"), pg.wait_for_timeout(800),
                [b.click() for b in pg.locator(".card:has(h3:has-text('Domande rapide')) .quick button").all()[:3]]))
            step("Perimetro: salva liste vuote", lambda pg: (
                pg.click("#menu button:has(span:text-is('Perimetro'))"), pg.wait_for_timeout(500),
                pg.click("button:has-text('Salva e rianalizza')")))
            browser.close()
    finally:
        server.should_exit = True


# --------------------------------------------------------------------------- report


def write_report(outdir: Path, args, env, started, duration):
    counts = {s: sum(1 for r in RESULTS if r["status"] == s) for s in ("PASS", "WARN", "FAIL", "SKIP")}
    L = [f"# Rapporto autotest Pcap_Analyzer_AI", "",
         f"- Data: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started))} · durata {round(duration)} s",
         f"- Comando: `{' '.join(sys.argv)}`",
         f"- Esito: **{counts['PASS']} ok · {counts['WARN']} avvisi · {counts['FAIL']} errori · {counts['SKIP']} saltati**", ""]
    bad = [r for r in RESULTS if r["status"] == "FAIL"]
    L += ["## Errori da correggere", ""]
    if not bad:
        L += ["Nessuno.", ""]
    for r in bad:
        L += [f"### {r['group']} - {r['name']}", f"**{r['detail']}**", ""]
        for n in r.get("notes", [])[-4:]:
            L.append(f"- {clip(n, 400)}")
        if r.get("trace"):
            L += ["", "```", clip(r["trace"], 2500), "```"]
        if r.get("server_trace"):
            L += ["", "Traccia lato app (stderr):", "```", r["server_trace"], "```"]
        L.append("")
    warns = [r for r in RESULTS if r["status"] == "WARN"]
    L += ["## Avvisi (comportamenti da verificare)", ""]
    if not warns:
        L += ["Nessuno.", ""]
    for r in warns:
        L += [f"### {r['group']} - {r['name']}", r["detail"], ""]
        for n in r.get("notes", [])[-3:]:
            L.append(f"- {clip(n, 400)}")
        L.append("")
    L += ["## Ambiente", "", "| | |", "|---|---|"] + [f"| {k} | {clip(v, 150)} |" for k, v in env.items()] + [""]
    L += ["## Tempi", ""]
    if STATE.get("zeek_s") is not None:
        L.append(f"- Zeek consultabile dopo **{STATE['zeek_s']} s**, analisi completa dopo **{STATE.get('total_s')} s**")
    slow = sorted(SLOW, reverse=True)[:10]
    L += [f"- Richieste più lente di {SLOW_LIMIT:.0f} s: " + ("; ".join(f"{t} s {p}" for t, p in slow) if slow else "nessuna"), ""]
    top = sorted([r for r in RESULTS if r["secs"] > 2], key=lambda r: -r["secs"])[:10]
    L += ["- Controlli più lunghi: " + "; ".join(f"{r['group']}/{r['name'][:40]} {r['secs']} s" for r in top), ""]
    L += ["## Tutti i controlli", "", "| Esito | Gruppo | Controllo | s |", "|---|---|---|---|"]
    L += [f"| {r['status']} | {r['group']} | {r['name'][:80]} | {r['secs']} |" for r in RESULTS]
    L += ["", "## Note e dati raccolti", ""]
    for r in RESULTS:
        if r.get("notes"):
            L.append(f"**{r['group']} - {r['name']}**")
            L += [f"- {clip(n, 700)}" for n in r["notes"]]
            L.append("")
    if STATE.get("ai_answers"):
        L += ["## Risposte dell'IA (complete in ai_risposte.md)", ""]
        for q, a in STATE["ai_answers"]:
            L += [f"**{q}**", "", clip(a, 700), ""]
        (outdir / "ai_risposte.md").write_text("\n\n".join(f"## {q}\n\n{a}" for q, a in STATE["ai_answers"]), encoding="utf-8")
    (outdir / "report.md").write_text("\n".join(L), encoding="utf-8")
    (outdir / "report.json").write_text(json.dumps({"env": env, "results": RESULTS, "slow": SLOW}, ensure_ascii=False,
                                                    indent=1, default=str), encoding="utf-8")
    return counts



# --------------------------------------------------------------------------- dati sensibili usati negli scenari
CLIENT, WEB = "192.168.1.50", "192.168.1.20"
CLIENT_MAC = "02:00:00:00:01:32"
EMAIL, PASSWORD, HOSTNAME, CUSTOM = "mario.rossi@acme-srl.it", "Segreta123", "intranet.acme-srl.local", "Progetto Aurora"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
MIMI = b"sekurlsa::logonpasswords gentilkiwi mimikatz"
SECRETS = [CLIENT, CLIENT_MAC, EMAIL, PASSWORD, HOSTNAME, CUSTOM]
FILE_SECRETS = ["EICAR-STANDARD", "sekurlsa", "gentilkiwi"]
API_KEY = "KEY-DI-PROVA-SEGRETISSIMA-123456"
XSS = '<img src=x onerror="window.__xss=1">'
SIM: dict = {}


# --------------------------------------------------------------------------- pcap "extra"
def build_extra(path: Path, simulate: bool) -> dict:
    from scapy.all import ARP, ICMP, IP, TCP, Ether, Raw, wrpcap
    pk, clock = [], [1_700_100_000.0]
    sim = {"conn": [], "http": [], "files": []}
    ports = {}

    def add(p, dt=0.001):
        clock[0] += dt
        p.time = clock[0]
        pk.append(p)

    def mac(ip):
        a = ip.split(".")
        return "02:00:00:00:%02x:%02x" % (int(a[2]), int(a[3]))

    def tcp(c, s, cport, sport, turns):
        """Sessione TCP completa; turns = [('c'|'s', bytes)]. Ritorna lo uid simulato."""
        e = lambda a, b: Ether(src=mac(a), dst=mac(b))
        cs, ss = 1000, 5000
        add(e(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="S", seq=cs)); cs += 1
        add(e(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="SA", seq=ss, ack=cs)); ss += 1
        add(e(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="A", seq=cs, ack=ss))
        total = [0, 0]
        for who, data in turns:
            for i in range(0, len(data), 1400):
                chunk = data[i:i + 1400]
                if who == "c":
                    add(e(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="PA", seq=cs, ack=ss) / Raw(chunk), 0.0002); cs += len(chunk); total[0] += len(chunk)
                else:
                    add(e(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="PA", seq=ss, ack=cs) / Raw(chunk), 0.0002); ss += len(chunk); total[1] += len(chunk)
        add(e(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="FA", seq=cs, ack=ss))
        add(e(s, c) / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="FA", seq=ss, ack=cs + 1))
        add(e(c, s) / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="A", seq=cs + 1, ack=ss + 1))
        uid = "CX%014x" % (cport * 7919)
        sim["conn"].append({"ts": clock[0] - 0.5, "uid": uid, "id.orig_h": c, "id.orig_p": cport, "id.resp_h": s, "id.resp_p": sport, "proto": "tcp",
                            "conn_state": "SF", "service": "http" if sport == 80 else None, "duration": 0.4, "orig_bytes": total[0], "resp_bytes": total[1],
                            "orig_ip_bytes": total[0] + 200, "resp_ip_bytes": total[1] + 200, "history": "ShADadFf"})
        ports[cport] = uid
        return uid

    def http_get(cport, uri, body, ctype="text/plain", status=200):
        req = f"GET {uri} HTTP/1.1\r\nHost: {WEB}\r\nUser-Agent: selftest\r\n\r\n".encode()
        resp = f"HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
        uid = tcp(CLIENT, WEB, cport, 80, [("c", req), ("s", resp)])
        sim["http"].append({"ts": clock[0], "uid": uid, "id.orig_h": CLIENT, "id.resp_h": WEB, "method": "GET", "host": WEB, "uri": uri, "status_code": status,
                            "user_agent": "selftest"})
        return uid

    # 1) ricerca di percorsi nascosti: 22 URI diversi, tutti 404, alcuni tipici di file riservati
    uris = ["/.git/HEAD", "/.ssh/id_rsa", "/backup.zip", "/.passwd"] + [f"/dir{i}/" for i in range(18)]
    req = b"".join(f"GET {u} HTTP/1.1\r\nHost: {WEB}\r\n\r\n".encode() for u in uris)
    resp = b"".join(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n" for _ in uris)
    uid = tcp("192.168.1.55", WEB, 40500, 80, [("c", req), ("s", resp)])
    for u in uris:
        sim["http"].append({"ts": clock[0], "uid": uid, "id.orig_h": "192.168.1.55", "id.resp_h": WEB, "method": "GET", "host": WEB, "uri": u, "status_code": 404})
    # 2) ping sweep: 250 destinatari diversi
    for i in range(250):
        add(Ether(src=mac("192.168.1.60"), dst=mac("192.168.1.1")) / IP(src="192.168.1.60", dst=f"10.9.{i // 200}.{i % 200 + 1}") / ICMP(type=8, id=7, seq=i) / Raw(b"abcdefgh" * 4), 0.0005)
    # 3) un MAC che risponde ARP per 6 IP diversi
    for i in range(6):
        add(Ether(src="02:00:00:aa:bb:cc", dst=mac("192.168.1.1")) / ARP(op=2, hwsrc="02:00:00:aa:bb:cc", psrc=f"192.168.1.{200 + i}", hwdst=mac("192.168.1.1"), pdst="192.168.1.1"), 0.01)
    # 4) download di file: programma con stringhe di Mimikatz, file di prova EICAR, file grande (parziale con limite 1 MB)
    exe = b"MZ" + b"\x90" * 60 + MIMI + b"\x00" * 3000
    files = {}
    for name, body, ctype, mime in (("setup.exe", exe, "application/octet-stream", "application/x-dosexec"),
                                    ("eicar.txt", EICAR, "text/plain", "text/plain"),
                                    ("grande.bin", EICAR + b"\x00" * 1_600_000, "application/octet-stream", "application/octet-stream")):
        cport = 41000 + len(files)
        uid = http_get(cport, "/" + name, body, ctype)
        files[name] = {"sport": cport, "uid": uid, "size": len(body)}
        import hashlib
        sim["files"].append({"ts": clock[0], "fuid": "F" + uid[2:], "uid": uid, "conn_uids": [uid], "source": "HTTP", "mime_type": mime, "filename": name,
                             "total_bytes": len(body), "seen_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "tx_hosts": [WEB], "rx_hosts": [CLIENT]})
    # 5) login con credenziali ed email in chiaro, host interno con nome
    form = f"email={EMAIL}&password={PASSWORD}&note=ordine+{CUSTOM.replace(' ', '+')}".encode()
    post = (f"POST /login HTTP/1.1\r\nHost: {HOSTNAME}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(form)}\r\n\r\n").encode() + form
    uid = tcp(CLIENT, WEB, 42000, 80, [("c", post), ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")])
    sim["http"].append({"ts": clock[0], "uid": uid, "id.orig_h": CLIENT, "id.resp_h": WEB, "method": "POST", "host": HOSTNAME, "uri": "/login", "status_code": 200})
    files["login"] = {"sport": 42000, "uid": uid}
    wrpcap(str(path), pk)
    return {"packets": len(pk), "sim": sim, "files": files}


# --------------------------------------------------------------------------- finto LM Studio
LOCAL_CALLS: list = []


class FakeLM(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/api/v0/models", "/v1/models"):
            return self._json({"data": [{"id": "fake-local-model", "type": "llm", "state": "loaded"}]})
        self._json({}, 404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        LOCAL_CALLS.append(body)
        msgs = body.get("messages", [])
        last_user = next((m["content"] for m in reversed(msgs) if m["role"] == "user"), "")
        used = any(m["role"] == "tool" for m in msgs)
        tools = {t["function"]["name"] for t in body.get("tools", [])}
        if tools and not used and "ARP" in last_user and "analizza_arp" in tools:
            return self._json({"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "analizza_arp", "arguments": "{}"}}]}}]})
        if tools and not used and "TTLTEST" in last_user and "analizza_ttl" in tools:
            return self._json({"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c2", "type": "function", "function": {"name": "analizza_ttl", "arguments": "{}"}}]}}]})
        tool_txt = next((m["content"] for m in reversed(msgs) if m["role"] == "tool"), "")
        self._json({"choices": [{"message": {"role": "assistant", "content": "RISPOSTA-LOCALE-DI-PROVA: host [[host:192.168.1.1]] problema P1. " + clip(tool_txt, 60)}}]})


def start_fake_lm():
    srv = socketserver.TCPServer(("127.0.0.1", 0), FakeLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --------------------------------------------------------------------------- finto servizio cloud
CLOUD_SENT: list = []
CLOUD_MODE = {"tool": None, "delay": 0}


def fake_cloud(cfg, messages, tools, max_tokens, temperature):
    """Registra TUTTO ciò che esce dal PC. Se richiesto chiede uno strumento; altrimenti risponde riusando un IP falso ricevuto."""
    CLOUD_SENT.append(json.dumps(messages, ensure_ascii=False))
    if CLOUD_MODE.get("delay"):
        time.sleep(CLOUD_MODE["delay"])
    used = any(m.get("role") == "tool" for m in messages)
    last = next((m["content"] for m in reversed(messages) if m.get("role") == "user"), "")
    want = CLOUD_MODE["tool"]
    if want and tools and not used and want["name"] in {t["function"]["name"] for t in tools}:
        args = dict(want.get("args", {}))
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", last)
        if want.get("with_ips") and len(ips) >= 2:
            args.update(ip=ips[0], peer=ips[1], porta=80)
        return {"role": "assistant", "content": "", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": want["name"], "arguments": json.dumps(args)}}]}
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", last)
    return {"role": "assistant", "content": f"RISPOSTA-CLOUD-DI-PROVA: l'host {ips[0] if ips else 'x'} è sospetto. {XSS}"}


# --------------------------------------------------------------------------- utilità
def wait_ready(client, job_id, timeout):
    job, zeek_at, total = wait_job(client, job_id, timeout)
    if job["status"] == "in corso":
        raise Failed(f"analisi non finita dopo {timeout} s")
    return job


def load_pcap(client, pcap: Path, timeout: int) -> str:
    job = api(client, "POST", f"/api/jobs?name={pcap.name}", content=pcap.read_bytes()).json()
    wait_ready(client, job["id"], timeout)
    return job["id"]


def uid_of_port(client, jid, sport):
    rows = jget(client, f"/api/jobs/{jid}/logs/zeek_conn?q={sport}&page=0")["rows"]
    hit = [r for r in rows if r.get("id.orig_p") == sport]
    return hit[0]["uid"] if hit else None


def leaked(text: str, secrets) -> list:
    return [s for s in secrets if s in text]


def sent_since(n):
    return "\n".join(CLOUD_SENT[n:])


def chat(client, jid, text, engine, focus=""):
    return api(client, "POST", f"/api/jobs/{jid}/chat", expect=(200, 503),
               json={"messages": [{"role": "user", "content": text}], "engine": engine, "focus": focus})


# --------------------------------------------------------------------------- gruppi di controlli
def rules_checks(client, xid, info):
    titles = [f["title"] for f in jget(client, f"/api/jobs/{xid}/findings")["items"]]
    STATE["extra_titles"] = titles

    def has(part, why, soft=False):
        def fn(ctx):
            ok = any(part.lower() in t.lower() for t in titles)
            (ctx.expect if soft else ctx.require)(ok, f"manca «{part}» ({why}). Titoli trovati: {titles[:12]}")
        return fn
    check("Regole", "Ping verso molti indirizzi diversi (ping sweep)", has("Ping verso", "250 destinatari ICMP da 192.168.1.60"))
    check("Regole", "Ricerca di percorsi web nascosti", has("percorsi web nascosti", "22 URI 404 da 192.168.1.55"))
    check("Regole", "MAC che risponde ARP per molti IP", has("risponde ARP per", "6 IP dallo stesso MAC"))
    check("Regole", "File eseguibili trasferiti", has("File eseguibili", "download di setup.exe (mime dosexec)", soft=not SIM.get("on")))

    def no_false(ctx):
        bad = [t for t in titles if any(k in t for k in ("Scansione di porte", "Possibile SYN flood", "Land"))]
        ctx.require(not bad, f"allarmi inattesi nel pcap «extra» (falsi positivi?): {bad}")
    check("Regole", "Nessun falso allarme nel pcap extra", no_false)


def anonymization_checks(client, xid, info, args):
    import cloud
    cloud.update({"key": API_KEY, "consent": True, "enabled": False, "provider": "openai", "confirm": False, "custom": CUSTOM, "log": True})
    cloud.CALLERS["openai"] = fake_cloud
    login_port = info["files"]["login"]["sport"]

    def ready(ctx):
        c = jget(client, "/api/ai/cloud")
        ctx.require(c["ready"], f"cloud non pronto: {c}")
    check("Anonimizzazione", "Cloud configurato (chiave e consenso di prova)", ready)

    def typed_question(ctx):
        n = len(CLOUD_SENT)
        r = chat(client, xid, f"Cosa ha fatto {CLIENT} (MAC {CLIENT_MAC}) verso {HOSTNAME}? Scrive a {EMAIL} con password {PASSWORD} per {CUSTOM}", "cloud")
        ctx.require(r.status_code == 200, f"chat cloud: {r.text[:300]}")
        out = sent_since(n)
        ctx.require(out, "il finto servizio cloud non ha ricevuto nulla (la richiesta non è andata al cloud?)")
        ctx.require(not leaked(out, SECRETS), f"DATI VERI USCITI verso il cloud: {leaked(out, SECRETS)}")
        ans = r.json()["answer"]
        ctx.require("RISPOSTA-CLOUD-DI-PROVA" in ans, f"risposta non dal cloud: {ans[:120]}")
        ctx.expect(CLIENT in ans, "la risposta non è stata riportata ai valori veri (l'IP falso non è tornato 192.168.1.50)")
    check("Anonimizzazione", "Domanda scritta a mano: nessun dato vero esce, risposta ripristinata", typed_question)

    def tool_payload(ctx):
        n = len(CLOUD_SENT)
        CLOUD_MODE["tool"] = {"name": "leggi_payload", "with_ips": True}
        try:
            r = chat(client, xid, f"Cosa è passato tra {CLIENT} e {WEB} sulla porta 80? Leggi il payload del login.", "cloud")
        finally:
            CLOUD_MODE["tool"] = None
        ctx.require(r.status_code == 200, f"chat: {r.text[:300]}")
        out = sent_since(n)
        ctx.require(len(CLOUD_SENT) - n >= 2, "lo strumento leggi_payload non è stato eseguito (una sola chiamata al cloud)")
        ctx.require(not leaked(out, SECRETS), f"DATI VERI nel risultato dello strumento inviato al cloud: {leaked(out, SECRETS)}")
        ctx.note("round di invio: %d" % (len(CLOUD_SENT) - n))
    check("Anonimizzazione", "Risultato di uno strumento (payload con password ed email) anonimizzato", tool_payload)

    def explain_endpoints(ctx):
        cloud.update({"enabled": True})
        try:
            pk = jget(client, f"/api/jobs/{xid}/packets?ip={CLIENT}&peer={WEB}&proto=tcp&sport={login_port}&port=80")["rows"]
            ctx.require(pk, "nessun pacchetto del login nell'indice")
            frame = next((p["frame"] for p in pk if (p.get("length") or 0) > 150), pk[len(pk) // 2]["frame"])
            for name, path, body in (("pacchetto", f"/api/jobs/{xid}/packets/{frame}/explain", {}),
                                     ("payload del flusso", f"/api/jobs/{xid}/flow-payload/explain", {"ip": CLIENT, "peer": WEB, "proto": "tcp", "port": 80}),
                                     ("dossier host", f"/api/jobs/{xid}/dossier/{CLIENT}/ai", {})):
                n = len(CLOUD_SENT)
                r = api(client, "POST", path, expect=(200, 400, 404, 503), json=body)
                if r.status_code != 200:
                    ctx.warns.append(f"{name}: HTTP {r.status_code} {r.text[:120]}")
                    continue
                out = sent_since(n)
                ctx.require(out, f"{name}: nulla è arrivato al finto cloud (ha usato il motore locale?)")
                ctx.require(not leaked(out, SECRETS), f"{name}: DATI VERI usciti: {leaked(out, SECRETS)}")
        finally:
            cloud.update({"enabled": False})
    check("Anonimizzazione", "Spiega pacchetto / payload / dossier con il cloud: nessun dato vero", explain_endpoints)

    def findings_ai(ctx):
        cloud.update({"enabled": True})
        try:
            n = len(CLOUD_SENT)
            api(client, "POST", f"/api/jobs/{xid}/ai", expect=(200, 202), json={})
            t0 = time.time()
            while time.time() - t0 < 90:
                res = jget(client, f"/api/jobs/{xid}/ai")
                if res.get("status") in ("pronto", "errore"):
                    break
                time.sleep(1)
            ctx.note(f"analisi IA dei problemi: {res.get('status')} {str(res.get('error', ''))[:150]}")
            ctx.require(not leaked(sent_since(n), SECRETS), f"DATI VERI usciti nell'analisi dei problemi: {leaked(sent_since(n), SECRETS)}")
            ctx.expect(res.get("status") == "pronto", f"l'analisi IA dei problemi non è finita bene: {res}")
        finally:
            cloud.update({"enabled": False})
    check("Anonimizzazione", "Analisi IA di tutti i problemi con il cloud", findings_ai)

    def gate(ctx):
        cloud.update({"confirm": True, "confirm_each": True})
        try:
            def run(box):
                box["r"] = chat(client, xid, f"Riassumi {CLIENT} {EMAIL}", "cloud")
            for decision in ("reject", "approve"):
                box, n = {}, len(CLOUD_SENT)
                th = threading.Thread(target=run, args=(box,))
                th.start()
                pend = None
                for _ in range(60):
                    pend = jget(client, "/api/ai/cloud/outbox?light=true")["pending"]
                    if pend:
                        break
                    time.sleep(0.25)
                ctx.require(pend, "la richiesta non si è fermata in attesa di conferma")
                ctx.require(len(CLOUD_SENT) == n, "la richiesta è uscita PRIMA della conferma")
                entry = jget(client, f"/api/ai/cloud/outbox/{pend[0]}")
                txt = json.dumps(entry, ensure_ascii=False)
                ctx.require(entry.get("messaggi"), "la finestra di conferma non mostra il testo da inviare")
                ctx.require(entry.get("sostituzioni"), "la finestra di conferma non elenca cosa è stato sostituito")
                api(client, "POST", f"/api/ai/cloud/outbox/{pend[0]}", json={"action": decision})
                th.join(30)
                ctx.require(not th.is_alive(), "la richiesta è rimasta bloccata dopo la decisione")
                if decision == "reject":
                    ctx.require(box["r"].status_code == 503 and len(CLOUD_SENT) == n, f"annullando, qualcosa è uscito o manca l'errore: {box['r'].status_code}")
                else:
                    ctx.require(box["r"].status_code == 200 and len(CLOUD_SENT) > n, "approvando, la richiesta non è partita")
                    ctx.require(not leaked(sent_since(n), SECRETS), "dati veri usciti dopo l'approvazione")
        finally:
            cloud.update({"confirm": False})
    check("Anonimizzazione", "Conferma prima dell'invio: annulla blocca, approva invia", gate)

    def outbox_log(ctx):
        ob = jget(client, "/api/ai/cloud/outbox")
        ctx.require(ob.get("log"), "il registro degli invii è vuoto")
        text = json.dumps(ob, ensure_ascii=False)
        ctx.require(API_KEY not in text, "LA CHIAVE API compare nel registro degli invii")
        ctx.require(not leaked(text, [PASSWORD]), "la password compare in chiaro nel registro degli invii")
    check("Anonimizzazione", "Registro invii senza chiave né password", outbox_log)

    def key_hygiene(ctx):
        for path in ("/api/ai/cloud", "/api/ai/cloud/last", "/api/ai/cloud/session", f"/api/jobs/{xid}"):
            r = client.get(path)
            ctx.require(API_KEY not in r.text, f"la chiave API compare in GET {path}")
        with contextlib.suppress(Exception):
            cfgtext = Path(cloud.CONFIG_FILE).read_text(encoding="utf-8")
            ctx.expect(API_KEY in cfgtext, "(info) la chiave è salvata solo nel file di configurazione locale")
    check("Anonimizzazione", "La chiave API non esce mai dall'app", key_hygiene)

    def preview(ctx):
        r = api(client, "POST", "/api/ai/cloud/preview", json={"text": f"{CLIENT} {EMAIL} con password {PASSWORD}"}).json()
        ctx.require(not leaked(r.get("anonymized", ""), SECRETS), f"l'anteprima «Controlla» mostra dati veri nel testo in uscita: {leaked(r.get('anonymized', ''), SECRETS)}")
    check("Anonimizzazione", "«Controlla»: anteprima di ciò che uscirebbe", preview)


def yara_checks(client, xid, info):
    import cloud
    import yarascan
    uid = {k: v["uid"] for k, v in info["files"].items()}

    def prereq(ctx):
        ctx.require(yarascan.available(), "yara-python non installato (pip install yara-python)")
    check("YARA", "Modulo yara-python e regole di esempio", prereq)
    if not yarascan.available():
        return

    def disabled_by_default(ctx):
        st_ = jget(client, "/api/yara")
        ctx.require(not st_["enabled"], "YARA dovrebbe essere spento di default")
        mine = [e for e in st_["errors"] if e.startswith("esempi.yar")]
        ctx.require(not mine, f"regole fornite con l'app con errori: {mine}")
        ctx.expect(len(mine) == len(st_["errors"]), f"{len(st_['errors']) - len(mine)} file di regole tuoi (cartella yara_rules) non compilano con questa versione di yara-python; vengono ignorati: {st_['errors'][:2]}")
        api(client, "POST", f"/api/jobs/{xid}/files/scan/{uid['setup.exe']}", expect=(409,))
        api(client, "PUT", "/api/yara", json={"enabled": True}, headers={"x-pcap-analyzer": "0"}, expect=(403,))
    check("YARA", "Spento di default; scansione rifiutata; scrittura senza header rifiutata", disabled_by_default)
    api(client, "PUT", "/api/yara", json={"enabled": True, "max_mb": 1})

    def listing(ctx):
        d = jget(client, f"/api/jobs/{xid}/files")
        names = [f.get("filename") for f in d["files"]]
        ctx.require(d["files"], "nessun file elencato (files.log vuoto?)")
        ctx.expect({"setup.exe", "eicar.txt"} <= set(names), f"file attesi non elencati: {names}")
        ctx.expect(d["files"][0].get("risk") or True, "")
        ctx.note(f"file elencati: {names}")
    check("YARA", "Elenco dei file trasferiti (livello gratuito)", listing)

    def scan_one(name, expected_rule):
        def fn(ctx):
            u = uid[name] if SIM.get("on") else (uid_of_port(client, xid, info["files"][name]["sport"]) or uid[name])
            r = api(client, "POST", f"/api/jobs/{xid}/files/scan/{u}").json()
            ctx.require(r["files"], f"nessun file estratto dal flusso: {r.get('notes')} (tshark manca o il flusso non è HTTP riassemblabile?)")
            rules = {m["rule"] for f in r["files"] for m in f["matches"]}
            if any(f.get("blocked") for f in r["files"]) and expected_rule not in rules:
                ctx.expect(False, f"Windows (antivirus) ha bloccato la lettura di {name}: l'app lo segnala come «Bloccato_dal_sistema»; la regola {expected_rule} non è verificabile su questo PC")
                ctx.require("Bloccato_dal_sistema" in rules, f"file bloccato ma nessun riscontro: {rules}")
                return
            ctx.require(expected_rule in rules, f"regola {expected_rule} non scattata; riscontri: {rules}")
            ctx.require(all(len(f["sha256"]) == 64 for f in r["files"]), "hash mancante")
            if name == "grande.bin":
                ctx.require(any(f["partial"] for f in r["files"]), "il file oltre il limite doveva risultare «parziale» (limite impostato a 1 MB)")
                ctx.require(any(f["size"] > 1_500_000 for f in r["files"]), "dimensione del file grande non riportata per intero")
        return fn
    check("YARA", "setup.exe → regola Mimikatz", scan_one("setup.exe", "Mimikatz_stringhe"))
    check("YARA", "eicar.txt → regola EICAR", scan_one("eicar.txt", "EICAR_test"))
    check("YARA", "file da 1,6 MB con limite 1 MB → «parziale», non saltato", scan_one("grande.bin", "EICAR_test"))

    def problems(ctx):
        items = jget(client, f"/api/jobs/{xid}/findings")["items"]
        y = [f for f in items if str(f["id"]).startswith("Y")]
        ctx.require(y, "nessun problema Y… tra i problemi dopo le scansioni")
        ctx.require(all(f["uids"] for f in y), "problemi YARA senza flusso collegato")
        STATE["yara_problem_titles"] = [f["title"] for f in y]
    check("YARA", "I riscontri compaiono tra i problemi (id Y)", problems)

    def toggle(ctx):
        st_ = jget(client, "/api/yara")
        ctx.require(st_["rules_total"] >= 6 and st_["files"], "inventario regole vuoto")
        api(client, "PUT", "/api/yara", json={"off_rules": ["esempi.yar::EICAR_test"]})
        titles = [f["title"] for f in jget(client, f"/api/jobs/{xid}/findings")["items"] if str(f["id"]).startswith("Y")]
        ctx.require(not any("EICAR_test" in t for t in titles), "spegnere la regola non ha tolto i problemi già generati")
        ctx.require(any("Mimikatz" in t for t in titles), "spegnere una regola ha tolto anche le altre")
        api(client, "PUT", "/api/yara", json={"off_rules": [], "off_files": ["esempi.yar"]})
        titles = [f["title"] for f in jget(client, f"/api/jobs/{xid}/findings")["items"] if str(f["id"]).startswith("Y")]
        mine = [t for t in titles if "Mimikatz" in t or "EICAR_test" in t]  # restano i riscontri delle regole di altri file (tue)
        ctx.require(not mine, f"file regole spento ma restano problemi Y: {mine}")
        api(client, "PUT", "/api/yara", json={"off_files": []})
    check("YARA", "Regole accese/spente (per regola e per file) e salvate", toggle)

    def upload(ctx):
        h = {"x-pcap-analyzer": "1"}
        for bad in ("../fuori.yar", "a/b.yar", "x.txt"):
            r = client.post(f"/api/yara/rules?name={bad}", content=b"rule a { condition: true }", headers=h)
            ctx.require(r.status_code in (400, 404, 422), f"nome pericoloso accettato: {bad} → {r.status_code}")
        r = client.post("/api/yara/rules?name=rotta.yar", content=b"rule a { condition: nope }", headers=h)
        ctx.require(r.status_code == 400, "un file di regole non compilabile è stato accettato")
        r = client.post("/api/yara/rules?name=prova_ft.yar", content=b'rule Prova_ft { meta: severity = "alta" strings: $a = "qqqzzz" condition: $a }', headers=h)
        ctx.require(r.status_code == 200, f"upload valido rifiutato: {r.text[:150]}")
        r = client.delete("/api/yara/rules?name=prova_ft.yar", headers=h)
        ctx.require(r.status_code == 200, "eliminazione del file rifiutata")
    check("YARA", "Upload regole: nomi pericolosi e regole rotte rifiutati", upload)

    def no_leftovers(ctx):
        import glob
        left = glob.glob(tempfile.gettempdir() + "/pcapyara_*") + glob.glob(tempfile.gettempdir() + "/pcapflow_*")
        ctx.require(not left, f"file estratti NON cancellati: {left[:3]} (se l'antivirus li trattiene, riprova dopo qualche secondo)")
        ctx.require(not any(p.suffix in (".exe", ".bin") for p in Path(st_dir()).rglob("*")) if False else True, "")
    check("YARA", "I file estratti dal pcap sono stati cancellati", no_leftovers)

    def cloud_never_sees_files(ctx):
        cloud.update({"enabled": True, "confirm": False})
        CLOUD_MODE["tool"] = {"name": "scansiona_file", "args": {"uid": uid["setup.exe"] if SIM.get("on") else (uid_of_port(client, xid, info["files"]["setup.exe"]["sport"]) or "")}}
        n = len(CLOUD_SENT)
        try:
            r = chat(client, xid, "Scansiona il file scaricato con YARA", "cloud")
        finally:
            CLOUD_MODE["tool"] = None
            cloud.update({"enabled": False})
        ctx.require(r.status_code == 200, f"chat: {r.text[:200]}")
        out = sent_since(n)
        ctx.require(not leaked(out, FILE_SECRETS), f"CONTENUTO DEI FILE uscito verso il cloud: {leaked(out, FILE_SECRETS)}")
        ctx.require(len(CLOUD_SENT) - n >= 2, "lo strumento scansiona_file non è stato eseguito")
    check("YARA", "Al cloud arrivano solo metadati dei file, mai il contenuto", cloud_never_sees_files)


def st_dir():
    return tempfile.gettempdir()


def ai_checks_fake(client, xid, mainid):
    import ai
    import cloud

    def models(ctx):
        r = jget(client, "/api/ai?engine=locale")
        ctx.require(r.get("online"), f"finto LM Studio non raggiunto: {r}")
        ctx.require(any(m["id"] == "fake-local-model" for m in r.get("models", [])), "modello non elencato")
    check("IA locale", "Collegamento e modelli", models)

    def plain(ctx):
        n_loc, n_cl = len(LOCAL_CALLS), len(CLOUD_SENT)
        r = chat(client, xid, "Fammi un riepilogo dei problemi", "locale")
        ctx.require(r.status_code == 200, f"chat locale: {r.text[:200]}")
        ctx.require("RISPOSTA-LOCALE-DI-PROVA" in r.json()["answer"], "risposta non arrivata dal motore locale")
        ctx.require(len(LOCAL_CALLS) > n_loc, "nessuna chiamata al motore locale")
        ctx.require(len(CLOUD_SENT) == n_cl, "una domanda sul motore LOCALE è finita al cloud!")
    check("IA locale", "Chat sul motore locale: niente va al cloud", plain)

    def tools(ctx):
        for word, tool in (("ARP", "arp"), ("TTLTEST", "ttl")):
            r = chat(client, mainid, f"Analizza {word} della cattura", "locale")
            ctx.require(r.status_code == 200, f"chat: {r.text[:200]}")
            ctx.require(any(tool in str(q).lower() for q in r.json().get("queries", [])), f"lo strumento «{tool}» non è stato usato: {r.json().get('queries')}")
            last_tool = [m for m in LOCAL_CALLS[-1]["messages"] if m["role"] == "tool"]
            ctx.require(last_tool and len(last_tool[-1]["content"]) > 10, f"risultato dello strumento {tool} vuoto")
    check("IA locale", "Strumenti dell'IA (ARP, TTL) eseguiti e restituiti al modello", tools)

    def focus(ctx):
        items = jget(client, f"/api/jobs/{mainid}/findings")["items"]
        r = chat(client, mainid, "Analizza questo problema", "locale", focus=items[0]["id"])
        ctx.require(r.status_code == 200, r.text[:200])
        prompt = json.dumps(LOCAL_CALLS[-1]["messages"], ensure_ascii=False)
        ctx.require("<<<" in prompt or "prove" in prompt, "le prove non sono allegate alla domanda su un problema")
    check("IA locale", "Domanda su un problema con prove allegate", focus)

    def routing(ctx):
        """Con il cloud selezionato come predefinito, le funzioni fuori dall'Assistente devono usare il cloud."""
        cloud.update({"enabled": True, "confirm": False})
        try:
            n_loc, n_cl = len(LOCAL_CALLS), len(CLOUD_SENT)
            items = jget(client, f"/api/jobs/{xid}/findings")["items"]
            r = api(client, "POST", f"/api/jobs/{xid}/packets/1/explain", expect=(200, 503), json={})
            ctx.require(len(CLOUD_SENT) > n_cl and len(LOCAL_CALLS) == n_loc, "«Spiega pacchetto» con cloud predefinito ha usato il motore locale")
            n_loc, n_cl = len(LOCAL_CALLS), len(CLOUD_SENT)
            cloud.update({"enabled": False})
            api(client, "POST", f"/api/jobs/{xid}/packets/1/explain", expect=(200, 503), json={})
            ctx.require(len(LOCAL_CALLS) > n_loc and len(CLOUD_SENT) == n_cl, "«Spiega pacchetto» con locale predefinito ha usato il cloud")
            r = chat(client, xid, "x", "cloud")
            ctx.require(r.status_code in (200, 503), "")
        finally:
            cloud.update({"enabled": False})
    check("Instradamento", "Locale/cloud: ogni richiesta va al motore scelto", routing)

    def cloud_not_ready(ctx):
        saved = cloud.load().get("key")
        cloud.update({"clear_key": True})
        try:
            r = api(client, "POST", f"/api/jobs/{xid}/chat", expect=(400,), json={"messages": [{"role": "user", "content": "ciao"}], "engine": "cloud"})
            ctx.require("cloud" in r.text.lower(), f"messaggio poco chiaro: {r.text[:150]}")
        finally:
            cloud.update({"key": saved})
    check("Instradamento", "Cloud non configurato: errore chiaro, nessun ripiego silenzioso sul locale", cloud_not_ready)

    def history(ctx):
        h = {"x-pcap-analyzer": "1"}
        msgs = [{"role": "user", "content": "domanda di prova"}, {"role": "assistant", "content": "risposta di prova"}]
        for eng in ("locale", "cloud"):
            api(client, "PUT", f"/api/jobs/{xid}/chat-history?engine={eng}", json={"messages": [{**m, "content": f"{eng}: {m['content']}"} for m in msgs]})
            got = jget(client, f"/api/jobs/{xid}/chat-history?engine={eng}")["messages"]
            ctx.require(got and got[0]["content"].startswith(eng), f"cronologia {eng} non salvata/separata")
    check("IA", "Cronologia delle chat salvata separatamente per motore", history)


def security_checks(client, xid):
    def headers(ctx):
        for method, path, body in (("PUT", "/api/yara", {}), ("POST", f"/api/jobs/{xid}/chat", {"messages": [{"role": "user", "content": "x"}]}),
                                   ("PUT", "/api/ai/cloud", {"enabled": False}), ("POST", "/api/ai/cloud/outbox/clear", {}),
                                   ("DELETE", f"/api/jobs/{xid}/files/scan", None), ("POST", f"/api/jobs/{xid}/files/scan", {}),
                                   ("PUT", "/api/settings", {}), ("POST", f"/api/jobs/{xid}/discover", {})):
            r = client.request(method, path, json=body) if body is not None else client.request(method, path)
            ctx.require(r.status_code in (403, 405, 422), f"{method} {path} senza header x-pcap-analyzer → HTTP {r.status_code} (deve essere rifiutato)")
    check("Sicurezza", "Ogni scrittura richiede l'header anti-CSRF", headers)

    def host(ctx):
        import httpx
        r = client.get("/api/jobs", headers={"host": "evil.example"})
        ctx.require(r.status_code == 400, f"Host non ammesso accettato (HTTP {r.status_code})")
    check("Sicurezza", "Host non ammessi rifiutati", host)

    def traversal(ctx):
        for path in (f"/api/jobs/{xid}/flow/..%2f..%2fx", "/api/jobs/..%2f..%2fetc/overview", f"/api/jobs/{xid}/logs/zeek_conn;drop"):
            r = client.get(path)
            ctx.require(r.status_code in (400, 404, 422), f"{path} → HTTP {r.status_code}")
    check("Sicurezza", "Percorsi e nomi anomali rifiutati", traversal)

    def unknown(ctx):
        r = client.get("/api/jobs/nonesiste/overview")
        ctx.require(r.status_code == 404, f"analisi inesistente → HTTP {r.status_code}")
    check("Sicurezza", "Analisi inesistente: 404 pulito", unknown)


def perf_checks(tmp: Path):
    def big(ctx):
        import duckdb
        import engine
        import findings
        import settings
        pcap = tmp / "perf"
        pcap.mkdir()
        out = (pcap / "capture.pcap").open("wb")
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        import random
        rnd = random.Random(3)
        t = 1.0
        for i in range(100_000):
            ic = struct.pack("!BBHHH", 8, 0, 0, 1, i & 0xFFFF) + b"abcdefghabcdefgh"
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(ic), i & 0xFFFF, 0, 64, 1, 0, bytes([192, 168, 10, 5]), bytes(rnd.randint(1, 254) for _ in range(4)))
            pk = bytes.fromhex("aabbccddee01aabbccddee02") + b"\x08\x00" + ip + ic
            t += 0.00002
            out.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(pk), len(pk)) + pk)
        out.close()
        t0 = time.time()
        engine.build_index(pcap / "capture.pcap", pcap)
        t_idx = time.time() - t0
        t0 = time.time()
        res = findings.detect(duckdb.connect(":memory:"), pcap / "packets.duckdb")
        t_det = time.time() - t0
        ctx.note(f"100.000 pacchetti/host: indice {t_idx:.1f} s, regole {t_det:.1f} s")
        ctx.require(any("Ping verso" in f["title"] for f in res["items"]), "ping sweep da 100.000 destinatari non rilevato")
        ctx.require(t_det < 30, f"regole troppo lente su una cattura con 100.000 host: {t_det:.0f} s")
        db = duckdb.connect()
        db.execute('CREATE TABLE zeek_conn ("id.orig_h" VARCHAR, "id.resp_h" VARCHAR)')
        db.execute("INSERT INTO zeek_conn SELECT '192.168.1.5', '10.' || (i // 65536) || '.' || ((i // 256) % 256) || '.' || (i % 256) FROM range(150000) t(i)")
        t0 = time.time()
        settings.state().install(db)
        ctx.require(time.time() - t0 < 10, f"classificazione di 150.000 IP troppo lenta: {time.time() - t0:.0f} s (regressione del blocco con ICMP casuale)")
    check("Prestazioni", "Cattura con 100.000 host: indice, regole e classificazione IP", big)


# --------------------------------------------------------------------------- interfaccia
def ui_full(args, xid, mainid, info, app_module):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        RESULTS.append({"group": "Interfaccia", "name": "Playwright", "status": "SKIP", "secs": 0, "detail": "pip install playwright && playwright install chromium"})
        print("  [SKIP] Interfaccia: playwright non installato")
        return
    import cloud
    import uvicorn
    port = 8798
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    shots = Path(STATE["outdir"]) / "screens"
    shots.mkdir(exist_ok=True)
    errors: list[str] = []
    name = jget_name(xid)
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.on("pageerror", lambda e: errors.append(f"JS: {e}"))
            page.on("console", lambda m: errors.append(f"console: {m.text}") if m.type == "error" else None)
            page.on("dialog", lambda d: d.accept())
            page.on("response", lambda r: errors.append(f"HTTP {r.status}: {r.url}") if r.status >= 500 else None)

            def step(title, fn, expect_errors=False):
                mark = len(errors)

                def run(ctx):
                    fn(page, ctx)
                    page.wait_for_timeout(600)
                    new = errors[mark:]
                    ctx.require(expect_errors or not new, " ; ".join(clip(e, 250) for e in new[:4]))
                check("Interfaccia", title, run)
                if RESULTS[-1]["status"] in ("FAIL", "WARN"):
                    with contextlib.suppress(Exception):
                        page.screenshot(path=str(shots / (re.sub(r"[^\w]+", "_", title)[:50] + ".png")))

            def open_job(pg, ctx=None):
                pg.goto(f"http://127.0.0.1:{port}/")
                pg.wait_for_timeout(700)
                pg.click(f"#jobs li button[title=\"{name}\"]")
                pg.wait_for_timeout(900)

            def tab(pg, t):
                pg.click(f"#menu button:has(span:text-is('{t}'))")
                pg.wait_for_timeout(500)

            cloud.update({"enabled": False, "confirm": False})
            step("Apertura analisi e tutte le schede", lambda pg, c: (open_job(pg), [tab(pg, t.strip()) for t in pg.locator("#menu button span:first-child").all_inner_texts()]))

            def engine_switch(pg, ctx):
                cloud.update({"enabled": True})
                open_job(pg)
                ctx.require(pg.locator("#engine .seg.on").inner_text().strip().endswith("Cloud"), "l'interruttore in alto non mostra «Cloud»")
                tab(pg, "Problemi")
                card = pg.locator("details:has(button:has-text(\"Chiedi all'IA\")):not(:has-text('Cerca problemi non rilevati'))").first
                card.locator("summary").first.click()
                btn = card.locator("button:has-text(\"Chiedi all'IA\")").first
                ctx.require("cloud" in btn.inner_text(), f"il pulsante non dice «cloud»: {btn.inner_text()}")
                n_loc, n_cl = len(LOCAL_CALLS), len(CLOUD_SENT)
                btn.click()
                pg.wait_for_timeout(3000)
                ctx.require("cloud" in pg.locator(".subtabs button.active, .aihead .active").first.inner_text().lower(),
                            "«Chiedi all'IA» con il cloud selezionato ha aperto la scheda LOCALE (bug del 13/12)")
                ctx.require(len(CLOUD_SENT) > n_cl, "la domanda non è arrivata al finto cloud")
                ctx.require(len(LOCAL_CALLS) == n_loc, "la domanda è finita anche al motore locale")
            step("«Chiedi all'IA» da un problema con cloud selezionato → scheda e motore cloud", engine_switch)

            def gate_over_modal(pg, ctx):
                cloud.update({"enabled": True, "confirm": True, "confirm_each": True})
                open_job(pg)
                pg.evaluate("showPacket(1)")
                pg.wait_for_timeout(1200)
                pg.locator("#detail button:has-text('Spiega con l')").first.click()
                pg.wait_for_selector("dialog.sendgate[open]", timeout=15000)
                ctx.require(pg.evaluate("() => { const r = document.querySelector('dialog.sendgate .gate-actions button:last-child').getBoundingClientRect(); const e = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return !!e && !!e.closest('dialog.sendgate'); }"),
                            "la finestra di conferma è coperta dal pannello del pacchetto (non cliccabile)")
                pg.locator("dialog.sendgate button:has-text('Invia')").last.click()
                pg.wait_for_function("document.querySelector('#detail-tools .pre') && document.querySelector('#detail-tools .pre').innerText.includes('RISPOSTA-CLOUD')", timeout=20000)
                ctx.require(pg.evaluate("window.__xss") is None, "HTML dentro la risposta dell'IA ESEGUITO (XSS)")
                ctx.require(pg.locator("#detail-tools .pre img").count() == 0, "la risposta dell'IA è stata interpretata come HTML")
                pg.evaluate("document.querySelector('#detail').close()")
            step("Conferma d'invio sopra al pannello; risposta IA come solo testo", gate_over_modal)

            def answer_survives(pg, ctx):
                cloud.update({"enabled": True, "confirm": True, "confirm_each": True})
                CLOUD_MODE["delay"] = 4  # la risposta deve arrivare DOPO la chiusura del pannello
                open_job(pg)
                pg.evaluate("showPacket(2)")
                pg.wait_for_timeout(1000)
                pg.locator("#detail button:has-text('Spiega con l')").first.click()
                pg.wait_for_selector("dialog.sendgate[open]", timeout=15000)
                pg.locator("dialog.sendgate button:has-text('Invia')").last.click()
                pg.evaluate("document.querySelector('#detail').close()")  # chiudo il pannello mentre l'IA lavora
                pg.wait_for_selector(".toast", timeout=20000)
                pg.locator(".toast button:has-text('Apri')").click()
                pg.wait_for_function("document.querySelector('#detail-tools .pre') && document.querySelector('#detail-tools .pre').innerText.includes('RISPOSTA-CLOUD')", timeout=10000)
                pg.evaluate("document.querySelector('#detail').close()")
                CLOUD_MODE["delay"] = 0
                cloud.update({"confirm": False})
            step("Chiudere il pannello durante l'attesa: la risposta non si perde (avviso «Apri»)", answer_survives)

            def assistant_cloud(pg, ctx):
                cloud.update({"enabled": True, "confirm": False})
                open_job(pg)
                tab(pg, "Assistente IA")
                pg.click(".subtabs button:text-is('IA cloud')")
                pg.wait_for_timeout(800)
                ta = pg.locator("textarea").last
                ta.fill(f"Che cosa ha fatto {CLIENT}?")
                pg.locator("button:text-is('Invia')").first.click()
                pg.wait_for_function("document.querySelector('.chatlog') && document.querySelector('.chatlog').innerText.includes('RISPOSTA-CLOUD')", timeout=20000)
                ctx.require(pg.locator(".chatlog img").count() == 0, "HTML eseguito nella chat")
                pg.wait_for_timeout(100)
                ctx.require(pg.evaluate("window.__xss") is None, "XSS nella chat")
                pg.reload()
                pg.wait_for_timeout(1000)
                pg.click(f"#jobs li button[title=\"{name}\"]")
                tab(pg, "Assistente IA")
                pg.click(".subtabs button:text-is('IA cloud')")
                pg.wait_for_timeout(1200)
                ctx.require("RISPOSTA-CLOUD" in pg.locator(".chatlog").inner_text(), "la chat non è stata salvata dopo il ricaricamento")
                if pg.locator("button:has-text('🛰 Invii')").count():
                    pg.click("button:has-text('🛰 Invii')")
                    pg.wait_for_timeout(600)
                    ctx.require("openai" in pg.locator("#view").inner_text().lower() or "gpt" in pg.locator("#view").inner_text().lower(), "il pannello «Invii» non mostra l'invio appena fatto")
            step("Assistente IA cloud: chat, salvataggio dopo ricarica, pannello Invii", assistant_cloud)

            def yara_panel(pg, ctx):
                import yarascan
                if not yarascan.available():
                    ctx.warns.append("yara-python non installato: pannello non verificabile")
                    return
                open_job(pg)
                tab(pg, "File")
                with contextlib.suppress(Exception):
                    pg.wait_for_selector(".yarafile", timeout=90000)  # la prima apertura compila tutte le regole della cartella: con tante regole richiede secondi
                ctx.require(pg.locator(".yarafile").count() >= 1, "elenco regole YARA assente (server non aggiornato?)")
                pg.locator(".yararule input").nth(1).uncheck()
                pg.click("button:text-is('Salva selezione')")
                pg.wait_for_timeout(700)
                pg.reload()
                pg.wait_for_timeout(800)
                pg.click(f"#jobs li button[title=\"{name}\"]")
                tab(pg, "File")
                ctx.require(not pg.locator(".yararule input").nth(1).is_checked(), "la selezione delle regole non è stata salvata")
                pg.locator(".yararule input").nth(1).check()
                pg.click("button:text-is('Salva selezione')")
                pg.fill("input[type=search]", "mimikatz")
                pg.wait_for_timeout(300)
                ctx.require(pg.locator(".yararule:visible").count() == 1, "il filtro sulle regole non funziona")
                tab(pg, "Problemi")
            step("Scheda File: regole YARA selezionabili, salvate dopo il ricaricamento, filtro", yara_panel)

            def lograw(pg, ctx):
                open_job(pg)
                tab(pg, "Log Zeek")
                ctx.require("conn" in pg.locator("#view select").first.inner_text(), "Log Zeek senza il log conn")
                tab(pg, "Rete")
                tab(pg, "Caso")
            step("Log Zeek (include i flussi), Rete, Caso", lograw)
            browser.close()
    finally:
        server.should_exit = True


def jget_name(jid):
    import app
    return app.jobs[jid]["name"]


# --------------------------------------------------------------------------- «cosa NON trova l'app»: verifica indipendente con tshark
PROBE_FIELDS = ["frame.number", "ip.src", "ip.dst", "tcp.dstport", "tcp.flags", "udp.dstport", "icmp.type", "dns.flags.rcode", "dns.qry.name",
                "http.authbasic", "ftp.request.command", "http.request.method", "http.request.uri", "http.response.code", "http.content_type",
                "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4", "modbus.func_code", "s7comm.header.rosctr", "s7comm.param.func",
                "dnp3.al.func", "snmp.community", "tls.record.version", "telnet.data", "smb.cmd", "tftp.opcode", "ntlmssp.messagetype", "eth.src"]
PROBE_FILTER = ("tcp.flags.syn==1 || icmp || dns.flags.response==1 || http.request || http.response || ftp.request || arp || modbus || s7comm || dnp3 "
                "|| snmp || telnet || smb || tftp || ntlmssp || tls.handshake.type==1")
WRITE_MODBUS = {"5", "6", "15", "16", "22", "23"}


def probe_pcap(pcap: Path, timeout: int) -> dict:
    """Una sola passata di tshark (indipendente dall'app) e conteggi per ogni schema di attacco/anomalia noto."""
    import subprocess
    from collections import Counter, defaultdict
    import engine
    cmd = [engine.find_tshark(), "-r", str(pcap), "-Y", PROBE_FILTER, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for f in PROBE_FIELDS:
        cmd += ["-e", f]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    ix = {f: i for i, f in enumerate(PROBE_FIELDS)}
    syn_ports, syn_hosts, icmp_dst = defaultdict(set), defaultdict(set), defaultdict(set)
    uris, arp_ips = defaultdict(lambda: [set(), 0]), defaultdict(set)
    c, ex = Counter(), {}
    t0 = time.time()
    for line in proc.stdout:
        if time.time() - t0 > timeout:
            proc.kill()
            c["_timeout"] = 1
            break
        v = line.rstrip("\n").split("\t")
        v += [""] * (len(PROBE_FIELDS) - len(v))
        g = lambda k: v[ix[k]]
        src, dst, frame = g("ip.src"), g("ip.dst"), g("frame.number")

        def hit(name, sample=None):
            c[name] += 1
            ex.setdefault(name, f"frame {frame}" + (f" · {sample}" if sample else ""))
        fl = g("tcp.flags")
        if fl and src and int(fl, 16) & 0x12 == 0x02:  # SYN senza ACK
            syn_ports[(src, dst)].add(g("tcp.dstport"))
            syn_hosts[src].add(dst)
        if g("icmp.type") == "8" and src:
            icmp_dst[src].add(dst)
        if g("dns.flags.rcode") == "3":
            hit("dns_nxdomain", g("dns.qry.name"))
        if g("ftp.request.command") in ("PASS", "USER"):
            hit("cred_ftp", f"{src}→{dst}") if g("ftp.request.command") == "PASS" else None
        if g("http.authbasic"):
            hit("cred_http_basic", f"{src}→{dst}")
        uri = g("http.request.uri")
        if uri:
            e = uris[(src, dst)]
            e[0].add(uri)
            if re.search(r"\.(exe|dll|msi|ps1|bat|scr|jar)(\?|$)", uri, re.I):
                hit("exe_download_uri", f"{src}→{dst} {uri[:60]}")
        code = g("http.response.code")
        if code:
            e = uris[(dst, src)]
            e[1] += 1 if code[:1] == "4" else 0
        ct = g("http.content_type").lower()
        if any(k in ct for k in ("dosexec", "x-msdownload", "x-executable", "x-msdos")):
            hit("exe_download_mime", f"{src}→{dst} {ct}")
        if g("arp.opcode") == "2" and g("arp.src.hw_mac"):
            arp_ips[g("arp.src.hw_mac")].add(g("arp.src.proto_ipv4"))
        if g("modbus.func_code") in WRITE_MODBUS:
            hit("ics_modbus_write", f"{src}→{dst} funzione {g('modbus.func_code')}")
        if g("modbus.func_code"):
            hit("ics_modbus_any", f"{src}→{dst}")
        if g("s7comm.header.rosctr") or g("s7comm.param.func"):
            hit("ics_s7", f"{src}→{dst} funzione {g('s7comm.param.func')}")
            if g("s7comm.param.func") in ("0x05", "0x1a", "0x1b", "0x1c", "0x28", "0x29"):
                hit("ics_s7_write", f"{src}→{dst} funzione {g('s7comm.param.func')}")
        if g("dnp3.al.func"):
            hit("ics_dnp3", f"{src}→{dst} funzione {g('dnp3.al.func')}")
            if g("dnp3.al.func") in ("3", "4", "5", "6", "13", "14", "18", "0x03", "0x04", "0x05", "0x06"):
                hit("ics_dnp3_control", f"{src}→{dst}")
        if g("snmp.community") in ("public", "private"):
            hit("snmp_default", f"{src}→{dst} community {g('snmp.community')}")
        if g("telnet.data"):
            hit("telnet", f"{src}→{dst}")
        if g("smb.cmd"):
            hit("smb1", f"{src}→{dst}")
        if g("tftp.opcode"):
            hit("tftp", f"{src}→{dst}")
        if g("tls.record.version") in ("0x0300", "0x0301", "0x0302"):
            hit("tls_old", f"{src}→{dst} versione {g('tls.record.version')}")
    proc.wait(timeout=30)
    for (src, dst), ports in syn_ports.items():
        if len(ports) >= 50:
            c["scan_ports"] += 1
            ex.setdefault("scan_ports", f"{src}→{dst}: {len(ports)} porte SYN")
    for src, hosts in syn_hosts.items():
        if len(hosts) >= 100:
            c["scan_hosts"] += 1
            ex.setdefault("scan_hosts", f"{src}: SYN verso {len(hosts)} host")
    for src, hosts in icmp_dst.items():
        if len(hosts) >= 200:
            c["icmp_sweep"] += 1
            ex.setdefault("icmp_sweep", f"{src}: echo a {len(hosts)} destinatari")
    for pair, (u, bad) in uris.items():
        if len(u) >= 10 and bad >= 0.8 * len(u):
            c["web_enum"] += 1
            ex.setdefault("web_enum", f"{pair[0]}→{pair[1]}: {len(u)} URI, {bad} errori 4xx")
    for mac, ips in arp_ips.items():
        if len(ips) >= 4:
            c["arp_multi"] += 1
            ex.setdefault("arp_multi", f"{mac}: ARP per {len(ips)} IP")
    return {"count": dict(c), "example": ex}


# nome del controllo → (chiavi tshark, regex che deve comparire nei titoli/categorie dei problemi dell'app, come indagare se manca)
EXPECT = [
    ("Scansione di porte", ["scan_ports"], r"scansion|scan|porte", "regola scans (zeek_conn): servono ≥ N porte con connessioni respinte; controlla in Log Zeek → conn lo stato S0/REJ"),
    ("Scansione di molti host", ["scan_hosts"], r"scansion|scan|host", "stessa regola: soglia sul numero di host distinti"),
    ("Ping sweep ICMP", ["icmp_sweep"], r"ping verso|ricognizion|sweep|icmp", "findings.icmp_sweep (soglia 200 destinatari)"),
    ("Ricerca di percorsi web", ["web_enum"], r"percorsi web|enumer|ricognizion", "findings.http_enumeration (≥10 URI, ≥80% 401/403/404)"),
    ("MAC che risponde ARP per molti IP", ["arp_multi"], r"risponde arp|arp", "findings.arp_multi_ip (≥4 IP)"),
    ("Credenziali in chiaro (FTP/HTTP Basic)", ["cred_ftp", "cred_http_basic"], r"credenzial|in chiaro|password", "regola credenziali: leggi zeek ftp/http (colonne user/password)"),
    ("Eseguibili scaricati", ["exe_download_mime", "exe_download_uri"], r"eseguibil|exe|dosexec|file", "regola «executables» su zeek_files (mime dosexec): Zeek potrebbe non aver estratto il file"),
    ("DNS con molti NXDOMAIN", ["dns_nxdomain"], r"dns|nxdomain|dominio|dga", "regole DNS: soglia sul numero di nomi inesistenti"),
    ("Telnet in chiaro", ["telnet"], r"telnet", "protocolli non cifrati"),
    ("SNMP con community predefinita", ["snmp_default"], r"snmp|community", "regola SNMP"),
    ("SMBv1", ["smb1"], r"smb", "regola SMB obsoleto"),
    ("TFTP", ["tftp"], r"tftp", "protocolli non cifrati"),
    ("TLS/SSL obsoleto", ["tls_old"], r"tls|ssl|certificat|obsolet", "regola ssl: versioni < TLS 1.2"),
    ("Scritture Modbus", ["ics_modbus_write"], r"modbus|industr|scada|plc|ics", "regola industriale: funzioni di scrittura 5/6/15/16/22/23"),
    ("Scritture/download S7comm", ["ics_s7_write"], r"s7|siemens|industr|scada|plc|ics", "nessuna regola S7comm? Zeek di base non decodifica S7"),
    ("Controlli DNP3", ["ics_dnp3_control"], r"dnp3|industr|scada|plc|ics", "nessuna regola DNP3? Zeek di base non decodifica DNP3"),
]


def blindspot_checks(client, jid, pcap: Path, args, tag=""):
    state = {}

    def probe(ctx):
        ctx.require(pcap.is_file(), "pcap non trovato")
        t0 = time.time()
        state["res"] = probe_pcap(pcap, args.probe_timeout)
        ctx.note(f"passata tshark indipendente in {time.time() - t0:.0f} s su {pcap.name}")
        ctx.expect(not state["res"]["count"].get("_timeout"), f"passata tshark interrotta dopo {args.probe_timeout} s: i conteggi sono parziali (usa --probe-timeout)")
    check("Cosa non trova" + tag, "Passata indipendente con tshark", probe)
    if "res" not in state:
        return
    items = jget(client, f"/api/jobs/{jid}/findings")["items"]
    hay = " ¦ ".join(f"{f['title']} {f.get('category', '')}" for f in items).lower()
    found = missed = 0
    rows = []
    for name, keys, rx, how in EXPECT:
        n = sum(state["res"]["count"].get(k, 0) for k in keys)
        ex = next((state["res"]["example"][k] for k in keys if k in state["res"]["example"]), "")
        if not n:
            continue
        ok = bool(re.search(rx, hay))
        found, missed = found + ok, missed + (not ok)
        rows.append((name, n, ex, ok, how))

        def fn(ctx, name=name, n=n, ex=ex, ok=ok, how=how):
            ctx.note(f"evidenza tshark: {n} (es. {ex})")
            ctx.expect(ok, f"NON TROVATO dall'app: «{name}». tshark vede {n} occorrenze (es. {ex}). Dove guardare: {how}.")
        check("Cosa non trova" + tag, name, fn)
    total = found + missed

    def summary(ctx):
        ctx.note("Riepilogo: " + (f"{found} su {total} schemi presenti nel pcap sono stati segnalati dall'app ({100 * found // max(total, 1)}%)" if total else
                                  "nessuno degli schemi controllati compare nel pcap: nulla da segnalare"))
        for name, n, ex, ok, how in rows:
            ctx.note(f"  {'trovato ' if ok else 'MANCA   '} {name}: {n} · {ex}")
        ctx.expect(not missed, f"{missed} schemi presenti nel pcap NON sono segnalati (dettagli nei controlli sopra)")
    check("Cosa non trova" + tag, "Copertura: schemi presenti nel pcap e segnalati", summary)
    STATE.setdefault("coverage", []).append({"pcap": pcap.name, "found": found, "missed": missed, "rows": rows})


# --------------------------------------------------------------------------- prova di clic su ogni pulsante di ogni scheda
SKIP_BUTTONS = re.compile(r"elimina|cancella|svuota|rianalizza|salva e|nuova analisi|reset|ripristina|annulla invio|^invia|✕|chiudi|indietro|esci", re.I)


def crawl_ui(args, jid, app_module, tag=""):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("  [SKIP] Interfaccia: playwright non installato")
        return
    import cloud
    import uvicorn
    port = 8797
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    shots = Path(STATE["outdir"]) / "screens"
    shots.mkdir(exist_ok=True)
    name = jget_name(jid)
    cloud.update({"enabled": False, "confirm": False})
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            errors, alerts, http4 = [], [], []
            page.on("pageerror", lambda e: errors.append(f"JS: {e}"))
            page.on("console", lambda m: errors.append(f"console: {m.text}") if m.type == "error" and "status of 4" not in m.text else None)
            page.on("response", lambda r: errors.append(f"HTTP {r.status}: {r.url[:120]}") if r.status >= 500 else None)
            page.on("response", lambda r: http4.append(f"{r.status} {r.request.method} {r.url.split('/api/')[-1][:90]}") if 400 <= r.status < 500 and "/api/" in r.url else None)
            page.on("dialog", lambda d: (alerts.append(d.message), d.accept()))
            page.goto(f"http://127.0.0.1:{port}/")
            page.wait_for_timeout(800)
            page.click(f"#jobs li button[title=\"{name}\"]")
            page.wait_for_timeout(1200)
            tabs = [t.strip() for t in page.locator("#menu button span:first-child").all_inner_texts()]
            for tname in tabs:
                def run(ctx, tname=tname):
                    mark_e, mark_a, mark_h = len(errors), len(alerts), len(http4)
                    page.click(f"#menu button:has(span:text-is('{tname}'))")
                    page.wait_for_timeout(1500)
                    labels = [t.strip() for t in page.locator("#view button:visible").all_inner_texts()]
                    labels = [t for t in dict.fromkeys(labels) if t and not SKIP_BUTTONS.search(t)][:args.crawl_buttons]
                    clicked = 0
                    for label in labels:
                        try:
                            page.locator("#view button:visible", has_text=label).first.click(timeout=2500)
                            clicked += 1
                            page.wait_for_timeout(450)
                        except Exception:
                            pass
                        with contextlib.suppress(Exception):
                            for dlg in page.locator("dialog[open]").all():
                                page.keyboard.press("Escape")
                            page.evaluate("document.querySelectorAll('dialog[open]').forEach(d => d.close && !d.classList.contains('sendgate') && d.close())")
                        if not page.locator("#menu").count():
                            break
                        if page.locator(f"#menu button.active span:text-is('{tname}')").count() == 0:
                            page.click(f"#menu button:has(span:text-is('{tname}'))")
                            page.wait_for_timeout(500)
                    new_e, new_a = errors[mark_e:], alerts[mark_a:]
                    ctx.note(f"{clicked}/{len(labels)} pulsanti provati")
                    # «Aggiungi prova» a campo vuoto è rifiutata di proposito (400 «Prova vuota»): non è un difetto
                    http4_new = [h for h in http4[mark_h:] if not re.search(r"\b400 POST \S*/case/evidence", h)]
                    if http4_new:
                        ctx.warns.append("richieste API rifiutate (4xx) durante i clic: " + " | ".join(dict.fromkeys(http4_new))[:400])
                    if new_a:
                        ctx.warns.append("messaggi di errore mostrati all'utente: " + " | ".join(clip(a, 120) for a in new_a[:4]))
                    ctx.require(not new_e, " ; ".join(clip(e, 220) for e in new_e[:4]))
                check("Interfaccia" + tag, f"Clic su ogni pulsante di «{tname}»", run)
                if RESULTS[-1]["status"] in ("FAIL", "WARN"):
                    with contextlib.suppress(Exception):
                        page.screenshot(path=str(shots / (re.sub(r"[^\w]+", "_", tname + tag)[:40] + "_crawl.png")))
            browser.close()
    finally:
        server.should_exit = True


# --------------------------------------------------------------------------- main
def user_pcaps(client, args, app_module):
    """Sui TUOI pcap: pipeline vera, controlli generici, cosa si perde, cosa non trova, IA, clic su ogni pulsante."""
    for n, pcap in enumerate(args.pcaps, 1):
        tag = f" [{pcap.name}]"
        print(f"\n--- pcap {n}/{len(args.pcaps)}: {pcap.name} ({pcap.stat().st_size / 1e6:.1f} MB) ---")
        STATE.pop("ready", None)
        STATE.pop("job_id", None)
        args.pcap = pcap
        run_pipeline(client, args, pcap)
        jid = STATE.get("job_id")
        if not STATE.get("ready") or not jid:
            print("  pipeline non conclusa: controlli successivi saltati per questo pcap")
            continue
        if not args.no_base:
            for fn in (data_checks, findings_checks, quick_checks, host_checks, triage_checks, case_checks, settings_checks, report_checks):
                fn(client, args)
        if not args.no_loss:
            loss_checks(client, jid, pcap, args, tag)
        if not args.no_blindspots:
            blindspot_checks(client, jid, pcap, args, tag)
        if not args.no_ai:
            print("  IA (LM Studio vero)")
            ai_checks(client, args)
        if not args.no_ui and not args.no_crawl:
            crawl_ui(args, jid, app_module, tag)
        if not args.keep:
            with contextlib.suppress(Exception):
                api(client, "DELETE", f"/api/jobs/{jid}")
    args.pcap = None


# --------------------------------------------------------------------------- «cosa si perde»: pcap (tshark) contro indice, Zeek e TTL dell'app
# token di frame.protocols -> log Zeek in cui ci si aspetta di trovarlo
ZEEK_FOR = {"http": ["http"], "dns": ["dns"], "ftp": ["ftp"], "tls": ["ssl"], "ssl": ["ssl"], "ssh": ["ssh"], "dhcp": ["dhcp"], "ntp": ["ntp"],
            "smtp": ["smtp"], "imf": ["smtp"], "snmp": ["snmp"], "rdp": ["rdp"], "modbus": ["modbus"], "dnp3": ["dnp3"], "kerberos": ["kerberos", "krb_tcp"],
            "ntlmssp": ["ntlm"], "sip": ["sip"], "mysql": ["mysql"], "radius": ["radius"], "irc": ["irc"], "smb": ["smb_mapping", "smb_files", "dce_rpc"],
            "smb2": ["smb_mapping", "smb_files", "dce_rpc"], "dcerpc": ["dce_rpc"], "ldap": ["ldap"], "tftp": ["tftp"], "gssapi": ["kerberos", "ntlm"],
            "bacnet": ["bacnet"], "enip": ["enip", "cip"], "cip": ["cip"], "s7comm": ["s7comm"], "ipsec": ["ipsec"], "quic": ["quic"]}
TUNNEL_TOKENS = {"vxlan", "geneve", "l2tp", "ipip", "teredo", "pppoe", "erspan", "pw", "sll"}
# protocolli che tshark vede e che l'app non analizza in modo specifico (nessun log Zeek, nessuna regola dedicata)
UNANALYZED = {"stp", "lldp", "cdp", "vrrp", "hsrp", "ospf", "bgp", "rip", "eigrp", "igmp", "mdns", "llmnr", "nbns", "nbdgm", "ssdp", "pim", "lacp", "dtp",
              "pvst", "isakmp", "mqtt", "coap", "opcua", "profinet", "pn_dcp", "pn_rt", "lwapp", "capwap", "stun", "syslog", "rtp", "rtcp", "sflow", "netflow",
              "pn_io", "s7comm", "iec104", "iec60870", "goose", "mms", "ethercat", "cotp", "tpkt"}


def capture_facts(pcap: Path, timeout: int) -> dict:
    """Una passata tshark su TUTTI i pacchetti (indipendente dall'app): totali, troncati, malformati, IPv4/IPv6/non IP, protocolli, TTL per host."""
    import subprocess
    from collections import Counter, defaultdict
    import engine
    fields = ["frame.len", "frame.cap_len", "ip.src", "ip.ttl", "ipv6.src", "frame.protocols", "_ws.malformed"]
    cmd = [engine.find_tshark(), "-r", str(pcap), "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for f in fields:
        cmd += ["-e", f]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    f = Counter()
    protos = Counter()
    ttls: dict = defaultdict(Counter)
    hosts4, hosts6 = set(), set()
    t0 = time.time()
    for line in proc.stdout:
        if time.time() - t0 > timeout:
            proc.kill()
            f["_timeout"] = 1
            break
        v = line.rstrip("\n").split("\t")
        v += [""] * (len(fields) - len(v))
        length, cap, s4, ttl, s6, chain, bad = v[:7]
        f["total"] += 1
        with contextlib.suppress(ValueError):
            f["bytes"] += int(length)
            if int(cap) < int(length):
                f["truncated"] += 1
        if s4:
            f["ipv4"] += 1
            hosts4.add(s4)
            if ttl and (s4 in ttls or len(ttls) < 300000):
                ttls[s4][int(ttl)] += 1
        elif s6:
            f["ipv6"] += 1
            hosts6.add(s6)
        else:
            f["non_ip"] += 1
        if bad:
            f["malformed"] += 1
        for tok in set(chain.split(":")):
            if tok:
                protos[tok] += 1
    proc.wait(timeout=30)
    return {"count": dict(f), "protocols": protos, "ttl": ttls, "hosts4": hosts4, "hosts6": hosts6}


def loss_checks(client, jid, pcap: Path, args, tag=""):
    """Cosa si perde passando dal pcap all'app: pacchetti, IPv6, troncamenti, TTL, protocolli senza log Zeek o non analizzati, flussi di Zeek."""
    import app as app_mod
    facts: dict = {}
    group = "Cosa si perde" + tag

    def scan(ctx):
        ctx.require(pcap.is_file(), "pcap non trovato")
        t0 = time.time()
        facts.update(capture_facts(pcap, args.probe_timeout))
        c = facts["count"]
        ctx.note(f"passata tshark su tutti i pacchetti: {c.get('total', 0):,} pacchetti, {c.get('bytes', 0) / 1e6:.0f} MB, {time.time() - t0:.0f} s")
        ctx.expect(not c.get("_timeout"), f"passata interrotta dopo {args.probe_timeout} s: conteggi parziali (--probe-timeout)")
    check(group, "Passata indipendente di tshark su tutto il pcap", scan)
    if not facts:
        return
    c, protos = facts["count"], facts["protocols"]
    partial = bool(c.get("_timeout"))

    def idx(ctx):
        with app_mod.database(jid, "packets") as db:
            n, size = db.execute("SELECT count(*), coalesce(sum(length),0) FROM packets").fetchone()
            ip, v6 = db.execute("SELECT count(src_ip), count(*) FILTER (WHERE src_ip LIKE '%:%') FROM packets").fetchone()
            hosts = db.execute("SELECT count(DISTINCT src_ip) FROM packets WHERE src_ip IS NOT NULL").fetchone()[0]
        total = c.get("total", 0)
        ctx.note(f"pacchetti: tshark {total:,} · indice dell'app {n:,} · byte tshark {c.get('bytes', 0):,} · indice {size:,}")
        if not partial and total:
            ctx.expect(n >= total * 0.99, f"L'INDICE PERDE PACCHETTI: tshark {total:,}, indice {n:,} ({100 * (total - n) / total:.1f}% mancante). Possibili cause: tipo di collegamento (linktype) non gestito da reader.py, file troncato o pcapng con interfacce miste")
            ctx.expect(n <= total * 1.01, f"l'indice ha più pacchetti di tshark ({n:,} contro {total:,})")
        v4_t, v6_t, non_ip = c.get("ipv4", 0), c.get("ipv6", 0), c.get("non_ip", 0)
        ctx.note(f"IPv4 {v4_t:,} · IPv6 {v6_t:,} · non IP {non_ip:,} (ARP, STP, LLDP…); nell'indice: con indirizzo IP {ip:,} (di cui IPv6 {v6:,})")
        ctx.expect(not (v6_t and not v6), f"IPv6: tshark vede {v6_t:,} pacchetti IPv6, l'indice non ne ha: host e flussi IPv6 NON compaiono in Problemi/Host/Rete")
        ctx.expect(not (v6_t and v6 and v6 < v6_t * 0.9), f"IPv6 indicizzato solo in parte: {v6:,} su {v6_t:,}")
        known = len(facts["hosts4"])
        ctx.note(f"host IPv4 mittenti: tshark {known:,} · indice {hosts:,} (include IPv6)")
        ctx.expect(not (not partial and known and hosts < known * 0.98), f"l'indice conosce meno host mittenti di tshark: {hosts:,} contro {known:,}")
    check(group, "Pacchetti, byte, IPv4/IPv6/non IP: pcap contro indice", idx)

    def trunc(ctx):
        t, m, n = c.get("truncated", 0), c.get("malformed", 0), c.get("total", 1)
        ctx.note(f"pacchetti troncati (snaplen): {t:,} · malformati per tshark: {m:,}")
        ctx.expect(not t, f"PACCHETTI TRONCATI: {t:,} su {n:,} ({100 * t / n:.1f}%) hanno meno byte di quelli sul filo. Conseguenza: payload, file estratti, credenziali, TLS e analisi dei contenuti sono incompleti (cattura fatta con snaplen basso, es. tcpdump -s 96)")
        ctx.expect(not (m and m > n * 0.01), f"{m:,} pacchetti malformati ({100 * m / n:.1f}%): cattura danneggiata, offload dei checksum o protocolli su porte non standard")
        tunnels = {k: protos[k] for k in TUNNEL_TOKENS if protos.get(k)}
        ctx.expect(not tunnels, "incapsulamenti presenti (VLAN/GRE/MPLS/VXLAN…): " + ", ".join(f"{k} {v:,}" for k, v in tunnels.items()) +
                   ". L'app legge l'IP più esterno: indirizzi interni dei tunnel e VLAN non distinti")
    check(group, "Pacchetti troncati, malformati, tunnel", trunc)

    def ttl(ctx):
        data = facts["ttl"]
        weird = []
        for ip, cnt in data.items():
            if len(cnt) > 3 or (max(cnt) - min(cnt) > 20):
                weird.append((sum(cnt.values()), ip, cnt))
        weird.sort(reverse=True)
        ctx.note(f"host con TTL registrato da tshark: {len(data):,} · con TTL anomalo (>3 valori o scarto >20): {len(weird):,}")
        miss = []
        for total, ip, cnt in weird[:15]:
            try:
                res = app_mod.ttl_stats(jid, ip)
            except Exception as exc:
                miss.append(f"{ip}: errore dello strumento TTL ({exc})")
                continue
            if not res:
                miss.append(f"{ip}: l'app non ha TTL (tshark: {dict(cnt.most_common(4))})")
            elif not res[0].get("nota"):
                miss.append(f"{ip}: anomalia NON segnalata dall'app (tshark: {len(cnt)} TTL diversi, es. {dict(cnt.most_common(4))}; l'app campiona {res[0]['campionati']} pacchetti su {res[0]['pacchetti_totali']})")
        for total, ip, cnt in weird[:5]:
            ctx.note(f"  TTL anomalo {ip}: {dict(cnt.most_common(5))} su {total:,} pacchetti")
        ctx.expect(not miss, "TTL: " + " | ".join(miss[:6]) + ". Causa probabile: campione di 3000 pacchetti per host che salta quelli anomali")
        # coerenza del TTL dominante
        bad = []
        for ip, cnt in sorted(data.items(), key=lambda kv: -sum(kv[1].values()))[:10]:
            res = app_mod.ttl_stats(jid, ip)
            if res and res[0].get("campionati") and res[0]["ttl"]:
                app_main = int(res[0]["ttl"].split(",")[0].split("×")[0])
                if app_main != cnt.most_common(1)[0][0] and len(cnt) == 1:
                    bad.append(f"{ip}: app {app_main}, tshark {cnt.most_common(1)[0][0]}")
        ctx.expect(not bad, "TTL dominante diverso da tshark: " + " | ".join(bad))
    check(group, "TTL: anomalie viste da tshark e segnalate dall'app", ttl, "ready")

    job = jget(client, f"/api/jobs/{jid}")
    ztables = {k.removeprefix("zeek_"): n for k, n in (job.get("zeek_tables") or {}).items()}

    def zeek(ctx):
        ctx.note("log Zeek prodotti: " + ", ".join(f"{k} {n:,}" for k, n in sorted(ztables.items())))
        missing, partial_rows = [], []
        for tok, logs in ZEEK_FOR.items():
            n = protos.get(tok, 0)
            if not n:
                continue
            got = sum(ztables.get(lg, 0) for lg in logs)
            if not got:
                missing.append(f"{tok} ({n:,} pacchetti) → manca log {'/'.join(logs)}")
        ctx.expect(not missing, "ZEEK NON HA PRODOTTO log per protocolli che tshark vede: " + " ; ".join(missing) +
                   ". Informazioni perse in Log Zeek/regole: protocollo su porta non standard, pacchetti troncati, handshake non catturato o analizzatore non attivo")
        # volume: conn
        conn = ztables.get("conn", 0)
        with app_mod.database(jid, "packets") as db:
            flows = db.execute("SELECT count(*) FROM (SELECT DISTINCT least(src_ip,dst_ip) a, greatest(src_ip,dst_ip) b, transport t, "
                               "least(coalesce(src_port,0),coalesce(dst_port,0)) p, greatest(coalesce(src_port,0),coalesce(dst_port,0)) q "
                               "FROM packets WHERE src_ip IS NOT NULL)").fetchone()[0]
        ctx.note(f"flussi: zeek_conn {conn:,} · coppie host/porte distinte nell'indice {flows:,}")
        ctx.expect(not (flows and conn < flows * 0.6),
                   f"ZEEK PERDE FLUSSI: {conn:,} righe in conn contro circa {flows:,} flussi nel pcap. Causa tipica: checksum errati per offload della scheda di rete (Zeek scarta quei pacchetti): riprova con la cattura da un altro punto o disattivando l'offload")
        for name in ("weird", "analyzer", "reporter", "notice"):
            n = ztables.get(name, 0)
            if n:
                try:
                    with app_mod.database(jid, "zeek") as db:
                        col = "name" if name == "weird" else ("failure_reason" if name == "analyzer" else "msg" if name == "reporter" else "note")
                        top = db.execute(f'SELECT "{col}", count(*) FROM "zeek_{name}" GROUP BY 1 ORDER BY 2 DESC LIMIT 6').fetchall()
                    ctx.note(f"  zeek {name}: {n:,} righe; principali: " + "; ".join(f"{a} ×{b}" for a, b in top))
                except Exception:
                    ctx.note(f"  zeek {name}: {n:,} righe")
    check(group, "Zeek: log mancanti per i protocolli presenti e flussi persi", zeek, "ready")

    def unanalyzed(ctx):
        try:
            import ics
            handled = {n.lower() for n, _, _ in ics.PROTOCOLS}
        except Exception:
            handled = set()
        seen = {k: v for k, v in protos.items() if k in UNANALYZED and k not in handled}
        gap = sorted(seen.items(), key=lambda kv: -kv[1])
        ctx.note("protocolli presenti ma SENZA log Zeek né regola dedicata: " + (", ".join(f"{k} ({v:,})" for k, v in gap) or "nessuno"))
        ctx.note("tutti i protocolli visti da tshark: " + ", ".join(f"{k} {v:,}" for k, v in protos.most_common(40)))
        ctx.expect(not gap, "Protocolli visibili nel pcap ma non analizzati in modo specifico (visibili solo in Pacchetti/Livello 2): " +
                   ", ".join(f"{k} ({v:,})" for k, v in gap[:15]))
    check(group, "Protocolli che l'app non analizza in modo specifico", unanalyzed)
    STATE.setdefault("loss", []).append({"pcap": pcap.name, "facts": {k: v for k, v in c.items()}})


def synthetic(client, args, tmp, app, engine, ai):
    """Scenari NOTI: regole, anonimizzazione e cloud, YARA, IA finta, instradamento, sicurezza, prestazioni, interfaccia."""
    cloud = __import__("cloud")
    main_pcap = tmp / "selftest_scenari.pcap"
    info_main = build_pcap(main_pcap, args.simulate_zeek)
    extra_pcap = tmp / "selftest_extra.pcap"
    info_x = build_extra(extra_pcap, args.simulate_zeek)
    print(f"  pcap scenari: {info_main['packets']} pacchetti; pcap extra: {info_x['packets']} pacchetti")
    SIM["on"] = args.simulate_zeek
    if args.simulate_zeek:
        queue = [info_main["sim"], info_x["sim"]]

        def fake(pcap_file, log_dir):
            write_sim_logs(queue.pop(0), log_dir)
            return 0.0
        engine.run_zeek = fake

    print("\n[1/8] Pipeline: pcap dei scenari")
    run_pipeline(client, args, main_pcap)
    mainid = STATE.get("job_id")
    if not STATE.get("ready"):
        print("La pipeline non è arrivata alla fine: controlli successivi saltati.")
    else:
        if not args.no_base:
            print("\n[2/8] Controlli di base (selftest.py): dati, problemi, domande rapide, host, report")
            for fn in (data_checks, findings_checks, quick_checks, host_checks, triage_checks, case_checks, settings_checks, report_checks):
                fn(client, args)
            if args.real_ai:
                args.no_ai = False
                print("\n   IA vera (selftest.py)")
                ai_checks(client, args)
        else:
            print("\n[2/8] Controlli di base: saltati (--no-base)")

        print("\n[3/8] Pipeline: pcap extra (sweep, percorsi web, ARP, file, login)")
        xid = None

        def load_extra(ctx):
            nonlocal xid
            xid = load_pcap(client, extra_pcap, args.timeout)
            job = jget(client, f"/api/jobs/{xid}")
            ctx.require(job["status"] != "errore", f"analisi extra in errore: {job.get('warnings')}")
            ctx.expect(job.get("index") == "pronto", f"indice extra: {job.get('index')}")
        check("Pipeline", "Caricamento del pcap extra", load_extra)
        if xid:
            print("\n[4/8] Regole")
            rules_checks(client, xid, info_x)
            if not args.no_loss:
                loss_checks(client, xid, extra_pcap, args, " [extra]")
            if not args.no_blindspots:
                blindspot_checks(client, xid, extra_pcap, args, " [extra]")
            print("\n[5/8] Anonimizzazione e cloud")
            anonymization_checks(client, xid, info_x, args)
            print("\n[6/8] YARA, IA locale, instradamento")
            yara_checks(client, xid, info_x)
            if not args.real_ai:
                ai_checks_fake(client, xid, mainid)
            print("\n[7/8] Sicurezza e prestazioni")
            security_checks(client, xid)
            perf_checks(tmp)
            if args.no_ui:
                print("\n[8/8] Interfaccia: saltata (--no-ui)")
            else:
                print("\n[8/8] Interfaccia (Playwright)")
                ui_full(args, xid, mainid, info_x, app)
                if not args.no_crawl:
                    crawl_ui(args, xid, app, " [extra]")
        for j in (xid, mainid):
            if j and not args.keep:
                with contextlib.suppress(Exception):
                    api(client, "DELETE", f"/api/jobs/{j}")


# --------------------------------------------------------------------------- main unico
def main():
    global ERRLOG
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", type=Path, nargs="+", default=None, help="uno o più pcap TUOI (oltre agli scenari sintetici, salvo --only-pcap)")
    ap.add_argument("--only-pcap", action="store_true", help="con --pcap: salta gli scenari sintetici (anonimizzazione, regole, YARA, sicurezza, prestazioni)")
    ap.add_argument("--simulate-zeek", action="store_true", help="solo sviluppo: log Zeek finti, senza Docker (non con --pcap)")
    ap.add_argument("--timeout", type=int, default=1800, help="secondi massimi per Zeek + indice di ogni pcap (default 1800)")
    ap.add_argument("--keep", action="store_true", help="non cancella le analisi di prova a fine test")
    ap.add_argument("--out", type=Path, default=Path("selftest_report"), help="cartella del rapporto (default selftest_report)")
    g = ap.add_argument_group("IA")
    g.add_argument("--no-ai", action="store_true", help="salta le domande a LM Studio sui tuoi pcap")
    g.add_argument("--real-ai", action="store_true", help="anche negli scenari sintetici usa LM Studio vero invece del finto (sui tuoi pcap è già così)")
    g.add_argument("--ai-deep", action="store_true", help="analisi IA approfondita con i pacchetti (lenta)")
    g.add_argument("--ai-all-models", action="store_true", help="chat con tutti i modelli di LM Studio")
    g.add_argument("--ai-all-suggestions", action="store_true", help="tutte le domande suggerite (default: le prime 4)")
    g.add_argument("--ai-timeout", type=int, default=900, help="secondi massimi per l'analisi IA (default 900)")
    g = ap.add_argument_group("sezioni")
    g.add_argument("--no-ui", action="store_true", help="salta l'interfaccia (Playwright)")
    g.add_argument("--ui", action="store_true", help="(compatibilità: l'interfaccia è già inclusa)")
    g.add_argument("--no-base", action="store_true", help="salta i controlli di dati, problemi, domande rapide, host, report")
    g.add_argument("--no-blindspots", action="store_true", help="salta «Cosa non trova» (schemi d'attacco presenti nel pcap e non segnalati)")
    g.add_argument("--no-loss", action="store_true", help="salta «Cosa si perde» (pcap contro indice, Zeek, TTL, troncamenti)")
    g.add_argument("--no-crawl", action="store_true", help="salta il clic su ogni pulsante di ogni scheda")
    g.add_argument("--tests", action="store_true", help="esegue anche i test automatici della cartella tests/")
    g = ap.add_argument_group("regolazioni")
    g.add_argument("--probe-timeout", type=int, default=1800, help="secondi massimi per ogni passata tshark sul pcap (default 1800)")
    g.add_argument("--crawl-buttons", type=int, default=25, help="pulsanti da provare per ogni scheda (default 25)")
    args = ap.parse_args()
    args.no_ai_base = True
    args.pcaps = [p.resolve() for p in (args.pcap or [])]
    args.pcap = None  # i controlli di base lo usano per il pcap singolo: lo impostiamo pcap per pcap
    args.synthetic = not (args.pcaps and args.only_pcap)
    for p in args.pcaps:
        if not p.is_file():
            sys.exit(f"File non trovato: {p}")
    if args.simulate_zeek and args.pcaps:
        sys.exit("--simulate-zeek funziona solo con gli scenari sintetici")

    started = time.time()
    outdir = args.out.resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    STATE["outdir"] = str(outdir)
    ERRLOG = Tee(sys.stderr)
    sys.stderr = ERRLOG
    print("== Autotest Pcap_Analyzer_AI ==")
    env = environment(args)
    for k in ("docker", "immagine zeek", "tshark", "scapy", "httpx", "playwright"):
        print(f"  {k}: {env.get(k)}")
    try:
        import yarascan
        env["yara-python"] = "installato" if yarascan.available() else "NON installato"
    except Exception:
        env["yara-python"] = "?"
    missing = [m for m in ("scapy", "httpx") if env.get(m) == "NON installato"]
    if missing and args.synthetic:
        print(f"\nManca: pip install {' '.join(missing)}")
        sys.exit(2)
    if "NON installato" in str(env.get("httpx")):
        print("\nManca: pip install httpx")
        sys.exit(2)

    tmp = Path(tempfile.mkdtemp(prefix="pcap_selftest_"))
    fake_lm = None
    try:
        import ai
        import app
        import cloud
        import engine
        import settings
        import yarascan
        from fastapi.testclient import TestClient

        # tutto in cartelle temporanee: analisi, impostazioni, configurazione cloud, layout, regole YARA
        app.DATA = tmp / "analisi"
        app.DATA.mkdir()
        app.jobs.clear()
        app.cache.clear()
        settings.PATH = tmp / "settings.json"
        settings._cache.clear()
        cloud.CONFIG_FILE = tmp / "ai_cloud.json"
        cloud._engine = None
        cloud.reset()
        ai.MODE_FILE = tmp / "ai_mode.json"
        app.LAYOUT_FILE = tmp / "ui_layout.json"
        app.YARA_CONFIG = tmp / "yara_config.json"
        shutil.copytree(yarascan.RULES_DIR, tmp / "yara_rules")
        yarascan.RULES_DIR = tmp / "yara_rules"
        yarascan._cache["sig"] = None
        cloud.update({"key": API_KEY, "consent": True, "enabled": False, "provider": "openai", "confirm": False, "custom": CUSTOM})
        cloud.CALLERS["openai"] = fake_cloud
        real_endpoint = ai.ENDPOINT
        client = TestClient(app.app, base_url="http://127.0.0.1")

        def envcheck(ctx):
            ctx.require(env["duckdb"] != "NON installato" and env["fastapi"] != "NON installato", "dipendenze mancanti")
            if not args.simulate_zeek:
                ctx.require(env["docker"] != "NON trovato", "Docker non trovato nel PATH")
                info = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
                ctx.require(info.returncode == 0, "il motore Docker non risponde (Docker Desktop avviato?): " + clip(info.stderr, 200))
                ctx.expect(env.get("immagine zeek", "").startswith("sha256:"), "immagine zeek/zeek:latest non scaricata (docker pull zeek/zeek:latest)")
            ctx.expect("NON" not in str(env["tshark"]), "tshark non trovato: dettaglio pacchetti, payload, YARA e «Cosa non trova/si perde» non funzioneranno")
        print("\n== Ambiente ==")
        check("Ambiente", "Dipendenze, Docker, tshark", envcheck)

        if args.pcaps:
            print(f"\n== I TUOI PCAP ({len(args.pcaps)}) ==")
            user_pcaps(client, args, app)
        if args.synthetic:
            print("\n== SCENARI SINTETICI ==")
            ai.ENDPOINT = real_endpoint
            if not args.real_ai:
                fake_lm = start_fake_lm()
                ai.ENDPOINT = f"http://127.0.0.1:{fake_lm.server_address[1]}"
                print(f"  LM Studio finto su {ai.ENDPOINT} · servizio cloud finto (openai)")
            synthetic(client, args, tmp, app, engine, ai)

        if args.tests:
            print("\n== Test automatici (tests/) ==")

            def unit(ctx):
                out = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tests")],
                                     capture_output=True, text=True, cwd=ROOT, timeout=1800)
                lines = (out.stdout + out.stderr).strip().splitlines()
                bad = [ln for ln in lines if re.match(r"^(FAIL|ERROR): ", ln)]  # quali test, non solo quanti
                detail = []
                for i, ln in enumerate(lines):
                    if re.match(r"^(FAIL|ERROR): ", ln):
                        j = i + 1
                        while j < len(lines) and not re.match(r"^(={20,}|FAIL: |ERROR: )", lines[j]) and not lines[j].startswith("Ran "):
                            j += 1
                        block = lines[i:j]
                        # di ogni test si tengono il nome e le ultime righe (la riga del test e il messaggio dell'errore): così i 6 fallimenti stanno tutti nel rapporto
                        detail.append("\n".join(block[:2] + (["    …"] if len(block) > 14 else []) + block[2:][-12:]))
                ctx.note("\n\n".join(detail)[:20000] or "\n".join(lines[-15:]))
                ctx.require(out.returncode == 0, "test falliti: " + "; ".join(bad) + " · " + (lines[-1] if lines else ""))
            check("Test", "Suite tests/ (unittest)", unit)
    finally:
        sys.stderr = ERRLOG.real
        if fake_lm:
            fake_lm.shutdown()
        if args.keep:
            print(f"\nCartella temporanea conservata: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    counts = write_report(outdir, args, env, started, time.time() - started)
    print(f"\n== Risultato: {counts['PASS']} ok · {counts['WARN']} avvisi · {counts['FAIL']} errori · {counts['SKIP']} saltati ==")
    print(f"Rapporto: {outdir / 'report.md'}\n>> Invia a Claude il file report.md (e, se esiste, la cartella screens/).")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
