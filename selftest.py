#!/usr/bin/env python3
"""Autotest completo di Pcap_Analyzer_AI da eseguire sul tuo PC (con Docker/Zeek e, se vuoi, LM Studio).

Cosa fa:
  1. genera un pcap sintetico con scenari NOTI (scansioni, flood, ARP spoofing, FTP/HTTP/Telnet in chiaro, Modbus,
     beaconing...) oppure usa il tuo con --pcap;
  2. lo carica nell'app vera (Zeek vero), usando una cartella temporanea: le tue analisi e le tue liste non si toccano;
  3. prova ogni endpoint e funzione: dati, log, pacchetti, problemi (evidenze, payload), tutte le domande rapide,
     cronologia host, valutazione dei problemi, perimetro/host fidati, report PDF, mappe;
  4. se LM Studio è raggiungibile: analisi IA, report con IA, chat (domande libere, suggerite, su un problema), payload;
  5. opzionale (--ui): apre l'interfaccia in un browser (Playwright) e visita ogni scheda cercando errori JavaScript;
  6. scrive selftest_report/report.md (+ report.json): è il file da dare a Claude per correggere i problemi.

Uso:
  python selftest.py                      # tutto, IA inclusa se LM Studio risponde
  python selftest.py --no-ai              # senza IA
  python selftest.py --ui                 # in più prova l'interfaccia (pip install playwright; playwright install chromium)
  python selftest.py --pcap miofile.pcap  # al posto del pcap sintetico (niente controlli sugli scenari noti)
  python selftest.py --simulate-zeek      # solo sviluppo: log Zeek finti, senza Docker

Requisiti: gli stessi dell'app + scapy e httpx (pip install scapy httpx).
"""
import argparse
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
        missing = [(t, why) for t, why in EXPECTED if not any(t in x for x in titles)]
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
        ctx.note(f"{len(EXPECTED) - len(missing)}/{len(EXPECTED)} rilevamenti attesi presenti")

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
        items = [f for f in jget(client, f"{base}/findings")["items"] if not (f.get("triage") or {}).get("status")]
        ctx.require(items, "nessun problema su cui provare una regola")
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
            a, b = jget(client, f"{base}/case")["actors"][0]["ip"], conns[0]["ip"] if isinstance(conns[0], dict) else conns[0]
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
            for tab in tabs or ["Riepilogo", "Problemi", "Fascicolo", "Rete", "Host", "Livello 2", "Flussi", "Log Zeek", "Pacchetti",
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
                pg.click("#menu button:has(span:text-is('Fascicolo'))"), pg.wait_for_timeout(700),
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
            step("Flussi: filtro direzione", lambda pg: (
                pg.click("#menu button:has(span:text-is('Flussi'))"), pg.wait_for_timeout(500),
                pg.select_option("select", "outbound")))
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


# --------------------------------------------------------------------------- main


def main():
    global ERRLOG
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", type=Path, help="usa questo file invece del pcap sintetico")
    ap.add_argument("--no-ai", action="store_true", help="salta i controlli con LM Studio")
    ap.add_argument("--ai-deep", action="store_true", help="prova anche l'analisi IA approfondita con i pacchetti (più lenta)")
    ap.add_argument("--ai-all-models", action="store_true", help="prova la chat con tutti i modelli di LM Studio")
    ap.add_argument("--ai-all-suggestions", action="store_true", help="prova tutte le domande suggerite (default: le prime 4)")
    ap.add_argument("--ai-timeout", type=int, default=900, help="secondi massimi per l'analisi IA (default 900)")
    ap.add_argument("--ui", action="store_true", help="prova anche l'interfaccia con Playwright")
    ap.add_argument("--timeout", type=int, default=1800, help="secondi massimi per Zeek + indice (default 1800)")
    ap.add_argument("--simulate-zeek", action="store_true", help="solo sviluppo: log Zeek finti, senza Docker")
    ap.add_argument("--keep", action="store_true", help="non cancella l'analisi di prova a fine test")
    ap.add_argument("--out", type=Path, default=Path("selftest_report"), help="cartella del rapporto")
    ap.add_argument("--tests", action="store_true", help="esegue anche i test automatici della cartella tests/")
    args = ap.parse_args()

    started = time.time()
    outdir = args.out.resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    STATE["outdir"] = str(outdir)
    ERRLOG = Tee(sys.stderr)
    sys.stderr = ERRLOG
    print("== Autotest Pcap_Analyzer_AI ==")
    env = environment(args)
    for k in ("docker", "immagine zeek", "tshark", "scapy", "httpx"):
        print(f"  {k}: {env.get(k)}")
    missing = [m for m in ("scapy", "httpx") if env.get(m) == "NON installato"]
    if missing and not (args.pcap and "httpx" not in missing):
        print(f"\nManca: pip install {' '.join(missing)}")
        sys.exit(2)

    tmp = Path(tempfile.mkdtemp(prefix="pcap_selftest_"))
    try:
        import app
        import engine
        import settings
        from fastapi.testclient import TestClient

        app.DATA = tmp / "analisi"
        app.DATA.mkdir()
        app.jobs.clear()
        app.cache.clear()
        settings.PATH = tmp / "settings.json"
        settings._cache.clear()
        if args.pcap:
            pcap = args.pcap.resolve()
            if not pcap.is_file():
                sys.exit(f"File non trovato: {pcap}")
        else:
            pcap = tmp / "selftest_scenari.pcap"
            info = build_pcap(pcap, args.simulate_zeek)
            print(f"  pcap sintetico: {info['packets']} pacchetti, {pcap.stat().st_size // 1024} KB")
            if args.simulate_zeek:
                def fake(pcap_file, log_dir):
                    write_sim_logs(info["sim"], log_dir)
                    return 0.0
                engine.run_zeek = fake
        if args.simulate_zeek and args.pcap:
            sys.exit("--simulate-zeek funziona solo col pcap sintetico")

        client = TestClient(app.app, base_url="http://127.0.0.1")

        print("\n[1/6] Ambiente e pipeline")
        def envcheck(ctx):
            ctx.require(env["duckdb"] != "NON installato" and env["fastapi"] != "NON installato", "dipendenze mancanti")
            if not args.simulate_zeek:
                ctx.require(env["docker"] != "NON trovato", "Docker non trovato nel PATH")
                info = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
                ctx.require(info.returncode == 0, "il motore Docker non risponde (Docker Desktop avviato?): " + clip(info.stderr, 200))
                ctx.expect(env.get("immagine zeek", "").startswith("sha256:"), "immagine zeek/zeek:latest non scaricata (docker pull zeek/zeek:latest)")
            ctx.expect(env["tshark"].lower().startswith(("tshark", "t")) and "NON" not in env["tshark"], "tshark non trovato: dettaglio pacchetti e payload non funzioneranno")
        check("Ambiente", "Dipendenze, Docker, tshark", envcheck)
        run_pipeline(client, args, pcap)

        if STATE.get("ready"):
            print("\n[2/6] Dati, log, pacchetti")
            data_checks(client, args)
            print("\n[3/6] Problemi e domande rapide")
            findings_checks(client, args)
            quick_checks(client, args)
            print("\n[4/6] Host, valutazione, perimetro, report")
            host_checks(client, args)
            triage_checks(client, args)
            case_checks(client, args)
            settings_checks(client, args)
            report_checks(client, args)
            if args.no_ai:
                print("\n[5/6] IA: saltata (--no-ai)")
            else:
                print("\n[5/6] IA (LM Studio)")
                ai_checks(client, args)
            if args.ui:
                print("\n[6/6] Interfaccia")
                ui_checks(args, app)
            else:
                print("\n[6/6] Interfaccia: saltata (aggiungi --ui)")
        else:
            print("\nLa pipeline non è arrivata alla fine: i controlli successivi sono saltati.")

        def cleanup(ctx):
            if STATE.get("job_id") and not args.keep:
                api(client, "DELETE", f"/api/jobs/{STATE['job_id']}")
                api(client, "GET", f"/api/jobs/{STATE['job_id']}", expect=(404,))
        if STATE.get("job_id"):
            check("Pulizia", "Eliminazione dell'analisi di prova", cleanup)

        if args.tests:
            print("\n[extra] Test automatici (tests/)")
            def unit(ctx):
                out = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tests")],
                                     capture_output=True, text=True, cwd=ROOT, timeout=900)
                tail = (out.stdout + out.stderr).strip().splitlines()
                ctx.note("\n".join(tail[-15:]))
                ctx.require(out.returncode == 0, "test falliti: " + " / ".join(tail[-6:]))
            check("Test", "Suite tests/ (unittest)", unit)
    finally:
        sys.stderr = ERRLOG.real
        shutil.rmtree(tmp, ignore_errors=True)

    counts = write_report(outdir, args, env, started, time.time() - started)
    print(f"\n== Risultato: {counts['PASS']} ok · {counts['WARN']} avvisi · {counts['FAIL']} errori · {counts['SKIP']} saltati ==")
    print(f"Rapporto: {outdir / 'report.md'}\n>> Invia a Claude il file report.md (e, se esiste, la cartella screens/).")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
