#!/usr/bin/env python3
"""Benchmark di Pcap_Analyzer_AI: confronta ciò che il tool trova con ciò che SI SA essere nel pcap.

Per ogni pcap con una «soluzione» (indicatori e attacchi attesi) esegue la pipeline vera (livelli, problemi, comportamenti,
analisi a livelli, opzionalmente IA) e scrive un rapporto con: cosa è stato trovato, cosa manca e PERCHÉ manca
(non segnalato pur essendo nei dati / presente solo come dato / assente nei dati letti), cosa è stato segnalato in più,
e le allucinazioni dell'IA (indirizzi citati che nel pcap non esistono). Il file `benchmark_report/da_passare_a_claude.md`
è fatto per essere dato a Claude per migliorare il tool; `history.json` conserva i punteggi di ogni esecuzione.

Comandi (dalla cartella del progetto):
  python benchmark.py synth [--size piccolo|medio|grande] [--seed N]   # pcap sintetici con soluzione esatta in benchmark/pcaps e benchmark/truth (medio/grande: molti attacchi, anche difficili, e falsi amici)
  python benchmark.py fetch --url URL_PCAP_O_ZIP --writeup URL_RESOCONTO --name 2024-01-01-esempio [--password infected]
  python benchmark.py fetch --corpus benchmark/corpus.json   # scarica tutte le voci della lista
  python benchmark.py auto --url URL_PCAP_O_ZIP --writeup URL_RESOCONTO   # scarica + soluzione dal resoconto + eventi Suricata (ET Open)
  python benchmark.py oracle [--pcap x.pcap]             # eventi di riferimento con Suricata (locale o Docker) su pcap già scaricati
  python benchmark.py labels --csv etichette.csv --name nome_pcap --benign BENIGN   # etichette di CTU-13 / CIC-IDS2017 / UNSW-NB15
  python benchmark.py review [--confirm-suricata]        # giudica (una volta sola) i problemi che le etichette non spiegano
  python benchmark.py run                                # tutti i pcap con soluzione in benchmark/pcaps
  python benchmark.py run --pcap benchmark/pcaps/x.pcap --ai --zeek --url http://127.0.0.1:8000
  python benchmark.py run --baseline benchmark_report/history.json   # mostra il miglioramento rispetto all'ultima volta

Soluzione (benchmark/truth/<nome del pcap>.json), modificabile a mano; quelle create da `fetch` sono AUTOMATICHE e vanno riviste:
  {"kind": "malware|benign|synthetic", "complete": false,
   "ips": ["45.1.2.3"], "domains": ["evil.example"], "urls": [], "hashes": [],
   "attacks": [{"match": "regex sul titolo/tipo del problema", "desc": "cosa deve trovare", "ips": ["opzionale"]}]}
  "ok_hosts": ["10.0.0.5"]  = bersagli degli attacchi: un problema che coinvolge solo questi host non è un falso positivo.
  complete=true significa che la soluzione è completa: ogni problema grave su altri indirizzi conta come falso positivo.
  kind=benign: qualunque problema di gravità media o più alta è un falso positivo.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BENCH = ROOT / "benchmark"
PCAPS, TRUTH, VERDICTS = BENCH / "pcaps", BENCH / "truth", BENCH / "verdicts"
LEVELS = ["L2", "L3", "L4", "L7"]
H = {"x-pcap-analyzer": "1"}
SEV_RANK = {"critico": 0, "critica": 0, "alto": 1, "alta": 1, "medio": 2, "media": 2, "basso": 3, "bassa": 3, "info": 4}


# ------------------------------------------------------------------ soluzioni e download
IGNORE_DOMAINS = {"malware-traffic-analysis.net", "wireshark.org", "microsoft.com", "windowsupdate.com", "google.com", "googleapis.com",
                  "gstatic.com", "github.com", "w3.org", "mozilla.org", "mozilla.com", "digicert.com", "msftncsi.com", "bing.com",
                  "live.com", "office.com", "office365.com", "apple.com", "cloudflare.com", "virustotal.com", "any.run", "urlhaus.abuse.ch"}
NOT_TLD = {"pcap", "zip", "exe", "dll", "html", "htm", "php", "js", "png", "jpg", "gif", "css", "txt", "pdf", "docx", "xlsx", "bat", "ps1",
           "json", "xml", "log", "cab", "msi", "lnk", "tmp", "dat", "bin", "doc", "xls", "7z", "rar", "iso", "img", "py", "sh", "asp", "aspx"}


def refang(text: str) -> str:
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}| dot ", ".", text, flags=re.I)
    text = re.sub(r"hxxp", "http", text, flags=re.I)
    return text.replace("[:]", ":").replace("[://]", "://")


def scrape_iocs(html: str) -> dict:
    """Indirizzi, domini, URL e hash scritti in un resoconto (pagina HTML o testo). Approssimato: va rivisto."""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    text = refang(re.sub(r"(?s)<[^>]+>", " ", text))
    text = text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    ips = []
    for m in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.]*\d)", text):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if not (ip.is_unspecified or ip.is_multicast or ip.is_loopback) and str(ip) not in ips and not m.group(1).endswith(".0.0"):
            ips.append(str(ip))
    urls = sorted({u.rstrip(".,;)\"'") for u in re.findall(r"https?://[^\s<>\"']+", text) if "malware-traffic-analysis" not in u})
    domains = []
    for m in re.finditer(r"(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", text.lower()):
        d = m.group(1)
        if d.split(".")[-1] in NOT_TLD or re.fullmatch(r"[\d.]+", d) or any(d == x or d.endswith("." + x) for x in IGNORE_DOMAINS):
            continue
        if d not in domains:
            domains.append(d)
    hashes = sorted(set(re.findall(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", text.lower())))
    return {"ips": ips[:200], "domains": domains[:200], "urls": urls[:100], "hashes": hashes[:50]}


def http_get(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (benchmark Pcap_Analyzer_AI)"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_one(name: str, url: str, writeup: str = "", password: str = "infected", kind: str = "malware") -> None:
    PCAPS.mkdir(parents=True, exist_ok=True)
    TRUTH.mkdir(parents=True, exist_ok=True)
    print(f"[{name}] scarico {url}")
    data = http_get(url, 600)
    if url.lower().split("?")[0].endswith(".zip") or data[:2] == b"PK":
        tmp = Path(tempfile.mkdtemp(prefix="bench_zip_"))
        z = tmp / "a.zip"
        z.write_bytes(data)
        try:
            with zipfile.ZipFile(z) as zf:
                members = [m for m in zf.namelist() if m.lower().endswith((".pcap", ".pcapng"))]
                if not members:
                    raise SystemExit(f"[{name}] nessun .pcap nello zip: {zf.namelist()[:5]}")
                zf.extract(members[0], tmp, pwd=password.encode())
                src = tmp / members[0]
        except RuntimeError:  # cifratura non supportata da zipfile (AES): serve 7z
            if not shutil.which("7z"):
                raise SystemExit(f"[{name}] lo zip usa AES: installa 7-Zip (comando 7z) e riprova")
            subprocess.run(["7z", "x", f"-p{password}", "-y", f"-o{tmp}", str(z)], check=True, capture_output=True)
            src = next(p for p in tmp.rglob("*") if p.suffix.lower() in (".pcap", ".pcapng"))
        shutil.move(str(src), PCAPS / f"{name}{src.suffix.lower()}")
        shutil.rmtree(tmp, ignore_errors=True)
    else:
        (PCAPS / f"{name}.pcap").write_bytes(data)
    truth = {"kind": kind, "complete": False, "source": writeup or url, "auto": True, "ips": [], "domains": [], "urls": [], "hashes": [], "attacks": []}
    if writeup:
        try:
            truth.update(scrape_iocs(http_get(writeup).decode("utf-8", "replace")))
            print(f"[{name}] soluzione automatica: {len(truth['ips'])} IP, {len(truth['domains'])} domini, {len(truth['hashes'])} hash (RIVEDILA: {TRUTH / (name + '.json')})")
        except Exception as exc:
            print(f"[{name}] resoconto non letto ({exc}): scrivi tu la soluzione in {TRUTH / (name + '.json')}")
    (TRUTH / f"{name}.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")


def cmd_fetch(a) -> None:
    if a.url:
        fetch_one(a.name or Path(a.url.split("?")[0]).stem, a.url, a.writeup, a.password, a.kind)
    if a.corpus:
        for e in json.loads(Path(a.corpus).read_text(encoding="utf-8")):
            if a.only and a.only not in e["name"]:
                continue
            if (PCAPS / f"{e['name']}.pcap").exists() and not a.force:
                print(f"[{e['name']}] già presente")
                continue
            try:
                fetch_one(e["name"], e["url"], e.get("writeup", ""), e.get("password", "infected"), e.get("kind", "malware"))
            except Exception as exc:
                print(f"[{e['name']}] ERRORE: {exc}")


# ------------------------------------------------------------------ pcap sintetici con soluzione esatta
def cmd_synth(a) -> None:
    if getattr(a, "size", "piccolo") != "piccolo":
        import benchsynth
        PCAPS.mkdir(parents=True, exist_ok=True)
        TRUTH.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        path, n = benchsynth.generate_sweep(a.seed, PCAPS, TRUTH) if a.size == "soglie" else benchsynth.generate(a.size, a.seed, PCAPS, TRUTH)
        print(f"Creato {path} ({n:,} pacchetti, {path.stat().st_size / 1e6:.0f} MB) in {time.time() - t0:.0f} s; soluzione in {TRUTH / (path.stem + '.json')}")
        return
    import random
    from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap
    PCAPS.mkdir(parents=True, exist_ok=True)
    TRUTH.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(11)
    clock = [1_700_100_000.0]
    pk: list = []

    def add(p, dt=0.01):
        clock[0] += dt
        p.time = clock[0]
        pk.append(p)

    def mac(ip):
        return "02:00:00:00:%02x:%02x" % (int(ip.split(".")[2]) % 256, int(ip.split(".")[3]) % 256)

    def eth(s, d):
        return Ether(src=mac(s), dst=mac(d))

    def tcp_session(c, s, sport, dport, payload=b"", reply=b""):
        add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="S", seq=100))
        add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=dport, dport=sport, flags="SA", seq=500, ack=101))
        add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="A", seq=101, ack=501))
        if payload:
            add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="PA", seq=101, ack=501) / Raw(payload))
            add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=dport, dport=sport, flags="PA", seq=501, ack=101 + len(payload)) / Raw(reply or b"HTTP/1.1 200 OK\r\n\r\nok"))
        add(eth(c, s) / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="FA", seq=101 + len(payload), ack=501))
        add(eth(s, c) / IP(src=s, dst=c) / TCP(sport=dport, dport=sport, flags="FA", seq=501, ack=102 + len(payload)))

    def dns(c, name, server="192.168.50.1"):
        add(eth(c, server) / IP(src=c, dst=server) / UDP(sport=rnd.randint(2000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname=name)))

    LAN, GW, WEB, PC1, PC2 = "192.168.50.", "192.168.50.1", "192.168.50.20", "192.168.50.101", "192.168.50.102"
    ATT, C2, EXT = "198.51.100.77", "203.0.113.200", "93.184.216.34"

    def background(n=400):
        for i in range(n):
            clock[0] += rnd.expovariate(1 / 0.4)  # tempi irregolari come il traffico umano (a passo fisso sembrerebbe un beacon)
            c = LAN + str(100 + i % 8)
            dns(c, rnd.choice(["www.example.com", "update.vendor.test", "mail.corp.test", "cdn.shop.test"]))
            if rnd.random() < 0.25:  # a caso, non a passo fisso
                tcp_session(c, EXT, 40000 + i, 80, b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")

    # --- 1) pulito: solo traffico normale (falsi positivi)
    background(600)
    pk.sort(key=lambda p: p.time)
    wrpcap(str(PCAPS / "synth_pulito.pcap"), pk)
    (TRUTH / "synth_pulito.json").write_text(json.dumps({"kind": "benign", "complete": True, "ips": [], "domains": [], "attacks": []}, indent=2), encoding="utf-8")

    # --- 2) attacchi noti mescolati a traffico normale
    pk.clear()
    background(500)
    for port in range(1, 121):  # scansione di porte
        add(eth(ATT, WEB) / IP(src=ATT, dst=WEB) / TCP(sport=44444, dport=port, flags="S"), 0.003)
        add(eth(WEB, ATT) / IP(src=WEB, dst=ATT) / TCP(sport=port, dport=44444, flags="RA"), 0.003)
    for i in range(60):  # forza bruta SSH (molte connessioni brevi alla porta 22)
        tcp_session(ATT, WEB, 50000 + i, 22, b"SSH-2.0-libssh_0.9\r\n" + bytes(rnd.getrandbits(8) for _ in range(40)))
    for i in range(80):  # tunnel DNS: nomi lunghi e casuali sotto lo stesso dominio
        label = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(52))
        dns(PC1, f"{label}.t.tunnel-evil.test")
    for i in range(40):  # beaconing regolare verso un C2, ogni 30 s
        tcp_session(PC2, C2, 51000 + i, 8443, b"POST /gate.php HTTP/1.1\r\nHost: c2.bad-domain.test\r\nContent-Length: 4\r\n\r\nping")
        clock[0] += 30
    for i in range(20):  # SQL injection
        q = b"GET /item.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\r\nHost: shop.test\r\n\r\n"
        tcp_session(ATT, WEB, 52000 + i, 80, q)
    add(Ether(src=mac(GW), dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=GW, hwsrc=mac(GW), pdst=PC1, hwdst=mac(PC1)), 0.5)  # risposta ARP legittima
    for i in range(30):  # ARP spoofing: due MAC diversi per lo stesso IP
        add(Ether(src="02:aa:bb:cc:dd:01", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=GW, hwsrc="02:aa:bb:cc:dd:01", pdst=PC1, hwdst="02:00:00:00:32:65"), 0.05)
    for i in range(200):  # tunnel ICMP con payload grandi
        add(eth(PC1, C2) / IP(src=PC1, dst=C2) / ICMP(type=8, id=7, seq=i) / Raw(bytes(rnd.getrandbits(8) for _ in range(900))), 0.01)
    pk.sort(key=lambda p: p.time)
    wrpcap(str(PCAPS / "synth_attacchi.pcap"), pk)
    truth = {"kind": "synthetic", "complete": True, "ips": [ATT, C2, "198.51.100.77"], "domains": ["tunnel-evil.test", "c2.bad-domain.test"],
             "urls": [], "hashes": [],
             "attacks": [
                 {"match": "(?i)scansion\\w*.*porte|port ?scan", "desc": "scansione di 120 porte", "ips": [ATT]},
                 {"match": "(?i)forza bruta|brute|ssh", "desc": "forza bruta SSH", "ips": [ATT]},
                 {"match": "(?i)tunnel|dns", "desc": "tunnel DNS", "ips": [PC1]},
                 {"match": "(?i)beacon|periodic|regolar", "desc": "beaconing verso il C2", "ips": [C2]},
                 {"match": "(?i)sql|injection|web", "desc": "SQL injection", "ips": [ATT]},
                 {"match": "(?i)arp", "desc": "ARP spoofing", "ips": [GW]},
                 {"match": "(?i)icmp", "desc": "tunnel ICMP", "ips": [C2]}]}
    (TRUTH / "synth_attacchi.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Creati in {PCAPS}: synth_pulito.pcap, synth_attacchi.pcap (soluzioni in {TRUTH})")



# ------------------------------------------------------------------ fonti di verità automatiche
# categoria Suricata -> regex sul titolo del problema (serve a dire se il TIPO è coerente, non solo l'host)
CAT_RX = {"trojan": r"(?i)beacon|periodic|c2|trojan|malware|dga|tunnel|sospett",
          "web application attack": r"(?i)sql|injection|web|xss|shell|traversal",
          "attempted administrator privilege gain": r"(?i)exploit|shell|privilege|brute|forza",
          "attempted user privilege gain": r"(?i)exploit|shell|privilege|brute|forza",
          "attempted information leak": r"(?i)scansion|scan|leak|exfil|enumer",
          "potentially bad traffic": r"(?i)sospett|anomal|suspicious|beacon|dns|tunnel",
          "domain observed used for c2": r"(?i)beacon|c2|dns|dga|tunnel|reputaz|ioc",
          "exploit kit": r"(?i)exploit|web|download|redirect",
          "denial of service": r"(?i)dos|flood|syn",
          "misc attack": r"(?i)scansion|scan|attack|attacc",
          "network scan": r"(?i)scansion|scan"}
SURICATA_SKIP_CATS = ("not suspicious traffic", "generic protocol command decode", "misc activity", "potential corporate privacy violation",
                      "unknown traffic", "successful administrator privilege gain")


def oracle_suricata(pcap: Path, max_sev: int = 2) -> list[dict]:
    """Esegue Suricata (locale o Docker, regole ET Open) sul pcap e restituisce gli allarmi aggregati per firma e coppia di host."""
    out = Path(tempfile.mkdtemp(prefix="bench_suri_"))
    try:
        if shutil.which("suricata"):
            cmd = ["suricata", "-r", str(pcap), "-l", str(out), "-k", "none"]
        elif shutil.which("docker"):
            cmd = ["docker", "run", "--rm", "--entrypoint", "/bin/sh", "-v", f"{pcap.parent.resolve()}:/pcap:ro", "-v", f"{out}:/out",
                   "jasonish/suricata:latest", "-c", f"suricata-update -q >/dev/null 2>&1; suricata -r /pcap/{pcap.name} -l /out -k none"]
        else:
            raise SystemExit("Serve Suricata (comando `suricata`) oppure Docker: senza, l'oracolo non può girare.")
        print(f"   Suricata su {pcap.name} (la prima volta scarica le regole ET Open)…")
        subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
        return parse_eve(out / "eve.json", max_sev)
    finally:
        shutil.rmtree(out, ignore_errors=True)


def parse_eve(eve: Path, max_sev: int = 2) -> list[dict]:
    agg: dict = {}
    if not eve.exists():
        return []
    for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event_type") != "alert":
            continue
        al = e.get("alert", {})
        cat = str(al.get("category", ""))
        if int(al.get("severity", 3)) > max_sev or cat.lower() in SURICATA_SKIP_CATS:
            continue
        key = (al.get("signature", ""), e.get("src_ip", ""), e.get("dest_ip", ""))
        v = agg.setdefault(key, {"source": "suricata", "name": key[0], "category": cat, "severity": al.get("severity"), "src": key[1], "dst": key[2], "n": 0, "first": e.get("timestamp")})
        v["n"] += 1
    return sorted(agg.values(), key=lambda v: -v["n"])[:2000]


def import_labels(csv_path, benign: set[str], limit: int = 3000) -> list[dict]:
    """Etichette per flusso di un dataset (CTU-13 .binetflow, CIC-IDS2017, UNSW-NB15…): una voce per etichetta e coppia di host."""
    import csv
    agg: dict = {}
    paths = [Path(p) for p in (csv_path if isinstance(csv_path, (list, tuple)) else [csv_path])]  # più CSV (es. i file per giorno/ora di CIC-IDS2017) = un'unica aggregazione
    src_names, dst_names, lab_names = ("srcaddr", "source ip", "src ip", "srcip", "src_ip", "id.orig_h"), ("dstaddr", "destination ip", "dst ip", "dstip", "dst_ip", "id.resp_h"), ("label", "attack_cat", "class")
    for csv_path in paths:
        with csv_path.open(newline="", encoding="utf-8", errors="replace") as fh:
            rd = csv.DictReader(fh)
            low = {(c or "").strip().lower(): c for c in rd.fieldnames or []}
            cs = next((low[n] for n in src_names if n in low), None)
            cd = next((low[n] for n in dst_names if n in low), None)
            cl = next((low[n] for n in lab_names if n in low), None)
            if not (cs and cd and cl):
                raise SystemExit(f"Colonne non riconosciute in {csv_path.name}: {list(low)[:12]}. Servono indirizzo sorgente, destinazione ed etichetta.")
            benign_l = {b.lower() for b in benign}
            for row in rd:
                lab = (row.get(cl) or "").strip()
                low_l = lab.lower()
                if not lab or low_l in benign_l or any(b in low_l for b in ("background", "benign", "normal")):
                    continue
                lab = re.sub(r"^flow=", "", lab)
                key = (lab[:90], (row[cs] or "").strip(), (row[cd] or "").strip())
                if (key[0], key[2], key[1]) in agg:  # CIC-IDS2017 a volte inverte origine/destinazione: stessa coppia
                    key = (key[0], key[2], key[1])
                agg.setdefault(key, {"source": "etichetta", "name": key[0], "category": "", "src": key[1], "dst": key[2], "n": 0})["n"] += 1
    return sorted(agg.values(), key=lambda v: -v["n"])[:limit]


def save_events(name: str, events: list[dict], source: str) -> None:
    TRUTH.mkdir(parents=True, exist_ok=True)
    p = TRUTH / f"{name}.json"
    t = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"kind": "malware", "complete": False, "ips": [], "domains": [], "urls": [], "hashes": [], "attacks": []}
    t["events"] = [e for e in t.get("events", []) if e.get("source") != source] + events
    p.write_text(json.dumps(t, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"[{name}] {len(events)} eventi ({source}) salvati in {p}")


def cmd_oracle(a) -> None:
    for p in [Path(x) for x in a.pcap] or sorted(PCAPS.glob("*.pcap*")):
        save_events(p.stem, oracle_suricata(p, a.max_sev), "suricata")


def cmd_labels(a) -> None:
    save_events(a.name, import_labels([Path(x) for x in a.csv], set((a.benign or "").split(",")) - {""}), "etichetta")


def cmd_review(a) -> None:
    """Giudizio guidato dei problemi che nessuna etichetta spiega: reale / falso / ignora. Il giudizio resta per sempre."""
    res = json.loads((Path(a.out) / "results.json").read_text(encoding="utf-8"))
    VERDICTS.mkdir(parents=True, exist_ok=True)
    for r in res:
        stem = Path(r["pcap"]).stem
        v = load_verdicts(stem)
        todo = [x for x in r.get("da_verificare", []) if x["sig"] not in v]
        if a.confirm_suricata:
            for x in todo:
                if x["suricata"]:
                    v[x["sig"]] = "reale"
            todo = [x for x in todo if x["sig"] not in v]
            print(f"[{stem}] segnati «reale» i problemi confermati da Suricata")
        pc = next(iter(PCAPS.glob(stem + ".pcap*")), None)
        for i, x in enumerate(todo, 1):
            print(f"\n[{stem}] {i}/{len(todo)}  {x['titolo']}  ({x['gravità']})  host: {x['host']}")
            print("   Suricata:", x["suricata"] or "nessun allarme sugli stessi host")
            if pc and len(x["host"]) >= 1 and shutil.which("tshark"):
                for sp in sample_packets(pc, x["host"][0], 3, x["host"][1] if len(x["host"]) > 1 else ""):
                    print("   ", sp[:170])
            ans = input("   È un problema reale? [r]eale / [f]also / [i]gnora / [q]uit: ").strip().lower()
            if ans.startswith("q"):
                break
            v[x["sig"]] = {"r": "reale", "f": "falso"}.get(ans[:1], "ignora")
            (VERDICTS / f"{stem}.json").write_text(json.dumps(v, indent=1, ensure_ascii=False), encoding="utf-8")
        (VERDICTS / f"{stem}.json").write_text(json.dumps(v, indent=1, ensure_ascii=False), encoding="utf-8")
    print("\nGiudizi salvati in benchmark/verdicts/. Rilancia `run` per aggiornare i punteggi.")


def cmd_auto(a) -> None:
    name = a.name or Path(a.url.split("?")[0]).stem
    fetch_one(name, a.url, a.writeup, a.password, a.kind)
    pcap = next(PCAPS.glob(f"{name}.pcap*"))
    save_events(name, oracle_suricata(pcap, a.max_sev), "suricata")


LABEL_RX = [(r"ddos|dos|slowloris|slowhttp|hulk|goldeneye|flood", r"(?i)dos|flood|syn|ddos|slow"),
            (r"portscan|scan|recon|nmap", r"(?i)scansion|scan|enumer"),
            (r"bot|c2|cc#|cc-|botnet|trojan|malware|backdoor|shellcode|worm", r"(?i)beacon|periodic|c2|trojan|malware|dga|tunnel|sospett|bot"),
            (r"patator|brute|bruteforce|password|ssh|ftp-patator", r"(?i)brute|forza|ssh|ftp|login|credenzial|accessi"),
            (r"sql|xss|web|injection", r"(?i)sql|xss|injection|web|traversal|shell"),
            (r"infiltr|exploit|heartbleed|fuzzers|analysis", r"(?i)exploit|heartbleed|infiltr|shell|anomal|sospett|tls"),
            (r"dns|tunnel|exfil", r"(?i)dns|tunnel|exfil")]


# Tipi in più accettati SOLO se il problema è sulla coppia esatta (origine e destinazione) dell'evento: es. i comandi HTTP di una botnet verso il suo C2
PAIR_RX = [(r"bot|c2|cc#|cc-|botnet", r"(?i)webshell|codice server|command|comando|injection|shell")]


def event_rx_pair(ev: dict):
    rx = event_rx(ev)
    if ev.get("source") != "etichetta":
        return rx
    name = ev.get("name", "").lower()
    extra = [x for key, x in PAIR_RX if re.search(key, name)]
    return "(?i)" + "|".join(x.replace("(?i)", "") for x in [rx] + extra) if rx and extra else rx


def event_rx(ev: dict):
    if ev.get("source") == "etichetta":
        name = ev.get("name", "").lower()
        return next((rx for key, rx in LABEL_RX if re.search(key, name)), None)
    return CAT_RX.get(str(ev.get("category", "")).lower().replace("a network trojan was detected", "trojan"))


def finding_sig(f: dict) -> str:
    return re.sub(r"\d+", "#", str(f.get("title", ""))).strip() + " | " + ",".join(sorted(involved_ips(f))[:4])


def load_verdicts(stem: str) -> dict:
    p = VERDICTS / f"{stem}.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def eval_events(items: list[dict], blobs: dict, truth: dict) -> tuple[list[dict], set]:
    out, explained = [], set()
    for ev in truth.get("events", []):
        s, d = ev.get("src", ""), ev.get("dst", "")
        both = [f for f in items if {s, d} <= involved_ips(f)]
        one = [f for f in items if involved_ips(f) & {s, d}]
        rx = event_rx(ev)
        rxp = event_rx_pair(ev)  # sulla coppia esatta sono ammessi anche i tipi di PAIR_RX
        use = lambda f: rxp if f in both else rx  # noqa: E731
        typed = (any(re.search(use(f), finding_title(f)) for f in (both or one)) if (rx and (both or one)) else None)
        for f in (both or one):  # un problema è «spiegato» se tocca gli host dell'evento e (quando il tipo è noto) ne ha il tipo
            if not rx or re.search(use(f), finding_title(f)):
                explained.add(id(f))
        if both:
            st = "coppia"
        elif one:
            st = "host"
        elif any(hits_in(b, x, "ip") for b in (blobs["comportamenti"], blobs["livelli"]) for x in (s, d) if x):
            st = "solo_dato"
        else:
            st = "mancato"
        out.append({**ev, "stato": st, "tipo_coerente": typed, "problemi": [f.get("title", "") for f in (both or one)][:3]})
    return out, explained


# ------------------------------------------------------------------ verità indipendente dai dati: tshark
def ground(pcap: Path, use: bool) -> dict:
    """Cosa c'è DAVVERO nel pcap secondo tshark (indipendente dal tool): indirizzi, nomi e contatori."""
    out = {"ips": collections.Counter(), "names": collections.Counter(), "urls": set(), "ok": False}
    if not use or not shutil.which("tshark"):
        return out
    cmd = ["tshark", "-r", str(pcap), "-T", "fields", "-E", "separator=|", "-E", "occurrence=a", "-E", "aggregator=,",
           "-e", "ip.src", "-e", "ip.dst", "-e", "ipv6.src", "-e", "ipv6.dst", "-e", "dns.qry.name", "-e", "http.host",
           "-e", "http.request.full_uri", "-e", "tls.handshake.extensions_server_name", "-e", "dns.a"]
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        for line in p.stdout:
            f = line.rstrip("\n").split("|")
            f += [""] * (9 - len(f))
            for v in f[0:4] + f[8:9]:
                for ip in v.split(","):
                    if ip:
                        out["ips"][ip] += 1
            for v in f[4:5] + f[5:6] + f[7:8]:
                for n in v.split(","):
                    if n:
                        out["names"][n.lower()] += 1
            for u in f[6].split(","):
                if u:
                    out["urls"].add(u)
        p.wait()
        out["ok"] = p.returncode == 0
    except Exception:
        pass
    return out


def sample_packets(pcap: Path, ioc: str, n: int = 3, other: str = "") -> list[str]:
    flt = f"ip.addr=={ioc} && ip.addr=={other}" if other else f"ip.addr=={ioc}" if re.fullmatch(r"[\d.]+", ioc) else f'dns.qry.name contains "{ioc}" or http.host contains "{ioc}" or tls.handshake.extensions_server_name contains "{ioc}"'
    try:
        r = subprocess.run(["tshark", "-r", str(pcap), "-Y", flt, "-c", str(n)], capture_output=True, text=True, timeout=300)
        return [x.strip() for x in r.stdout.splitlines() if x.strip()][:n]
    except Exception:
        return []


# ------------------------------------------------------------------ esecuzione dell'app (in processo o su un server già acceso)
class Remote:
    def __init__(self, url: str):
        import httpx
        self.c = httpx.Client(base_url=url.rstrip("/"), timeout=3600)

    def request(self, method, path, **kw):
        headers = kw.pop("headers", {})
        if method != "GET":
            headers = {**H, **headers}
        return self.c.request(method, path, headers=headers, **kw)


class Local:
    def __init__(self, tmp: Path, with_intel: bool = False):
        sys.path.insert(0, str(ROOT))
        import intel
        if not with_intel:  # i pcap sintetici hanno indirizzi casuali: con i tuoi feed reali alcuni cadrebbero per caso in una blocklist
            intel.DIR = tmp / "intel"
            intel._index.clear()
        import ai
        import app
        import cloud
        import settings
        import yarascan
        from fastapi.testclient import TestClient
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
        self.c = TestClient(app.app, base_url="http://127.0.0.1")

    def request(self, method, path, **kw):
        headers = kw.pop("headers", {})
        if method != "GET":
            headers = {**H, **headers}
        return self.c.request(method, path, headers=headers, **kw)


def call(cl, method, path, ok=(200,), **kw):
    r = cl.request(method, path, **kw)
    if r.status_code not in ok:
        raise RuntimeError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:300]}")
    return r.json() if r.headers.get("content-type", "").startswith("application/json") else r


def say(msg: str) -> None:
    print(f"  [{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def wait(fn, timeout: float, label: str):
    """Aspetta che fn() restituisca qualcosa; ogni 10 s scrive che sta ancora lavorando (altrimenti sembra bloccato)."""
    t0 = time.time()
    say(f"{label}: avviato")
    last = t0
    while time.time() - t0 < timeout:
        v = fn()
        if v is not None:
            say(f"{label}: finito in {time.time() - t0:.0f} s")
            return v
        if time.time() - last >= 10:
            say(f"{label}: ancora in corso ({time.time() - t0:.0f} s)")
            last = time.time()
        time.sleep(0.7)
    raise RuntimeError(f"{label}: non finito dopo {timeout:.0f} s")


def preflight(a) -> None:
    """Controlli veloci prima di partire: avvisa subito se Zeek (Docker) o l'IA (LM Studio) non sono pronti, invece di restare fermi."""
    if a.zeek:
        try:
            r = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=20)
            if r.returncode:
                say("ATTENZIONE: Docker non risponde (è acceso Docker Desktop?): Zeek fallirà. " + (r.stderr or "").strip()[-150:])
            else:
                img = subprocess.run(["docker", "image", "inspect", "zeek/zeek:latest"], capture_output=True, text=True, timeout=20)
                if img.returncode:
                    say("ATTENZIONE: l'immagine zeek/zeek:latest non è scaricata: al primo uso Docker la scarica (centinaia di MB, qualche minuto). Per farlo prima: docker pull zeek/zeek:latest")
                else:
                    say("Docker e immagine Zeek: ok")
        except (OSError, subprocess.TimeoutExpired) as exc:
            say(f"ATTENZIONE: docker non utilizzabile ({exc}): Zeek fallirà")
    if a.ai:
        try:
            urllib.request.urlopen("http://127.0.0.1:1234/v1/models", timeout=5).read()
            say("LM Studio raggiungibile su 127.0.0.1:1234")
        except Exception as exc:
            say(f"ATTENZIONE: LM Studio non risponde su 127.0.0.1:1234 ({exc}): l'IA fallirà o aspetterà fino al limite di tempo (--ai-timeout)")


def run_app(cl, pcap: Path, a) -> dict:
    """Carica il pcap e raccoglie TUTTE le uscite dell'app che possono contenere un risultato."""
    t0 = time.time()
    steps: dict = {}
    reuse = bool(getattr(a, "job", ""))
    jid = a.job if reuse else call(cl, "POST", f"/api/jobs?name={pcap.name}&mode=livelli", content=pcap.read_bytes())["id"]
    levels = [x for x in a.levels.split(",") if x]

    def done_layers():
        o = call(cl, "GET", f"/api/jobs/{jid}/layers")
        run = o.get("running") or {}
        if run.get("status") == "errore":
            raise RuntimeError(f"livelli in errore: {run.get('error')}")
        return o if run.get("status") != "in corso" else None
    if reuse:
        say(f"uso il job già caricato {jid}: niente upload, i livelli già presenti restano")
    call(cl, "POST", f"/api/jobs/{jid}/layers/load", json={"levels": levels, "force": False})
    wait(done_layers, a.timeout, "caricamento livelli")
    steps["livelli_s"] = round(time.time() - t0, 1)
    out: dict = {"job": jid, "steps": steps, "errors": []}
    if a.zeek:
        try:
            call(cl, "POST", f"/api/jobs/{jid}/tools/zeek/run", json={"options": {}})
            wait(done_layers, a.timeout, "Zeek")
        except Exception as exc:
            out["errors"].append(f"Zeek: {exc}")
    say("calcolo problemi e comportamenti")
    try:
        out["findings"] = call(cl, "GET", f"/api/jobs/{jid}/findings")
    except Exception as exc:
        out["findings"] = {"items": []}
        out["errors"].append(f"problemi: {exc}")
    try:
        out["behaviors"] = call(cl, "GET", f"/api/jobs/{jid}/behaviors")
    except Exception as exc:
        out["behaviors"] = {}
        out["errors"].append(f"comportamenti: {exc}")
    try:
        call(cl, "POST", f"/api/jobs/{jid}/levels-analysis/run", json={"levels": "all"})
        wait(lambda: (lambda o: o if o["state"].get("status") != "in corso" else None)(call(cl, "GET", f"/api/jobs/{jid}/levels-analysis")), a.timeout, "analisi livelli")
        out["levels"] = call(cl, "GET", f"/api/jobs/{jid}/levels-analysis").get("data", {})
    except Exception as exc:
        out["levels"] = {}
        out["errors"].append(f"analisi a livelli: {exc}")
    out["ai"], out["levels_ai"] = {}, {}
    if a.ai:
        try:
            call(cl, "POST", f"/api/jobs/{jid}/ai", json={"model": a.model, "deep": a.deep, "engine": a.engine})
            out["ai"] = wait(lambda: (lambda o: o if o.get("status") != "in corso" else None)(call(cl, "GET", f"/api/jobs/{jid}/ai")), a.ai_timeout, "analisi IA")
        except Exception as exc:
            out["errors"].append(f"IA: {exc}")
        try:
            call(cl, "POST", f"/api/jobs/{jid}/levels-report/run", json={"model": a.model, "deep": a.deep, "engine": a.engine})
            wait(lambda: (lambda o: o if o["state"].get("status") != "in corso" else None)(call(cl, "GET", f"/api/jobs/{jid}/levels-report")), a.ai_timeout, "report IA a livelli")
            out["levels_ai"] = (call(cl, "GET", f"/api/jobs/{jid}/levels-report").get("data") or {}).get("_report", {})
        except Exception as exc:
            out["errors"].append(f"report IA a livelli: {exc}")
    steps["totale_s"] = round(time.time() - t0, 1)
    if not reuse:  # un job già caricato dall'utente non si cancella mai
        with contextlib.suppress(Exception):
            call(cl, "DELETE", f"/api/jobs/{jid}")
    return out


# ------------------------------------------------------------------ confronto
def ip_re(ip: str):
    return re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?![\d]|\.\d)")


def hits_in(text: str, ioc: str, kind: str) -> bool:
    if kind == "ip":
        return bool(ip_re(ioc).search(text))
    return ioc.lower() in text.lower()


def finding_text(f: dict) -> str:
    return json.dumps(f, ensure_ascii=False, default=str)


def finding_title(f: dict) -> str:
    return f"{f.get('title', '')} {f.get('kind', '')} {f.get('rule', '')}"


def involved_ips(f: dict) -> set[str]:
    return set(re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d])", finding_text(f)))


def evaluate(pcap: Path, truth: dict, res: dict, g: dict) -> dict:
    items = [f for f in res["findings"].get("items", []) if not f.get("triage_status") == "falso_positivo"]
    blobs = {"problemi": "", "comportamenti": json.dumps(res["behaviors"], ensure_ascii=False, default=str),
             "livelli": json.dumps(res["levels"], ensure_ascii=False, default=str),
             "IA": json.dumps(res["ai"], ensure_ascii=False, default=str) + json.dumps(res["levels_ai"], ensure_ascii=False, default=str)}
    iocs = [("ip", x) for x in truth.get("ips", [])] + [("dominio", x) for x in truth.get("domains", [])] + \
           [("url", x) for x in truth.get("urls", [])] + [("hash", x) for x in truth.get("hashes", [])]
    rows = []
    for kind, ioc in iocs:
        k = "ip" if kind == "ip" else "txt"
        in_f = [f for f in items if hits_in(finding_text(f), ioc, k)]
        where = [name for name, blob in blobs.items() if name != "problemi" and hits_in(blob, ioc, k)]
        if kind == "ip":
            in_data = g["ips"].get(ioc, 0)
        elif kind == "dominio":
            in_data = sum(n for name, n in g["names"].items() if name == ioc.lower() or name.endswith("." + ioc.lower()))
        elif kind == "url":
            in_data = int(any(ioc in u for u in g["urls"]))
        else:
            in_data = None
        if in_f:
            best = min(in_f, key=lambda f: SEV_RANK.get(f.get("severity", "info"), 9))
            status, why = "trovato", f"segnalato come «{best.get('title', '')}» ({best.get('severity')})"
        elif where:
            status, why = "solo_dato", "compare in " + ", ".join(where) + " ma NESSUN problema lo segnala"
        elif kind == "hash":
            status, why = "non_verificabile", "hash di file: si verifica solo con estrazione file/YARA"
        elif not g["ok"]:
            status, why = "mancato", "tshark non disponibile: non so se sia nel pcap"
        elif in_data:
            status, why = "mancato", f"presente nel pcap ({in_data} pacchetti/righe per tshark) ma il tool non lo mostra né lo segnala"
        else:
            status, why = "assente_nel_pcap", "tshark non lo vede nel pcap: soluzione imprecisa o contenuto cifrato/frammentato"
        rows.append({"tipo": kind, "ioc": ioc, "stato": status, "perché": why, "pacchetti_tshark": in_data,
                     "problemi": [f.get("title", "") for f in in_f][:5]})
    attacks = []
    for at in truth.get("attacks", []):
        rx = re.compile(at["match"])
        cand = [f for f in items if rx.search(finding_title(f))]
        if at.get("ips"):
            good = [f for f in cand if involved_ips(f) & set(at["ips"])]
            if cand and not good:
                attacks.append({**at, "stato": "tipo_giusto_host_sbagliato", "trovati": [f"{f.get('title')} · {sorted(involved_ips(f))[:4]}" for f in cand][:4]})
                continue
            cand = good
        if cand:
            attacks.append({**at, "stato": "trovato", "trovati": [f"{f.get('title')} ({f.get('severity')})" for f in cand][:4]})
        else:
            others = [f for f in items if involved_ips(f) & set(at.get("ips", []))]
            attacks.append({**at, "stato": "mancato", "trovati": [], "altro_sugli_stessi_host": [f"{f.get('title')} ({f.get('severity')})" for f in others][:6]})
    known_ips = set(truth.get("ips", [])) | set(truth.get("ok_hosts", [])) | {i for at in truth.get("attacks", []) for i in at.get("ips", [])}
    extra = []
    for f in items:
        if SEV_RANK.get(f.get("severity", "info"), 9) > 2:
            continue  # solo medio e oltre
        matched = any(re.search(at["match"], finding_title(f)) and (not at.get("ips") or involved_ips(f) & set(at["ips"])) for at in truth.get("attacks", []))
        if truth.get("kind") == "benign" or (truth.get("complete") and not matched and not (involved_ips(f) & known_ips)):
            extra.append({"titolo": f.get("title"), "gravità": f.get("severity"), "host": sorted(involved_ips(f))[:4]})
    halluc = []
    if g["ok"]:  # indirizzi che l'IA cita e nel pcap non esistono
        for ip in sorted(set(re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d])", blobs["IA"]))):
            try:
                if not ipaddress.ip_address(ip).is_global and not ipaddress.ip_address(ip).is_private:
                    continue
            except ValueError:
                continue
            if ip not in g["ips"]:
                halluc.append(ip)
    events, explained = eval_events(items, blobs, truth)

    verdicts = load_verdicts(pcap.stem)
    suri = [e for e in truth.get("events", []) if e.get("source") == "suricata"]
    attack_ips = {i for at in truth.get("attacks", []) for i in at.get("ips", [])} | set(truth.get("ips", []))
    review, real_extra, fake_extra = [], 0, 0
    for f in items:
        if SEV_RANK.get(f.get("severity", "info"), 9) > 2 or id(f) in explained:
            continue
        if any(re.search(at["match"], finding_title(f)) and (not at.get("ips") or involved_ips(f) & set(at["ips"])) for at in truth.get("attacks", [])) or involved_ips(f) & attack_ips:
            continue
        sig = finding_sig(f)
        v = verdicts.get(sig, "")
        real_extra += v == "reale"
        fake_extra += v == "falso"
        if v not in ("reale", "falso", "ignora"):
            hosts = involved_ips(f)
            review.append({"sig": sig, "titolo": f.get("title"), "gravità": f.get("severity"), "host": sorted(hosts)[:4],
                           "suricata": [e["name"][:70] for e in suri if hosts & {e.get("src"), e.get("dst")}][:3]})

    def wrate(ok):
        tot = sum(e["n"] for e in events)
        return round(100 * sum(e["n"] for e in events if e["stato"] in ok) / tot, 1) if tot else None
    def rate(rs, ok):
        return round(100 * sum(1 for r in rs if r["stato"] in ok) / len(rs), 1) if rs else None
    ioc_scored = [r for r in rows if r["stato"] != "non_verificabile" and r["stato"] != "assente_nel_pcap"]
    sc = {"ioc_segnalati_%": rate(ioc_scored, ("trovato",)), "ioc_visibili_%": rate(ioc_scored, ("trovato", "solo_dato")),
          "attacchi_trovati_%": rate(attacks, ("trovato",)), "falsi_positivi": len(extra), "ia_indirizzi_inventati": len(halluc),
          "problemi_totali": len(items), "da_verificare": len(review), "scoperte_reali": real_extra, "falsi_giudicati": fake_extra,
          "precisione_verificata_%": round(100 * real_extra / (real_extra + fake_extra), 1) if (real_extra + fake_extra) else None}
    sc["falsi_positivi"] += fake_extra
    if events:
        sc.update({"eventi_coppia_%": round(100 * sum(e["stato"] == "coppia" for e in events) / len(events), 1),
                   "eventi_host_%": round(100 * sum(e["stato"] in ("coppia", "host") for e in events) / len(events), 1),
                   "eventi_tipo_giusto_%": (lambda m: round(100 * sum(1 for e in m if e["tipo_coerente"]) / len(m), 1) if m else None)([e for e in events if e["tipo_coerente"] is not None]),
                   "eventi_totali": len(events)})
    return {"pcap": pcap.name, "kind": truth.get("kind"), "auto": bool(truth.get("auto")), "ioc": rows, "attacchi": attacks,
            "in_piu": extra, "ia_inventati": halluc, "eventi": events, "da_verificare": review, "punteggi": sc, "errori": res["errors"], "tempi": res["steps"],
            "problemi": [{"titolo": f.get("title"), "gravità": f.get("severity"), "host": sorted(involved_ips(f))[:3]} for f in items][:80]}


# ------------------------------------------------------------------ rapporti
def write_reports(results: list[dict], out: Path, pcaps: dict, baseline: dict | None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    hist = out / "history.json"
    old = json.loads(hist.read_text(encoding="utf-8")) if hist.exists() else []
    now = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), "scores": {r["pcap"]: r["punteggi"] for r in results}}
    hist.write_text(json.dumps(old + [now], indent=1, ensure_ascii=False), encoding="utf-8")
    prev = (baseline or (old[-1] if old else None)) or {}
    prev = (prev[-1] if isinstance(prev, list) and prev else prev).get("scores", {}) if prev else {}

    def delta(pc, key):
        p, c = prev.get(pc, {}).get(key), next(r for r in results if r["pcap"] == pc)["punteggi"].get(key)
        return "" if p is None or c is None else (f" ({c - p:+.1f} rispetto a prima)" if isinstance(c, float) or isinstance(p, float) else f" ({c - p:+d})")
    L = ["# Benchmark Pcap_Analyzer_AI", f"_{now['at']}_", ""]
    for r in results:
        s = r["punteggi"]
        L += [f"## {r['pcap']} ({r['kind']}{', soluzione AUTOMATICA da rivedere' if r['auto'] else ''})",
              f"- IOC segnalati come problema: **{s['ioc_segnalati_%']}%**{delta(r['pcap'], 'ioc_segnalati_%')} · visibili in qualche vista: {s['ioc_visibili_%']}%",
              f"- Attacchi attesi trovati: **{s['attacchi_trovati_%']}%**{delta(r['pcap'], 'attacchi_trovati_%')}",
              f"- Falsi positivi (medio o più): **{s['falsi_positivi']}** · Indirizzi inventati dall'IA: {s['ia_indirizzi_inventati']} · Problemi totali: {s['problemi_totali']}",
              f"- Tempi: {r['tempi']}", ""]
        for e in r["errori"]:
            L.append(f"- ⚠ {e}")
        if r["da_verificare"]:
            L += [f"- **{len(r['da_verificare'])} problemi segnalati dal tool che nessuna etichetta spiega**: giudicali con `python benchmark.py review` (reale/falso, una volta sola) "
                  f"· scoperte reali già giudicate: {s['scoperte_reali']} · falsi giudicati: {s['falsi_giudicati']}", ""]
        if r["eventi"]:
            L += [f"- Eventi di riferimento ({s['eventi_totali']}): coppia di host segnalata **{s['eventi_coppia_%']}%**{delta(r['pcap'], 'eventi_coppia_%')} · almeno un host {s['eventi_host_%']}% · tipo coerente {s['eventi_tipo_giusto_%']}%", ""]
            groups: dict = {}
            for e in r["eventi"]:
                g = groups.setdefault((e["source"], e["name"]), {"n": 0, "m": 0, "hosts": set()})
                g["n"] += e["n"]
                if e["stato"] in ("mancato", "solo_dato"):
                    g["m"] += e["n"]
                    g["hosts"].add(f"{e['src']}→{e['dst']}")
            worst = sorted(((k, g) for k, g in groups.items() if g["m"]), key=lambda kg: -kg[1]["m"])[:30]
            if worst:
                L += ["### Eventi di riferimento NON segnalati (per firma/etichetta, più frequenti)", "", "| fonte | firma / etichetta | eventi mancati/totali | esempi di coppie |", "|---|---|---|---|"]
                L += [f"| {k[0]} | {k[1][:90]} | {g['m']}/{g['n']} | {', '.join(sorted(g['hosts'])[:2])} |" for k, g in worst]
                L.append("")
        fam: dict = {}
        for x in r["attacchi"]:
            if x.get("family"):
                fam.setdefault(x["family"], []).append(x)
        if fam:
            L += ["### Soglie di rilevamento (da quale intensità il tool vede l'attacco)", "", "| attacco | " + " | ".join(["intensità →"]) + " |", "|---|---|"]
            for name, xs in fam.items():
                xs.sort(key=lambda x: x.get("order", 0))
                first = next((x["param"] for x in xs if x["stato"] == "trovato"), "mai")
                L.append(f"| {name} | " + " · ".join(f"{x['param']} {'✓' if x['stato'] == 'trovato' else '✗'}" for x in xs) + f" → **soglia: {first}** |")
            L.append("")
        miss = [x for x in r["attacchi"] if x["stato"] != "trovato"]
        if miss:
            L += ["### Attacchi NON trovati", ""]
            for m in miss:
                L.append(f"- **{m['desc']}** ({m['stato'].replace('_', ' ')}); sugli stessi host il tool dice: {m.get('altro_sugli_stessi_host') or m.get('trovati') or 'niente'}")
            L.append("")
        bad = [x for x in r["ioc"] if x["stato"] in ("mancato", "solo_dato")]
        if bad:
            L += ["### Indicatori non segnalati", "", "| tipo | indicatore | stato | perché |", "|---|---|---|---|"]
            L += [f"| {x['tipo']} | `{x['ioc']}` | {x['stato']} | {x['perché']} |" for x in bad[:150]]
            L.append("")
        if r["in_piu"]:
            L += ["### Segnalati in più (possibili falsi positivi)", ""] + [f"- {x['titolo']} ({x['gravità']}) · {x['host']}" for x in r["in_piu"][:40]] + [""]
        if r["ia_inventati"]:
            L += ["### Indirizzi citati dall'IA e assenti dal pcap", "", ", ".join(r["ia_inventati"][:40]), ""]
    (out / "report.md").write_text("\n".join(L), encoding="utf-8")
    # file per Claude: solo ciò che serve per migliorare, con i campioni di pacchetti
    C = ["# Da passare a Claude: cosa il tool non trova o sbaglia", "",
         "Per ogni voce: cosa era atteso, cosa ha fatto il tool, e pacchetti di esempio (tshark) per capire come riconoscerlo. "
         "Obiettivo: correggere regole/parser in modo che l'indicatore sia segnalato con la giusta motivazione, senza introdurre falsi positivi sui pcap puliti.", ""]
    for r in results:
        pc = pcaps[r["pcap"]]
        items = [("attacco", x) for x in r["attacchi"] if x["stato"] != "trovato"] + [("ioc", x) for x in r["ioc"] if x["stato"] in ("mancato", "solo_dato")]
        ev_miss = sorted((e for e in r["eventi"] if e["stato"] in ("mancato", "solo_dato") or e["tipo_coerente"] is False), key=lambda e: -e["n"])[:25]
        if not items and not r["in_piu"] and not ev_miss:
            continue
        C += [f"## {r['pcap']}  ({r['kind']})", ""]
        for typ, x in items[:60]:
            if typ == "attacco":
                C += [f"### MANCATO ({x['stato'].replace('_', ' ')}): {x['desc']}", f"- regola attesa: `{x['match']}` su host {x.get('ips')}",
                      f"- il tool sugli stessi host segnala: {x.get('altro_sugli_stessi_host') or x.get('trovati') or 'niente'}"]
                for ip in (x.get("ips") or [])[:1]:
                    for s in sample_packets(pc, ip, 4):
                        C.append(f"  - `{s[:200]}`")
            else:
                C += [f"### IOC {x['stato']}: {x['tipo']} `{x['ioc']}`", f"- {x['perché']}"]
                if x["stato"] == "mancato" or x["stato"] == "solo_dato":
                    for s in sample_packets(pc, x["ioc"], 3):
                        C.append(f"  - `{s[:200]}`")
            C.append("")
        for e in ev_miss:
            C += [f"### EVENTO {e['stato'].upper()}{' (TIPO SBAGLIATO: i problemi sugli host non corrispondono alla categoria)' if e['tipo_coerente'] is False else ''}: [{e['source']}] {e['name'][:110]}", f"- {e['src']} → {e['dst']} · {e['n']} eventi · categoria «{e.get('category') or '-'}» · gravità {e.get('severity', '-')}",
                  f"- il tool su questi host: {e['problemi'] or 'nessun problema'}"]
            for sp in sample_packets(pc, f"{e['src']}", 3, e["dst"]):
                C.append(f"  - `{sp[:200]}`")
            C.append("")
        if r["in_piu"]:
            C += ["### FALSI POSITIVI (segnalati ma non attesi)", ""] + [f"- {x['titolo']} ({x['gravità']}) · {x['host']}" for x in r["in_piu"][:40]] + [""]
        if r["ia_inventati"]:
            C += ["### L'IA ha citato indirizzi che non esistono nel pcap", "", ", ".join(r["ia_inventati"][:30]), ""]
    (out / "da_passare_a_claude.md").write_text("\n".join(C), encoding="utf-8")


def cmd_run(a) -> None:
    real = {}
    if a.job:
        if not (a.pcap and a.name and a.url):
            sys.exit("--job richiede anche --url (app già accesa), --pcap (percorso del pcap di quel job) e --name (nome della soluzione in benchmark/truth)")
        p0 = Path(a.pcap[0])
        pcaps = [p0.with_name(a.name + p0.suffix)]  # nome «logico»: soluzione e rapporti usano --name
        real[pcaps[0].name] = p0
    else:
        pcaps = [Path(p) for p in a.pcap] or sorted(p for p in PCAPS.glob("*") if p.suffix.lower() in (".pcap", ".pcapng"))
    pcaps = [p for p in pcaps if (TRUTH / f"{p.stem}.json").exists()]
    if not pcaps:
        sys.exit("Nessun pcap con soluzione: usa `python benchmark.py synth` oppure `fetch`, e controlla benchmark/truth/<nome>.json")
    preflight(a)
    tmp = Path(tempfile.mkdtemp(prefix="pcap_bench_"))
    cl = Remote(a.url) if a.url else Local(tmp, a.with_intel)
    results, byname = [], {}
    try:
        for p in pcaps:
            truth = json.loads((TRUTH / f"{p.stem}.json").read_text(encoding="utf-8"))
            print(f"\n== {p.name} ({truth.get('kind')}) ==")
            try:
                res = run_app(cl, p, a)
            except Exception as exc:
                print(f"   ERRORE: {exc}")
                continue
            say("confronto con tshark e con la soluzione")
            g = ground(real.get(p.name, p), not a.no_tshark)
            r = evaluate(p, truth, res, g)
            results.append(r)
            byname[p.name] = real.get(p.name, p)
            s = r["punteggi"]
            print(f"   IOC segnalati {s['ioc_segnalati_%']}% · attacchi {s['attacchi_trovati_%']}% · falsi positivi {s['falsi_positivi']} · IA inventati {s['ia_indirizzi_inventati']}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if results:
        base = json.loads(Path(a.baseline).read_text(encoding="utf-8")) if a.baseline and Path(a.baseline).exists() else None
        write_reports(results, Path(a.out), byname, base)
        print(f"\nRapporti in {a.out}/: report.md (per te), da_passare_a_claude.md (per me), results.json, history.json")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sy = sub.add_parser("synth", help="pcap sintetici con soluzione esatta")
    sy.add_argument("--size", choices=["piccolo", "medio", "grande", "soglie"], default="piccolo", help="piccolo = 2 pcap di ~400 kB; medio ≈ 300 mila pacchetti; grande ≈ 2 milioni; soglie = ogni attacco a intensità crescente (curva di sensibilità)")
    sy.add_argument("--seed", type=int, default=11, help="seme casuale (cambia gli indirizzi e i tempi)")
    f = sub.add_parser("fetch")
    f.add_argument("--url")
    f.add_argument("--writeup", default="")
    f.add_argument("--name", default="")
    f.add_argument("--password", default="infected")
    f.add_argument("--kind", default="malware")
    f.add_argument("--corpus")
    f.add_argument("--only", default="")
    f.add_argument("--force", action="store_true")
    o = sub.add_parser("oracle", help="Suricata (regole ET Open) sui pcap: eventi di riferimento automatici")
    o.add_argument("--pcap", nargs="*", default=[])
    o.add_argument("--max-sev", type=int, default=2, help="gravità Suricata massima (1 alta, 2 media, 3 bassa)")
    lb = sub.add_parser("labels", help="importa le etichette per flusso di un dataset (CSV) come eventi di riferimento")
    lb.add_argument("--csv", required=True, nargs="+", help="uno o più CSV (unisce le etichette di tutti senza sovrascrivere)")
    lb.add_argument("--name", required=True, help="nome del pcap in benchmark/pcaps (senza estensione)")
    lb.add_argument("--benign", default="", help="etichette da considerare normali, separate da virgola")
    au = sub.add_parser("auto", help="scarica pcap + resoconto e crea anche gli eventi con Suricata")
    au.add_argument("--url", required=True)
    au.add_argument("--writeup", default="")
    au.add_argument("--name", default="")
    au.add_argument("--password", default="infected")
    au.add_argument("--kind", default="malware")
    au.add_argument("--max-sev", type=int, default=2)
    rv = sub.add_parser("review", help="giudica i problemi non spiegati da nessuna etichetta (reale/falso): il giudizio si ricorda")
    rv.add_argument("--out", default=str(ROOT / "benchmark_report"))
    rv.add_argument("--confirm-suricata", action="store_true", help="segna «reale» senza chiedere i problemi confermati da un allarme Suricata")
    r = sub.add_parser("run")
    r.add_argument("--pcap", nargs="*", default=[])
    r.add_argument("--url", default="", help="server già acceso (es. http://127.0.0.1:8000); senza, l'app gira in questo processo")
    r.add_argument("--levels", default=",".join(LEVELS))
    r.add_argument("--zeek", action="store_true", help="avvia anche Zeek (serve Docker)")
    r.add_argument("--ai", action="store_true", help="include l'analisi IA e il report IA a livelli (serve LM Studio o cloud)")
    r.add_argument("--engine", default="")
    r.add_argument("--model", default="")
    r.add_argument("--deep", action="store_true")
    r.add_argument("--timeout", type=float, default=7200)
    r.add_argument("--ai-timeout", type=float, default=3600)
    r.add_argument("--no-tshark", action="store_true")
    r.add_argument("--job", default="", help="usa un job GIÀ caricato nell'app (niente upload, non lo cancella); con --url, --pcap e --name")
    r.add_argument("--name", default="", help="con --job: nome della soluzione in benchmark/truth (senza .json)")
    r.add_argument("--with-intel", action="store_true", help="usa i tuoi feed di threat intelligence (di default sono esclusi: gli IP casuali dei pcap sintetici cadrebbero a caso nelle blocklist reali)")
    r.add_argument("--out", default=str(ROOT / "benchmark_report"))
    r.add_argument("--baseline", default="")
    a = ap.parse_args()
    {"synth": cmd_synth, "fetch": cmd_fetch, "run": cmd_run, "oracle": cmd_oracle, "labels": cmd_labels, "auto": cmd_auto, "review": cmd_review}[a.cmd](a)


if __name__ == "__main__":
    main()
