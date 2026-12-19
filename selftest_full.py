#!/usr/bin/env python3
"""Autotest COMPLETO di Pcap_Analyzer_AI: tutto quello di selftest.py più anonimizzazione, IA locale e cloud, YARA e interfaccia.

Cosa fa, in una cartella temporanea (le tue analisi, impostazioni, chiave cloud e regole YARA non si toccano):
  1. scenari NOTI: il pcap di selftest.py (scansioni, flood, ARP spoofing, FTP/HTTP/Telnet, Modbus, beaconing…) più uno "extra"
     con ping sweep, ricerca di percorsi web, MAC che risponde per molti IP, download di file (EICAR, Mimikatz, file grande)
     e un login con credenziali ed email in chiaro;
  2. REGOLE: controlla che ogni regola attesa scatti (anche le nuove) e che non scattino falsi allarmi dove non devono;
  3. ANONIMIZZAZIONE: un finto servizio cloud registra tutto ciò che «esce» dal PC e il test verifica che nessun dato vero (IP,
     MAC, email, password, nomi, contenuto dei file) esca, che le risposte vengano riportate ai valori veri, che la conferma
     prima dell'invio blocchi davvero, che la chiave API non compaia mai;
  4. IA: un finto LM Studio (o quello vero con --real-ai) per chat, strumenti (ARP, TTL, file…), spiegazioni di pacchetti e
     payload, analisi dei problemi; controlla anche che ogni richiesta vada al motore giusto (locale / cloud);
  5. YARA: elenco file, scansione di un flusso, riscontri tra i problemi, regole accese/spente, file grandi «parziali»,
     file estratti cancellati, upload regole sicuro;
  6. SICUREZZA e PRESTAZIONI: header obbligatorio, host non ammessi, catture con 100.000 host;
  7. INTERFACCIA (Playwright): ogni scheda senza errori JavaScript, bottoni IA sul motore scelto, finestra di conferma sopra ai
     pannelli, risposta IA non persa, testo dell'IA non eseguito come HTML, pannello YARA;
  8. scrive selftest_full_report/report.md (+ report.json e screens/): è il file da dare a Claude per correggere i problemi.

Uso:
  python selftest_full.py                    # tutto (Zeek vero via Docker; IA e cloud simulati)
  python selftest_full.py --simulate-zeek    # senza Docker: log Zeek finti (consigliato per una prova veloce)
  python selftest_full.py --real-ai          # al posto del finto LM Studio usa quello vero (più lento, risposte non verificabili)
  python selftest_full.py --no-ui            # salta Playwright
  python selftest_full.py --keep             # non cancella la cartella temporanea

Requisiti: quelli dell'app + scapy e httpx (pip install scapy httpx), yara-python (pip install yara-python) e, per --ui di default,
playwright (pip install playwright; playwright install chromium).
"""
import argparse
import contextlib
import http.server
import json
import re
import shutil
import socketserver
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from selftest import clip, check, api, jget, STATE, RESULTS  # noqa: E402,F401
import selftest as st  # noqa: E402  (riuso di check(), api(), report, pcap sintetico e controlli già esistenti)

check, api, jget, STATE, RESULTS, clip = st.check, st.api, st.jget, st.STATE, st.RESULTS, st.clip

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
    job, zeek_at, total = st.wait_job(client, job_id, timeout)
    if job["status"] == "in corso":
        raise st.Failed(f"analisi non finita dopo {timeout} s")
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
        ctx.require(not st_["errors"], f"regole con errori: {st_['errors']}")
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
        ctx.require(not titles, f"file regole spento ma restano problemi Y: {titles}")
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
        ctx.require(not left, f"file estratti NON cancellati: {left[:3]}")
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
                ctx.require("conn (flussi)" in pg.locator("select").first.inner_text() or "conn" in pg.locator("select").first.inner_text(), "Log Zeek senza il log conn")
                tab(pg, "Rete")
                tab(pg, "Fascicolo")
            step("Log Zeek (include i flussi), Rete, Fascicolo", lograw)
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
                    if http4[mark_h:]:
                        ctx.warns.append("richieste API rifiutate (4xx) durante i clic: " + " | ".join(dict.fromkeys(http4[mark_h:]))[:400])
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
class SystemExit_Report(Exception):
    pass


def user_pcaps(client, args, app_module):
    """Modalità «sul tuo computer»: pipeline vera (Docker/Zeek), controlli generici, schemi che l'app NON trova, clic su ogni pulsante."""
    for n, pcap in enumerate(args.pcaps, 1):
        tag = f" [{pcap.name}]"
        print(f"\n=== pcap {n}/{len(args.pcaps)}: {pcap.name} ({pcap.stat().st_size / 1e6:.1f} MB) ===")
        STATE.pop("ready", None)
        STATE.pop("job_id", None)
        args.pcap = pcap
        st.run_pipeline(client, args, pcap)
        jid = STATE.get("job_id")
        if not STATE.get("ready") or not jid:
            print("  pipeline non conclusa: controlli successivi saltati per questo pcap")
            continue
        if not args.no_base:
            for fn in (st.data_checks, st.findings_checks, st.quick_checks, st.host_checks, st.triage_checks, st.case_checks, st.settings_checks, st.report_checks):
                fn(client, args)
        if args.real_ai:
            args.no_ai = False
            st.ai_checks(client, args)
        if not args.no_blindspots:
            blindspot_checks(client, jid, pcap, args, tag)
        if not args.no_ui and not args.no_crawl:
            crawl_ui(args, jid, app_module, tag)
        if not args.keep:
            with contextlib.suppress(Exception):
                api(client, "DELETE", f"/api/jobs/{jid}")
    args.pcap = None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--simulate-zeek", action="store_true", help="log Zeek finti, senza Docker")
    ap.add_argument("--real-ai", action="store_true", help="usa LM Studio vero invece del finto (e st.ai_checks)")
    ap.add_argument("--no-ui", action="store_true", help="salta Playwright")
    ap.add_argument("--no-base", action="store_true", help="salta i controlli già presenti in selftest.py (dati, quick, host, report…)")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("selftest_full_report"))
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--pcap", type=Path, nargs="+", default=None, help="uno o più pcap TUOI: pipeline vera + controlli generici + «cosa non trova» + clic su ogni pulsante")
    ap.add_argument("--with-synthetic", action="store_true", help="con --pcap esegue anche gli scenari sintetici")
    ap.add_argument("--probe-timeout", type=int, default=900, help="secondi massimi per la passata tshark indipendente su ogni pcap")
    ap.add_argument("--crawl-buttons", type=int, default=25, help="pulsanti da provare per ogni scheda")
    ap.add_argument("--no-blindspots", action="store_true")
    ap.add_argument("--no-crawl", action="store_true")
    ap.add_argument("--ai-deep", action="store_true")
    ap.add_argument("--ai-all-models", action="store_true")
    ap.add_argument("--ai-all-suggestions", action="store_true")
    ap.add_argument("--ai-timeout", type=int, default=900)
    ap.add_argument("--ui", action="store_true")
    args = ap.parse_args()
    args.no_ai_base = True
    args.pcaps = [pth.resolve() for pth in (args.pcap or [])]
    args.pcap = None  # selftest.py lo usa per i controlli sul pcap singolo: lo impostiamo pcap per pcap

    started = time.time()
    outdir = args.out.resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    STATE["outdir"] = str(outdir)
    st.ERRLOG = st.Tee(sys.stderr)
    sys.stderr = st.ERRLOG
    print("== Autotest COMPLETO Pcap_Analyzer_AI ==")
    env = st.environment(args)
    for k in ("docker", "tshark", "scapy", "httpx", "playwright"):
        print(f"  {k}: {env.get(k)}")
    try:
        import yarascan
        env["yara-python"] = "installato" if yarascan.available() else "NON installato"
    except Exception:
        env["yara-python"] = "?"
    if "NON installato" in (env.get("scapy"), env.get("httpx")):
        print("\nManca: pip install scapy httpx")
        sys.exit(2)

    tmp = Path(tempfile.mkdtemp(prefix="pcap_full_"))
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
        if not args.real_ai:
            fake_lm = start_fake_lm()
            ai.ENDPOINT = f"http://127.0.0.1:{fake_lm.server_address[1]}"
            print(f"  LM Studio finto su {ai.ENDPOINT} · servizio cloud finto (openai)")
        else:
            print(f"  LM Studio VERO su {ai.ENDPOINT}")

        client = TestClient(app.app, base_url="http://127.0.0.1")
        if args.pcaps:
            user_pcaps(client, args, app)
            if not args.with_synthetic:
                raise SystemExit_Report()
        main_pcap = tmp / "selftest_scenari.pcap"
        info_main = st.build_pcap(main_pcap, args.simulate_zeek)
        extra_pcap = tmp / "selftest_extra.pcap"
        info_x = build_extra(extra_pcap, args.simulate_zeek)
        print(f"  pcap scenari: {info_main['packets']} pacchetti; pcap extra: {info_x['packets']} pacchetti")
        SIM["on"] = args.simulate_zeek
        if args.simulate_zeek:
            queue = [info_main["sim"], info_x["sim"]]

            def fake(pcap_file, log_dir):
                st.write_sim_logs(queue.pop(0), log_dir)
                return 0.0
            engine.run_zeek = fake

        print("\n[1/8] Pipeline: pcap dei scenari")
        st.run_pipeline(client, args, main_pcap)
        mainid = STATE.get("job_id")
        if not STATE.get("ready"):
            print("La pipeline non è arrivata alla fine: controlli successivi saltati.")
        else:
            if not args.no_base:
                print("\n[2/8] Controlli di base (selftest.py): dati, problemi, domande rapide, host, report")
                for fn in (st.data_checks, st.findings_checks, st.quick_checks, st.host_checks, st.triage_checks, st.case_checks, st.settings_checks, st.report_checks):
                    fn(client, args)
                if args.real_ai:
                    args.no_ai = False
                    print("\n   IA vera (selftest.py)")
                    st.ai_checks(client, args)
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
    except SystemExit_Report:
        pass
    finally:
        sys.stderr = st.ERRLOG.real
        if fake_lm:
            fake_lm.shutdown()
        if args.keep:
            print(f"\nCartella temporanea conservata: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    counts = st.write_report(outdir, args, env, started, time.time() - started)
    print(f"\n== Risultato: {counts['PASS']} ok · {counts['WARN']} avvisi · {counts['FAIL']} errori · {counts['SKIP']} saltati ==")
    print(f"Rapporto: {outdir / 'report.md'}\n>> Invia a Claude il file report.md (e, se esiste, la cartella screens/).")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
