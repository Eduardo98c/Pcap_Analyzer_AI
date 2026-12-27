"""Indicatori di compromissione (IOC) e reputazione degli IP.

Tre livelli, dal più economico al più limitato:
  1. FEED LOCALI (nessuna quota, offline dopo lo scarico): liste di IP malevoli (Feodo Tracker, ThreatFox) o importate dall'utente da file/testo
     (anche reti CIDR). Si confrontano con TUTTI gli IP della cattura; nessun IP esce dal PC.
  2. VERIFICA A RICHIESTA (AbuseIPDB, VirusTotal): servono chiavi API e hanno quote (VT pubblico: 4/min e 500/giorno; AbuseIPDB gratuito: 1000/giorno).
     Si interrogano solo i pochi IP esterni che contano, con cache di 7 giorni, contatore delle quote e pausa fra le richieste.
     Mandare un IP a un servizio esterno lo comunica a terzi: parte solo con un clic dell'utente e non c'è anonimizzazione possibile.
  3. Le chiavi stanno in intel_config.json (accanto all'app, fuori dal repository e dallo zip) e non vengono mai restituite dalle API.

I file stanno in intel/: <feed>.json ({"updated", "entries": {ip: etichetta}, "nets": {rete: etichetta}}), cache.json (reputazioni), usage.json (quote).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DIR = Path(__file__).resolve().parent / "intel"
CONFIG = Path(__file__).resolve().parent / "intel_config.json"
TTL = 7 * 86400                  # una reputazione già chiesta vale una settimana
MAX_DOWNLOAD = 40_000_000
LIMITS = {"abuseipdb": {"day": 1000, "pause": 0.3, "name": "AbuseIPDB"}, "virustotal": {"day": 500, "pause": 15.5, "name": "VirusTotal"}}
_lock = threading.RLock()
_index: dict = {}                # (stamp) -> indice dei feed in memoria
ERRORS: dict = {}                # feed -> ultimo errore di scarico (solo in memoria)
RUN: dict = {"running": False, "done": 0, "total": 0, "message": "", "started": 0.0, "results": []}


# ---------------------------------------------------------------- rete (sostituibile nei test)
def fetch(url: str, headers: dict | None = None, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Pcap_Analyzer_AI", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - solo https scelti da noi
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("file troppo grande")
    return data


# ---------------------------------------------------------------- lettura dei feed
IP_RE = re.compile(r"^\s*((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9a-fA-F:]{3,39}(?:/\d{1,3})?)\s*(?:[,;\s]\s*(.*))?$")


def _norm(token: str):
    """(ip o rete, è_rete) oppure None se non è un indirizzo valido."""
    try:
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            return (str(net.network_address), False) if net.num_addresses == 1 else (str(net), True)
        return str(ipaddress.ip_address(token)), False
    except ValueError:
        return None


def parse_lines(text: str) -> tuple[dict, dict]:
    """Un IP o una rete per riga, etichetta facoltativa dopo uno spazio, virgola o punto e virgola; # = commento."""
    ips, nets = {}, {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = IP_RE.match(line)
        got = _norm(m[1]) if m else None
        if got:
            (nets if got[1] else ips)[got[0]] = (m[2] or "").strip()[:80]
    return ips, nets


def parse_threatfox(text: str) -> tuple[dict, dict]:
    """CSV di ThreatFox (ioc_value = «ip:porta», ioc_type, threat_type, malware): si tengono solo gli IP."""
    ips: dict = {}
    for row in csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l and not l.startswith("#"))), skipinitialspace=True):
        if len(row) < 8 or "ip" not in row[3]:
            continue
        host = row[2].strip().strip('"').rsplit(":", 1)[0] if row[2].count(":") == 1 else row[2].strip().strip('"')
        got = _norm(host)
        if got and not got[1]:
            ips[got[0]] = (row[7] or row[5]).strip().strip('"')[:80]
    return ips, {}


def parse_sslbl(text: str) -> tuple[dict, dict]:
    """CSV di SSLBL (abuse.ch): «Firstseen,DstIP,DstPort»."""
    ips: dict = {}
    for row in csv.reader(l for l in text.splitlines() if l and not l.startswith("#")):
        got = _norm(row[1].strip()) if len(row) > 1 else None
        if got and not got[1]:
            ips[got[0]] = "C2 con certificato SSL malevolo"
    return ips, {}


def parse_spamhaus(text: str) -> tuple[dict, dict]:
    """DROP di Spamhaus: «rete ; SBL123»."""
    return parse_lines(re.sub(r"^(\S+)\s*;\s*", r"\1 ", text, flags=re.M))


DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}")


def _meta_threatfox(text: str) -> dict:
    """ip -> {malware, first_seen, last_seen, port, confidence, threat_type, ref}; più righe per lo stesso IP: prima data più vecchia, ultima più recente."""
    out: dict = {}
    for row in csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l and not l.startswith("#"))), skipinitialspace=True):
        if len(row) < 10 or "ip" not in row[3]:
            continue
        val = row[2].strip().strip('"')
        host, _, port = val.rpartition(":") if val.count(":") == 1 else (val, "", "")
        got = _norm(host)
        if not got or got[1]:
            continue
        m = {"malware": (row[7] or row[5]).strip()[:60], "first_seen": row[0].strip()[:19], "last_seen": row[8].strip()[:19], "port": port,
             "confidence": row[9].strip(), "threat_type": row[4].strip()[:40], "ref": row[10].strip()[:200] if len(row) > 10 else ""}
        old = out.get(got[0])
        if old:
            m["first_seen"] = min(m["first_seen"] or old["first_seen"], old["first_seen"] or m["first_seen"])
            m["last_seen"] = max(m["last_seen"], old["last_seen"])
        out[got[0]] = {k: v for k, v in m.items() if v}
    return out


def _meta_sslbl(text: str) -> dict:
    out: dict = {}
    for row in csv.reader(l for l in text.splitlines() if l and not l.startswith("#")):
        got = _norm(row[1].strip()) if len(row) > 1 else None
        if got and not got[1]:
            out[got[0]] = {k: v for k, v in {"first_seen": row[0].strip()[:19], "port": row[2].strip() if len(row) > 2 else ""}.items() if v}
    return out


def _feodo_rows(text: str):
    """Righe di Feodo Tracker, anche con colonne in ordine diverso: ogni cella si riconosce dal contenuto (IP, data, porta, stato, nome del malware)."""
    for row in csv.reader(l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")):
        cells = [c.strip().strip('"') for c in row]
        ip = next((_norm(c)[0] for c in cells if _norm(c) and not _norm(c)[1]), None)
        if not ip:
            continue
        dates = [c for c in cells if DATE_RX.match(c)]
        rest = [c for c in cells if c and c != ip and not DATE_RX.match(c) and not c.isdigit()]
        status = next((c for c in rest if c.lower() in ("online", "offline")), "")
        name = next((c for c in rest if c != status), "")
        yield ip, {k: v for k, v in {"malware": name[:60], "first_seen": dates[0][:19] if dates else "", "last_seen": dates[-1][:19] if len(dates) > 1 else "",
                                      "port": next((c for c in cells if c.isdigit()), ""), "status": status}.items() if v}


def parse_feodo(text: str) -> tuple[dict, dict]:
    """Feodo Tracker: CSV («first_seen,ip,porta,stato,ultimo_online,malware») oppure un IP per riga."""
    ips = {ip: (m.get("malware") or "") for ip, m in _feodo_rows(text)}
    return (ips, {}) if ips else parse_lines(text)


def _meta_feodo(text: str) -> dict:
    return dict(_feodo_rows(text))


# Liste pubbliche senza chiave (solo scarico http/https, nessun IP della cattura esce dal PC). «key»: chiave abuse.ch facoltativa, inviata come Auth-Key se salvata.
FEEDS = {
    "feodo": {"name": "Feodo Tracker: C2 di botnet (abuse.ch)", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv", "parse": parse_feodo, "meta": _meta_feodo, "label": "botnet C2", "key": "abusech"},
    "threatfox": {"name": "ThreatFox: IOC per malware (abuse.ch)", "url": "https://threatfox.abuse.ch/export/csv/ip-port/recent/", "parse": parse_threatfox, "meta": _meta_threatfox, "label": "malware", "key": "abusech"},
    "sslbl": {"name": "SSLBL: C2 con certificati SSL malevoli (abuse.ch)", "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv", "parse": parse_sslbl, "meta": _meta_sslbl, "label": "C2 SSL", "key": "abusech"},
    "spamhaus": {"name": "Spamhaus DROP: reti sotto controllo criminale", "url": "https://www.spamhaus.org/drop/drop.txt", "parse": parse_spamhaus, "label": "rete criminale (Spamhaus DROP)"},
    "emerging": {"name": "Emerging Threats: IP compromessi", "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "parse": parse_lines, "label": "IP compromesso"},
    "blocklistde": {"name": "blocklist.de: attacchi segnalati", "url": "https://lists.blocklist.de/lists/all.txt", "parse": parse_lines, "label": "attacchi segnalati"},
    "cins": {"name": "CINS Army: IP malevoli", "url": "https://cinsscore.com/list/ci-badguys.txt", "parse": parse_lines, "label": "IP malevolo (CINS)"},
    "greensnow": {"name": "GreenSnow: attaccanti", "url": "https://blocklist.greensnow.co/greensnow.txt", "parse": parse_lines, "label": "attaccante (GreenSnow)"},
    "tor": {"name": "Tor: nodi di uscita", "url": "https://check.torproject.org/torbulkexitlist", "parse": parse_lines, "label": "nodo di uscita Tor", "info": True},
}

# Cosa significa comparire in ciascuna lista (testo mostrato nelle schede) e dove cercare l'IP nella fonte originale.
FEED_ABOUT = {
    "feodo": {"kind": "C2 di botnet", "about": "Server di comando e controllo di botnet (Dridex, Emotet, TrickBot, QakBot…) osservati da abuse.ch. Se un tuo host lo contatta, è quasi sempre un'infezione.",
              "link": "https://feodotracker.abuse.ch/browse/host/{ip}/"},
    "threatfox": {"kind": "IOC di malware", "about": "Indicatore segnalato da ricercatori su ThreatFox (abuse.ch): di solito un C2 o un server di distribuzione, con la famiglia di malware associata.",
                  "link": "https://threatfox.abuse.ch/browse.php?search=ioc%3A{ip}"},
    "sslbl": {"kind": "C2 con certificato SSL malevolo", "about": "Server che ha presentato un certificato SSL collegato a botnet o malware (SSLBL, abuse.ch). Indica un C2 cifrato.",
              "link": "https://sslbl.abuse.ch/blacklist/"},
    "spamhaus": {"kind": "rete sotto controllo criminale", "about": "Rete intera in Spamhaus DROP: blocchi di indirizzi gestiti o dirottati da organizzazioni criminali. Nessun traffico legittimo atteso.",
                 "link": "https://check.spamhaus.org/results/?query={ip}"},
    "emerging": {"kind": "IP compromesso", "about": "IP osservato come compromesso o usato in attacchi da Emerging Threats (Proofpoint). Può essere un host legittimo violato.",
                 "link": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"},
    "blocklistde": {"kind": "attaccante segnalato", "about": "IP segnalato da honeypot e server per attacchi (SSH, mail, web) a blocklist.de negli ultimi giorni. Tipico di scansioni e brute force.",
                    "link": "https://www.blocklist.de/en/view.html?ip={ip}"},
    "cins": {"kind": "IP malevolo", "about": "IP con cattiva reputazione per la rete di sensori CINS Army (Sentinel IPS): attacchi e scansioni osservati verso i loro clienti.",
             "link": "https://cinsscore.com/"},
    "greensnow": {"kind": "attaccante", "about": "IP visto attaccare (brute force, scansioni) i server di GreenSnow.",
                  "link": "https://greensnow.co/view/{ip}"},
    "tor": {"kind": "nodo di uscita Tor", "about": "Nodo di uscita della rete Tor. Non è di per sé malevolo: indica traffico anonimizzato (utile da sapere se arriva verso i tuoi servizi o parte dai tuoi host).",
            "link": "https://metrics.torproject.org/rs.html#search/{ip}"},
    "custom": {"kind": "lista tua", "about": "Lista importata da te: il significato è quello che le hai dato (l'etichetta della riga).", "link": ""},
}


def _path(feed: str) -> Path:
    return DIR / (re.sub(r"[^a-z0-9_-]", "", feed.lower()) + ".json")


def _write(path: Path, data) -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DIR, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def _read(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def update(feed: str) -> int:
    """Scarica e salva un feed; restituisce il numero di indicatori. Solleva ValueError con un messaggio comprensibile."""
    spec = FEEDS.get(feed)
    if not spec:
        raise ValueError("feed sconosciuto")
    try:
        key = keys().get(spec.get("key", ""), "")
        text = fetch(spec["url"], {"Auth-Key": key} if key else None).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        ERRORS[feed] = str(getattr(exc, "reason", exc))
        raise ValueError(f"{spec['name']}: download non riuscito ({getattr(exc, 'reason', exc)}). Se non hai internet usa «Importa da file».")
    ips, nets = spec["parse"](text)
    ips = {k: (v.lstrip("; ").strip() or spec["label"]) for k, v in ips.items()}
    nets = {k: (v.lstrip("; ").strip() or spec["label"]) for k, v in nets.items()}
    if not ips and not nets:
        raise ValueError(f"{spec['name']}: nessun indicatore letto (il servizio potrebbe richiedere una chiave o aver cambiato formato)")
    try:
        meta = {ip: m for ip, m in (spec["meta"](text) if spec.get("meta") else {}).items() if ip in ips}
    except Exception:  # i dettagli sono un di più: se il formato cambia resta la lista
        meta = {}
    with _lock:
        _write(_path(feed), {"name": spec["name"], "updated": time.time(), "entries": ips, "nets": nets, "meta": meta, "custom": False})
    ERRORS.pop(feed, None)
    return len(ips) + len(nets)


def import_text(name: str, text: str) -> tuple[str, int]:
    """Lista dell'utente (testo o file): un IP o una rete per riga, etichetta facoltativa. Restituisce (id, indicatori)."""
    name = re.sub(r"\s+", " ", str(name or "").strip())[:60] or "Mia lista"
    ips, nets = parse_lines(text)
    if not ips and not nets:
        raise ValueError("nessun indirizzo valido (una riga per IP o rete, es. «203.0.113.9  C2 del SOC»)")
    if len(ips) + len(nets) > 500_000:
        raise ValueError("lista troppo grande (massimo 500.000 indicatori)")
    fid = "custom_" + (re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "lista")
    with _lock:
        _write(_path(fid), {"name": name, "updated": time.time(), "entries": ips, "nets": nets, "custom": True})
    return fid, len(ips) + len(nets)


def remove(feed: str) -> None:
    with _lock:
        try:
            _path(feed).unlink()
        except FileNotFoundError:
            pass


def status() -> list[dict]:
    out = []
    ids = list(FEEDS) + sorted(p.stem for p in DIR.glob("custom_*.json")) if DIR.exists() else list(FEEDS)
    for fid in ids:
        data = _read(_path(fid), None)
        out.append({"id": fid, "name": (data or FEEDS.get(fid, {})).get("name", fid), "custom": fid.startswith("custom_"), "url": FEEDS.get(fid, {}).get("url", ""), "error": ERRORS.get(fid, ""), "needs_key": bool(FEEDS.get(fid, {}).get("key")),
                    "updated": (data or {}).get("updated"), "count": len((data or {}).get("entries", {})) + len((data or {}).get("nets", {})) if data else 0})
    return out


def version() -> str:
    """Cambia quando cambia un feed: serve a invalidare i problemi in cache."""
    if not DIR.exists():
        return ""
    return ",".join(f"{p.name}:{p.stat().st_mtime_ns}" for p in sorted(DIR.glob("*.json")) if p.name not in ("cache.json", "usage.json"))


def _load() -> tuple[dict, dict]:
    """(ip -> [(feed, nome, etichetta, meta)], {(versione, lunghezza prefisso): {rete come intero: [(feed, nome, etichetta)]}}), ricaricato solo se i file cambiano.
    Le reti sono raggruppate per lunghezza di prefisso: cercare un IP costa una consultazione per ogni lunghezza presente, non un confronto con ogni rete."""
    stamp = version()
    with _lock:
        if _index.get("stamp") == stamp:
            return _index["ips"], _index["nets"]
        ips: dict = {}
        nets: dict = {}
        for p in sorted(DIR.glob("*.json")) if DIR.exists() else []:
            if p.name in ("cache.json", "usage.json"):
                continue
            d = _read(p, {})
            meta = d.get("meta") or {}
            for ip, label in (d.get("entries") or {}).items():
                ips.setdefault(ip, []).append((p.stem, d.get("name", p.stem), label, meta.get(ip)))
            for net, label in (d.get("nets") or {}).items():
                try:
                    n = ipaddress.ip_network(net)
                except ValueError:
                    continue
                nets.setdefault((n.version, n.prefixlen), {}).setdefault(int(n.network_address), []).append((p.stem, d.get("name", p.stem), label))
        _index.clear()
        _index.update(stamp=stamp, ips=ips, nets=nets)
        return ips, nets


def _hit(feed: str, name: str, label: str, meta: dict | None, detail: bool, ip: str = "") -> dict:
    h = {"feed": feed, "name": name, "label": label}
    if detail:
        info = FEED_ABOUT.get(feed) or FEED_ABOUT["custom"]
        h.update(about=info["about"], kind=info["kind"], link=info["link"].format(ip=ip) if info["link"] else "", **(meta or {}))
    return h


def hits(ips, detail: bool = False) -> dict:
    """{ip: [{feed, name, label}]} per gli IP che compaiono in almeno un feed o in una rete elencata.
    Con detail=True ogni voce porta anche cosa significa la lista e, se il feed lo dà, malware, date, porta e confidenza."""
    known, nets = _load()
    out: dict = {}
    for ip in ips:
        found = [_hit(f, n, l, m, detail, ip) for f, n, l, m in known.get(ip, [])]
        if nets:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                addr = None
            if addr is not None:
                bits, a = addr.max_prefixlen, int(addr)
                for (ver, plen), table in nets.items():
                    if ver == addr.version:
                        for f, n, l in table.get(a >> (bits - plen) << (bits - plen), ()):
                            found.append(_hit(f, n, l, None, detail, ip))
        if found:
            out[ip] = found
    return out


def describe(hit_list: list) -> str:
    return "; ".join(f"{h['name']}" + (f" ({h['label']})" if h["label"] else "") for h in hit_list)


# ---------------------------------------------------------------- chiavi, quote, cache
def keys() -> dict:
    d = _read(CONFIG, {})
    return {k: str(d.get(k) or "") for k in (*LIMITS, "abusech")}


def _save_config(cur: dict) -> None:
    with _lock:
        fd, tmp = tempfile.mkstemp(dir=CONFIG.parent, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cur, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG)


def set_keys(new: dict) -> None:
    """new: {provider: chiave}; None = invariata, stringa vuota = rimuovi."""
    cur = _read(CONFIG, {})
    for k in (*LIMITS, "abusech"):
        if k in new and new[k] is not None:
            v = str(new[k]).strip()
            if v and not re.fullmatch(r"[A-Za-z0-9._\-]{16,200}", v):
                raise ValueError(f"chiave {LIMITS[k]['name'] if k in LIMITS else 'abuse.ch'} non valida (solo lettere, numeri, punto, trattino; almeno 16 caratteri)")
            cur[k] = v
    _save_config(cur)


# ---------------------------------------------------------------- aggiornamento automatico dei feed
def auto_hours() -> int:
    """Ogni quante ore scaricare di nuovo i feed in background (0 = mai). Predefinito: 24."""
    try:
        return max(0, min(int(_read(CONFIG, {}).get("auto_hours", 24)), 24 * 30))
    except (TypeError, ValueError):
        return 24


def set_auto_hours(hours) -> None:
    cur = _read(CONFIG, {})
    cur["auto_hours"] = max(0, min(int(hours), 24 * 30))
    _save_config(cur)


def due(now: float | None = None) -> list[str]:
    """Feed da riscaricare: mai scaricati o più vecchi dell'intervallo (se l'aggiornamento automatico è attivo)."""
    h = auto_hours()
    if not h:
        return []
    now = now or time.time()
    return [f for f in FEEDS if now - float((_read(_path(f), {}) or {}).get("updated") or 0) >= h * 3600]


def auto_update(sleep=time.sleep) -> dict:
    """Scarica i feed scaduti uno alla volta; un errore (offline, servizio che chiede una chiave) non ferma gli altri. {feed: n indicatori | errore}"""
    out: dict = {}
    for f in due():
        try:
            out[f] = update(f)
        except ValueError as exc:
            out[f] = str(exc)
        sleep(1)
    return out


_auto_thread: list = []


def start_auto(interval: int = 3600) -> None:
    """Un solo thread di sottofondo: all'avvio e poi ogni ora controlla quali feed sono scaduti."""
    if _auto_thread:
        return

    def loop():
        while True:
            try:
                if auto_update():
                    _index.clear()
            except Exception:  # noqa: BLE001 - il sottofondo non deve mai morire
                pass
            time.sleep(interval)
    t = threading.Thread(target=loop, daemon=True, name="intel-auto")
    _auto_thread.append(t)
    t.start()


# ---------------------------------------------------------------- scheda di un IP (nessuna richiesta di rete)
PIVOTS = [("VirusTotal", "https://www.virustotal.com/gui/ip-address/{ip}"), ("AbuseIPDB", "https://www.abuseipdb.com/check/{ip}"),
          ("AlienVault OTX", "https://otx.alienvault.com/indicator/ip/{ip}"), ("GreyNoise", "https://viz.greynoise.io/ip/{ip}"),
          ("Shodan", "https://www.shodan.io/host/{ip}"), ("Censys", "https://search.censys.io/hosts/{ip}"),
          ("ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%3A{ip}"), ("URLhaus", "https://urlhaus.abuse.ch/browse.php?search={ip}"),
          ("Feodo Tracker", "https://feodotracker.abuse.ch/browse/host/{ip}/"), ("IPinfo", "https://ipinfo.io/{ip}"), ("BGP.HE", "https://bgp.he.net/ip/{ip}")]


def lookup(ip: str) -> dict:
    """Quello che si sa di un IP senza uscire dal PC: feed locali, reputazioni in cache, quote; più i collegamenti ai servizi pubblici (si aprono solo con un clic)."""
    k = keys()
    rep = []
    for p in NAMES:
        d = cached(p, ip)
        if d:
            t, bad = verdict(p, d)
            rep.append({"source": NAMES[p], "text": t, "bad": bad, "provider": p, "detail": d})
    pub = is_public(ip)
    return {"ip": ip, "public": pub, "feeds": hits([ip], detail=True).get(ip, []), "reputation": rep, "can_check": pub and [p for p in LIMITS if k.get(p)],
            "downloaded": sum(1 for f in status() if f["count"]), "links": [{"name": n, "url": u.format(ip=ip)} for n, u in PIVOTS] if pub else []}


def check_one(ip: str) -> dict:
    """Verifica un solo IP pubblico su AbuseIPDB/VirusTotal (a richiesta). Solleva ValueError con un messaggio comprensibile."""
    if not is_public(ip):
        raise ValueError("indirizzo non pubblico: non ha senso chiederlo a un servizio esterno")
    k = keys()
    use = [p for p in LIMITS if k.get(p)]
    if not use:
        raise ValueError("configura prima una chiave API (AbuseIPDB o VirusTotal)")
    for p in use:
        if cached(p, ip) is None:
            if LIMITS[p]["day"] - usage()[p]["used"] <= 5:
                continue
            d = query(p, ip, k[p])
            _spend(p)
            _store(p, ip, d)
    return lookup(ip)


def usage() -> dict:
    today = time.strftime("%Y-%m-%d", time.gmtime())
    d = _read(DIR / "usage.json", {})
    return {k: {"used": d.get(k, {}).get("used", 0) if d.get(k, {}).get("date") == today else 0, "limit": v["day"], "name": v["name"]} for k, v in LIMITS.items()}


def _spend(provider: str) -> None:
    today = time.strftime("%Y-%m-%d", time.gmtime())
    with _lock:
        d = _read(DIR / "usage.json", {})
        cur = d.get(provider, {})
        d[provider] = {"date": today, "used": (cur.get("used", 0) if cur.get("date") == today else 0) + 1}
        _write(DIR / "usage.json", d)


def _cache() -> dict:
    return _read(DIR / "cache.json", {})


def cached(provider: str, ip: str):
    e = _cache().get(provider, {}).get(ip)
    return e["data"] if e and time.time() - e["ts"] < TTL else None


def _store(provider: str, ip: str, data: dict) -> None:
    with _lock:
        c = _cache()
        c.setdefault(provider, {})[ip] = {"ts": time.time(), "data": data}
        _write(DIR / "cache.json", c)


# ---------------------------------------------------------------- servizi esterni
def _json(url: str, headers: dict) -> dict:
    try:
        return json.loads(fetch(url, headers, timeout=20).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise ValueError("chiave rifiutata")
        if exc.code == 429:
            raise ValueError("quota o frequenza superata")
        raise ValueError(f"errore HTTP {exc.code}")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ValueError(f"servizio non raggiungibile ({getattr(exc, 'reason', exc)})")


PUBLIC = {"otx": "AlienVault OTX", "greynoise": "GreyNoise"}   # senza chiave: si interrogano solo con un clic
NAMES = {**{p: v["name"] for p, v in LIMITS.items()}, **PUBLIC}


def query_public(provider: str, ip: str) -> dict:
    """OTX (pulse e malware collegati) o GreyNoise Community (rumore di fondo di Internet, RIOT). Solleva ValueError."""
    q = urllib.parse.quote(ip)
    if provider == "otx":
        d = _json(f"https://otx.alienvault.com/api/v1/indicators/{'IPv6' if ':' in ip else 'IPv4'}/{q}/general", {})
        pulses = (d.get("pulse_info") or {}).get("pulses") or []
        fam = sorted({f.get("display_name") or f.get("id") or "" for p in pulses for f in (p.get("malware_families") or []) if isinstance(f, dict)} - {""})[:8]
        tags = sorted({t for p in pulses for t in (p.get("tags") or [])})[:10]
        return {"pulses": int((d.get("pulse_info") or {}).get("count") or len(pulses)), "reputation": d.get("reputation") or 0, "country": d.get("country_name") or "", "asn": (d.get("asn") or "")[:60],
                "families": fam, "tags": tags, "recent": [[(p.get("name") or "")[:90], (p.get("created") or "")[:10], (p.get("adversary") or "")[:40]] for p in pulses[:8]]}
    try:
        d = _json(f"https://api.greynoise.io/v3/community/{q}", {"Accept": "application/json"})
    except ValueError as exc:
        if "404" in str(exc):
            return {"seen": False, "message": "mai osservato mentre scansiona Internet"}
        raise
    return {"seen": True, "noise": bool(d.get("noise")), "riot": bool(d.get("riot")), "classification": d.get("classification") or "", "name": (d.get("name") or "")[:60],
            "last_seen": d.get("last_seen") or "", "link": d.get("link") or "", "message": (d.get("message") or "")[:120]}


def check_public(ip: str, provider: str) -> dict:
    """Interroga UN servizio per UN IP (a richiesta, l'IP viene comunicato al servizio) e salva la risposta in cache."""
    if not is_public(ip):
        raise ValueError("indirizzo non pubblico: non ha senso chiederlo a un servizio esterno")
    if provider in PUBLIC:
        if cached(provider, ip) is None:
            _store(provider, ip, query_public(provider, ip))
    elif provider in LIMITS:
        key = keys().get(provider)
        if not key:
            raise ValueError(f"configura prima la chiave API di {LIMITS[provider]['name']} (Threat intelligence → Feed e aggiornamenti)")
        if cached(provider, ip) is None:
            if LIMITS[provider]["day"] - usage()[provider]["used"] <= 5:
                raise ValueError(f"quota giornaliera di {LIMITS[provider]['name']} esaurita")
            _store(provider, ip, query(provider, ip, key))
            _spend(provider)
    else:
        raise ValueError("servizio sconosciuto")
    return lookup(ip)


ABUSE_CATEGORIES = {1: "DNS compromesso", 2: "DNS poisoning", 3: "Ordini fraudolenti", 4: "Attacco DDoS", 5: "Brute force FTP", 6: "Ping of death", 7: "Phishing", 8: "Frode VoIP",
                    9: "Proxy aperto", 10: "Spam web", 11: "Spam e-mail", 12: "Spam nei blog", 13: "IP VPN", 14: "Scansione di porte", 15: "Hacking", 16: "SQL injection", 17: "Spoofing",
                    18: "Brute force", 19: "Bot web aggressivo", 20: "Host compromesso", 21: "Attacco ad applicazioni web", 22: "Attacco SSH", 23: "Dispositivo IoT preso di mira"}


def query(provider: str, ip: str, key: str) -> dict:
    """Risposta ridotta ai campi che servono; solleva ValueError."""
    if provider == "abuseipdb":
        d = (_json("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""}), {"Key": key, "Accept": "application/json"})).get("data") or {}
        cats: dict = {}
        for r in d.get("reports") or []:
            for c in r.get("categories") or []:
                cats[ABUSE_CATEGORIES.get(c, f"categoria {c}")] = cats.get(ABUSE_CATEGORIES.get(c, f"categoria {c}"), 0) + 1
        return {"score": int(d.get("abuseConfidenceScore") or 0), "reports": int(d.get("totalReports") or 0), "country": d.get("countryCode") or "", "isp": (d.get("isp") or "")[:60],
                "usage": (d.get("usageType") or "")[:40], "users": int(d.get("numDistinctUsers") or 0), "last_reported": (d.get("lastReportedAt") or "")[:19],
                "domain": (d.get("domain") or "")[:60], "tor": bool(d.get("isTor")), "whitelisted": bool(d.get("isWhitelisted")),
                "categories": [[k, v] for k, v in sorted(cats.items(), key=lambda kv: -kv[1])[:8]]}
    d = ((_json(f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip)}", {"x-apikey": key})).get("data") or {}).get("attributes") or {}
    st = d.get("last_analysis_stats") or {}
    engines = sorted(([n, r.get("category") or "", (r.get("result") or "")[:40]] for n, r in (d.get("last_analysis_results") or {}).items() if r.get("category") in ("malicious", "suspicious")),
                     key=lambda e: (e[1] != "malicious", e[0].lower()))[:60]
    return {"malicious": int(st.get("malicious") or 0), "suspicious": int(st.get("suspicious") or 0), "harmless": int(st.get("harmless") or 0), "undetected": int(st.get("undetected") or 0),
            "owner": (d.get("as_owner") or "")[:60], "country": d.get("country") or "", "asn": d.get("asn") or "", "network": (d.get("network") or "")[:40],
            "reputation": d.get("reputation") if isinstance(d.get("reputation"), int) else None, "tags": [str(t)[:30] for t in (d.get("tags") or [])[:8]],
            "last_analysis": time.strftime("%Y-%m-%d", time.gmtime(d["last_analysis_date"])) if isinstance(d.get("last_analysis_date"), (int, float)) else "", "engines": engines}


def verdict(provider: str, d: dict) -> tuple[str, bool]:
    """(testo, preoccupante): AbuseIPDB da 50/100 di confidenza, VirusTotal da 3 motori che dicono «malicious»."""
    if provider == "otx":
        return f"AlienVault OTX {d['pulses']} pulse" + (f", {', '.join(d['families'][:3])}" if d.get("families") else ""), d["pulses"] >= 3
    if provider == "greynoise":
        if not d.get("seen"):
            return "GreyNoise: non osservato", False
        return f"GreyNoise {d.get('classification') or 'sconosciuto'}" + (" (servizio noto, RIOT)" if d.get("riot") else " (rumore di fondo)" if d.get("noise") else ""), d.get("classification") == "malicious"
    if provider == "abuseipdb":
        return f"AbuseIPDB {d['score']}/100, {d['reports']} segnalazioni" + (f", {d['isp']}" if d.get("isp") else ""), d["score"] >= 50
    return f"VirusTotal {d['malicious']} motori malevoli, {d['suspicious']} sospetti" + (f", {d['owner']}" if d.get("owner") else ""), d["malicious"] >= 3


def notes(*ips) -> list[dict]:
    """Per i problemi: feed in cui compare l'IP e reputazioni già in cache (nessuna richiesta di rete)."""
    out = []
    keyed = [i for i in ips if i]
    h = hits(keyed)
    for ip in keyed:
        for x in h.get(ip, []):
            out.append({"ip": ip, "source": x["name"], "text": x["label"] or "presente nel feed", "bad": True})
        for p in LIMITS:
            d = cached(p, ip)
            if d:
                t, bad = verdict(p, d)
                out.append({"ip": ip, "source": LIMITS[p]["name"], "text": t, "bad": bad})
    return out


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def check(ips: list[str], providers: list[str] | None = None, sleep=time.sleep) -> list[dict]:
    """Interroga i servizi per gli IP dati (solo pubblici), rispettando cache, quote giornaliere e pausa fra le richieste.
    Aggiorna RUN mentre lavora. Restituisce una riga per IP con i verdetti."""
    k = keys()
    use = [p for p in (providers or list(LIMITS)) if p in LIMITS and k.get(p)]
    ips = [i for i in dict.fromkeys(ips) if is_public(i)]
    RUN.update(running=True, done=0, total=len(ips), started=time.time(), message="", results=[])
    rows = []
    try:
        if not use:
            raise ValueError("nessuna chiave configurata (AbuseIPDB o VirusTotal)")
        for ip in ips:
            row = {"ip": ip, "checks": []}
            for p in use:
                d = cached(p, ip)
                if d is None:
                    left = LIMITS[p]["day"] - usage()[p]["used"]
                    if left <= 5:  # un piccolo margine per non finire la quota di chi usa la stessa chiave altrove
                        row["checks"].append({"source": LIMITS[p]["name"], "text": "quota giornaliera esaurita", "bad": False, "skipped": True})
                        continue
                    try:
                        d = query(p, ip, k[p])
                    except ValueError as exc:
                        row["checks"].append({"source": LIMITS[p]["name"], "text": str(exc), "bad": False, "error": True})
                        if "quota" in str(exc) or "chiave" in str(exc):
                            use = [x for x in use if x != p]  # inutile insistere
                        continue
                    _spend(p)
                    _store(p, ip, d)
                    sleep(LIMITS[p]["pause"])
                t, bad = verdict(p, d)
                row["checks"].append({"source": LIMITS[p]["name"], "text": t, "bad": bad})
            rows.append(row)
            RUN.update(done=RUN["done"] + 1, results=rows)
    except ValueError as exc:
        RUN["message"] = str(exc)
    finally:
        RUN.update(running=False, results=rows)
    return rows
