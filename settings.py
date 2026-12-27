"""Impostazioni globali: perimetro (i miei IP) e host fidati. File settings.json accanto all'app.

Perimetro vuoto = si usano le reti private standard (comportamento predefinito).
Perimetro impostato = "mio" è solo ciò che è nelle liste; "esterno" è tutto il resto, tranne loopback,
link-local, multicast e broadcast (che non sono né miei né esterni).
"""
import functools
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import threading
from pathlib import Path

PATH = Path(__file__).resolve().parent / "settings.json"
MAX_ENTRIES = 500
DEFAULT_MINE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|22[4-9]\.|23[0-9]\.|255\.|0\.|fe80|f[cd]|ff|::)")
LABELS = ("inbound", "outbound", "interna", "esterna", "altro")
_lock = threading.Lock()
_cache: dict = {}


def parse_net(text: str):
    text = str(text).strip()
    if not text:
        raise ValueError("riga vuota")
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"'{text[:60]}' non è un IP o una rete valida (esempi: 10.0.0.5, 192.168.1.0/24, fd00::/8)")


IP_TOKEN = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)"


def parse_entry(net_text, rest="") -> tuple[list, str, list[str]]:
    """Una riga dell'elenco → (reti, nome, spiegazioni di come è stata letta).

    Oltre a «IP» e «IP/prefisso» capisce le forme che le persone scrivono davvero e che altrimenti diventerebbero un IP singolo con un
    «nome» sbagliato: «192.168.88.0 /23», «192.168.88.0 23», «192.168.88.0 255.255.254.0» (maschera), «192.168.88.0 0.0.1.255» (wildcard),
    intervalli «192.168.88.10-192.168.88.50» o «192.168.88.10 - 192.168.88.50» (diventano le reti CIDR che li coprono) e più reti separate da virgola."""
    first, rest = str(net_text or "").strip(), str(rest or "").strip()
    if not first:
        raise ValueError("riga vuota")
    typed = (first + " " + rest).strip()
    merged = False
    if re.fullmatch(IP_TOKEN, first):  # «IP /23», «IP 23», «IP maschera»: la parte dopo lo spazio è il prefisso, non il nome
        m = re.match(r"^/\s*(\d{1,3})\b\s*(.*)$", rest)
        if m:
            first, rest, merged = f"{first}/{m[1]}", m[2], True
        elif re.fullmatch(r"\d{1,2}", rest):
            first, rest, merged = f"{first}/{rest}", "", True
        else:
            m = re.match(rf"^({IP_TOKEN})\b\s*(.*)$", rest)
            if m:
                try:
                    ipaddress.ip_network(f"{first}/{m[1]}", strict=False)  # maschera di rete o wildcard
                    first, rest, merged = f"{first}/{m[1]}", m[2], True
                except ValueError:
                    pass
    span = re.fullmatch(rf"({IP_TOKEN})\s*-\s*({IP_TOKEN})", first)
    ends = (span[1], span[2]) if span else None
    if not ends and re.fullmatch(IP_TOKEN, first):  # «a - b» scritto con gli spazi: il trattino finisce nel nome
        m = re.match(rf"^-\s*({IP_TOKEN})\b\s*(.*)$", rest)
        if m:
            ends, rest = (first, m[1]), m[2]
    notes: list[str] = []
    if ends:
        try:
            lo, hi = ipaddress.ip_address(ends[0]), ipaddress.ip_address(ends[1])
            if lo.version != hi.version or lo > hi:
                raise ValueError
        except ValueError:
            raise ValueError(f"'{typed[:60]}' non è un intervallo valido (esempio: 192.168.1.10-192.168.1.50)")
        nets = list(ipaddress.summarize_address_range(lo, hi))
        if len(nets) > 64:
            raise ValueError(f"'{typed[:60]}': l'intervallo richiede troppe reti, scrivilo come reti con prefisso")
        notes.append(f"{ends[0]}-{ends[1]} → " + ", ".join(map(str, nets)))
        return nets, rest, notes
    nets = []
    for part in [p.strip() for p in re.split(r"[,;]", first) if p.strip()]:
        net = parse_net(part)
        if "/" in part:
            if merged or str(net) != part:
                host_bits = ipaddress.ip_interface(part.split("/")[0] + "/" + str(net.prefixlen)).ip != net.network_address
                notes.append(f"{typed if merged else part} → {net}" + (" (i bit dell'host sono azzerati: la rete è quella)" if host_bits else ""))
        nets.append(net)
    return nets, rest, notes


def clean_entries(raw, key: str, label: str, notes: list | None = None) -> list[dict]:
    """Normalizza e valida; solleva ValueError con il messaggio da mostrare all'utente. `notes` raccoglie come sono state lette le righe."""
    if not isinstance(raw, list):
        raise ValueError(f"{label}: formato non valido")
    if len(raw) > MAX_ENTRIES:
        raise ValueError(f"{label}: al massimo {MAX_ENTRIES} voci")
    out, seen = [], set()
    for i, item in enumerate(raw, 1):
        item = item if isinstance(item, dict) else {"net": item}
        try:
            nets, rest, how = parse_entry(item.get("net", ""), item.get("name", item.get("note", "")))
        except ValueError as exc:
            raise ValueError(f"{label}, voce {i}: {exc}")
        if notes is not None:
            notes += [f"{label}: {h}" for h in how]
        note = "".join(c for c in str(rest or "") if ord(c) >= 32).strip()[:80]
        for net in nets:
            if str(net) in seen:
                continue
            seen.add(str(net))
            out.append({"net": str(net), key: note})
    return out


def parse_ports(text) -> list[tuple[int, int]]:
    """«80,443,8000-8100» -> [(80, 80), (443, 443), (8000, 8100)]; vuoto = tutte le porte."""
    out = []
    for part in str(text or "").replace(" ", "").split(","):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m or not (0 <= int(m[1]) <= int(m[2] or m[1]) <= 65535):
            raise ValueError(f"porte non valide: '{str(text)[:40]}' (esempio: 80,443,8000-8100)")
        out.append((int(m[1]), int(m[2] or m[1])))
    return out


def clean_exposed(raw, notes: list | None = None) -> list[dict]:
    """Server raggiungibili da fuori: {net, ports: "80,443" (vuoto = tutte), note}."""
    if not isinstance(raw, list):
        raise ValueError("Server esposti: formato non valido")
    if len(raw) > MAX_ENTRIES:
        raise ValueError(f"Server esposti: al massimo {MAX_ENTRIES} voci")
    out, seen = [], set()
    for i, item in enumerate(raw, 1):
        item = item if isinstance(item, dict) else {"net": item}
        try:
            nets, rest, how = parse_entry(item.get("net", ""), item.get("note", item.get("name", "")))
            given = str(item.get("ports", "") or "")
            if not given:  # «10.0.0.0 /24 80,443 nome»: dopo la maschera possono esserci le porte
                first, _, tail = rest.partition(" ")
                if first and re.fullmatch(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*", first):
                    given, rest = first, tail.strip()
            ports = parse_ports(given)
        except ValueError as exc:
            raise ValueError(f"Server esposti, voce {i}: {exc}")
        if notes is not None:
            notes += [f"Server esposti: {h}" for h in how]
        text = ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ports)
        note = "".join(c for c in str(rest or "") if ord(c) >= 32).strip()[:80]
        for net in nets:
            if (str(net), text) in seen:
                continue
            seen.add((str(net), text))
            out.append({"net": str(net), "ports": text, "note": note})
    return out


class Nets:
    def __init__(self, entries: list[dict]):
        self.nets = [ipaddress.ip_network(e["net"]) for e in entries]
        self.names = [e.get("name") or e.get("note") or "" for e in entries]
        self.contains = functools.lru_cache(maxsize=200_000)(self._contains)

    def __bool__(self):
        return bool(self.nets)

    def _contains(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == n.version and addr in n for n in self.nets)

    def name_of(self, ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        return next((nm for n, nm in zip(self.nets, self.names) if addr.version == n.version and addr in n), "")


class State:
    def __init__(self, data: dict):
        self.data = data
        self.perimeter = Nets(data["perimeter"])
        self.trusted = Nets(data["trusted"])
        self.outbound = Nets(data.get("outbound", []))
        self.watch = Nets(data.get("watch", []))  # IP o reti sospette indicate dall'utente (elenco di indicatori): chi le contatta va segnalato
        self.exposed = [(ipaddress.ip_network(e["net"]), parse_ports(e["ports"]), e["note"]) for e in data.get("exposed", [])]
        self.version = hashlib.sha1(json.dumps(data, sort_keys=True).encode()).hexdigest()[:10]

    @property
    def custom(self) -> bool:
        return bool(self.perimeter)

    def is_mine(self, ip) -> bool:
        if not ip:
            return False
        return self.perimeter.contains(str(ip)) if self.custom else bool(DEFAULT_MINE.match(str(ip)))

    def is_external(self, ip) -> bool:
        if not ip:
            return False
        ip = str(ip)
        if self.custom:
            if self.perimeter.contains(ip):
                return False
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                return False
            return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or ip == "255.255.255.255")
        return not DEFAULT_MINE.match(ip)

    def is_exposed(self, ip, port) -> bool:
        """L'IP (e la porta, se indicata) è dichiarato come raggiungibile da fuori."""
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        return any(addr.version == n.version and addr in n and (not ranges or any(a <= int(port or -1) <= b for a, b in ranges))
                   for n, ranges, _ in self.exposed)

    def exposed_host(self, ip) -> bool:
        """L'IP compare tra i server esposti (con qualunque porta)."""
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        return any(addr.version == n.version and addr in n for n, _, _ in self.exposed)

    def is_watched(self, ip) -> bool:
        return bool(ip) and bool(self.watch) and self.watch.contains(str(ip))

    def role(self, ip) -> str:
        """Ruolo dichiarato dall'utente per l'IP: «uscita» (host in uscita, es. proxy), «server» (server esposto), «fidato», «sospetto» (elenco indicatori) o vuoto."""
        if not ip:
            return ""
        if self.outbound and self.outbound.contains(str(ip)):
            return "uscita"
        if self.exposed_host(ip):
            return "server"
        if self.is_trusted(ip):
            return "fidato"
        return "sospetto" if self.is_watched(ip) else ""

    def is_trusted(self, ip) -> bool:
        return bool(ip) and bool(self.trusted) and self.trusted.contains(str(ip))

    def direction(self, orig, resp, proto=None, history=None) -> tuple[str, bool]:
        """(etichetta, incerta). Il verso è quello del primo pacchetto visto: se una connessione TCP non inizia
        con un SYN dell'originatore (cattura partita a metà) il verso può essere invertito."""
        a_mine, b_mine = self.is_mine(orig), self.is_mine(resp)
        a_ext, b_ext = self.is_external(orig), self.is_external(resp)
        if a_mine and b_mine:
            label = "interna"
        elif a_mine and b_ext:
            label = "outbound"
        elif a_ext and b_mine:
            label = "inbound"
        elif a_ext and b_ext:
            label = "esterna"
        else:
            label = "altro"
        uncertain = proto == "tcp" and bool(history) and not str(history).startswith("S")
        return label, uncertain

    def install(self, db) -> None:
        """Crea la tabella temporanea ipclass(ip, mine, ext) con gli IP distinti di zeek_conn, classificati in Python.
        Le regole SQL la usano con mine_sql()/ext_sql(): niente funzioni Python in DuckDB (richiederebbero numpy)."""
        have = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
        ips = []
        if "zeek_conn" in have:
            cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
            if {"id.orig_h", "id.resp_h"} <= cols:
                ips = [r[0] for r in db.execute('SELECT "id.orig_h" AS ip FROM zeek_conn UNION SELECT "id.resp_h" FROM zeek_conn').fetchall()
                       if r[0]]
        db.execute("CREATE OR REPLACE TEMP TABLE ipclass(ip VARCHAR, mine BOOLEAN, ext BOOLEAN)")
        if ips:
            # Un solo INSERT con liste: executemany riga per riga con centinaia di migliaia di IP richiede decine di secondi.
            db.execute("INSERT INTO ipclass SELECT unnest(?::VARCHAR[]), unnest(?::BOOLEAN[]), unnest(?::BOOLEAN[])",
                       [ips, [self.is_mine(ip) for ip in ips], [self.is_external(ip) for ip in ips]])

    def direction_where(self, value: str, cols: set | None = None, o='"id.orig_h"', r='"id.resp_h"') -> str | None:
        if value == "incerta":
            return "proto = 'tcp' AND history IS NOT NULL AND left(history, 1) <> 'S'" if cols is None or "history" in cols else "1 = 0"
        mo, mr, eo, er = mine_sql(o), mine_sql(r), ext_sql(o), ext_sql(r)
        return {"inbound": f"{eo} AND {mr}", "outbound": f"{mo} AND {er}",
                "interna": f"{mo} AND {mr}", "esterna": f"{eo} AND {er}",
                "altro": f"NOT (({mo} OR {eo}) AND ({mr} OR {er}))"}.get(value)


def mine_sql(col: str) -> str:
    return f"coalesce({col} IN (SELECT ip FROM ipclass WHERE mine), false)"


def ext_sql(col: str) -> str:
    return f"coalesce({col} IN (SELECT ip FROM ipclass WHERE ext), false)"


def _scan_min(value, strict=True) -> dict:
    """Soglia minima (porte o host distinti) per segnalare una scansione; assente = valore predefinito dell'app."""
    if value in (None, ""):
        return {}
    try:
        n = int(value)
        if not 20 <= n <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        if strict:
            raise ValueError("La soglia delle scansioni deve essere un numero tra 20 e 65535")
        return {}
    return {"scan_min": n}


SCAN_OUT = ("normal", "lower", "ignore")


def _scan_out(value, strict=True) -> dict:
    """Come trattare le scansioni che partono da un IP del perimetro verso bersagli solo esterni."""
    if value in (None, ""):
        return {}
    if value not in SCAN_OUT:
        if strict:
            raise ValueError("Scansioni in uscita: scegli normal, lower o ignore")
        return {}
    return {"scan_out": value}


def _read() -> dict:
    try:
        raw = json.loads(PATH.read_text(encoding="utf-8"))
        return {"perimeter": clean_entries(raw.get("perimeter", []), "name", "Perimetro"),
                "trusted": clean_entries(raw.get("trusted", []), "note", "Host fidati"), **_scan_min(raw.get("scan_min"), strict=False),
                **_scan_out(raw.get("scan_out"), strict=False),
                "exposed": clean_exposed(raw.get("exposed", [])), "outbound": clean_entries(raw.get("outbound", []), "note", "Host in uscita"),
                "watch": clean_entries(raw.get("watch", []), "note", "IP sospetti")}
    except (OSError, ValueError, AttributeError):
        return {"perimeter": [], "trusted": []}


def state() -> State:
    """Impostazioni correnti (rilette solo se il file cambia)."""
    try:
        st = PATH.stat()
        stamp = (str(PATH), st.st_mtime_ns, st.st_size)
    except OSError:
        stamp = (str(PATH), 0, 0)
    with _lock:
        if _cache.get("stamp") != stamp:
            _cache.update(stamp=stamp, state=State(_read()))
        return _cache["state"]


def save(perimeter, trusted, scan_min="keep", scan_out="keep", exposed="keep", outbound="keep", watch="keep") -> State:
    notes: list[str] = []
    data = {"perimeter": clean_entries(perimeter, "name", "Perimetro", notes),
            "trusted": clean_entries(trusted, "note", "Host fidati", notes),
            **(_scan_min(scan_min) if scan_min != "keep" else _scan_min(state().data.get("scan_min"), strict=False)),
            **(_scan_out(scan_out) if scan_out != "keep" else _scan_out(state().data.get("scan_out"), strict=False)),
            "exposed": clean_exposed(state().data.get("exposed", []) if exposed == "keep" else exposed, notes),
            "outbound": clean_entries(state().data.get("outbound", []) if outbound == "keep" else outbound, "note", "Host in uscita", notes),
            "watch": clean_entries(state().data.get("watch", []) if watch == "keep" else watch, "note", "IP sospetti", notes)}
    fd, tmp = tempfile.mkstemp(dir=PATH.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, PATH)
    st = state()
    st.notes = notes  # come sono state lette le righe che non erano già nella forma «rete/prefisso»
    return st
