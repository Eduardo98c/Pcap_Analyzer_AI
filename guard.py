"""Controllo anti-invenzioni: un modello piccolo cita spesso IP o problemi che non esistono.
Si confronta ciò che la risposta cita con ciò che il modello ha davvero ricevuto (prompt e risultati degli strumenti)."""
import re

IP_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]*\d)")
ID_RE = re.compile(r"\b[PMY]\d{1,5}\b")


def source_text(messages) -> str:
    parts = []
    for m in messages:
        parts.append(str(m.get("content") or ""))
        for c in m.get("tool_calls") or []:
            parts.append(str(c.get("function", {}).get("arguments", "")))
    return "\n".join(parts)


def unknown_refs(answer: str, source: str, ids: set | None = None) -> dict:
    """IP (e, se `ids` è dato, ID di problema) citati nella risposta ma assenti dai dati forniti."""
    known_ips = set(IP_RE.findall(source))
    ips = sorted({ip for ip in IP_RE.findall(answer) if ip not in known_ips and not ip.endswith((".0", ".255"))}, key=lambda s: tuple(int(x) for x in s.split(".")))
    bad_ids = sorted({i.upper() for i in ID_RE.findall(answer) if ids is not None and i.upper() not in ids}, key=lambda s: (s[0], int(s[1:])))
    return {"ip": ips[:12], "id": bad_ids[:12]}


def warning(found: dict) -> str:
    """Riga da accodare al testo dell'IA; vuota se è tutto presente nei dati."""
    parts = []
    if found.get("ip"):
        parts.append("IP che non compaiono nei dati forniti al modello: " + ", ".join(found["ip"]))
    if found.get("id"):
        parts.append("ID di problema inesistenti: " + ", ".join(found["id"]))
    return ("⚠ Verifica automatica: la risposta cita " + "; ".join(parts) + ". Considerali inventati dal modello.") if parts else ""


# ---------------------------------------------------------------------------------------------- verifica frase per frase
# Un modello piccolo scrive cose plausibili ma non nei dati («88.60 con accessi FTP/HTTP» quando FTP/HTTP erano su 88.49; «mancano i log di X»
# quando i log di X sono nel prompt; «backdoor sulla porta 949» quando era una risposta DNS). Per ogni frase si controlla, SENZA chiedere altro al modello,
# che gli IP, gli ID, le porte e i servizi citati insieme compaiano insieme in almeno una riga dei dati ricevuti. Le frasi non confermate si tolgono.
SERVICES = {"modbus": {502}, "ftp": {21}, "http": {80, 8080, 8000, 8081}, "https": {443, 8443}, "ssh": {22}, "telnet": {23}, "dns": {53}, "smb": {445, 139},
            "openvpn": {1194}, "ntp": {123}, "rdp": {3389}, "snmp": {161, 162}, "s7": {102}, "vnc": {5900}, "smtp": {25}, "netbus": {12345, 12346}}
PORT_RE = re.compile(r"(?:\bporte?\s+((?:\d{1,5}(?:\s*(?:,|/|e|ed)\s*)?)+))|(?:\b(\d{1,5})/(?:tcp|udp)\b)|(?:\b(?:\d{1,3}\.){3}\d{1,3}:(\d{1,5})\b)", re.I)
SERVICE_RE = re.compile(r"\b(" + "|".join(SERVICES) + r")\b", re.I)
MISSING_RE = re.compile(r"\b(manca|mancano|mancante|mancanti|assente|assenti|non (?:ci sono|è presente|sono presenti|è disponibile|disponibili))\b", re.I)
SENT_RE = re.compile(r"(?<=[.;!?])\s+(?=[A-ZÀ-Ý0-9«\"])")


def ports_in(text: str) -> set:
    out = set()
    for m in PORT_RE.finditer(text):
        for g in m.groups():
            for n in re.findall(r"\d{1,5}", g or ""):
                if 0 < int(n) <= 65535:
                    out.add(int(n))
    return out


def associations(source: str) -> dict:
    """{'ip': {porte, servizi, ID}, 'ids': {ID: {ip}}, 'lines': {ip: n righe}}: che cosa compare INSIEME a che cosa, riga per riga."""
    by_ip: dict[str, set] = {}
    by_id: dict[str, set] = {}
    lines: dict[str, int] = {}
    for line in source.splitlines():
        ips = set(IP_RE.findall(line))
        if not ips:
            continue
        tokens = ports_in(line) | {w.lower() for w in SERVICE_RE.findall(line)} | {i.upper() for i in ID_RE.findall(line)}
        for ip in ips:
            by_ip.setdefault(ip, set()).update(tokens)
            lines[ip] = lines.get(ip, 0) + 1
        for i in (t for t in tokens if isinstance(t, str) and ID_RE.fullmatch(t)):
            by_id.setdefault(i, set()).update(ips)
    return {"ip": by_ip, "ids": by_id, "lines": lines}


def _port_ok(tokens: set, port: int) -> bool:
    return port in tokens or any(port in SERVICES[s] and s in tokens for s in SERVICES)


def _service_ok(tokens: set, name: str) -> bool:
    return name in tokens or bool(tokens & SERVICES[name])


def sanitize(text: str, source: str, ids: set | None = None) -> tuple[str, list[str]]:
    """Toglie le frasi con IP/ID inesistenti, con porte o servizi mai visti insieme a quell'IP, e le frasi «manca X» quando X è nei dati.
    Ritorna (testo, motivi delle frasi tolte)."""
    known_ips = set(IP_RE.findall(source))
    assoc = associations(source)
    has_payload = "SESSIONE " in source or "Payload letto" in source
    removed: list[str] = []

    def reason(unit: str) -> str:
        ips = IP_RE.findall(unit)
        if any(ip not in known_ips and not ip.endswith((".0", ".255")) for ip in ips):
            return "IP che non compare nei dati"
        if ids is not None and any(i.upper() not in ids for i in ID_RE.findall(unit)):
            return "ID di problema inesistente"
        known = [ip for ip in ips if ip in known_ips]
        if known:
            tokens = set().union(*(assoc["ip"].get(ip, set()) for ip in known))
            for p in ports_in(unit):
                if not _port_ok(tokens, p):
                    return f"porta {p} mai vista con {', '.join(known)}"
            for s in {w.lower() for w in SERVICE_RE.findall(unit)}:
                if not _service_ok(tokens, s):
                    return f"{s} mai visto con {', '.join(known)}"
            for i in ID_RE.findall(unit):
                owners = assoc["ids"].get(i.upper())
                if owners is not None and not (owners & set(known)):
                    return f"{i.upper()} non riguarda {', '.join(known)}"
        if MISSING_RE.search(unit):
            if any(assoc["lines"].get(ip, 0) >= 4 for ip in known):
                return "dichiara mancanti dati che nel prompt ci sono"
            if has_payload and re.search(r"payload|contenut", unit, re.I):
                return "dichiara mancante il payload che nel prompt c'è"
        return ""

    out_lines = []
    for line in text.splitlines():
        if not line.strip():
            out_lines.append("")
            continue
        lead = re.match(r"\s*(?:(?:\d{1,2}[.)]|[-•*])\s+)?", line).group(0)
        kept = []
        for unit in SENT_RE.split(line[len(lead):]):
            why = reason(unit)
            if why:
                removed.append(f"{why}: {unit.strip()[:140]}")
            else:
                kept.append(unit)
        out_lines.append((lead + " ".join(kept)) if kept else "")
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(out_lines)).strip()
    text = re.sub(r"(?m)^\s*\d+[.)]\s*$\n?", "", text).strip()
    return text, removed


def _norm(sentence: str) -> frozenset:
    return frozenset(w for w in re.findall(r"[a-z0-9àèéìòù./:]+", sentence.lower()) if len(w) > 2)


def dedupe(text: str, seen: list) -> str:
    """Toglie le frasi (≥ 8 parole) già dette in un testo precedente (stesso contenuto, anche con poche parole cambiate). `seen` si aggiorna."""
    out = []
    for line in text.splitlines():
        lead = re.match(r"\s*(?:(?:\d{1,2}[.)]|[-•*])\s+)?", line).group(0)
        kept = []
        for unit in SENT_RE.split(line[len(lead):]):
            n = _norm(unit)
            dup = len(n) >= 8 and any(len(n & s) / max(1, len(n | s)) >= 0.7 for s in seen)
            if not dup:
                kept.append(unit)
                if len(n) >= 8:
                    seen.append(n)
        out.append((lead + " ".join(kept)) if kept else "")
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()
