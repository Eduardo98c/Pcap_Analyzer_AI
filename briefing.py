"""Dati già raccolti per la chat: prima di interpellare il modello l'app capisce che cosa si chiede (cronologia, host, servizio, sospetti, anomalie)
e allega i fatti pertinenti, già correlati tra loro. Così il modello fa una sola chiamata invece di cercare da solo in 3-4 giri (ognuno costa minuti
su un modello locale) e non risponde «mancano i dati» quando i dati ci sono. Tutti i testi che vengono dalla cattura sono dati non fidati."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TIME_RE = re.compile(r"cronolog|ordine (?:temporale|cronolog)|cos['’]?è successo|cosa è successo|ricostruisc|sequenza|storia|timeline|quando|evoluzion|in che ordine", re.I)
WHO_RE = re.compile(r"sospett|attacc|chi (?:ha|è|sta)|colpevol|compromess|vittim|bersagli|più pericolos|priorit", re.I)
ANOMALY_RE = re.compile(r"anomal|silenzios|insolit|strano|strani|baseline|deviaz|fuori dal normale|nascost", re.I)
LOGIN_RE = re.compile(r"forza bruta|brute|login|accessi|accesso|autentic|password|credenzial", re.I)
SERVICES = {"ssh": [22], "telnet": [23], "rdp": [3389], "ftp": [21], "smb": [445], "dns": [53], "http": [80, 8080], "https": [443], "tls": [443], "ssl": [443],
            "modbus": [502], "vnc": [5900], "mysql": [3306], "rpc": [135], "smtp": [25], "snmp": [161], "ntp": [123], "ldap": [389], "kerberos": [88]}
LOGIN_PORTS = [22, 23, 21, 3389, 445, 5900, 3306]


def hms(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S") if ts is not None else "--:--:--"


def day(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts is not None else ""


def timeline(items: list, anomalies: dict | None, limit: int = 45) -> str:
    """Problemi ed episodi anomali in un'unica cronologia (UTC)."""
    rows = [(f.get("first"), f"{f['id']} [{f.get('severity')}] {f['title']} {f.get('src') or ''}→{f.get('dst') or ''}".strip() + (f" x{f['count']}" if f.get("count", 1) > 1 else ""))
            for f in items if f.get("first") is not None]
    if anomalies and anomalies.get("available"):
        rows += [(e["first"], f"ANOMALIA {e['ip']}: {e['text']}") for e in anomalies["episodes"] if e["scope"] == "host"]
    undated = [f for f in items if f.get("first") is None]
    rows.sort(key=lambda r: r[0])
    if not rows:
        return ""
    lines, last_day = [], ""
    for ts, text in rows[:limit]:
        if day(ts) != last_day:
            last_day = day(ts)
            lines.append(f"[{last_day} UTC]")
        lines.append(f"{hms(ts)} {text}")
    if len(rows) > limit:
        lines.append(f"… altri {len(rows) - limit} eventi dopo {hms(rows[limit - 1][0])}")
    if undated:
        lines.append(f"({len(undated)} problemi senza orario)")
    return "CRONOLOGIA (orari UTC, problemi e anomalie insieme):\n" + "\n".join(lines)


def actors_text(case: dict, anomalies: dict | None, n: int = 8) -> str:
    lines = []
    for a in case.get("actors", [])[:n]:
        kinds = ", ".join(f"{k} x{v}" for k, v in list(a.get("kinds", {}).items())[:4])
        lines.append(f"{a['ip']}: {case['roles'].get(a['role'], a['role'])}, punteggio {a['score']}, problemi {len(a.get('problems', []))}"
                     f" ({kinds}), attivo {hms(a.get('first'))}–{hms(a.get('last'))}")
    out = "HOST CLASSIFICATI DALL'APP (ruolo, punteggio, tipi di problema):\n" + "\n".join(lines) if lines else ""
    return out


def anomalies_text(an: dict | None, n: int = 8) -> str:
    if not an or not an.get("available") or not an["hosts"]:
        return ""
    return "ANOMALIE STATISTICHE (host che escono dal proprio comportamento o da quello degli altri):\n" + "\n".join(
        f"{h['ip']} punteggio {h['score']} ({h['level']}): " + "; ".join(h["reasons"][:3]) for h in an["hosts"][:n])


def evolution_text(an: dict | None, limit: int = 30) -> str:
    """Come il comportamento si sviluppa nel tempo: chi compare, chi contatta host nuovi, quando gli host diventano anomali (stessi dati della mappa animata)."""
    ev = (an or {}).get("evolution")
    if not ev or not ev.get("events"):
        return ""
    t0, B = an["t0"], an["bucket"]
    lines = [f"{hms(t0 + e['b'] * B)} {e['text']}" for e in ev["events"][:limit]]
    groups = "; ".join(f"gruppo {g['id'] + 1}: {g['label']} ({g['size']} host)" for g in an.get("clusters", {}).get("groups", []))
    more = f"\n… altri {len(ev['events']) - limit} eventi" if len(ev["events"]) > limit else ""
    return "EVOLUZIONE NEL TEMPO (orari UTC; cosa compare e come cambia il comportamento):\n" + "\n".join(lines) + more + (f"\nGRUPPI DI COMPORTAMENTO: {groups}" if groups else "")


def port_lines(rows) -> str:
    """Righe compatte e con orari leggibili invece del JSON con i timestamp in secondi: meno token, stessa informazione."""
    try:
        data = json.loads(rows) if isinstance(rows, str) else rows
        return "\n".join(f"{r['src_ip']} → {r['dst_ip']}:{r['dst_port']}  {r['pacchetti']} pacchetti, {r['connessioni_distinte']} connessioni distinte, {hms(r.get('primo'))}–{hms(r.get('ultimo'))} UTC" for r in data)
    except (ValueError, KeyError, TypeError):
        return str(rows)


def service_text(question: str, items: list, query) -> str:
    wanted = {p for k, ports in SERVICES.items() if re.search(rf"\b{k}\b", question, re.I) for p in ports}
    login = bool(LOGIN_RE.search(question))
    if login:
        wanted |= set(LOGIN_PORTS)
    if not wanted:
        return ""
    out = []
    rx = re.compile(r"brute|forza|ssh|telnet|rdp|ftp|autent|login|password|credenz|smb|scansion", re.I) if login else re.compile("|".join(
        k for k in SERVICES if re.search(rf"\b{k}\b", question, re.I)) or "$^", re.I)
    related = [f for f in items if rx.search(f["title"] + " " + str(f.get("category", "")))][:12]
    if related:
        out.append("PROBLEMI PERTINENTI:\n" + "\n".join(f"{f['id']} [{f['severity']}] {f['title']} {f.get('src') or ''}→{f.get('dst') or ''} {hms(f.get('first'))}" for f in related))
    if query:
        ports = ",".join(str(int(p)) for p in sorted(wanted))
        try:
            rows = query("SELECT src_ip, dst_ip, dst_port, count(*) AS pacchetti, count(DISTINCT src_port) AS connessioni_distinte, min(ts) AS primo, max(ts) AS ultimo "
                         f"FROM packets WHERE dst_port IN ({ports}) AND src_ip IS NOT NULL GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 12", 12)
            if rows and rows not in ("[]", ""):
                out.append(f"TRAFFICO VERSO LE PORTE {ports} (dai pacchetti; molte connessioni distinte dallo stesso host verso la stessa porta = possibile forza bruta):\n{port_lines(rows)[:1800]}")
        except Exception:
            pass
    return "\n".join(out)


def host_text(ip: str, dossier, tools: dict, an: dict | None) -> str:
    parts = []
    try:
        parts.append(f"DOSSIER {ip}:\n" + dossier(ip)[:3600])
    except Exception:
        pass
    if tools.get("connessioni"):
        try:
            parts.append(f"CONNESSIONI DI {ip}:\n" + tools["connessioni"](ip, "", "tutte", None)[:1800])
        except Exception:
            pass
    elif tools.get("query") and IP_RE.fullmatch(ip):
        try:
            parts.append(f"CONTATTI DI {ip} (dai pacchetti: destinazione, porta, protocollo, pacchetti):\n" + tools["query"](
                f"SELECT dst_ip, dst_port, transport, count(*) AS pacchetti FROM packets WHERE src_ip = '{ip}' GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 15", 15)[:1500])
        except Exception:
            pass
    if tools.get("comportamenti"):
        try:
            parts.append(tools["comportamenti"](ip)[:1800])
        except Exception:
            pass
    h = next((x for x in (an or {}).get("hosts", []) if x["ip"] == ip), None)
    if h:
        parts.append(f"ANOMALIA {ip}: punteggio {h['score']}: " + "; ".join(h["reasons"]))
    return "\n".join(parts)


CAMPAIGN_RE = re.compile(r"campagn|fasi|kill ?chain|ricostru|collegam|collegat|correla|coordinat|stessa (?:botnet|infrastruttura)|movimento laterale|pivot|come (?:è|e') (?:partit|avvenut)", re.I)


def intents(question: str) -> dict:
    """Cosa l'app ha capito della domanda (finisce nella traccia dell'IA)."""
    return {"ip": list(dict.fromkeys(IP_RE.findall(question)))[:2], "tempo": bool(TIME_RE.search(question)), "chi": bool(WHO_RE.search(question)),
            "anomalie": bool(ANOMALY_RE.search(question)), "accessi": bool(LOGIN_RE.search(question)),
            "campagne": bool(CAMPAIGN_RE.search(question)),
            "servizi": [k for k in SERVICES if re.search(r"\b" + re.escape(k) + r"\b", question, re.I)][:6]}


def build(question: str, items: list, case: dict, anomalies: dict | None, tools: dict, dossier, limit: int = 6500) -> tuple[str, list[str]]:
    """Restituisce (testo allegato, elenco di ciò che è stato raccolto)."""
    parts, used = [], []

    def add(label, text):
        if text:
            parts.append(text)
            used.append(label)
    ips = list(dict.fromkeys(IP_RE.findall(question)))[:2]
    time_q, who_q, an_q = bool(TIME_RE.search(question)), bool(WHO_RE.search(question)), bool(ANOMALY_RE.search(question))
    svc = service_text(question, items, tools.get("query"))
    for ip in ips:
        add(f"host {ip}", host_text(ip, dossier, tools, anomalies))
    add("servizio/porte", svc)
    if time_q or not (ips or svc or who_q or an_q):
        add("cronologia", timeline(items, anomalies))
    if who_q or time_q:
        add("host classificati", actors_text(case, anomalies))
    if an_q or time_q or who_q:
        add("anomalie", anomalies_text(anomalies))
    if time_q or an_q:
        add("evoluzione nel tempo", evolution_text(anomalies))
    if (who_q or time_q or an_q) and not ips and tools.get("comportamenti"):
        with_ = tools["comportamenti"]
        try:
            add("comportamenti", with_("")[:1800])
        except Exception:
            pass
    text = "\n\n".join(parts)
    return text[:limit], used
