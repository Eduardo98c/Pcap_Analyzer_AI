"""Fascicolo dell'indagine: attori, ruoli, fasi, prove salvate e memoria per la chat.

Tutto è calcolato dai problemi attivi (senza IA). Si salva in caso.json accanto all'analisi solo ciò che decide
l'analista: ruoli corretti a mano, prove/note, passi completati e le ultime domande fatte alla chat.
"""
import ipaddress
import json
import os
import re
import tempfile
import time
import uuid
from pathlib import Path

import findings as rules

PHASES = ["Ricognizione", "Accesso", "Controllo e dati", "Impatto", "Altro"]
CATEGORY_PHASE = {
    "Ricognizione": "Ricognizione", "Livello 2": "Ricognizione",
    "Accessi": "Accesso", "Attacchi web": "Accesso", "Wi-Fi": "Accesso", "Credenziali": "Accesso", "Protocolli insicuri": "Accesso",
    "Possibile C2": "Controllo e dati", "Esfiltrazione": "Controllo e dati", "DNS": "Controllo e dati", "File": "Controllo e dati",
    "Denial of service": "Impatto", "Industriale (OT)": "Impatto",
}
# Categorie in cui la sorgente "agisce" contro qualcuno, e quelle in cui è più probabile un host compromesso.
ATTACK = {"Ricognizione", "Denial of service", "Accessi", "Livello 2", "Attacchi web"}
SUSPECT = {"Possibile C2", "Esfiltrazione", "DNS", "File", "Industriale (OT)", "Anomalie"}
WEIGHT = {"critica": 8, "alta": 4, "media": 2, "bassa": 1}
ROLES = {"attaccante": "Attaccante probabile", "sospetto": "Sospetto", "bersaglio": "Bersaglio",
         "coinvolto": "Coinvolto", "normale": "Normale (scartato dall'analista)"}
MANUAL_ROLES = ("attaccante", "sospetto", "bersaglio", "normale")
MAX_EVIDENCE, MAX_QA, MAX_TEXT = 200, 30, 3000

NEXT_STEPS = {
    "Ricognizione": [("verifica-scanner", "Controlla se è uno scanner autorizzato (inventario, ticket, finestra di test)"),
                     ("esito-scan", "Guarda quali porte hanno risposto: una scansione riuscita è più grave di una respinta")],
    "Accessi": [("accessi-ok", "Cerca un accesso riuscito dopo i tentativi falliti (stessa coppia di host)")],
    "Credenziali": [("cred-reset", "Se le credenziali sono reali, cambiale e verifica dove sono riusate")],
    "Protocolli insicuri": [("proto-cifrati", "Valuta il passaggio a un'alternativa cifrata (SSH, HTTPS, FTPS)")],
    "Possibile C2": [("c2-dns", "Controlla periodicità e destinazione: è un servizio noto o un dominio sconosciuto?")],
    "Esfiltrazione": [("esf-volume", "Confronta il volume inviato con il normale uso dell'host")],
    "DNS": [("dns-domini", "Guarda i domini interrogati e le risposte (NXDOMAIN, nomi casuali)")],
    "File": [("file-hash", "Estrai il file e controllane l'hash prima di eseguirlo")],
    "Denial of service": [("dos-sorgente", "Verifica se la sorgente è reale o falsificata e se il servizio ha avuto disservizi")],
    "Industriale (OT)": [("ot-autorizzato", "Conferma con chi gestisce l'impianto se i comandi di scrittura sono autorizzati")],
    "Wi-Fi": [("wifi-ap", "Controlla l'access point (cifratura, WPS, PMF) e se la rete è autorizzata; cerca client espulsi o handshake")],
    "Attacchi web": [("web-risposta", "Guarda la risposta del server alle richieste sospette (codice HTTP, contenuto riflesso) e i log dell'applicazione"),
                     ("web-cookie", "Se è finito un cookie in un URL, invalida quella sessione e controlla se è stata riusata")],
    "Livello 2": [("l2-mac", "Confronta i MAC con l'inventario degli apparati")],
    "Anomalie": [("anom-ctx", "Valuta se l'anomalia si ripete o è un caso isolato")],
}
GENERIC_STEPS = [("cronologia", "Apri la cronologia dell'host e controlla cosa è successo prima e dopo il primo problema")]


def phase_of(f: dict) -> str:
    return CATEGORY_PHASE.get(f.get("category"), "Altro")


def valid_ip(text) -> str:
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return ""


def load(folder: Path) -> dict:
    try:
        data = json.loads((folder / "caso.json").read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError
    except (OSError, ValueError):
        data = {}
    data.setdefault("roles", {})
    data.setdefault("evidence", [])
    data.setdefault("done", [])
    data.setdefault("qa", [])
    return data


def save(folder: Path, data: dict) -> None:
    fd, tmp = tempfile.mkstemp(dir=folder, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, folder / "caso.json")


def clean_text(text, limit=MAX_TEXT) -> str:
    return "".join(c for c in str(text or "") if c in "\n\t" or ord(c) >= 32).strip()[:limit]


def ips_in(*texts) -> list[str]:
    found = []
    for text in texts:
        for cand in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F:]{6,}\b", str(text or "")):
            ip = valid_ip(cand)
            if ip and ip not in found:
                found.append(ip)
    return found[:12]


def add_evidence(folder: Path, kind: str, title: str, text: str, ref: str = "", ips=None, items=None) -> dict:
    kind = kind if kind in ("ia", "payload", "nota", "valutazione", "dossier") else "nota"
    title, text = clean_text(title, 200), clean_text(text)
    if not (title or text):
        raise ValueError("Prova vuota")
    linked = [valid_ip(i) for i in (ips or [])]
    linked = [i for i in linked if i]
    ref = clean_text(ref, 20).upper()
    match = next((f for f in (items or []) if f["id"] == ref), None) if ref else None
    if match:
        linked += [i for i in (match.get("src"), match.get("dst")) if i]
    linked += ips_in(title, text)
    entry = {"id": uuid.uuid4().hex[:10], "ts": round(time.time()), "kind": kind, "title": title, "text": text,
             "ref": ref, "ips": list(dict.fromkeys(linked))[:12]}
    data = load(folder)
    data["evidence"] = ([entry] + data["evidence"])[:MAX_EVIDENCE]
    save(folder, data)
    return entry


def delete_evidence(folder: Path, eid: str) -> bool:
    data = load(folder)
    before = len(data["evidence"])
    data["evidence"] = [e for e in data["evidence"] if e.get("id") != eid]
    save(folder, data)
    return len(data["evidence"]) < before


def set_role(folder: Path, ip: str, role: str, note: str = "") -> None:
    ip = valid_ip(ip)
    if not ip:
        raise ValueError("Indirizzo IP non valido")
    if role and role not in MANUAL_ROLES:
        raise ValueError("Ruolo non valido")
    data = load(folder)
    if role or note:
        data["roles"][ip] = {"role": role, "note": clean_text(note, 500)}
    else:
        data["roles"].pop(ip, None)
    save(folder, data)


def set_done(folder: Path, ip: str, step: str, done: bool) -> None:
    key = f"{valid_ip(ip)}|{clean_text(step, 40)}"
    if key.startswith("|"):
        raise ValueError("Indirizzo IP non valido")
    data = load(folder)
    data["done"] = [k for k in data["done"] if k != key] + ([key] if done else [])
    save(folder, data)


def remember_qa(folder: Path, question: str, answer: str) -> None:
    data = load(folder)
    data["qa"] = (data["qa"] + [{"ts": round(time.time()), "q": clean_text(question, 200), "a": clean_text(answer, 400)}])[-MAX_QA:]
    save(folder, data)


# ---------- problemi segnalati dall'analista (a mano, con bozza automatica o con IA) ----------
SEVERITIES = ("critica", "alta", "media", "bassa")
CATEGORIES = ["Ricognizione", "Accessi", "Wi-Fi", "Credenziali", "Protocolli insicuri", "Possibile C2", "Esfiltrazione", "DNS", "File",
              "Denial of service", "Industriale (OT)", "Livello 2", "Anomalie"]
PROTOS = ("", "icmp", "tcp", "udp", "icmpv6", "arp")
MAX_MANUAL = 100


def clean_problem(body: dict) -> dict:
    """Valida un problema inserito dall'analista o proposto dall'IA."""
    title = " ".join(str(body.get("title") or "").split())[:200]
    if len(title) < 3:
        raise ValueError("Scrivi un titolo (almeno 3 caratteri)")
    severity = str(body.get("severity") or "media")
    category = str(body.get("category") or "Anomalie")
    if severity not in SEVERITIES:
        raise ValueError("Gravità non valida")
    if category not in CATEGORIES:
        raise ValueError("Categoria non valida")
    out = {"severity": severity, "category": category, "title": title,
           "meaning": clean_text(body.get("meaning"), 1500), "action": clean_text(body.get("action"), 800),
           "src": "", "dst": ""}
    for key in ("src", "dst"):
        val = str(body.get(key) or "").strip()
        if val and not valid_ip(val):
            raise ValueError(f"Indirizzo {key} non valido")
        out[key] = valid_ip(val) if val else ""
    flt = body.get("filter") if isinstance(body.get("filter"), dict) else {}
    pf = {}
    for key in ("ip", "peer"):
        val = str(flt.get(key) or "").strip()
        if val:
            if not valid_ip(val):
                raise ValueError("Filtro pacchetti: indirizzo non valido")
            pf[key] = valid_ip(val)
    for key in ("mac", "mac_peer"):
        val = str(flt.get(key) or "").strip().lower().replace("-", ":")
        if val:
            if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", val):
                raise ValueError("Filtro pacchetti: MAC non valido (formato aa:bb:cc:dd:ee:ff)")
            pf[key] = val
    proto = str(flt.get("proto") or "").lower()
    if proto not in PROTOS:
        raise ValueError("Filtro pacchetti: protocollo non valido")
    if proto:
        pf["proto"] = proto
    if flt.get("port") not in (None, ""):
        try:
            port = int(flt["port"])
        except (TypeError, ValueError):
            raise ValueError("Filtro pacchetti: porta non valida")
        if not 1 <= port <= 65535:
            raise ValueError("Filtro pacchetti: porta non valida")
        pf["port"] = port
    if pf and "ip" not in pf and out["src"]:
        pf["ip"] = out["src"]
        if out["dst"] and "peer" not in pf:
            pf["peer"] = out["dst"]
    out["filter"] = pf
    out["origin"] = "ia" if body.get("origin") == "ia" else "analista"
    return out


def add_problem(folder: Path, body: dict, counted: tuple = (1, None, None)) -> dict:
    problem = clean_problem(body)
    data = load(folder)
    manual = data.setdefault("manual", [])
    if len(manual) >= MAX_MANUAL:
        raise ValueError(f"Massimo {MAX_MANUAL} problemi manuali")
    n = max([m["n"] for m in manual] + [0]) + 1
    count, first, last = counted
    manual.append({**problem, "n": n, "ts": round(time.time()), "count": count, "first": first, "last": last})
    save(folder, data)
    return manual[-1]


def delete_problem(folder: Path, mid: str) -> bool:
    data = load(folder)
    before = len(data.get("manual", []))
    data["manual"] = [m for m in data.get("manual", []) if f"M{m['n']}" != mid.upper()]
    save(folder, data)
    return len(data["manual"]) < before


def manual_items(folder: Path) -> list[dict]:
    """I problemi manuali nello stesso formato di quelli rilevati dalle regole (id M1, M2…)."""
    import hashlib
    out = []
    for m in load(folder).get("manual", []):
        key = hashlib.sha1(f"manuale|{m['n']}|{m['title']}".encode()).hexdigest()[:12]
        flt = m.get("filter") or {}
        out.append({"id": f"M{m['n']}", "severity": m["severity"], "category": m["category"], "title": m["title"],
                    "meaning": m["meaning"] or "Problema segnalato dall'analista.",
                    "action": m["action"] or "Verifica le prove collegate e decidi se confermarlo.",
                    "src": m["src"] or None, "dst": m["dst"] or None, "count": m.get("count") or 1,
                    "first": m.get("first"), "last": m.get("last"), "uids": [], "table": "packets" if flt else "zeek_conn",
                    "search": " ".join(x for x in (m["src"], m["dst"], flt.get("mac"), flt.get("mac_peer")) if x), "key": key, "manual": True,
                    "origin": m.get("origin", "analista"), "packet_filter": flt})
    return out


def draft(flow: list[dict], stats: dict, ip: str, peer: str, proto: str) -> dict:
    """Bozza di problema senza IA, dai fatti raccolti su una conversazione (payload e statistiche dei pacchetti)."""
    found = sorted({i for s in flow for st in s.get("streams", []) for i in st.get("indicators", [])})
    sizes = f"{stats.get('packets', 0)} pacchetti, {stats.get('bytes', 0)} byte" if stats.get("packets") else "pochi dati"
    label = (proto or "IP").upper()
    category, severity, title = "Anomalie", "bassa", f"Traffico {label} da verificare tra {ip} e {peer}"
    meaning = f"Conversazione tra {ip} e {peer} ({sizes}) segnalata dall'analista."
    big = stats.get("avg_len", 0) > 200
    if proto in ("icmp", "icmpv6"):
        if big or found:
            category, severity = "Possibile C2", "media"
            title = f"Possibile tunnel ICMP tra {ip} e {peer}"
            meaning = (f"Gli ICMP tra {ip} e {peer} portano dati ({sizes}, in media {stats.get('avg_len', 0)} byte per pacchetto): "
                       "un ping normale ne porta pochi. Possono nascondere un canale di comunicazione.")
    elif proto in ("tcp", "udp") and found:
        title = f"Contenuto sospetto nel traffico {label} tra {ip} e {peer}"
        severity = "media"
    if "credenziali" in found:
        category, severity = "Credenziali", "alta"
        title = f"Credenziali in chiaro nel traffico {label} tra {ip} e {peer}"
    elif any(x in found for x in ("comandi di shell", "intestazione di un eseguibile")):
        category, severity = "Possibile C2", "alta"
    if found:
        meaning += " Indicatori trovati nel contenuto: " + ", ".join(found) + "."
    action = "Esamina il contenuto della conversazione e confrontalo con il traffico atteso; conferma o scarta il problema dopo la verifica."
    return {"severity": severity, "category": category, "title": title, "meaning": meaning, "action": action,
            "src": ip, "dst": peer, "filter": {"ip": ip, "peer": peer, **({"proto": proto} if proto else {})}}


def draft_l2(stats: dict, mac: str, mac2: str, proto: str) -> dict:
    """Bozza per traffico visto solo a livello 2 (interfacce/MAC, senza indirizzi IP)."""
    who = f"{mac} e {mac2}" if mac and mac2 else (mac or mac2)
    sizes = f"{stats.get('packets', 0)} pacchetti, {stats.get('bytes', 0)} byte" if stats.get("packets") else "nessun pacchetto nell'indice"
    return {"severity": "bassa", "category": "Livello 2", "title": f"Traffico da verificare per {'le interfacce' if mac and mac2 else 'l’interfaccia'} {who}",
            "meaning": f"Traffico di {who} ({sizes}) segnalato dall'analista: non ha indirizzi IP, quindi lo si legge dai pacchetti.",
            "action": "Apri i pacchetti, controlla protocollo e frequenza e verifica se i MAC sono attesi nella rete; conferma o scarta il problema.",
            "src": "", "dst": "", "filter": {k: v for k, v in {"mac": mac, "mac_peer": mac2, "proto": proto}.items() if v}}


def auto_role(att: float, sus: float, tgt: float) -> str:
    if att >= 4:
        return "attaccante"
    if att > 0 or sus >= 4:
        return "sospetto"
    if tgt > 0:
        return "bersaglio"
    return "coinvolto"


def why(a_findings: list[dict], ip: str, rev: set) -> list[str]:
    """Perché l'host ha quel ruolo, in parole semplici: un motivo per tipo di problema (max 3), con gli ID."""
    out, seen = [], set()
    for r in sorted(a_findings, key=lambda r: SEVERITY_RANK.get(r["severity"], 9)):
        other = r["dst"] if r["side"] == "src" else r["src"]
        name = r["title"].split(":")[0][:70]
        if r["id"] in rev:  # «reverse»: r["src"] = vittima, r["dst"] = server che riceve; il lato "src" dell'attore è l'attaccante
            if r["side"] == "src":
                text = f"riceve i dati inviati da {r['src']}: probabile server di raccolta dell'attaccante"
            else:
                text = f"il suo browser ha inviato dati (es. un cookie) a {r['dst']}: lo script iniettato è già girato"
        elif r["side"] == "src":
            text = f"origina «{name}»" + (f" verso {other}" if other else "")
        else:
            text = f"subisce «{name}»" + (f" da {other}" if other else "")
        key = (r["kind"], r["side"])
        if key not in seen:
            seen.add(key)
            out.append(f"{text} ({r['id']})")
    return out[:3]


SEVERITY_RANK = {"critica": 0, "alta": 1, "media": 2, "bassa": 3}


NET_ROLE_TEXT = {"uscita": "host in uscita del tuo perimetro (es. proxy)", "server": "server esposto del tuo perimetro", "fidato": "host fidato",
                 "sospetto": "IP nella tua lista «IP sospetti»"}


def build(items: list[dict], stored: dict, net_role=None) -> dict:
    """Attori, cluster e roadmap a partire dai problemi attivi (già senza falsi positivi e host fidati)."""
    actors: dict[str, dict] = {}
    reverse_ids: set = set()

    def actor(ip):
        return actors.setdefault(ip, {"ip": ip, "att": 0.0, "sus": 0.0, "tgt": 0.0, "findings": [], "targets": set(),
                                      "sources": set(), "first": None, "last": None})

    for f in items:
        w, cat = WEIGHT.get(f["severity"], 1), f.get("category")
        if f.get("reverse"):
            reverse_ids.add(f["id"])
        row = {"id": f["id"], "severity": f["severity"], "title": f["title"], "phase": phase_of(f), "kind": rules.kind(f),
               "category": cat, "first": f.get("first"), "last": f.get("last"), "src": f.get("src"), "dst": f.get("dst")}
        fs, fd = (f.get("dst"), f.get("src")) if f.get("reverse") else (f.get("src"), f.get("dst"))  # reverse: src è la vittima
        for ip, side in ((fs, "src"), (fd, "dst")):
            if not ip or not valid_ip(ip):
                continue
            a = actor(ip)
            a["findings"].append({**row, "side": side})
            if side == "src":
                a["att" if cat in ATTACK else "sus"] += w if cat in ATTACK or cat in SUSPECT else w / 2
                if fd:
                    a["targets"].add(fd)
            else:
                a["tgt"] += w
                if fs:
                    a["sources"].add(fs)
            for key, val in (("first", f.get("first")), ("last", f.get("last"))):
                if val is not None:
                    a[key] = val if a[key] is None else (min(a[key], val) if key == "first" else max(a[key], val))
    done = set(stored.get("done", []))
    out = []
    for ip, a in actors.items():
        auto = auto_role(a["att"], a["sus"], a["tgt"])
        nrole = (net_role(ip) if net_role else "") or ""
        if nrole in ("uscita", "server", "fidato") and auto == "sospetto" and a["att"] == 0:
            auto = "bersaglio" if a["tgt"] > 0 else "coinvolto"  # contattare o essere contattati non rende sospetto un host del perimetro: contano gli esiti
        manual = (stored["roles"].get(ip) or {})
        role = manual.get("role") or auto
        phases = {p: [] for p in PHASES}
        for r in sorted(a["findings"], key=lambda r: (r["first"] is None, r["first"] or 0)):
            phases[r["phase"]].append(r["id"])
        cats = {r["category"] for r in a["findings"] if r["side"] == "src"} or {r["category"] for r in a["findings"]}
        steps = [(k, t) for c in sorted(cats) for k, t in NEXT_STEPS.get(c, [])] + GENERIC_STEPS
        kinds = {}
        for r in a["findings"]:
            kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
        out.append({"ip": ip, "role": role, "auto_role": auto, "manual": bool(manual.get("role")), "note": manual.get("note", ""),
                    "score": round(a["att"] + a["sus"] + a["tgt"] * 0.5, 1), "kinds": kinds,
                    "phases": {p: ids for p, ids in phases.items() if ids}, "targets": sorted(a["targets"])[:12],
                    "sources": sorted(a["sources"])[:12], "first": a["first"], "last": a["last"],
                    "why": why(a["findings"], ip, reverse_ids), "net_role": nrole, "net_role_text": NET_ROLE_TEXT.get(nrole, ""),
                    "problems": sorted({r["id"] for r in a["findings"]}, key=lambda x: int(re.sub(r"\D", "", x) or 0)),
                    "steps": [{"key": k, "text": t, "done": f"{ip}|{k}" in done} for k, t in steps],
                    "evidence": sum(ip in e.get("ips", []) for e in stored.get("evidence", []))})
    out.sort(key=lambda a: (-a["score"], a["ip"]))
    return {"actors": out, "clusters": clusters(out), "phases": PHASES, "roles": ROLES,
            "evidence": stored.get("evidence", []), "qa": stored.get("qa", [])[-10:]}


def clusters(actors: list[dict]) -> list[dict]:
    """Host con comportamento simile: stesso ruolo e tipi di problema in buona parte uguali (almeno metà dei tipi in comune col più piccolo dei due, non identità: in una cattura vera
    due scanner non hanno mai esattamente gli stessi tipi). Vale anche per i bersagli (subiscono le stesse cose) e per gli host coinvolti."""
    groups: list[dict] = []
    for a in sorted(actors, key=lambda x: -x["score"]):
        if a["role"] == "normale" or not a["kinds"]:
            continue
        mine = set(a["kinds"])
        best, best_sim = None, 0.0
        for g in groups:
            if g["role"] != a["role"]:
                continue
            sim = len(mine & g["seed"]) / min(len(mine), len(g["seed"]))
            if sim > best_sim:
                best, best_sim = g, sim
        if best is not None and best_sim >= 0.5:
            best["members"].append(a)
            for k in mine:
                best["count"][k] = best["count"].get(k, 0) + 1
        else:
            groups.append({"role": a["role"], "seed": mine, "members": [a], "count": dict.fromkeys(mine, 1)})
    out = []
    for g in groups:
        if len(g["members"]) < 2:
            continue
        n = len(g["members"])
        common = [k for k, c in sorted(g["count"].items(), key=lambda kv: -kv[1]) if c * 2 >= n][:3]
        out.append({"role": g["role"], "kinds": common, "ips": [a["ip"] for a in g["members"]], "score": round(sum(a["score"] for a in g["members"]), 1)})
    return sorted(out, key=lambda c: -c["score"])[:16]


def memory_text(case: dict, limit: int = 1800) -> str:
    """Riassunto compatto del fascicolo da inserire nel prompt della chat."""
    lines = []
    for a in case["actors"][:8]:
        if a["role"] == "normale":
            continue
        kinds = ", ".join(f"{k} x{n}" for k, n in list(a["kinds"].items())[:3])
        tgt = f" verso {', '.join(a['targets'][:3])}" if a["targets"] else ""
        lines.append(f"- {a['ip']}: {ROLES.get(a['role'], a['role'])}{' (deciso dall analista)' if a['manual'] else ''}; {kinds}{tgt}"
                     + (f"; nota: {a['note']}" if a["note"] else ""))
    for c in case["clusters"][:3]:
        lines.append(f"- Gruppo di {len(c['ips'])} host simili ({', '.join(c['kinds'][:2])}): {', '.join(c['ips'][:6])}")
    for e in case["evidence"][:6]:
        lines.append(f"- Prova salvata ({e['kind']}): {e['title']}: {e['text'][:200]}".replace("\n", " "))
    for q in case["qa"][-3:]:
        lines.append(f"- Domanda precedente: {q['q'][:100]} -> {q['a'][:160]}".replace("\n", " "))
    if not lines:
        return ""
    return ("Fascicolo dell'indagine (deduzioni e note già raccolte; usalo come memoria, i dati restano da verificare):\n"
            + "\n".join(lines))[:limit]
