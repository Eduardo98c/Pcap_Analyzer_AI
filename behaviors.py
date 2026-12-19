"""Pattern comportamentali sulla linea del tempo: «a un certo istante un host ha lanciato N SYN e poi ha ricevuto RST», «raffica di ICMP», «scansione di porte»…

Ogni regola è dichiarativa (nessun SQL libero): un *filtro* scelto tra quelli ammessi, chi è l'attore (mittente o destinatario), come si misura
(numero di pacchetti, valori distinti, byte), la soglia e la finestra di tempo. Il traffico si divide in finestre; quelle sopra soglia vengono
unite in *episodi* (un tratto con inizio e fine). Lo stesso comportamento che si ripete nel tempo o da host diversi produce più episodi della
stessa regola. Funziona su `packets`, quindi in entrambe le modalità; in quella a livelli una regola gira solo se i livelli che richiede sono
caricati (altrimenti è «non eseguita», mai un falso «nessun episodio»).
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

import duckdb

# filtro -> (SQL sulla tabella packets, livelli richiesti, descrizione)
FILTERS = {
    "syn": ("transport = 'tcp' AND (tcp_flags & 18) = 2", ("L3", "L4"), "TCP SYN (apertura di connessione, senza ACK)"),
    "rst": ("transport = 'tcp' AND (tcp_flags & 4) = 4", ("L3", "L4"), "TCP RST (connessione rifiutata o chiusa di colpo)"),
    "synack": ("transport = 'tcp' AND (tcp_flags & 18) = 18", ("L3", "L4"), "TCP SYN+ACK (porta aperta che risponde)"),
    "flag_anomali": ("transport = 'tcp' AND (tcp_flags = 0 OR (tcp_flags & 41) = 41 OR (tcp_flags & 63) = 1)", ("L3", "L4"), "TCP con flag anomali (NULL, Xmas, solo FIN)"),
    "tcp": ("transport = 'tcp'", ("L3", "L4"), "qualsiasi TCP"),
    "udp": ("transport = 'udp'", ("L3", "L4"), "qualsiasi UDP"),
    "dns": ("transport = 'udp' AND dst_port = 53", ("L3", "L4"), "richieste DNS (UDP verso la porta 53)"),
    "icmp_echo_req": ("transport IN ('icmp', 'icmpv6') AND icmp_type = 8", ("L3",), "ICMP echo request (ping)"),
    "icmp_echo_rep": ("transport = 'icmp' AND icmp_type = 0", ("L3",), "ICMP echo reply (risposta al ping)"),
    "icmp_unreach": ("transport = 'icmp' AND icmp_type = 3", ("L3",), "ICMP destinazione irraggiungibile"),
    "icmp": ("transport IN ('icmp', 'icmpv6')", ("L3",), "qualsiasi ICMP"),
    "arp_req": ("transport = 'arp' AND arp_op = 1", ("L2",), "ARP request (chi ha questo IP?)"),
    "arp_rep": ("transport = 'arp' AND arp_op = 2", ("L2",), "ARP reply (anche non richieste)"),
    "ip": ("src_ip IS NOT NULL AND coalesce(transport, '') <> 'arp'", ("L3",), "qualsiasi pacchetto IP"),
}
METRICS = {"count": "numero di pacchetti", "distinct_dst_ip": "destinatari diversi", "distinct_dst_port": "porte di destinazione diverse",
           "distinct_src_ip": "mittenti diversi", "bytes": "byte trasferiti"}
GROUPS = {"src": "chi invia", "dst": "chi riceve"}
SEVERITIES = ("alta", "media", "bassa")
KINDS = {"burst": "raffica: tanti pacchetti (o valori distinti) in una finestra", "sequence": "sequenza: un evento e poi la risposta attesa"}

BUILTIN = [
    {"id": "syn_burst", "title": "Raffica di SYN", "kind": "burst", "filter": "syn", "group": "src", "metric": "count", "min": 50, "window": 5, "severity": "media",
     "meaning": "Un host apre moltissime connessioni TCP in pochi secondi: scansione veloce, SYN flood o strumento automatico."},
    {"id": "syn_rst", "title": "SYN seguiti da RST", "kind": "sequence", "filter": "syn", "then": "rst", "min": 20, "min_then": 10, "window": 5, "severity": "media",
     "meaning": "Un host lancia molti SYN e riceve RST: sta bussando a porte chiuse (scansione, tentativo di servizi inesistenti)."},
    {"id": "port_scan", "title": "Scansione di porte", "kind": "burst", "filter": "syn", "group": "src", "metric": "distinct_dst_port", "min": 20, "window": 10, "severity": "alta",
     "meaning": "Un host prova tante porte diverse in pochi secondi: ricognizione dei servizi esposti."},
    {"id": "host_sweep_tcp", "title": "Scansione di molti host (TCP)", "kind": "burst", "filter": "syn", "group": "src", "metric": "distinct_dst_ip", "min": 20, "window": 10, "severity": "alta",
     "meaning": "Un host contatta tanti indirizzi diversi con SYN: ricerca di macchine con un servizio aperto."},
    {"id": "ping_sweep", "title": "Ping verso molti host", "kind": "burst", "filter": "icmp_echo_req", "group": "src", "metric": "distinct_dst_ip", "min": 10, "window": 10, "severity": "media",
     "meaning": "Un host manda echo request a molti indirizzi: mappatura della rete."},
    {"id": "icmp_flood", "title": "Raffica di ICMP echo", "kind": "burst", "filter": "icmp_echo_req", "group": "src", "metric": "count", "min": 100, "window": 5, "severity": "media",
     "meaning": "Moltissimi ping in pochi secondi dallo stesso host: ICMP flood o test di raggiungibilità aggressivo."},
    {"id": "smurf", "title": "Molte risposte ICMP verso un host (smurf)", "kind": "burst", "filter": "icmp_echo_rep", "group": "dst", "metric": "distinct_src_ip", "min": 10, "window": 5, "severity": "alta",
     "meaning": "Un host riceve echo reply da tanti mittenti diversi: attacco smurf/riflessione ICMP."},
    {"id": "syn_target", "title": "Molti host contro un solo bersaglio (SYN)", "kind": "burst", "filter": "syn", "group": "dst", "metric": "distinct_src_ip", "min": 20, "window": 5, "severity": "alta",
     "meaning": "Molti mittenti diversi aprono connessioni verso lo stesso destinatario nello stesso momento: DDoS o picco anomalo."},
    {"id": "rst_storm", "title": "Tempesta di RST", "kind": "burst", "filter": "rst", "group": "src", "metric": "count", "min": 100, "window": 5, "severity": "media",
     "meaning": "Un host manda moltissimi RST: risponde a una scansione, chiude connessioni di massa o è sotto attacco."},
    {"id": "flag_anomali", "title": "Flag TCP anomali ripetuti", "kind": "burst", "filter": "flag_anomali", "group": "src", "metric": "count", "min": 10, "window": 10, "severity": "alta",
     "meaning": "Pacchetti NULL, Xmas o solo FIN in serie: scansione stealth (nmap -sN/-sX/-sF)."},
    {"id": "udp_flood", "title": "Raffica di UDP verso un host", "kind": "burst", "filter": "udp", "group": "dst", "metric": "count", "min": 500, "window": 5, "severity": "media",
     "meaning": "Moltissimi datagrammi UDP verso lo stesso destinatario: flood o amplificazione."},
    {"id": "icmp_unreach", "title": "Molte «destinazione irraggiungibile»", "kind": "burst", "filter": "icmp_unreach", "group": "dst", "metric": "count", "min": 50, "window": 10, "severity": "bassa",
     "meaning": "Un host riceve tanti ICMP unreachable: ha inviato verso porte/host inesistenti (scansione UDP o servizio spento)."},
    {"id": "dns_burst", "title": "Raffica di richieste DNS", "kind": "burst", "filter": "dns", "group": "src", "metric": "count", "min": 100, "window": 10, "severity": "bassa",
     "meaning": "Un host fa moltissime richieste DNS in poco tempo: tunnel DNS, malware o enumerazione di nomi."},
    {"id": "volume", "title": "Trasferimento voluminoso", "kind": "burst", "filter": "tcp", "group": "src", "metric": "bytes", "min": 20_000_000, "window": 30, "severity": "bassa",
     "meaning": "Un host invia decine di MB in mezzo minuto: backup, aggiornamento oppure esfiltrazione di dati."},
    {"id": "arp_scan", "title": "Scansione ARP", "kind": "burst", "filter": "arp_req", "group": "src", "metric": "distinct_dst_ip", "min": 20, "window": 10, "severity": "media",
     "meaning": "Un host chiede «chi ha questo IP» per tanti indirizzi: scoperta degli host della rete locale."},
    {"id": "arp_reply_burst", "title": "Raffica di ARP reply", "kind": "burst", "filter": "arp_rep", "group": "src", "metric": "count", "min": 30, "window": 10, "severity": "alta",
     "meaning": "Molte ARP reply dallo stesso host, anche non richieste: possibile ARP spoofing/poisoning."},
]
ALLOWED = {"id", "title", "kind", "filter", "group", "metric", "min", "window", "then", "min_then", "severity", "meaning", "gap"}
MAX_EPISODES = 600
_memo: dict = {}


def rules_file(job_dir: Path) -> Path:
    return job_dir / "behaviors.json"


def custom_rules(job_dir: Path) -> list[dict]:
    try:
        raw = json.loads(rules_file(job_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for r in raw if isinstance(raw, list) else []:
        try:
            out.append(clean_rule(r))
        except (ValueError, TypeError):
            continue
    return out


def clean_rule(raw: dict) -> dict:
    """Valida una regola dell'utente: solo scelte ammesse e numeri in intervalli sensati."""
    r = {k: v for k, v in raw.items() if k in ALLOWED}
    title = str(r.get("title", "")).strip()[:80] or "Regola personale"
    kind = r.get("kind", "burst")
    if kind not in KINDS:
        raise ValueError("tipo di regola non valido")
    if r.get("filter") not in FILTERS:
        raise ValueError("filtro non valido")
    out = {"id": re.sub(r"[^a-z0-9_]", "", str(r.get("id") or "")) or "c_" + re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:24],
           "title": title, "kind": kind, "filter": r["filter"], "severity": r.get("severity") if r.get("severity") in SEVERITIES else "media",
           "meaning": str(r.get("meaning", ""))[:300], "custom": True}

    def num(key, default, lo, hi):
        v = float(r.get(key, default))
        if not lo <= v <= hi:
            raise ValueError(f"{key} fuori intervallo ({lo}–{hi})")
        return int(v) if float(v).is_integer() else v
    out["window"] = num("window", 10, 1, 3600)
    out["gap"] = num("gap", 3, 0, 60)
    out["min"] = num("min", 20, 1, 10**12)
    if kind == "burst":
        if r.get("group", "src") not in GROUPS or r.get("metric", "count") not in METRICS:
            raise ValueError("attore o misura non validi")
        out["group"], out["metric"] = r.get("group", "src"), r.get("metric", "count")
    else:
        if r.get("then") not in FILTERS:
            raise ValueError("serve il secondo evento della sequenza")
        out["then"], out["min_then"] = r["then"], num("min_then", 5, 1, 10**9)
    return out


def save_rules(job_dir: Path, rules: list[dict]) -> list[dict]:
    clean, seen = [], set()
    for raw in rules[:40]:
        r = clean_rule(raw)
        while r["id"] in seen or r["id"] in {b["id"] for b in BUILTIN}:
            r["id"] += "_"
        seen.add(r["id"])
        clean.append(r)
    rules_file(job_dir).write_text(json.dumps(clean, ensure_ascii=False, indent=1), encoding="utf-8")
    _memo.clear()
    return clean


def all_rules(job_dir: Path) -> list[dict]:
    return [dict(b, custom=False, gap=b.get("gap", 3)) for b in BUILTIN] + custom_rules(job_dir)


def _metric_sql(metric: str) -> str:
    return {"count": "count(*)", "distinct_dst_ip": "count(DISTINCT dst_ip)", "distinct_dst_port": "count(DISTINCT dst_port)",
            "distinct_src_ip": "count(DISTINCT src_ip)", "bytes": "coalesce(sum(length), 0)"}[metric]


def _bins(db, pred: str, actor: str, peer: str, metric: str, window: float) -> dict:
    """{(attore, finestra): (valore, pacchetti, primo, ultimo, peer più frequente)} per le finestre con almeno un pacchetto."""
    rows = db.execute(f"SELECT {actor} AS a, floor(ts / {float(window)})::BIGINT AS b, {_metric_sql(metric)} AS v, count(*) AS n, min(ts), max(ts), mode({peer}) "
                      f"FROM packets WHERE ({pred}) AND {actor} IS NOT NULL GROUP BY 1, 2").fetchall()
    return {(a, b): (v, n, t0, t1, p) for a, b, v, n, t0, t1, p in rows}


def _merge(hits: list[tuple], window: float, gap: int) -> list[dict]:
    """hits = (attore, finestra, valore, pacchetti, primo, ultimo, peer) ordinati: unisce le finestre vicine in episodi."""
    out: list[dict] = []
    cur = None
    for a, b, v, n, t0, t1, peer in sorted(hits, key=lambda h: (str(h[0]), h[1])):
        if cur and cur["actor"] == a and b - cur["_b"] <= gap + 1:
            cur["end"] = max(cur["end"], t1)
            cur["packets"] += n
            cur["peak"] = max(cur["peak"], v)
            cur["_b"] = b
            if peer is not None:
                cur["_peers"][peer] += n
            continue
        if cur:
            out.append(cur)
        cur = {"actor": a, "start": t0, "end": t1, "packets": n, "peak": v, "_b": b, "_peers": Counter({peer: n} if peer is not None else {})}
    if cur:
        out.append(cur)
    for e in out:
        e["peers"] = [p for p, _ in e.pop("_peers").most_common(3)]
        e.pop("_b")
    return out


def _run_rule(db, rule: dict) -> list[dict]:
    window, gap = float(rule["window"]), int(rule.get("gap", 3))
    if rule["kind"] == "burst":
        actor, peer = ("src_ip", "dst_ip") if rule["group"] == "src" else ("dst_ip", "src_ip")
        bins = _bins(db, FILTERS[rule["filter"]][0], actor, peer, rule["metric"], window)
        hits = [(a, b, v, n, t0, t1, p) for (a, b), (v, n, t0, t1, p) in bins.items() if v >= rule["min"]]
    else:  # sequenza: l'attore manda A, poi (nella stessa finestra o nella successiva) riceve B
        first = _bins(db, FILTERS[rule["filter"]][0], "src_ip", "dst_ip", "count", window)
        second = _bins(db, FILTERS[rule["then"]][0], "dst_ip", "src_ip", "count", window)
        hits = []
        for (a, b), (v, n, t0, t1, p) in first.items():
            if v < rule["min"]:
                continue
            got = [second[k] for k in ((a, b), (a, b + 1)) if k in second]
            if sum(g[0] for g in got) >= rule["min_then"]:
                hits.append((a, b, v, n, t0, max([t1] + [g[3] for g in got]), p))
    return _merge(hits, window, gap)


def levels_for(rule: dict) -> tuple:
    need = set(FILTERS[rule["filter"]][1])
    if rule["kind"] == "sequence":
        need |= set(FILTERS[rule["then"]][1])
    return tuple(sorted(need))


def run(db, loaded: set, job_dir: Path, sig: str = "") -> dict:
    """db: connessione con la tabella `packets`; loaded: livelli disponibili (in modalità completa tutti)."""
    key = (str(job_dir), sig)
    rules = all_rules(job_dir)
    stamp = (key, json.dumps([r for r in rules if r.get("custom")], sort_keys=True), tuple(sorted(loaded)))
    if sig and stamp in _memo:
        return _memo[stamp]
    lo, hi = db.execute("SELECT min(ts), max(ts) FROM packets").fetchone()
    patterns, episodes = [], []
    for rule in rules:
        info = {k: rule[k] for k in rule if k in ALLOWED or k == "custom"}
        info["needs"] = list(levels_for(rule))
        info["described"] = FILTERS[rule["filter"]][2] + (f" → {FILTERS[rule['then']][2]}" if rule["kind"] == "sequence" else "")
        missing = [lv for lv in info["needs"] if lv not in loaded]
        if missing:
            patterns.append({**info, "status": "non_eseguito", "missing": missing, "episodes": 0, "actors": 0})
            continue
        try:
            eps = _run_rule(db, rule)
        except duckdb.Error as exc:
            patterns.append({**info, "status": "errore", "error": str(exc).splitlines()[0], "episodes": 0, "actors": 0})
            continue
        eps.sort(key=lambda e: -e["packets"])
        shown = eps[:MAX_EPISODES]
        patterns.append({**info, "status": "eseguito", "episodes": len(eps), "actors": len({e["actor"] for e in eps}), "truncated": len(eps) > len(shown)})
        episodes += [{**e, "pattern": rule["id"]} for e in shown]
    if lo is not None:
        rp, re_ = rare_events(db, loaded, lo, hi)
        patterns += rp
        episodes += re_
    ran = [p for p in patterns if p["status"] == "eseguito"]
    seqs = find_sequences(episodes, ran) if episodes else {"alphabet": {}, "sequences": [], "strings": {}, "gap": SEQ_GAP}
    out = {"sequences": seqs, "span": {"start": lo, "end": hi} if lo is not None else None, "patterns": patterns, "episodes": episodes,
           "filters": {k: {"label": v[2], "needs": list(v[1])} for k, v in FILTERS.items()}, "metrics": METRICS, "groups": GROUPS, "kinds": KINDS}
    if sig:
        _memo.clear()
        _memo[stamp] = out
    return out

# --------------------------------------------------------------------------- sequenze: successioni di comportamenti che si ripetono
# Ogni comportamento (regola) ha una lettera. Per ogni host gli episodi, in ordine di tempo, formano una «frase» (es. S → P → W);
# le frasi di 2-5 passi che compaiono più volte (sullo stesso host o su host diversi) sono le sequenze, con un codice stabile Q-xxx.
CODES = {"syn_burst": "S", "syn_rst": "Y", "port_scan": "P", "host_sweep_tcp": "H", "ping_sweep": "G", "icmp_flood": "F", "smurf": "M", "syn_target": "T", "rst_storm": "R",
         "flag_anomali": "X", "udp_flood": "U", "icmp_unreach": "N", "dns_burst": "D", "volume": "V", "arp_scan": "A", "arp_reply_burst": "B", "new_host": "K", "rare_port": "Q"}
SEQ_GAP = 900.0      # pausa massima (s) fra due passi della stessa sequenza
SEQ_MIN, SEQ_MAX = 2, 5
MAX_SEQUENCES = 12


def _codes(patterns: list[dict]) -> dict:
    out, free = {}, iter("abcdefghijklmnopqrstuvwxyz")
    for p in patterns:
        out[p["id"]] = CODES.get(p["id"]) or next(free, "?")
    return out


def _chains(episodes: list[dict], code: dict, gap: float) -> list[tuple]:
    """(host, [passi]) con i passi in ordine; episodi consecutivi dello stesso tipo o sovrapposti diventano un solo passo (n = quanti); una pausa > gap spezza la catena."""
    by_actor: dict = {}
    for e in episodes:
        by_actor.setdefault(e["actor"], []).append(e)
    chains = []
    for actor, eps in by_actor.items():
        cur: list[dict] = []
        for e in sorted(eps, key=lambda e: (e["start"], e["end"])):
            c = code[e["pattern"]]
            if cur and e["start"] - cur[-1]["end"] > gap:
                chains.append((actor, cur))
                cur = []
            if cur and cur[-1]["code"] == c:
                cur[-1]["end"] = max(cur[-1]["end"], e["end"])
                cur[-1]["n"] += 1
                cur[-1]["packets"] += e["packets"]
                continue
            cur.append({"code": c, "pattern": e["pattern"], "start": e["start"], "end": e["end"], "n": 1, "packets": e["packets"]})
        if cur:
            chains.append((actor, cur))
    return chains


def sequence_id(formula: str) -> str:
    import hashlib
    return "Q-" + hashlib.sha1(formula.encode()).hexdigest()[:4].upper()


def _rotations_key(seq: tuple) -> tuple:
    return min(seq[k:] + seq[:k] for k in range(len(seq)))


def _fmt_time(t: float) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%d/%m %H:%M")


RARE_P = 0.05        # un passaggio che avviene meno del 5% delle volte è «insolito»
RARE_MIN = 10        # ... se il passo di partenza è stato visto almeno 10 volte (altrimenti la statistica non vale)
MAX_USUAL, MAX_UNUSUAL = 6, 8


def find_sequences(episodes: list[dict], patterns: list[dict], gap: float = SEQ_GAP) -> dict:
    """Sequenze di comportamenti in due elenchi:
    - «ricorrente»: successioni che si ripetono (stesso host o host diversi), con i frammenti e le rotazioni dello stesso ciclo riuniti in uno;
    - «insolita»: successioni con un passaggio raro rispetto al resto della cattura, o che contengono eventi rari (host che compare tardi, porta rara), anche viste una sola volta.
    Il codice Q-xxxx dipende solo dalla formula, quindi resta lo stesso fra le analisi."""
    code = _codes(patterns)
    label = {p["id"]: p["title"] for p in patterns}
    by_code = {v: k for k, v in code.items()}
    alphabet = {code[p["id"]]: {"pattern": p["id"], "title": p["title"]} for p in patterns if p["id"] in code}
    chains = _chains(episodes, code, gap)
    # probabilità dei passaggi sull'intera cattura
    trans, out = Counter(), Counter()
    for _actor, steps in chains:
        for a, b in zip(steps, steps[1:]):
            trans[(a["code"], b["code"])] += 1
            out[a["code"]] += 1

    def prob(a, b):
        return trans[(a, b)] / out[a] if out[a] else 1.0
    rare_letters = {code[i] for i in ("new_host", "rare_port") if i in code}
    occ: dict[tuple, list] = {}
    for actor, steps in chains:
        seq = [s["code"] for s in steps]
        for n in range(SEQ_MIN, min(SEQ_MAX, len(seq)) + 1):
            for i in range(len(seq) - n + 1):
                occ.setdefault(tuple(seq[i:i + n]), []).append((actor, i, steps))

    def occurrences(key, items):
        used, found = {}, []
        for actor, i, steps in sorted(items, key=lambda t: (t[0], t[1])):  # senza sovrapposizioni sullo stesso host
            if used.get(id(steps), -1) >= i:
                continue
            used[id(steps)] = i + len(key) - 1
            found.append({"actor": actor, "start": steps[i]["start"], "end": steps[i + len(key) - 1]["end"],
                          "steps": [{k: st[k] for k in ("code", "start", "end", "n", "packets")} for st in steps[i:i + len(key)]]})
        return found

    def weakest(key):
        worst = None
        for a, b in zip(key, key[1:]):
            if out[a] >= RARE_MIN and (worst is None or prob(a, b) < worst[0]):
                worst = (prob(a, b), a, b)
        return worst

    def contained(a, b):
        return len(a) < len(b) and any(b[i:i + len(a)] == a for i in range(len(b) - len(a) + 1))
    cands = []
    for key, items in occ.items():
        found = occurrences(key, items)
        hosts = {f["actor"] for f in found}
        weak = weakest(key)
        unusual = bool((weak and weak[0] < RARE_P) or (rare_letters & set(key)))
        if len(found) >= 2 or unusual:
            cands.append({"key": key, "found": found, "hosts": hosts, "weak": weak, "unusual": unusual})
    # ricorrenti: niente frammenti con le stesse occorrenze e un solo ciclo per rotazione
    usual = [m for m in cands if len(m["found"]) >= 2 and len(set(m["key"])) > 1 and not m["unusual"]]
    usual = [m for m in usual if not any(contained(m["key"], o["key"]) and len(o["found"]) >= len(m["found"]) for o in usual)]
    def periodic(key):  # D S P D S = il ciclo S P D ripetuto: non è una sequenza nuova
        return any(all(key[i] == key[i + p] for i in range(len(key) - p)) for p in range(2, len(key)))
    usual = [m for m in usual if not periodic(m["key"])]
    best: dict = {}
    for m in sorted(usual, key=lambda m: (-len(m["found"]), -len(m["key"]), m["key"])):
        best.setdefault(_rotations_key(m["key"]), m)
    usual = sorted(best.values(), key=lambda m: -((len(m["key"]) - 1) * len(m["found"]) * (1 + 0.5 * (len(m["hosts"]) - 1))))[:MAX_USUAL]
    odd = [m for m in cands if m["unusual"]]
    odd = [m for m in odd if not any(contained(m["key"], o["key"]) and len(o["found"]) >= len(m["found"]) for o in odd)]

    def surprise(m):
        return sum(-math.log2(max(prob(a, b), 1e-6)) for a, b in zip(m["key"], m["key"][1:]) if out[a] >= 1) + (3 if rare_letters & set(m["key"]) else 0)
    odd = sorted(odd, key=lambda m: -surprise(m))[:MAX_UNUSUAL]

    def text(key):
        names = [label[by_code[c]] for c in key]
        return ", poi ".join([names[0][:1].lower() + names[0][1:]] + [n[:1].lower() + n[1:] for n in names[1:]])

    sequences = []
    for kind, group in (("ricorrente", usual), ("insolita", odd)):
        for m in group:
            formula = " → ".join(m["key"])
            n, hosts = len(m["found"]), sorted(m["hosts"])
            first, last = min(f["start"] for f in m["found"]), max(f["end"] for f in m["found"])
            story = (f"{text(m['key'])[:1].upper()}{text(m['key'])[1:]}. Visto {n} {'volta' if n == 1 else 'volte'} "
                     f"su {len(hosts)} {'host' if len(hosts) != 1 else 'host'} ({', '.join(hosts[:3])}{'…' if len(hosts) > 3 else ''}), dal {_fmt_time(first)} al {_fmt_time(last)} UTC.")
            why = ""
            if kind == "insolita":
                reasons = []
                if m["weak"] and m["weak"][0] < RARE_P:
                    p, a, b = m["weak"]
                    top = max(((k[1], v) for k, v in trans.items() if k[0] == a), key=lambda t: t[1], default=None)
                    reasons.append(f"dopo «{label[by_code[a]]}» segue «{label[by_code[b]]}» solo nel {p * 100:.1f}% dei casi"
                                   + (f" (di solito segue «{label[by_code[top[0]]]}»)" if top and top[0] != b else ""))
                if rare_letters & set(m["key"]):
                    reasons.append("contiene un evento raro: " + ", ".join(sorted(label[by_code[c]].lower() for c in rare_letters & set(m["key"]))))
                if n == 1:
                    reasons.append("visto una sola volta")
                why = "; ".join(reasons).capitalize() + "."
            sequences.append({"id": sequence_id(formula), "formula": formula, "steps": list(m["key"]), "kind": kind,
                              "name": " → ".join(label[by_code[c]] for c in m["key"]), "story": story, "why": why,
                              "score": round(surprise(m), 1) if kind == "insolita" else None,
                              "count": n, "hosts": hosts, "occurrences": m["found"][:60], "multi_host": len(hosts) > 1})
    strings = {}
    for actor, steps in sorted(chains, key=lambda c: -sum(s["packets"] for s in c[1]))[:60]:
        strings.setdefault(actor, []).append(" → ".join(f"{s['code']}×{s['n']}" if s["n"] > 1 else s["code"] for s in steps))
    return {"alphabet": alphabet, "sequences": sequences, "strings": {a: " | ".join(v) for a, v in strings.items()}, "gap": gap}


def rare_events(db, loaded: set, lo: float, hi: float) -> tuple[list[dict], list[dict]]:
    """Passi rari da aggiungere all'alfabeto: (informazioni sui pattern, episodi). Solo con i livelli necessari."""
    pats, eps = [], []
    specs = [("new_host", "Host che compare tardi", "un indirizzo IP che non aveva mai inviato nulla nel primo quarto della cattura e inizia a parlare",
              ("L3",), "bassa", "Un dispositivo nuovo (o un attaccante) entra in scena a cattura avviata."),
             ("rare_port", "Porta rara", "un host contatta una porta di destinazione usata da al massimo 2 host diversi in tutta la cattura",
              ("L3", "L4"), "bassa", "Servizio o backdoor su una porta quasi mai usata.")]
    for pid, title, desc, needs, sev, meaning in specs:
        info = {"id": pid, "title": title, "kind": "evento", "severity": sev, "meaning": meaning, "described": desc, "needs": list(needs), "custom": False}
        if any(lv not in loaded for lv in needs):
            pats.append({**info, "status": "non_eseguito", "missing": [lv for lv in needs if lv not in loaded], "episodes": 0, "actors": 0})
            continue
        try:
            if pid == "new_host":
                rows = db.execute(
                    "WITH first AS (SELECT src_ip, min(ts) f FROM packets WHERE src_ip IS NOT NULL AND coalesce(transport, '') <> 'arp' GROUP BY 1 HAVING min(ts) > ?) "
                    "SELECT p.src_ip, first.f, max(p.ts) FILTER (WHERE p.ts <= first.f + 60), count(*) FILTER (WHERE p.ts <= first.f + 60), mode(p.dst_ip) "
                    "FROM packets p JOIN first USING (src_ip) GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 300", [lo + 0.25 * (hi - lo)]).fetchall()
            else:
                rows = db.execute(
                    "WITH r AS (SELECT dst_port FROM packets WHERE transport IN ('tcp', 'udp') AND dst_port IS NOT NULL GROUP BY 1 HAVING count(DISTINCT src_ip) <= 2) "
                    "SELECT src_ip, min(ts), max(ts), count(*), mode(dst_ip) FROM packets JOIN r USING (dst_port) WHERE src_ip IS NOT NULL "
                    "GROUP BY src_ip, dst_port HAVING count(*) >= 5 ORDER BY 4 DESC LIMIT 400").fetchall()
        except duckdb.Error as exc:
            pats.append({**info, "status": "errore", "error": str(exc).splitlines()[0], "episodes": 0, "actors": 0})
            continue
        if pid == "new_host":
            mine = [{"actor": a, "start": f, "end": max(f, e or f), "packets": n, "peak": n, "peers": [d] if d else [], "pattern": pid} for a, f, e, n, d in rows]
        else:
            mine = [{"actor": a, "start": t0, "end": t1, "packets": n, "peak": n, "peers": [d] if d else [], "pattern": pid} for a, t0, t1, n, d in rows]
        pats.append({**info, "status": "eseguito", "episodes": len(mine), "actors": len({e["actor"] for e in mine})})
        eps += mine
    return pats, eps
