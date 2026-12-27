"""Comportamenti nel tempo e tra host: dagli episodi di `behaviors` a una storia leggibile (senza IA).

Le regole dei problemi guardano un evento alla volta. Qui si guarda cosa FA un host nel tempo e chi fa la stessa cosa insieme a lui:
- ripetizioni dello stesso comportamento sullo stesso host (quante volte, a che ora, ogni quanto: un ritmo regolare = automatismo);
- host diversi che fanno la stessa cosa nello stesso momento (azione coordinata) o verso lo stesso bersaglio;
- la «frase» di un host (scansione di porte → raffica SYN → attacco web) e i bersagli toccati;
- comportamenti rilevanti di host che NESSUN problema ha segnalato (ciò che le regole non vedono).
"""
from __future__ import annotations

from datetime import UTC, datetime

LEVEL_RANK = {"alert": 0, "watch": 1, "outward": 2, "": 3, "-": 4, "expected": 5}
LEVEL_TEXT_IT = {"alert": "da guardare subito", "watch": "da controllare", "outward": "verso l'esterno", "expected": "atteso", "": "", "-": ""}
CONCURRENT = 120.0   # due episodi iniziati a meno di tanti secondi l'uno dall'altro sono «nello stesso momento»
MIN_RECUR = 3        # ripetizioni per parlare di ritmo


def hms(ts) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%H:%M:%S") if ts is not None else "-"


def dur(sec: float) -> str:
    sec = float(sec or 0)
    if sec < 90:
        return f"{sec:.0f} s"
    if sec < 5400:
        return f"{sec / 60:.0f} min"
    return f"{sec / 3600:.1f} h"


def attackers(e: dict) -> list[str]:
    return list(e.get("attackers") or [e["actor"]])


def relevant(e: dict, include_expected: bool = False) -> bool:
    return include_expected or e.get("level") != "expected"


def rhythm(starts: list[float]) -> str:
    """Intervallo medio fra le ripetizioni e se è regolare (scarto piccolo = tipico di uno script o di un malware)."""
    if len(starts) < MIN_RECUR:
        return ""
    starts = sorted(starts)
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    mean = sum(gaps) / len(gaps)
    if mean <= 0:
        return ""
    spread = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5 / mean
    return f"ogni ~{dur(mean)}" + (" con ritmo regolare (probabile automatismo)" if spread < 0.25 else " con ritmo irregolare")


def build(res: dict | None, finding_ips: set | None = None, titles: dict | None = None) -> dict:
    """res = risultato annotato di behaviors.run. finding_ips = IP già coinvolti in qualche problema (per trovare ciò che le regole non hanno visto)."""
    out = {"hosts": {}, "groups": [], "uncovered": [], "coordinated": [], "span": (res or {}).get("span")}
    if not res or not res.get("episodes"):
        return out
    pats = {p["id"]: p for p in res.get("patterns", [])}
    titles = titles or {pid: p.get("title", pid) for pid, p in pats.items()}
    by_host: dict[str, list[dict]] = {}
    for e in res["episodes"]:
        if not relevant(e) or pats.get(e["pattern"], {}).get("kind") == "evento":
            continue
        for a in attackers(e):
            by_host.setdefault(a, []).append(e)
    for ip, eps in by_host.items():
        eps.sort(key=lambda e: e["start"])
        runs: dict[str, list[dict]] = {}
        for e in eps:
            runs.setdefault(e["pattern"], []).append(e)
        lines, targets = [], []
        for pid, group in sorted(runs.items(), key=lambda kv: kv[1][0]["start"]):
            peers = list(dict.fromkeys(p for e in group for p in (e.get("victims") or e.get("peers") or [])))[:4]
            targets += [p for p in peers if p not in targets]
            starts = [e["start"] for e in group]
            line = f"{titles.get(pid, pid)}: {len(group)} {'volta' if len(group) == 1 else 'volte'}"
            line += f" alle {', '.join(hms(s) for s in starts[:4])}" + (" …" if len(starts) > 4 else "") + " UTC"
            rh = rhythm(starts)
            if rh:
                line += f", {rh}"
            peak = max(e["peak"] for e in group)
            line += f"; picco {peak:g} in una finestra, {sum(e['packets'] for e in group)} pacchetti"
            if peers:
                line += f"; verso {', '.join(peers)}"
            lines.append({"pattern": pid, "title": titles.get(pid, pid), "n": len(group), "starts": starts[:12], "rhythm": rh, "peers": peers,
                          "peak": peak, "packets": sum(e["packets"] for e in group), "text": line, "level": min((e.get("level", "") for e in group), key=lambda x: LEVEL_RANK.get(x, 3))})
        first, last = eps[0]["start"], max(e["end"] for e in eps)
        sentence = " → ".join(dict.fromkeys(titles.get(e["pattern"], e["pattern"]) for e in eps))
        out["hosts"][ip] = {"first": first, "last": last, "episodes": len(eps), "sentence": sentence, "lines": lines, "targets": targets[:8],
                            "level": min((e.get("level", "") for e in eps), key=lambda x: LEVEL_RANK.get(x, 3)), "why": next((e["why"] for e in eps if e.get("why")), ""),
                            "direction": next((e.get("direction") for e in eps if e.get("direction")), ""), "in_findings": bool(finding_ips and ip in finding_ips)}
    # stesso comportamento da host diversi, nello stesso momento
    for pid in sorted({e["pattern"] for eps in by_host.values() for e in eps}):
        evs = sorted(((a, e) for a, eps in by_host.items() for e in eps if e["pattern"] == pid), key=lambda t: t[1]["start"])
        if len({a for a, _ in evs}) < 2:
            continue
        cluster: list = []
        for a, e in evs:
            if cluster and e["start"] - cluster[-1][1]["start"] > CONCURRENT:
                _flush(out, pid, titles, cluster)
                cluster = []
            cluster.append((a, e))
        _flush(out, pid, titles, cluster)
    for pid in sorted({e["pattern"] for eps in by_host.values() for e in eps}):
        hosts = sorted({a for a, eps in by_host.items() if any(e["pattern"] == pid for e in eps)})
        evs = [e for a in hosts for e in by_host[a] if e["pattern"] == pid]
        shared = list(dict.fromkeys(p for e in evs for p in (e.get("victims") or [])))
        out["groups"].append({"pattern": pid, "title": titles.get(pid, pid), "hosts": hosts[:12], "n_hosts": len(hosts), "episodes": len(evs), "targets": shared[:6],
                              "first": min(e["start"] for e in evs), "last": max(e["end"] for e in evs)})
    out["groups"].sort(key=lambda g: (-g["n_hosts"], -g["episodes"]))
    if finding_ips is not None:
        for ip, h in sorted(out["hosts"].items(), key=lambda kv: (LEVEL_RANK.get(kv[1]["level"], 3), -kv[1]["episodes"])):
            if ip not in finding_ips and h["level"] in ("alert", "watch"):
                out["uncovered"].append({"ip": ip, **{k: h[k] for k in ("sentence", "first", "last", "episodes", "targets", "level", "why")}})
    return out


def _flush(out: dict, pid: str, titles: dict, cluster: list) -> None:
    hosts = sorted({a for a, _ in cluster})
    if len(hosts) < 2:
        return
    shared = list(dict.fromkeys(p for _, e in cluster for p in (e.get("victims") or [])))
    out["coordinated"].append({"pattern": pid, "title": titles.get(pid, pid), "hosts": hosts[:10], "n_hosts": len(hosts), "start": min(e["start"] for _, e in cluster),
                               "end": max(e["end"] for _, e in cluster), "targets": shared[:6],
                               "text": f"{titles.get(pid, pid)}: {len(hosts)} host ({', '.join(hosts[:5])}) nello stesso momento (dalle {hms(min(e['start'] for _, e in cluster))} UTC)"
                                       + (f", verso {', '.join(shared[:3])}" if shared else "")})


def host_text(story: dict, ip: str, limit: int = 2200) -> str:
    """Comportamenti di un host nel tempo + chi faceva lo stesso insieme a lui."""
    h = (story or {}).get("hosts", {}).get(ip)
    if not h:
        return f"Nessun comportamento rilevante (scansioni, raffiche, sweep…) per {ip} nei pattern analizzati."
    lines = [f"COMPORTAMENTI DI {ip} (dalle {hms(h['first'])} alle {hms(h['last'])} UTC, {h['episodes']} episodi; sequenza: {h['sentence']})"
             + (f"; valutazione: {h['why']}" if h.get("why") else "") + ":"]
    lines += ["  - " + x["text"] for x in h["lines"][:8]]
    co = [c["text"] for c in story.get("coordinated", []) if ip in c["hosts"]]
    if co:
        lines.append("Fatto in parallelo con altri host (azione coordinata?):")
        lines += ["  - " + c for c in co[:4]]
    same_targets = [o for o, oh in story["hosts"].items() if o != ip and set(oh["targets"]) & set(h["targets"])]
    if same_targets:
        lines.append(f"Altri host che hanno preso di mira gli stessi bersagli: {', '.join(same_targets[:6])}.")
    return "\n".join(lines)[:limit]


def story_text(story: dict, limit: int = 2400, n: int = 6) -> str:
    """Panoramica per l'IA/la chat: chi si comporta come, azioni coordinate e host che nessun problema ha segnalato."""
    if not story or not story.get("hosts"):
        return ""
    lines = ["COMPORTAMENTI NEL TEMPO (dai pacchetti, indipendenti dai problemi delle regole):"]
    for c in story.get("coordinated", [])[:n]:
        lines.append("- Coordinato: " + c["text"])
    for g in story.get("groups", [])[:n]:
        if g["n_hosts"] >= 2 or g["episodes"] >= MIN_RECUR:
            lines.append(f"- {g['title']}: {g['n_hosts']} host, {g['episodes']} episodi (dalle {hms(g['first'])} alle {hms(g['last'])} UTC)"
                         + (f", bersagli {', '.join(g['targets'][:3])}" if g["targets"] else ""))
    for u in story.get("uncovered", [])[:n]:
        lines.append(f"- NON segnalato da alcun problema: {u['ip']} ({u['sentence']}, {u['episodes']} episodi, dalle {hms(u['first'])} UTC)"
                     + (f"; {u['why']}" if u.get("why") else ""))
    top = sorted(story["hosts"].items(), key=lambda kv: (LEVEL_RANK.get(kv[1]["level"], 3), -kv[1]["episodes"]))[:n]
    for ip, h in top:
        lines.append(f"- {ip}: {h['sentence']} ({h['episodes']} episodi)")
    return "\n".join(lines)[:limit]


def for_incident(story: dict, ips: list[str], limit: int = 6) -> list[str]:
    """Righe di comportamento per gli host di un incidente (le più importanti prima)."""
    out = []
    for ip in ips:
        h = (story or {}).get("hosts", {}).get(ip)
        if not h:
            continue
        for x in h["lines"][:3]:
            out.append(f"{ip}: {x['text']}")
    for c in (story or {}).get("coordinated", []):
        if set(c["hosts"]) & set(ips):
            out.append("In parallelo: " + c["text"])
    return out[:limit]
