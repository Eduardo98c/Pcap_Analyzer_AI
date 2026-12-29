"""Mappa d'attacco: nodi (host) e archi orientati (chi → chi, che cosa) costruiti dalle stesse fonti del Fascicolo.
Fonti: regole (problemi attivi), prove dell'analista (note, payload, valutazioni, dossier) e risposte dell'IA (ipotesi, tratteggiate finché non le confermi)."""
from __future__ import annotations

import re

import ipaddress

import fascicolo

SOURCE_LABEL = {"regola": "regola", "ia": "ipotesi dell'IA", "nota": "nota", "payload": "payload", "valutazione": "valutazione", "dossier": "dossier", "anomalia": "anomalia statistica"}
SEV_ORDER = {"bassa": 0, "media": 1, "alta": 2, "critica": 3}


def subnet(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
        return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False))
    except ValueError:
        return ""


def _layer2_part(nodes: dict, l2: dict | None) -> dict:
    """MAC (e VLAN) dei soli host della mappa, più i collegamenti MAC-MAC tra loro. `available` è falso se il livello 2 non è caricato."""
    if not l2:
        return {"available": False, "macs": [], "links": []}
    vlans = l2.get("vlans", {})
    keep: dict[str, dict] = {}
    seen = {m["mac"] for m in l2.get("macs", [])}  # con il solo livello 2 gli IP mancano: i MAC si ricavano anche dai collegamenti
    extra = sorted((n for n in l2.get("nodes", []) if n["mac"] not in seen), key=lambda n: -n.get("bytes", 0))
    for k, m in enumerate(l2.get("macs", []) + [{"mac": n["mac"], "special": n["special"], "ips": [], "packets": n.get("packets") or 0} for n in extra]):
        ips = [i["ip"] for i in m.get("ips", []) if i["ip"] in nodes]
        if not ips and not m.get("special") and k >= 40:  # senza livello 3 i MAC non hanno IP: si tengono i più attivi
            continue
        v = sorted(vlans.get(m["mac"], []))
        keep[m["mac"]] = {"mac": m["mac"], "special": m.get("special", False), "ips": ips, "vlans": v, "packets": m.get("packets", 0)}
        for ip in ips:
            nodes[ip]["macs"].append(m["mac"])
            nodes[ip]["vlans"] = sorted(set(nodes[ip]["vlans"]) | set(v))
    links = [{"source": e["source"], "target": e["target"], "packets": e["packets"], "bytes": e["bytes"]} for e in l2.get("edges", [])
             if e["source"] in keep and e["target"] in keep][:200]
    for mac in [m for m, v in keep.items() if v["special"] and not any(m in (l["source"], l["target"]) for l in links)]:
        del keep[mac]  # broadcast/multicast senza collegamenti utili
    return {"available": True, "macs": list(keep.values()), "links": links}


def _anomaly_part(an, nodes, node, edge) -> dict:
    """Le anomalie statistiche diventano nodi (punteggio) e frecce verso gli interlocutori del periodo anomalo (origine «anomalia»)."""
    ev: dict = {}
    if not an or not an.get("available"):
        return ev
    for h in an["hosts"]:
        if fascicolo.valid_ip(h["ip"]):
            node(h["ip"])["anomaly"] = {"score": h["score"], "level": h["level"], "reasons": h["reasons"]}
    for k, e in enumerate(an["episodes"]):
        if not fascicolo.valid_ip(e["ip"]):
            continue
        ref = f"A{k + 1}"
        sev = "alta" if e["z"] >= 8 else "media" if e["z"] >= 5 else "bassa"
        ev[ref] = {"kind": "anomalia", "title": f"Anomalia: {e['label']}", "text": e["text"]}
        peers = [p for p in e["peers"] if fascicolo.valid_ip(p) and p != e["ip"]]
        if peers:
            for p in peers[:3]:
                node(p)
                edge(e["ip"], p, f"Anomalia: {e['label']}", "anomalia", sev, e["first"], e["last"], ref, "", e["text"])
        else:
            node(e["ip"])["alone"].append({"id": ref, "title": f"Anomalia: {e['label']}", "severity": sev})
    return ev


def build(items: list[dict], case: dict, l2: dict | None = None, anomalies: dict | None = None) -> dict:
    nodes: dict[str, dict] = {}
    member_of = {}
    for k, c in enumerate(case.get("clusters", [])):
        role = case["roles"].get(c["role"], c["role"])
        short = [re.sub(r"\s*#.*$|[:(].*$", "", kd).strip() or kd for kd in c["kinds"]]  # «TTL incoerenti da #» → «TTL incoerenti da»
        label = f"{role}: {short[0] if short else ''}" + (f" +{len(short) - 1}" if len(short) > 1 else "")
        full = f"{role}: {', '.join(c['kinds'])}"
        for ip in c["ips"]:
            member_of[ip] = {"id": f"c{k}", "label": label, "label_full": full}
    for a in case["actors"]:
        nodes[a["ip"]] = {"id": a["ip"], "role": a["role"], "score": a["score"], "first": a["first"], "last": a["last"], "problems": a["problems"],
                          "kinds": a["kinds"], "phases": list(a["phases"]), "evidence": a["evidence"], "note": a["note"], "subnet": subnet(a["ip"]),
                          "cluster": member_of.get(a["ip"]), "alone": [], "macs": [], "vlans": [], "anomaly": None}
    edges: dict[tuple, dict] = {}

    def node(ip):
        if ip not in nodes:
            nodes[ip] = {"id": ip, "role": "coinvolto", "score": 0, "first": None, "last": None, "problems": [], "kinds": {}, "phases": [], "evidence": 0,
                         "note": "", "subnet": subnet(ip), "cluster": None, "alone": [], "macs": [], "vlans": [], "anomaly": None}
        return nodes[ip]

    def edge(a, b, kind, origin, sev="bassa", first=None, last=None, ref=None, phase="", title="", hypothesis=False):
        e = edges.setdefault((a, b, kind, origin), {"source": a, "target": b, "kind": kind, "origin": origin, "origin_label": SOURCE_LABEL.get(origin, origin), "severity": sev,
                                                    "count": 0, "first": first, "last": last, "refs": [], "phase": phase, "titles": [], "hypothesis": hypothesis})
        e["count"] += 1
        if SEV_ORDER.get(sev, 0) > SEV_ORDER.get(e["severity"], 0):
            e["severity"] = sev
        for key, val in (("first", first), ("last", last)):
            if val is not None:
                e[key] = val if e[key] is None else (min(e[key], val) if key == "first" else max(e[key], val))
        if ref and ref not in e["refs"]:
            e["refs"].append(ref)
        if title and len(e["titles"]) < 6 and title not in e["titles"]:
            e["titles"].append(title)

    import findings as rules
    for f in items:
        s, d = (f.get("dst"), f.get("src")) if f.get("reverse") else (f.get("src"), f.get("dst"))  # reverse: src è la vittima
        s = s if fascicolo.valid_ip(s or "") else None
        d = d if fascicolo.valid_ip(d or "") else None
        if s and d and s != d:
            node(s), node(d)
            edge(s, d, rules.kind(f), "regola", f.get("severity", "bassa"), f.get("first"), f.get("last"), f["id"], fascicolo.phase_of(f), f["title"])
        elif s or d:
            node(s or d)["alone"].append({"id": f["id"], "title": f["title"], "severity": f.get("severity")})
    act: dict = {}  # per IP: primo e ultimo istante con attività datata (da problemi a regole)
    for e in edges.values():
        if e["origin"] == "regola" and e["first"] is not None:
            for ip in (e["source"], e["target"]):
                lo, hi = act.get(ip, (e["first"], e["last"] if e["last"] is not None else e["first"]))
                act[ip] = (min(lo, e["first"]), max(hi, e["last"] if e["last"] is not None else e["first"]))

    def hypo_time(a, b):
        """Orario di un'ipotesi dell'IA, DERIVATO dai dati: dalla freccia delle regole tra i due host se c'è, altrimenti da quando sono attivi entrambi. Mai l'ora di salvataggio."""
        pair = [e for e in edges.values() if e["origin"] == "regola" and e["first"] is not None and {e["source"], e["target"]} == {a, b}]
        if pair:
            return min(e["first"] for e in pair), max((e["last"] if e["last"] is not None else e["first"]) for e in pair)
        have = [act[i] for i in (a, b) if i in act]
        if not have:
            return None, None
        return max(h[0] for h in have), max(h[1] for h in have)

    hypotheses = []
    for ev in case.get("evidence", []):
        ips = [i for i in ev.get("ips", []) if fascicolo.valid_ip(i)]
        if len(ips) < 2:
            continue
        hub = ips[0]
        is_ia = ev.get("kind") == "ia"
        for other in ips[1:6]:
            node(hub), node(other)
            f, l = hypo_time(hub, other) if is_ia else (None, None)  # «ts» è l'ora del salvataggio, non della cattura: non va sull'asse del tempo
            edge(hub, other, ev.get("title", "")[:60] or ev.get("kind", ""), ev.get("kind", "nota"), "bassa", f, l, ev.get("id"),
                 "", ev.get("title", ""), hypothesis=is_ia)
        if is_ia:
            m = re.search(r"\s*\((bassa|media|alta|confidenza non indicata)\)\s*$", ev.get("title", ""))
            near = [x for x in items if {x.get("src"), x.get("dst")} & {hub, ips[1]}]
            near.sort(key=lambda x: -{"critica": 3, "alta": 2, "media": 1}.get(x.get("severity"), 0))
            f, l = hypo_time(hub, ips[1])
            hypotheses.append({"id": ev.get("id"), "src": hub, "dst": ips[1], "what": ev.get("title", "")[:m.start()] if m else ev.get("title", ""),
                               "confidence": m.group(1) if m else "", "why": (ev.get("text") or "").split("\n")[0], "first": f, "last": l,
                               "support": [{"id": x["id"], "title": x["title"], "severity": x.get("severity"), "phase": fascicolo.phase_of(x), "src": x.get("src"), "dst": x.get("dst")}
                                           for x in near[:6]], "n_support": len(near)})
    extra_evidence = _anomaly_part(anomalies, nodes, node, edge)
    layer2 = _layer2_part(nodes, l2)
    times = [t for e in edges.values() for t in (e["first"], e["last"]) if t is not None]
    return {"nodes": sorted(nodes.values(), key=lambda n: -n["score"]), "edges": list(edges.values()), "roles": case["roles"], "phases": case["phases"],
            "hypotheses": hypotheses, "l2": layer2, "tmin": min(times) if times else None, "tmax": max(times) if times else None,
            "evidence": {e["id"]: {"kind": e["kind"], "title": e["title"], "text": e["text"][:600]} for e in case.get("evidence", []) if e.get("id")} | extra_evidence,
            "anomalies": {"available": bool(anomalies and anomalies.get("available")), "reason": (anomalies or {}).get("reason", ""), "limits": (anomalies or {}).get("limits", []),
                          "hosts": (anomalies or {}).get("hosts", [])[:40], "bucket": (anomalies or {}).get("bucket")}}
