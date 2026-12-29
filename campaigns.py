"""Campagne d'attacco: attaccanti collegati tra loro con la PROVA di ogni collegamento, vittime e fasi in ordine di tempo.

Parte dal modello della mappa d'attacco (`attackmap.build`: nodi con ruolo, frecce con fase/gravità/orari) e non legge altro: ogni collegamento
è una frase verificabile («stessa vittima nella stessa finestra di tempo»), mai un'ipotesi. Due attaccanti si uniscono solo con almeno una prova
forte, oppure con due prove diverse; una prova debole da sola (stesso comportamento) non basta. Le ipotesi dell'IA non entrano nei collegamenti.
"""
from __future__ import annotations

from datetime import datetime, timezone

PHASES = ["Ricognizione", "Accesso", "Controllo e dati", "Impatto", "Altro"]
ATTACKER_ROLES = ("attaccante", "sospetto")
SEV = {"bassa": 0, "media": 1, "alta": 2, "critica": 3}
GAP = 3600.0  # due attività sono «nella stessa finestra» se si sovrappongono o distano meno di un'ora
KIND_LABEL = {"vittima_comune": "stessa vittima nello stesso periodo", "vittima_comune_lontana": "stessa vittima in periodi diversi",
              "infrastruttura": "stessa destinazione esterna", "pivot": "da vittima ad attaccante (movimento laterale)",
              "stesso_comportamento": "stesso tipo di comportamento"}


def when(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if ts is not None else "orario sconosciuto"


def _overlap(a, b) -> bool:
    """a, b = (first, last); senza orari non si può affermare la contemporaneità."""
    if None in (a[0], b[0]):
        return False
    a1, b1 = a[1] if a[1] is not None else a[0], b[1] if b[1] is not None else b[0]
    return a[0] <= b1 + GAP and b[0] <= a1 + GAP


class _UF:
    def __init__(self):
        self.p: dict = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)


def build(data: dict) -> dict:
    """data = uscita di attackmap.build (con zone dei nodi se disponibili). Restituisce {campaigns, of, note}."""
    nodes = {n["id"]: n for n in data.get("nodes", [])}
    edges = [e for e in data.get("edges", []) if e.get("origin") == "regola" and not e.get("hypothesis") and e["source"] != e["target"]]
    if not edges:
        return {"campaigns": [], "of": {}, "note": "Nessun problema con origine e bersaglio noti: non ci sono campagne da ricostruire."}
    out_edges: dict = {}
    in_edges: dict = {}
    for e in edges:
        out_edges.setdefault(e["source"], []).append(e)
        in_edges.setdefault(e["target"], []).append(e)

    def span(es):
        f = [e["first"] for e in es if e.get("first") is not None]
        last = [e["last"] if e.get("last") is not None else e["first"] for e in es if e.get("first") is not None]
        return (min(f), max(last)) if f else (None, None)

    attackers = {ip for ip in out_edges if nodes.get(ip, {}).get("role") in ATTACKER_ROLES}
    pivots: dict = {}  # host non attaccante che prima subisce e poi attacca
    for x, outs in out_edges.items():
        if x in attackers:
            continue
        for a in attackers:
            hit = [e for e in out_edges.get(a, []) if e["target"] == x]
            if not hit:
                continue
            t_in = min((e["first"] for e in hit if e.get("first") is not None), default=None)
            later = [e for e in outs if e["target"] != a and e["phase"] in ("Ricognizione", "Accesso", "Controllo e dati")
                     and (t_in is None or e.get("first") is None or e["first"] >= t_in)]
            if later and t_in is not None:
                pivots.setdefault(x, []).append((a, t_in, later[0]))
    members = attackers | set(pivots)
    links: list[dict] = []

    uf = _UF()
    for m in members:
        uf.find(m)
    by_target: dict = {}  # vittima/destinazione → {attaccante: archi}
    for a in sorted(attackers):
        for e in out_edges[a]:
            by_target.setdefault(e["target"], {}).setdefault(a, []).append(e)
    for v in sorted(by_target):  # raggruppato per bersaglio (non a coppie): resta veloce anche con migliaia di attaccanti
        who = by_target[v]
        if len(who) < 2:
            continue
        ext = nodes.get(v, {}).get("zone") == "esterno"
        spans = sorted(((span(es), a) for a, es in who.items()), key=lambda x: (x[0][0] is None, x[0][0] or 0))
        comps, cur, cur_end = [], [], None
        for (f, last), a in spans:  # componenti di attività che si sovrappongono (o distano meno di GAP)
            if f is None:
                comps.append([(a, f, last)])
                cur, cur_end = [], None
                continue
            if cur and f <= cur_end + GAP:
                cur.append((a, f, last))
                cur_end = max(cur_end, last if last is not None else f)
            else:
                cur = [(a, f, last)]
                comps.append(cur)
                cur_end = last if last is not None else f
        for comp in comps:
            if len(comp) < 2 or comp[0][1] is None:
                continue
            hosts = [x[0] for x in comp]
            kind = "infrastruttura" if ext else "vittima_comune"
            t0, t1 = min(x[1] for x in comp), max((x[2] if x[2] is not None else x[1]) for x in comp)
            shown = ", ".join(hosts[:6]) + (f" e altri {len(hosts) - 6}" if len(hosts) > 6 else "")
            links.append({"a": hosts[0], "b": hosts[-1], "hosts": hosts, "via": v, "kind": kind, "strength": "forte",
                          "reason": f"{len(hosts)} host ({shown}) agiscono su {v}{' (destinazione esterna)' if ext else ''} nello stesso periodo ({when(t0)} → {when(t1)})"})
            for h in hosts[1:]:
                uf.union(hosts[0], h)
        if len(comps) >= 2:  # stessa vittima in periodi distanti (prova media): conta solo insieme a «stesso comportamento»
            hosts = [x[0] for c in comps for x in c]
            links.append({"a": hosts[0], "b": hosts[-1], "hosts": hosts, "via": v, "kind": "vittima_comune_lontana", "strength": "media",
                          "reason": f"{len(hosts)} host agiscono su {v} ma in momenti distanti ({len(comps)} periodi)"})
            bucket: dict = {}
            for h in hosts:
                cl = nodes.get(h, {}).get("cluster")
                if cl:
                    bucket.setdefault(cl["id"], []).append((h, cl["label"]))
            for cid, hs in bucket.items():
                if len(hs) >= 2:
                    links.append({"a": hs[0][0], "b": hs[-1][0], "hosts": [h for h, _ in hs], "via": v, "kind": "stesso_comportamento", "strength": "debole",
                                  "reason": f"{len(hs)} host con lo stesso tipo di comportamento ({hs[0][1]}) sulla stessa vittima {v}"})
                    for h, _ in hs[1:]:
                        uf.union(hs[0][0], h)
    for x, srcs in pivots.items():
        for a, t_in, e2 in srcs:
            links.append({"a": a, "b": x, "hosts": [a, x], "via": x, "kind": "pivot", "strength": "forte",
                          "reason": f"{x} subisce un attacco da {a} ({when(t_in)}) e poi agisce a sua volta verso {e2['target']} ({e2['phase']}, {when(e2.get('first'))})"})
            uf.union(a, x)
    groups: dict = {}
    for m in members:
        groups.setdefault(uf.find(m), []).append(m)

    campaigns = []
    for g in groups.values():
        gs = set(g)
        ev = [e for m in g for e in out_edges.get(m, [])]
        victims = sorted({e["target"] for e in ev} - gs)
        first, last = span(ev)
        timeline = sorted(({"t": e.get("first"), "to": e.get("last"), "src": e["source"], "dst": e["target"], "kind": e["kind"], "phase": e["phase"] or "Altro",
                            "severity": e["severity"], "refs": e["refs"][:4], "count": e["count"]} for e in ev), key=lambda r: (r["t"] is None, r["t"] or 0))
        seen, order = set(), []
        for r in timeline:
            if r["phase"] not in seen:
                seen.add(r["phase"])
                order.append(r["phase"])
        order.sort(key=lambda p: min((r["t"] for r in timeline if r["phase"] == p and r["t"] is not None), default=1e18))
        phase_n = {p: sum(1 for r in timeline if r["phase"] == p) for p in PHASES if any(r["phase"] == p for r in timeline)}
        sev = max((e["severity"] for e in ev), key=lambda s: SEV.get(s, 0), default="bassa")
        steps = []
        for p in order:  # una voce per fase, in ordine di tempo: chi, verso chi, cosa, quando
            pe = [e for e in ev if (e["phase"] or "Altro") == p]
            f, la = span(pe)
            kinds: dict = {}
            for e in pe:
                kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
            srcs, tgts = sorted({e["source"] for e in pe}), sorted({e["target"] for e in pe})
            steps.append({"phase": p, "first": f, "last": la, "n": len(pe), "sources": srcs[:10], "n_sources": len(srcs), "targets": tgts[:10], "n_targets": len(tgts),
                          "kinds": sorted(kinds.items(), key=lambda kv: -kv[1])[:5], "severity": max((e["severity"] for e in pe), key=lambda x: SEV.get(x, 0), default="bassa")})
        why = [l for l in links if l["a"] in gs and l["b"] in gs][:40]
        campaigns.append({"members": sorted(g, key=lambda ip: (ip not in attackers, ip)), "attackers": sorted(set(g) & attackers), "pivots": sorted(set(g) & set(pivots)),
                          "victims": victims, "first": first, "last": last, "severity": sev, "phases": order, "steps": steps, "phase_counts": phase_n, "timeline": timeline[:120],
                          "timeline_total": len(timeline), "links": why, "dated": first is not None, "isolated": len(g) == 1})
    campaigns.sort(key=lambda c: (-len(c["members"]), -SEV.get(c["severity"], 0), -(c["timeline_total"])))
    of: dict = {}
    for i, c in enumerate(campaigns, 1):
        c["id"] = f"K{i}"
        n_att, n_vic = len(c["attackers"]), len(c["victims"])
        seq = " → ".join(c["phases"]) if c["phases"] else "fase non classificata"
        c["title"] = f"Campagna {i}: {n_att} host{' collegati' if len(c['members']) > 1 else ''} su {n_vic} {'bersaglio' if n_vic == 1 else 'bersagli'} ({seq})"
        c["summary"] = text(c, short=True)
        for m in c["members"]:
            of[m] = c["id"]
    vic: dict = {}
    for c in campaigns:
        for v in c["victims"]:
            vic.setdefault(v, []).append(c["id"])
    for v, cs in vic.items():
        if v not in of:
            of[v] = cs[0] if len(cs) == 1 else "multi"
    return {"campaigns": campaigns, "of": of, "victims_of": vic,
            "note": "I collegamenti sono tra host con problemi attivi e usano solo prove nei dati (vittima o destinazione comune, movimento laterale). "
                    "L'ordine delle fasi segue gli orari dei problemi: dove manca l'orario non è affermabile."}


def text(c: dict, short: bool = False, events: int = 14) -> str:
    """Descrizione della campagna per l'analista e per l'IA (solo fatti calcolati)."""
    att = c["attackers"]
    host = ", ".join(att[:12]) + (f" e altri {len(att) - 12}" if len(att) > 12 else "")
    lines = [f"{c.get('title', 'Campagna')}",
             f"Host: {host}" + (f" · compromessi (pivot): {', '.join(c['pivots'])}" if c["pivots"] else "")
             + f" · bersagli: {', '.join(c['victims'][:10]) or 'nessuno noto'}"
             + f" · gravità massima: {c['severity']}" + (f" · {when(c['first'])} → {when(c['last'])} UTC" if c["dated"] else " · senza orari")]
    for l in c["links"]:
        lines.append(f"- collegamento [{l['strength']}]: {l['reason']}")
    if not short:
        for st in c.get("steps", []):
            lines.append(f"  FASE {st['phase']}: {st['n_sources']} host → {st['n_targets']} bersagli, " + ", ".join(f"{k} ×{n}" for k, n in st["kinds"])
                         + (f", {when(st['first'])} → {when(st['last'])}" if st["first"] is not None else ", senza orari"))
        for r in c["timeline"][:events]:
            lines.append(f"  {when(r['t']) if r['t'] is not None else 'orario?':19} {r['phase']:<17} {r['src']} → {r['dst']}: {r['kind']} ({r['severity']})")
        if c["timeline_total"] > events:
            lines.append(f"  … altri {c['timeline_total'] - events} eventi")
    return "\n".join(lines)


def all_text(result: dict, limit: int = 3500, events: int = 10) -> str:
    cs = result.get("campaigns", [])
    if not cs:
        return ""
    body = "\n\n".join(text(c, events=events) for c in cs[:6])
    return ("CAMPAGNE D'ATTACCO (calcolate dall'app: collegamenti con prova, fasi in ordine di tempo; non inventare altri collegamenti):\n" + body)[:limit]
