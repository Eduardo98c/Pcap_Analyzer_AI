"""Punteggio di anomalia statistico (non supervisionato) sull'indice dei pacchetti: nessun modello da addestrare, nessun Zeek.
Per ogni host e finestra di tempo si misurano pacchetti, byte, host e porte diversi contattati, SYN e nuovi interlocutori.
Un episodio è una finestra molto lontana dalla base dell'host stesso (mediana e MAD robusti); in più si confronta ogni host con gli altri
(deviazione dalla popolazione). Più livelli sono caricati, più caratteristiche sono disponibili: con L3 volumi e interlocutori, con L4 anche porte e SYN."""
from __future__ import annotations

import math
import statistics

FEATURES = {
    "pk": ("volume di pacchetti anomalo", 50), "by": ("volume di byte anomalo", 50_000), "nd": ("contatta molti host diversi", 8),
    "np": ("contatta molte porte diverse", 10), "syn": ("raffica di SYN", 30), "nov": ("molti nuovi interlocutori", 8),
}
BUCKETS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600)
MIN_ACTIVE = 5     # finestre attive minime per usare la base dell'host
Z_HOST = 4.0       # deviazione robusta (in MAD) per un episodio
Z_POP = 3.5        # idem rispetto agli altri host
MAX_EPISODES = 80


def robust_z(x: float, values: list[float]) -> float:
    med = statistics.median(values)
    mad = statistics.median(abs(v - med) for v in values)
    scale = max(1.4826 * mad, 0.15 * abs(med), 1.0)
    return (x - med) / scale


def bucket_size(span: float) -> int:
    want = max(span / 48, 1)
    return next((b for b in BUCKETS if b >= want), BUCKETS[-1])


def level(score: float) -> str:
    return "alta" if score >= 70 else "media" if score >= 40 else "bassa"


def analyze(db) -> dict:
    cols = {r[0] for r in db.execute("DESCRIBE packets").fetchall()}
    if not {"src_ip", "ts"} <= cols:
        return {"available": False, "reason": "indice dei pacchetti non disponibile"}
    where = "src_ip IS NOT NULL AND dst_ip IS NOT NULL AND coalesce(transport, '') <> 'arp'"
    t0, t1 = db.execute(f"SELECT min(ts), max(ts) FROM packets WHERE {where}").fetchone()
    if t0 is None:
        return {"available": False, "reason": "serve il livello 3 (indirizzi IP)"}
    B = bucket_size(max(t1 - t0, 1))
    bk = f"CAST(floor((ts - {t0}) / {B}) AS INTEGER)"
    port_c = "dst_port" if "dst_port" in cols else "CAST(NULL AS INTEGER)"
    flag_c = "tcp_flags" if "tcp_flags" in cols else "CAST(NULL AS INTEGER)"
    # UNA sola lettura dei pacchetti: tutto il resto (statistiche per host e finestra, primi contatti, relazioni, interlocutori degli episodi) parte da questa tabella ridotta
    db.execute("DROP TABLE IF EXISTS _agg")
    db.execute(f"CREATE TEMP TABLE _agg AS SELECT {bk} AS b, src_ip, dst_ip, {port_c} AS dp, count(*) AS pk, sum(length) AS nbytes, "
               f"sum(CASE WHEN transport = 'tcp' AND (coalesce({flag_c}, 0) & 18) = 2 THEN 1 ELSE 0 END) AS syn, "
               f"max(CASE WHEN {flag_c} IS NOT NULL THEN 1 ELSE 0 END) AS hasfl, min(transport) AS tr FROM packets WHERE {where} GROUP BY 1, 2, 3, 4")
    try:
        return _analyze(db, t0, t1, B)
    finally:
        for t in ("_agg", "_first", "_chosen"):
            db.execute(f"DROP TABLE IF EXISTS {t}")


def _analyze(db, t0: float, t1: float, B: int) -> dict:
    has_ports = bool(db.execute("SELECT count(*) FROM _agg WHERE dp IS NOT NULL").fetchone()[0])
    has_flags = has_ports and bool(db.execute("SELECT max(hasfl) FROM _agg").fetchone()[0])
    feats = ["pk", "by", "nd"] + (["np"] if has_ports else []) + (["syn"] if has_flags else []) + ["nov"]
    db.execute("CREATE TEMP TABLE _first AS SELECT src_ip, dst_ip, min(b) AS b0 FROM _agg GROUP BY 1, 2")
    per: dict[str, dict[int, dict]] = {}
    for ip, b, pk, by, nd, np_, sy in db.execute("SELECT src_ip, b, sum(pk), sum(nbytes), count(DISTINCT dst_ip), count(DISTINCT dp), sum(syn) FROM _agg GROUP BY 1, 2").fetchall():
        per.setdefault(ip, {})[b] = {"pk": int(pk), "by": int(by or 0), "nd": nd, "np": np_ if has_ports else 0, "syn": int(sy or 0) if has_flags else 0, "nov": 0}
    for ip, b, n in db.execute("SELECT src_ip, b0, count(*) FROM _first GROUP BY 1, 2").fetchall():  # nuovi interlocutori per host e finestra, calcolati dal database
        if ip in per and b in per[ip]:
            per[ip][b]["nov"] += n
    episodes: list[dict] = []
    for ip, bs in per.items():
        first_b = min(bs)
        for f in feats:
            if len(bs) < MIN_ACTIVE:
                continue
            vals = [v[f] for b, v in bs.items() if not (f == "nov" and b == first_b)]
            if len(vals) < MIN_ACTIVE:
                continue
            minimum = FEATURES[f][1]
            for b, v in bs.items():
                if f == "nov" and b == first_b:
                    continue
                if v[f] >= minimum:
                    z = robust_z(v[f], vals)
                    if z >= Z_HOST:
                        episodes.append({"ip": ip, "feature": f, "b": b, "z": round(min(z, 99), 1), "value": v[f], "baseline": round(statistics.median(vals), 1), "scope": "host"})
    # confronto con gli altri host (totali sull'intera cattura)
    totals = {ip: {f: sum(v[f] for v in bs.values()) for f in feats if f != "nov"} | {"nov": sum(v["nov"] for v in bs.values())} for ip, bs in per.items()}
    if len(totals) >= 8:
        for f in feats:
            vals = [math.log1p(t[f]) for t in totals.values()]
            for ip, t in totals.items():
                big = FEATURES[f][1] * (4 if f in ("pk", "by") else 2)
                if t[f] >= big:
                    z = robust_z(math.log1p(t[f]), vals)
                    if z >= Z_POP:
                        b = max(per[ip], key=lambda k: per[ip][k][f])
                        episodes.append({"ip": ip, "feature": f, "b": b, "z": round(min(z, 99), 1), "value": t[f], "baseline": round(math.expm1(statistics.median(vals)), 1), "scope": "popolazione"})
    episodes.sort(key=lambda e: -e["z"])
    seen, kept = set(), []
    for e in episodes:  # un solo episodio per (host, caratteristica, ambito): il più forte
        k = (e["ip"], e["feature"], e["scope"])
        if k not in seen:
            seen.add(k)
            kept.append(e)
    kept = kept[:MAX_EPISODES]
    for e in kept:
        lo, hi = t0 + e["b"] * B, t0 + (e["b"] + 1) * B
        if e["scope"] == "popolazione":
            lo, hi = t0, t1
            peers = db.execute("SELECT dst_ip, sum(pk) FROM _agg WHERE src_ip = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 3", [e["ip"]]).fetchall()
        else:
            peers = db.execute("SELECT dst_ip, sum(pk) FROM _agg WHERE src_ip = ? AND b = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 3", [e["ip"], e["b"]]).fetchall()
        e.update({"first": lo, "last": hi, "label": FEATURES[e["feature"]][0], "peers": [p[0] for p in peers],
                  "text": f"{FEATURES[e['feature']][0]}: {e['value']} contro una base di {e['baseline']} ({'rispetto agli altri host' if e['scope'] == 'popolazione' else 'rispetto al comportamento abituale di questo host'}, scarto {e['z']})"})
    hosts: dict[str, dict] = {}
    for e in kept:
        h = hosts.setdefault(e["ip"], {"ip": e["ip"], "score": 0.0, "reasons": [], "first": e["first"], "last": e["last"]})
        h["score"] += min(e["z"], 12) / 12 * (1.0 if e["scope"] == "host" else 0.8)
        h["reasons"].append(e["text"])
        h["first"], h["last"] = min(h["first"], e["first"]), max(h["last"], e["last"])
    out = []
    for h in hosts.values():
        h["score"] = round(100 * (1 - math.exp(-h["score"] / 2.0)))
        h["level"] = level(h["score"])
        h["reasons"] = h["reasons"][:5]
        out.append(h)
    out.sort(key=lambda h: -h["score"])
    nb = int((t1 - t0) // B) + 1
    clusters = _clusters(per, feats, totals, kept)
    series = _series(per, feats, nb, {h["ip"]: h["score"] for h in out})
    return {"available": True, "bucket": B, "buckets": nb, "features": feats, "hosts": out, "episodes": kept, "n_hosts": len(per), "t0": t0, "t1": t1,
            "series": series, "timeline": _timeline(per, nb), "clusters": clusters,
            "evolution": _evolution(db, nb, clusters, kept, out),
            "labels": {f: FEATURES[f][0] for f in feats},
            "limits": [] if has_flags else ["senza il livello 4 non ci sono porte e SYN: si usano solo volumi, host contattati e nuovi interlocutori"]}


def _series(per: dict, feats: list, nb: int, score: dict, top: int = 60) -> dict:
    """Serie per finestra e scarto robusto (z) dei principali host: i più anomali, poi i più attivi."""
    order = sorted(per, key=lambda ip: (-score.get(ip, 0), -sum(v["pk"] for v in per[ip].values())))[:top]
    out = {}
    for ip in order:
        bs = per[ip]
        row = {"score": score.get(ip, 0)}
        for f in feats:
            vals = [v[f] for v in bs.values()]
            base = statistics.median(vals) if vals else 0
            ok = len(vals) >= MIN_ACTIVE
            row[f] = [bs[b][f] if b in bs else 0 for b in range(nb)]
            row[f + "_z"] = [round(max(min(robust_z(bs[b][f], vals), 30), 0), 1) if ok and b in bs and bs[b][f] >= FEATURES[f][1] / 4 else 0 for b in range(nb)]
            row[f + "_base"] = round(base, 1)
        out[ip] = row
    return out


def _timeline(per: dict, nb: int) -> dict:
    t = {"pk": [0] * nb, "hosts": [0] * nb, "nov": [0] * nb, "by": [0] * nb}
    for bs in per.values():
        for b, v in bs.items():
            t["pk"][b] += v["pk"]
            t["by"][b] += v["by"]
            t["nov"][b] += v["nov"]
            t["hosts"][b] += 1
    return t


def _clusters(per: dict, feats: list, totals: dict, episodes: list) -> dict:
    """Raggruppa gli host per profilo di comportamento (k-means su caratteristiche standardizzate, inizio deterministico) e li proietta in 2D (PCA)."""
    ips = sorted(totals, key=lambda i: -totals[i]["pk"])[:500]
    if len(ips) < 4:
        return {"k": 0, "points": [], "groups": []}
    burst = {}
    for e in episodes:
        burst[e["ip"]] = max(burst.get(e["ip"], 0), e["z"])
    names = [f for f in feats] + ["burst"]
    rows = [[math.log1p(totals[i][f]) for f in feats] + [min(burst.get(i, 0), 30) / 3] for i in ips]
    d = len(names)
    mean = [sum(r[j] for r in rows) / len(rows) for j in range(d)]
    sd = [max(math.sqrt(sum((r[j] - mean[j]) ** 2 for r in rows) / len(rows)), 1e-6) for j in range(d)]
    X = [[(r[j] - mean[j]) / sd[j] for j in range(d)] for r in rows]
    n = len(X)
    k = 1 if n < 6 else min(5, max(2, round(math.sqrt(n / 2))))
    dist = lambda a, b: sum((x - y) ** 2 for x, y in zip(a, b))  # noqa: E731
    cent = [X[0]]
    while len(cent) < k:  # farthest-point
        cent.append(max(X, key=lambda x: min(dist(x, c) for c in cent)))
    assign = [0] * n
    for _ in range(25):
        assign = [min(range(k), key=lambda c: dist(x, cent[c])) for x in X]
        for c in range(k):
            m = [x for x, a in zip(X, assign) if a == c]
            if m:
                cent[c] = [sum(v[j] for v in m) / len(m) for j in range(d)]
    # PCA a 2 componenti (iterazione di potenza sulla covarianza)
    cov = [[sum(x[a] * x[b] for x in X) / n for b in range(d)] for a in range(d)]

    def top_vec(c):
        v = [1.0 / math.sqrt(d) + 0.01 * j for j in range(d)]
        for _ in range(60):
            w = [sum(c[a][b] * v[b] for b in range(d)) for a in range(d)]
            nrm = math.sqrt(sum(x * x for x in w)) or 1.0
            v = [x / nrm for x in w]
        lam = sum(v[a] * sum(c[a][b] * v[b] for b in range(d)) for a in range(d))
        return v, lam
    v1, l1 = top_vec(cov)
    cov2 = [[cov[a][b] - l1 * v1[a] * v1[b] for b in range(d)] for a in range(d)]
    v2, _ = top_vec(cov2)
    pts = [{"ip": ip, "x": round(sum(a * b for a, b in zip(x, v1)), 3), "y": round(sum(a * b for a, b in zip(x, v2)), 3), "cluster": a} for ip, x, a in zip(ips, X, assign)]
    words = {"pk": "tanti pacchetti", "by": "tanti byte", "nd": "molti interlocutori", "np": "molte porte", "syn": "molti SYN", "nov": "molti nuovi contatti", "burst": "picchi improvvisi"}
    groups = []
    for c in range(k):
        size = assign.count(c)
        if not size:
            continue
        hi = [names[j] for j in sorted(range(d), key=lambda j: -cent[c][j]) if cent[c][j] > 0.7][:3]
        groups.append({"id": c, "size": size, "label": ", ".join(words[h] for h in hi) if hi else "traffico ordinario", "unusual": bool(hi)})
    return {"k": len(groups), "points": pts, "groups": groups, "features": names}


def _evolution(db, nb: int, clusters: dict, episodes: list, hosts_out: list) -> dict:
    """Come si formano le relazioni nel tempo: archi per finestra (con «nuovo» = primo contatto), primo apparire degli host ed eventi leggibili.
    Serve alla mappa animata e al testo che si allega alla chat (l'IA vede come il comportamento si sviluppa, non solo il totale).
    Tutto parte dalla tabella ridotta `_agg`: gli host sono scelti per attività complessiva e gli archi si limitano in SQL."""
    act = db.execute("SELECT ip, sum(pk) FROM (SELECT src_ip AS ip, pk FROM _agg UNION ALL SELECT dst_ip, pk FROM _agg) GROUP BY ip ORDER BY 2 DESC LIMIT 250").fetchall()
    activity = {ip: int(n) for ip, n in act}
    extra = [h["ip"] for h in hosts_out]
    if extra:
        ph = ",".join("?" * len(extra))
        activity.update({ip: int(n) for ip, n in db.execute(f"SELECT ip, sum(pk) FROM (SELECT src_ip AS ip, pk FROM _agg UNION ALL SELECT dst_ip, pk FROM _agg) WHERE ip IN ({ph}) GROUP BY ip", extra).fetchall()})
    chosen = list(dict.fromkeys(sorted(activity, key=lambda ip: -activity[ip])[:250] + [h["ip"] for h in hosts_out if h["ip"] in activity]))
    idx = {ip: i for i, ip in enumerate(chosen)}
    db.execute("CREATE TEMP TABLE _chosen(ip VARCHAR)")
    db.executemany("INSERT INTO _chosen VALUES (?)", [[ip] for ip in chosen])
    first_b = {ip: int(b) for ip, b in db.execute("SELECT ip, min(b) FROM (SELECT src_ip AS ip, b FROM _agg UNION ALL SELECT dst_ip, b FROM _agg) WHERE ip IN (SELECT ip FROM _chosen) GROUP BY ip").fetchall()}
    cap = max(25, 5000 // max(nb, 1))
    rows = db.execute(
        "SELECT b, src_ip, dst_ip, pk, nbytes, isnew, tr FROM ("
        "  SELECT a.b AS b, a.src_ip AS src_ip, a.dst_ip AS dst_ip, sum(a.pk) AS pk, sum(a.nbytes) AS nbytes, CAST(any_value(f.b0) = a.b AS INTEGER) AS isnew, arg_max(a.tr, a.pk) AS tr"
        "  FROM _agg a JOIN _first f ON f.src_ip = a.src_ip AND f.dst_ip = a.dst_ip"
        "  WHERE a.src_ip IN (SELECT ip FROM _chosen) AND a.dst_ip IN (SELECT ip FROM _chosen) AND a.src_ip <> a.dst_ip GROUP BY a.b, a.src_ip, a.dst_ip"
        ") QUALIFY row_number() OVER (PARTITION BY b, isnew ORDER BY pk DESC) <= ? ORDER BY b, isnew DESC, pk DESC", [cap]).fetchall()
    transports: list[str] = []
    edges = []
    for b, s, d, pk, by, isnew, tr in rows:
        tr = tr or "?"
        if tr not in transports:
            transports.append(tr)
        edges.append([b, idx[s], idx[d], int(pk), int(by or 0), int(isnew), transports.index(tr)])
    cluster_of = {p["ip"]: p["cluster"] for p in clusters.get("points", [])}
    events = []
    ep_by_b: dict[int, list] = {}
    for e in episodes:
        if e["scope"] == "host":
            ep_by_b.setdefault(e["b"], []).append(e)
    label = {g["id"]: g["label"] for g in clusters.get("groups", [])}
    newcount = {(ip, int(b)): n for ip, b, n in db.execute("SELECT src_ip, b0, count(*) FROM _first WHERE src_ip IN (SELECT ip FROM _chosen) GROUP BY 1, 2 HAVING count(*) >= 8").fetchall()}
    for ip in chosen:
        b = first_b.get(ip, 0)
        if b > 0:
            events.append({"b": b, "ip": ip, "kind": "nuovo", "text": f"{ip} compare per la prima volta" + (f" (gruppo: {label[cluster_of[ip]]})" if ip in cluster_of and cluster_of[ip] in label else "")})
    for (ip, b), n in newcount.items():
        events.append({"b": b, "ip": ip, "kind": "contatti", "text": f"{ip} contatta {n} host mai contattati prima"})
    for b, es in ep_by_b.items():
        for e in es:
            events.append({"b": b, "ip": e["ip"], "kind": "anomalia", "text": f"{e['ip']}: {e['text']}"})
    events.sort(key=lambda e: (e["b"], e["kind"]))
    return {"hosts": chosen, "edges": edges, "transports": transports, "first": [first_b.get(ip, 0) for ip in chosen], "cluster": [cluster_of.get(ip, -1) for ip in chosen],
            "score": [next((h["score"] for h in hosts_out if h["ip"] == ip), 0) for ip in chosen], "events": events[:300], "buckets": nb}
