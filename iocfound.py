"""Indicatori di compromissione TROVATI nella cattura: gli IP del pcap che compaiono nei feed locali, ordinati per criticità.

Il calcolo pesante (quali IP della cattura sono nei feed, con quanto traffico e verso chi) dipende solo dai pacchetti, dal perimetro e dai feed: si salva su disco
(vedi app.py). Reputazioni (cache AbuseIPDB/VirusTotal) e problemi collegati cambiano più spesso e si aggiungono a ogni richiesta, senza rete.
"""
from __future__ import annotations

import ipaddress

import intel

# peso di partenza per fonte: un C2 noto pesa più di un IP che «fa rumore» in una lista di attaccanti
FEED_WEIGHT = {"feodo": 90, "threatfox": 85, "sslbl": 85, "spamhaus": 70, "emerging": 70, "cins": 55, "blocklistde": 50, "greensnow": 50, "tor": 25}
CUSTOM_WEIGHT = 75  # liste importate dall'utente
LEVELS = [(85, "critico"), (65, "alto"), (40, "medio"), (0, "basso")]
SEV_BONUS = {"critica": 8, "alta": 5, "media": 2}


def level_of(score: int) -> str:
    return next(name for lo, name in LEVELS if score >= lo)


def scan(db, ips: list[str], is_mine, table: str = "pk.packets") -> dict:
    """Per ogni IP in `ips`: pacchetti, byte, primo/ultimo istante e interlocutori (con chi ha scritto per primo). Una sola lettura filtrata dei pacchetti."""
    if not ips:
        return {}
    db.execute("CREATE OR REPLACE TEMP TABLE _ioc(ip VARCHAR)")
    db.executemany("INSERT INTO _ioc VALUES (?)", [[ip] for ip in ips])
    rows = db.execute(f"""
        SELECT ioc, peer, sum(pk), sum(nbytes), min(t0), max(t1), min(sent_t0), min(recv_t0) FROM (
          SELECT src_ip AS ioc, dst_ip AS peer, count(*) AS pk, sum(length) AS nbytes, min(ts) AS t0, max(ts) AS t1, min(ts) AS sent_t0, NULL AS recv_t0
          FROM {table} WHERE src_ip IN (SELECT ip FROM _ioc) AND dst_ip IS NOT NULL GROUP BY 1, 2
          UNION ALL
          SELECT dst_ip, src_ip, count(*), sum(length), min(ts), max(ts), NULL, min(ts)
          FROM {table} WHERE dst_ip IN (SELECT ip FROM _ioc) AND src_ip IS NOT NULL GROUP BY 1, 2
        ) GROUP BY 1, 2""").fetchall()
    db.execute("DROP TABLE IF EXISTS _ioc")
    out: dict = {}
    for ioc, peer, pk, by, t0, t1, sent0, recv0 in rows:
        o = out.setdefault(ioc, {"packets": 0, "bytes": 0, "first": t0, "last": t1, "peers": []})
        o["packets"] += int(pk)
        o["bytes"] += int(by or 0)
        o["first"], o["last"] = min(o["first"], t0), max(o["last"], t1)
        o["peers"].append({"ip": peer, "packets": int(pk), "mine": bool(is_mine(peer)), "sent": sent0 is not None, "recv": recv0 is not None,
                           "ioc_first": sent0 is not None and (recv0 is None or sent0 <= recv0)})
    for o in out.values():
        o["peers"].sort(key=lambda p: (not p["mine"], -p["packets"]))
    return out


def traffic(o: dict | None) -> tuple[str, int]:
    """(descrizione, correzione al punteggio) del traffico tra l'IP segnalato e i tuoi host."""
    if not o:
        return "nessun pacchetto letto per questo IP", 0
    mine = [p for p in o["peers"] if p["mine"]]
    if not mine:
        return "traffico solo con host esterni al tuo perimetro", -5
    both = [p for p in mine if p["sent"] and p["recv"]]
    if both:
        return f"scambio in entrambe le direzioni con {len(both)} tuoi host: la comunicazione è avvenuta", 12
    out_only = [p for p in mine if p["recv"] and not p["sent"]]
    if out_only:
        return f"{len(out_only)} tuoi host lo contattano, senza risposta", 4
    return f"l'IP prova a raggiungere {len(mine)} tuoi host, senza risposta (tentativo)", -12


def score(feeds: list[dict], tr_adj: int, rep_bad: bool, sev: list[str]) -> tuple[int, list[str]]:
    """Punteggio 1–100 e motivazioni leggibili."""
    base = max((FEED_WEIGHT.get(f["feed"], CUSTOM_WEIGHT) for f in feeds), default=0)
    why = [f"fonte più pesante: {base}/100"]
    extra = min(10, 4 * (len(feeds) - 1))
    if extra:
        why.append(f"compare in {len(feeds)} liste: +{extra}")
    s = base + extra
    if tr_adj:
        why.append(f"traffico con i tuoi host: {tr_adj:+d}")
        s += tr_adj
    if rep_bad:
        s += 10
        why.append("reputazione già verificata come preoccupante: +10")
    bonus = max((SEV_BONUS.get(x, 0) for x in sev), default=0)
    if bonus:
        why.append(f"collegato a un problema {max(sev, key=lambda x: SEV_BONUS.get(x, 0))}: +{bonus}")
        s += bonus
    return max(1, min(100, s)), why


def public_ips(db, table: str = "pk.packets") -> list[str]:
    rows = db.execute(f"SELECT ip FROM (SELECT DISTINCT src_ip AS ip FROM {table} UNION SELECT DISTINCT dst_ip FROM {table}) WHERE ip IS NOT NULL").fetchall()
    return [r[0] for r in rows if intel.is_public(r[0])]


def collect(db) -> dict:
    """Parte che dipende solo dai pacchetti: gli IP pubblici della cattura (si salva a parte: un feed aggiornato non la rifà)."""
    has_pk = False
    try:
        has_pk = bool(db.execute("DESCRIBE pk.packets").fetchall())
    except Exception:
        pass
    if has_pk:
        return {"available": True, "ips": public_ips(db), "table": "pk.packets"}
    try:  # senza indice dei pacchetti: log di connessione di Zeek
        rows = db.execute('SELECT DISTINCT "id.orig_h" FROM zeek_conn UNION SELECT DISTINCT "id.resp_h" FROM zeek_conn').fetchall()
    except Exception:
        return {"available": False, "reason": "servono i pacchetti (livello 3) o i log di Zeek"}
    return {"available": True, "ips": [r[0] for r in rows if r[0] and intel.is_public(r[0])], "table": ""}


def compute(db, is_mine, coll: dict | None = None) -> dict:
    """Parte pesante (da salvare su disco): IP della cattura presenti nei feed con il loro traffico."""
    coll = coll or collect(db)
    if not coll.get("available"):
        return coll
    ips, table = coll["ips"], coll["table"]
    hit = intel.hits(ips, detail=True)
    info = scan(db, sorted(hit), is_mine, table) if table else {}
    items = [{"ip": ip, "feeds": hit[ip], "traffic": info.get(ip)} for ip in sorted(hit)]
    return {"available": True, "items": items, "ips_seen": len(ips), "with_packets": bool(table)}


def build(base: dict, findings: list[dict]) -> list[dict]:
    """Parte leggera (a ogni richiesta): reputazioni in cache, problemi collegati, punteggio e livello."""
    by_ip: dict = {}
    for f in findings:
        for ip in (f.get("src"), f.get("dst"), f.get("peer")):
            if ip:
                by_ip.setdefault(ip, []).append(f)
    out = []
    for it in base.get("items", []):
        ip = it["ip"]
        rep = []
        for p in intel.NAMES:
            d = intel.cached(p, ip)
            if d:
                text, bad = intel.verdict(p, d)
                rep.append({"source": intel.NAMES[p], "text": text, "bad": bad, "provider": p, "detail": d})
        linked = [{"id": f.get("id"), "key": f.get("key"), "severity": f["severity"], "title": f["title"]} for f in by_ip.get(ip, [])][:8]
        desc, adj = traffic(it["traffic"])
        s, why = score(it["feeds"], adj, any(r["bad"] for r in rep), [x["severity"] for x in linked])
        t = it["traffic"] or {}
        out.append({"ip": ip, "score": s, "level": level_of(s), "why": why, "feeds": it["feeds"], "reputation": rep, "traffic": desc, "linked": linked,
                    "packets": t.get("packets", 0), "bytes": t.get("bytes", 0), "first": t.get("first"), "last": t.get("last"),
                    "peers": [{"ip": p["ip"], "packets": p["packets"], "mine": p["mine"], "dir": "↔" if p["sent"] and p["recv"] else "→ IOC" if p["recv"] else "IOC →"} for p in t.get("peers", [])[:8]],
                    "n_peers": len(t.get("peers", [])), "ipv6": ipaddress.ip_address(ip).version == 6})
    out.sort(key=lambda x: (-x["score"], -x["packets"], x["ip"]))
    return out
