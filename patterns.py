"""Pattern comportamentali: ripetizioni nel traffico (cadenza regolare, stessa impronta su più host, raffiche che si ripetono).

Ogni pattern è dichiarativo: una fonte di eventi (flussi, DNS, HTTP, TLS, payload), cosa raggruppare, come misurare la ripetizione e la soglia.
Le fonti sono un elenco fisso: le regole dell'analista non contengono SQL libero, solo scelte tra campi ammessi.
Un pattern gira solo se le tabelle che richiede sono caricate; altrimenti è «non eseguito» (mai un falso «nessun pattern»).
"""
from __future__ import annotations

import json
import re
import statistics
from pathlib import Path

import duckdb

BINS = 60
# fonte -> (tabella richiesta, SQL base con ts/src/dst, colonne ammesse come chiave, database: pk | zk)
SOURCES = {
    "flussi": {"needs": "flows", "db": "pk", "sql": "SELECT first_ts AS ts, src_ip AS src, dst_ip AS dst, {key} AS key FROM flows WHERE transport IN ('tcp', 'udp') AND src_ip IS NOT NULL AND {key} IS NOT NULL",
               "keys": {"porta di destinazione": "coalesce(dst_port, 0)::VARCHAR", "destinatario": "dst_ip", "protocollo": "transport",
                        "porta di origine fissa": "CASE WHEN src_port >= 1024 THEN src_port::VARCHAR END",
                        "porta insolita di destinazione": "CASE WHEN dst_port >= 1024 AND dst_port NOT IN (1433, 3306, 3389, 5060, 5432, 8000, 8080, 8443) THEN dst_port::VARCHAR END",
                        "forma del flusso (protocollo, porta, pacchetti, byte)": "CASE WHEN packets >= 3 THEN transport || '/' || coalesce(dst_port, 0)::VARCHAR || ' · ' || packets::VARCHAR || ' pacchetti · ' || bytes::VARCHAR || ' byte' END"}},
    "icmp": {"needs": "l3", "db": "pk", "sql": "SELECT b.ts AS ts, l3.src_ip AS src, l3.dst_ip AS dst, {key} AS key FROM l3 JOIN base b ON b.frame = l3.frame "
             "WHERE l3.icmp_type IS NOT NULL AND l3.src_ip IS NOT NULL",
             "keys": {"tipo/codice ICMP": "l3.icmp_type::VARCHAR || '/' || coalesce(l3.icmp_code, 0)::VARCHAR",
                      "ICMP insolito (non echo)": "CASE WHEN l3.icmp_type NOT IN (0, 8, 3, 11) THEN l3.icmp_type::VARCHAR || '/' || coalesce(l3.icmp_code, 0)::VARCHAR END"}},
    "attacchi_web": {"needs": "webhits", "db": "pk", "sql": "SELECT ts, src_ip AS src, dst_ip AS dst, {key} AS key FROM webhits WHERE src_ip IS NOT NULL",
                     "keys": {"stringa dell'attacco": "sample", "tipo di attacco": "kind"}},
    "weird": {"needs": "zeek_weird", "db": "zk", "sql": "SELECT ts, \"id.orig_h\" AS src, \"id.resp_h\" AS dst, {key} AS key FROM zk.zeek_weird WHERE {key} IS NOT NULL AND \"id.orig_h\" IS NOT NULL",
              "keys": {"tipo di anomalia Zeek": "name"}},
    "dns": {"needs": "zeek_dns", "db": "zk", "sql": "SELECT ts, \"id.orig_h\" AS src, \"id.resp_h\" AS dst, {key} AS key FROM zk.zeek_dns WHERE {key} IS NOT NULL",
            "keys": {"nome richiesto": "query", "tipo": "qtype_name"}},
    "http": {"needs": "zeek_http", "db": "zk", "sql": "SELECT ts, \"id.orig_h\" AS src, \"id.resp_h\" AS dst, {key} AS key FROM zk.zeek_http WHERE {key} IS NOT NULL",
             "keys": {"URI": "uri", "host": "host", "User-Agent": "user_agent", "metodo": "method"}},
    "tls": {"needs": "zeek_ssl", "db": "zk", "sql": "SELECT ts, \"id.orig_h\" AS src, \"id.resp_h\" AS dst, {key} AS key FROM zk.zeek_ssl WHERE {key} IS NOT NULL",
            "keys": {"nome del server (SNI)": "server_name", "versione": "version"}},
    "payload": {"needs": "l7", "db": "pk", "sql": "SELECT b.ts AS ts, p.src_ip AS src, p.dst_ip AS dst, {key} AS key FROM l7 JOIN base b ON b.frame = l7.frame JOIN packets p ON p.frame = l7.frame "
                "WHERE l7.payload_len >= 32 AND l7.payload_sha IS NOT NULL AND p.src_ip IS NOT NULL",
                "keys": {"impronta del payload": "l7.payload_sha", "primi byte": "l7.payload_head"}},
    "tshark": {"needs": "tshark_pkts", "db": "pk", "sql": "SELECT b.ts AS ts, p.src_ip AS src, p.dst_ip AS dst, {key} AS key FROM tshark_pkts t JOIN base b ON b.frame = t.frame JOIN packets p ON p.frame = t.frame "
               "WHERE {key} IS NOT NULL AND p.src_ip IS NOT NULL",
               "keys": {"User-Agent": "t.http_ua", "URI": "t.http_uri", "nome DNS": "t.dns_qry", "SNI": "t.tls_sni"}},
}
MODES = {"regolare": "stesso mittente, destinatario e chiave ripetuti a intervalli regolari (beaconing)",
         "piu_host": "la stessa chiave compare in molti host diversi", "raffica": "raffiche di eventi che si ripetono nel tempo"}

BUILTIN = [
    {"id": "beacon", "title": "Contatti a cadenza regolare (beaconing)", "source": "flussi", "key": "porta di destinazione", "mode": "regolare", "min_events": 8, "max_cv": 0.25, "min_period": 1.0, "severity": "media",
     "meaning": "Lo stesso host contatta lo stesso destinatario e la stessa porta a intervalli quasi costanti: tipico di malware che «chiama a casa»."},
    {"id": "scan_repeat", "title": "Raffiche di nuove connessioni che si ripetono", "source": "flussi", "key": "destinatario", "mode": "raffica", "window": 60, "per_window": 100, "repeats": 2, "severity": "media",
     "meaning": "Un host apre moltissime connessioni in poco tempo e lo rifà più volte: scansioni ripetute o attività automatica."},
    {"id": "dns_periodic", "title": "Richieste DNS periodiche", "source": "dns", "key": "nome richiesto", "mode": "regolare", "min_events": 10, "max_cv": 0.25, "min_period": 1.0, "severity": "bassa",
     "meaning": "Lo stesso nome è richiesto a intervalli regolari: aggiornamenti automatici oppure tunnel/beaconing DNS."},
    {"id": "sni_periodic", "title": "Connessioni TLS periodiche verso lo stesso server", "source": "tls", "key": "nome del server (SNI)", "mode": "regolare", "min_events": 8, "max_cv": 0.25, "min_period": 1.0, "severity": "media",
     "meaning": "Connessioni cifrate a cadenza regolare verso lo stesso nome: comunicazione C2 o servizio di aggiornamento."},
    {"id": "uri_multi", "title": "Stesso URI richiesto da molti host", "source": "http", "key": "URI", "mode": "piu_host", "min_hosts": 3, "min_len": 8, "severity": "bassa",
     "meaning": "Più host richiedono la stessa risorsa: distribuzione di un file, aggiornamento o campagna di attacco coordinata."},
    {"id": "ua_multi", "title": "Stesso User-Agent insolito su più host", "source": "http", "key": "User-Agent", "mode": "piu_host", "min_hosts": 3, "min_len": 6, "skip": "Mozilla", "severity": "bassa",
     "meaning": "User-Agent non da browser usato da più host: strumenti automatici o malware comune."},
    {"id": "payload_multi", "title": "Stesso payload inviato da molti host", "source": "payload", "key": "impronta del payload", "mode": "piu_host", "min_hosts": 3, "severity": "bassa",
     "meaning": "Payload identici da host diversi: worm, scansione distribuita o protocollo con messaggi fissi."},
    # --- pattern «singolari»: comportamenti strani, ripetuti o condivisi da più IP, anche non coperti dalle regole dei problemi
    {"id": "sport_fixed", "title": "Stessa porta di origine usata da più host", "source": "flussi", "key": "porta di origine fissa", "mode": "piu_host", "min_hosts": 3, "severity": "bassa",
     "meaning": "Le porte di origine sono di norma casuali: la stessa porta da host diversi indica strumenti di scansione o malware con porta fissa (oppure servizi su porta alta: controlla)."},
    {"id": "port_odd_multi", "title": "Stessa porta insolita contattata da molti host", "source": "flussi", "key": "porta insolita di destinazione", "mode": "piu_host", "min_hosts": 3, "severity": "media",
     "meaning": "Più host puntano la stessa porta non comune: campagna coordinata, backdoor nota o servizio nascosto."},
    {"id": "flow_shape", "title": "Flussi identici (stessa forma) da molti host", "source": "flussi", "key": "forma del flusso (protocollo, porta, pacchetti, byte)", "mode": "piu_host", "min_hosts": 5, "severity": "bassa",
     "meaning": "Conversazioni con lo stesso numero di pacchetti e byte verso la stessa porta da host diversi: automatismo comune, worm o strumento di attacco."},
    {"id": "icmp_odd_multi", "title": "Stesso tipo ICMP insolito da più host", "source": "icmp", "key": "ICMP insolito (non echo)", "mode": "piu_host", "min_hosts": 2, "severity": "media",
     "meaning": "Timestamp, address mask, redirect e simili da host diversi: ricognizione o manipolazione dei percorsi."},
    {"id": "icmp_periodic", "title": "ICMP a cadenza regolare", "source": "icmp", "key": "tipo/codice ICMP", "mode": "regolare", "min_events": 10, "max_cv": 0.2, "min_period": 1.0, "severity": "bassa",
     "meaning": "Messaggi ICMP a intervalli costanti dallo stesso host verso lo stesso destinatario: monitoraggio, ma anche canale nascosto (tunnel ICMP) o beacon."},
    {"id": "web_same_string", "title": "Stessa stringa d'attacco web da più IP", "source": "attacchi_web", "key": "stringa dell'attacco", "mode": "piu_host", "min_hosts": 2, "severity": "alta",
     "meaning": "Lo stesso tentativo (XSS, SQL injection…) arriva da indirizzi diversi: strumento o botnet condivisi; utile per raggruppare gli attaccanti."},
    {"id": "weird_multi", "title": "Stessa anomalia di protocollo da più host", "source": "weird", "key": "tipo di anomalia Zeek", "mode": "piu_host", "min_hosts": 3, "severity": "bassa",
     "meaning": "Anomalie come SYN_seq_jump o empty_http_request che compaiono da host diversi: strumento di scansione o stack di rete particolare in comune."},
    {"id": "weird_periodic", "title": "Anomalia di protocollo ripetuta a cadenza regolare", "source": "weird", "key": "tipo di anomalia Zeek", "mode": "regolare", "min_events": 8, "max_cv": 0.25, "min_period": 1.0, "severity": "bassa",
     "meaning": "Lo stesso host provoca la stessa anomalia a intervalli costanti: software automatico difettoso o malevolo."},
    {"id": "http_uri_periodic", "title": "Stessa richiesta HTTP a cadenza regolare", "source": "http", "key": "URI", "mode": "regolare", "min_events": 8, "max_cv": 0.25, "min_period": 1.0, "severity": "media",
     "meaning": "Un host richiede lo stesso URI a intervalli regolari: polling di un C2, controllo di aggiornamenti o sonda automatica."},
    {"id": "payload_head_multi", "title": "Stesso inizio di payload da molti host", "source": "payload", "key": "primi byte", "mode": "piu_host", "min_hosts": 5, "min_len": 8, "severity": "bassa",
     "meaning": "Messaggi che iniziano con gli stessi byte da host diversi: stessa famiglia di exploit, handshake di un malware o protocollo proprietario."},
]
ALLOWED = {"id", "title", "source", "key", "mode", "min_events", "max_cv", "min_period", "min_hosts", "window", "per_window", "repeats", "match", "severity", "meaning", "min_len", "skip"}


def rules_file(job_dir: Path) -> Path:
    return job_dir / "patterns.json"


def custom_rules(job_dir: Path) -> list[dict]:
    try:
        data = json.loads(rules_file(job_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [r for r in data if isinstance(r, dict)]


def clean_rule(raw: dict) -> dict:
    """Valida una regola dell'analista: solo campi ammessi, fonte e chiave dall'elenco, numeri limitati."""
    r = {k: raw[k] for k in ALLOWED if k in raw}
    src = SOURCES.get(r.get("source"))
    if not src:
        raise ValueError("fonte non valida: " + ", ".join(SOURCES))
    if r.get("key") not in src["keys"]:
        raise ValueError("chiave non valida per questa fonte: " + ", ".join(src["keys"]))
    if r.get("mode") not in MODES:
        raise ValueError("modalità non valida: " + ", ".join(MODES))
    r["title"] = str(r.get("title") or "Regola personale")[:120]
    r["id"] = re.sub(r"[^a-z0-9_]+", "_", str(r.get("id") or r["title"]).lower())[:40] or "regola"
    r["severity"] = r.get("severity") if r.get("severity") in ("alta", "media", "bassa") else "bassa"
    r["meaning"] = str(r.get("meaning") or "")[:400]
    for k, lo, hi, default in (("min_events", 2, 100000, 8), ("min_hosts", 2, 100000, 3), ("window", 1, 86400, 60), ("per_window", 2, 1000000, 50), ("repeats", 1, 1000, 2), ("min_len", 0, 200, 0)):
        if k in r or (k == "min_events" and r["mode"] == "regolare") or (k == "min_hosts" and r["mode"] == "piu_host"):
            r[k] = max(lo, min(hi, int(r.get(k, default))))
    for k in ("max_cv", "min_period"):
        if k in r:
            r[k] = max(0.0, min(10_000.0, float(r[k])))
    r["match"] = str(r.get("match") or "")[:100]
    r["skip"] = str(r.get("skip") or "")[:100]
    r["custom"] = True
    return r


def save_rules(job_dir: Path, rules: list[dict]) -> list[dict]:
    clean, seen = [], set()
    for raw in rules[:50]:
        r = clean_rule(raw)
        if r["id"] in seen or r["id"] in {b["id"] for b in BUILTIN}:
            r["id"] = f"{r['id']}_{len(clean) + 1}"
        seen.add(r["id"])
        clean.append(r)
    rules_file(job_dir).write_text(json.dumps(clean, ensure_ascii=False), encoding="utf-8")
    return clean


def _connect(work: Path):
    db = duckdb.connect(":memory:")
    have = {"pk": set(), "zk": set()}
    for name, alias in (("packets", "pk"), ("zeek", "zk")):
        path = work / f"{name}.duckdb"
        if path.exists():
            db.execute(f"ATTACH '{str(path).replace(chr(39), chr(39) * 2)}' AS {alias} (READ_ONLY)")
            have[alias] = {r[0] for r in db.execute(f"SELECT table_name FROM duckdb_tables() WHERE database_name = '{alias}'").fetchall()}
    return db, have


def _qualify(sql: str, db_alias: str) -> str:
    """Le tabelle del database «pk» si usano senza prefisso: le si porta sotto pk."""
    if db_alias != "pk":
        return sql
    return re.sub(r"\b(FROM|JOIN)\s+(?!zk\.|pk\.)([a-z_0-9]+)", lambda m: f"{m.group(1)} pk.{m.group(2)}", sql)


def _bins(stamps: list[float], lo: float, step: float) -> list[int]:
    out = [0] * BINS
    for t in stamps:
        out[min(int((t - lo) / step), BINS - 1)] += 1
    return out


def _run_rule(db, have, rule, lo, step, limit_groups: int = 100_000) -> dict:
    src = SOURCES[rule["source"]]
    alias, table = src["db"], src["needs"]
    if table not in have[alias]:
        return {"id": rule["id"], "status": "non_eseguito", "needs": table, "hits": []}
    col = src["keys"][rule["key"]]
    sql = _qualify(src["sql"].replace("{key}", col), alias)
    where, args = "", []
    if rule.get("match"):
        where += " AND key ILIKE ?"
        args.append(f"%{rule['match']}%")
    if rule.get("skip"):
        where += " AND key NOT ILIKE ?"
        args.append(f"{rule['skip']}%")
    if rule.get("min_len"):
        where += f" AND length(key) >= {int(rule['min_len'])}"
    mode = rule["mode"]
    hits = []
    if mode == "regolare":
        q = (f"SELECT src, dst, key, count(*) n, list(ts ORDER BY ts) FROM ({sql}) WHERE ts IS NOT NULL{where} GROUP BY 1, 2, 3 "
             f"HAVING count(*) >= {int(rule.get('min_events', 8))} ORDER BY n DESC LIMIT {limit_groups}")
        for s, d, k, n, stamps in db.execute(q, args).fetchall():
            gaps = [b - a for a, b in zip(stamps, stamps[1:]) if b > a]
            if len(gaps) < 3:
                continue
            mean = statistics.fmean(gaps)
            cv = statistics.pstdev(gaps) / mean if mean else 9.9
            if cv <= float(rule.get("max_cv", 0.25)) and mean >= float(rule.get("min_period", 1.0)):
                hits.append({"src": s, "dst": d, "key": str(k)[:120], "n": n, "period": round(mean, 2), "cv": round(cv, 3), "first": stamps[0], "last": stamps[-1], "bins": _bins(stamps, lo, step)})
    elif mode == "piu_host":
        q = (f"SELECT key, count(DISTINCT src) h, count(*) n, min(ts), max(ts), list(ts ORDER BY ts), any_value(src), any_value(dst) FROM ({sql}) WHERE ts IS NOT NULL{where} GROUP BY 1 "
             f"HAVING count(DISTINCT src) >= {int(rule.get('min_hosts', 3))} ORDER BY h DESC LIMIT 500")
        for k, h, n, a, b, stamps, s, d in db.execute(q, args).fetchall():
            hits.append({"src": f"{h} host", "dst": "", "key": str(k)[:120], "n": n, "hosts": h, "first": a, "last": b, "bins": _bins(stamps[:200000], lo, step)})
    else:  # raffica
        w, per, rep = int(rule.get("window", 60)), int(rule.get("per_window", 50)), int(rule.get("repeats", 2))
        q = (f"SELECT src, floor(ts / {w})::BIGINT AS win, count(*) n FROM ({sql}) WHERE ts IS NOT NULL{where} GROUP BY 1, 2 HAVING count(*) >= {per}")
        per_src: dict[str, list] = {}
        for s, win, n in db.execute(q, args).fetchall():
            per_src.setdefault(s, []).append((win * w, n))
        for s, wins in per_src.items():
            if len(wins) >= rep:
                stamps = [t for t, n in wins for _ in range(1)]
                hits.append({"src": s, "dst": "", "key": f"{len(wins)} raffiche di almeno {per} eventi in {w} s", "n": sum(n for _, n in wins), "first": min(stamps), "last": max(stamps),
                             "bins": _bins(stamps, lo, step)})
        hits.sort(key=lambda h: -h["n"])
    return {"id": rule["id"], "status": "eseguito", "hits": hits[:200], "total": len(hits)}


def run(work: Path, job_dir: Path) -> dict:
    """Esegue tutti i pattern possibili sui dati caricati. Ritorna anche i dati dei grafici (sovrapposizione e mappa di calore)."""
    rules = [dict(b, custom=False) for b in BUILTIN] + custom_rules(job_dir)
    if not (work / "packets.duckdb").exists():
        return {"patterns": [{"id": r["id"], "title": r["title"], "status": "non_eseguito", "needs": SOURCES[r["source"]]["needs"], "hits": [], "custom": r.get("custom", False),
                              "severity": r["severity"], "meaning": r.get("meaning", ""), "source": r["source"], "key": r["key"], "mode": r["mode"]} for r in rules if r["source"] in SOURCES],
                "span": None, "heat": {"rows": [], "cols": [], "values": []}, "message": "Nessun livello caricato: carica almeno L3 e L4 (flussi) per i pattern di rete."}
    db, have = _connect(work)
    try:
        if "base" in have["pk"]:
            lo, hi = db.execute("SELECT min(ts), max(ts) FROM pk.base").fetchone()
        else:
            lo = hi = None
        if lo is None and "zeek_conn" in have["zk"]:
            lo, hi = db.execute("SELECT min(ts), max(ts) FROM zk.zeek_conn").fetchone()
        if lo is None:
            lo, hi = 0.0, 1.0
        step = max((hi - lo) / BINS, 1e-6)
        out = []
        for r in rules:
            if r["source"] not in SOURCES or r["key"] not in SOURCES[r["source"]]["keys"]:
                continue
            try:
                res = _run_rule(db, have, r, lo, step)
            except duckdb.Error as exc:
                res = {"id": r["id"], "status": "errore", "error": str(exc).splitlines()[0], "hits": []}
            out.append({**res, "title": r["title"], "custom": r.get("custom", False), "severity": r["severity"], "meaning": r.get("meaning", ""),
                        "source": r["source"], "key": r["key"], "mode": r["mode"], "params": {k: r[k] for k in ("min_events", "max_cv", "min_period", "min_hosts", "window", "per_window", "repeats", "match") if k in r}})
        hosts = {}
        for p in out:
            for h in p["hits"]:
                for host in ([h["src"]] if not str(h["src"]).endswith(" host") else []):
                    hosts.setdefault(host, {})[p["id"]] = hosts.get(host, {}).get(p["id"], 0) + h["n"]
        top = sorted(hosts, key=lambda h: -sum(hosts[h].values()))[:15]
        cols = [p["id"] for p in out if p["hits"]]
        heat = {"rows": top, "cols": cols, "colnames": {p["id"]: p["title"] for p in out}, "values": [[int(hosts[h].get(c, 0)) for c in cols] for h in top]}
        series = {p["id"]: [sum(x) for x in zip(*[h["bins"] for h in p["hits"]])] if p["hits"] else [0] * BINS for p in out}
        return {"patterns": out, "span": {"start": lo, "step": step}, "series": series, "heat": heat, "message": ""}
    finally:
        db.close()
