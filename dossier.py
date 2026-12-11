"""Dossier di un host: le domande che farebbe un analista, in fila, con risposte esatte (senza IA).

Chi è → cosa ha fatto (in ordine di tempo) → chi ha contattato e chi lo ha contattato → cosa è riuscito →
payload dei casi più gravi → prove salvate → prossimi passi. L'IA, se c'è, scrive solo la conclusione a partire da qui.
"""
import json

import timeline

OK_STATES = ("SF", "S1", "S2", "S3", "RSTO", "RSTR")
BAD_STATES = ("S0", "REJ", "RSTOS0", "SH", "SHR", "RSTRH")
SEV_ORDER = ["critica", "alta", "media", "bassa"]


def peers(db, ip: str, outgoing: bool, has_state: bool) -> list[dict]:
    me, other = ("id.orig_h", "id.resp_h") if outgoing else ("id.resp_h", "id.orig_h")
    ok = ", ".join(f"'{s}'" for s in OK_STATES)
    bad = ", ".join(f"'{s}'" for s in BAD_STATES)
    extra = (f", count(*) FILTER (WHERE conn_state IN ({ok})), count(*) FILTER (WHERE conn_state IN ({bad}))" if has_state
             else ", NULL, NULL")
    rows = db.execute(f'SELECT "{other}", count(*) n, count(DISTINCT "id.resp_p"){extra}, '
                      f'mode("id.resp_p") FROM zeek_conn WHERE "{me}" = ? GROUP BY 1 ORDER BY n DESC LIMIT 8', [ip]).fetchall()
    return [{"peer": r[0], "conns": r[1], "ports": r[2], "ok": r[3], "failed": r[4], "top_port": r[5]} for r in rows]


def outcome(db, ip: str, has_state: bool) -> dict | None:
    if not has_state:
        return None
    ok = ", ".join(f"'{s}'" for s in OK_STATES)
    bad = ", ".join(f"'{s}'" for s in BAD_STATES)
    r = db.execute(f'SELECT count(*) FILTER (WHERE conn_state IN ({ok})), count(*) FILTER (WHERE conn_state IN ({bad})), count(*) '
                   'FROM zeek_conn WHERE "id.orig_h" = ?', [ip]).fetchone()
    return {"established": r[0], "failed": r[1], "total": r[2]}


def build(db, ip: str, tables: list[str], items: list[dict], actor: dict | None, stored: dict, classify,
          packets: dict | None = None, payload=None) -> dict:
    names = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
    cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()} if "zeek_conn" in names else set()
    has_state = "conn_state" in cols
    mine = [f for f in items if ip in (f.get("src"), f.get("dst"))]
    tl = timeline.build(db, ip, tables, items, None, 0, 1, False, classify)
    out = {"ip": ip, "role": (actor or {}).get("role", "coinvolto"), "auto_role": (actor or {}).get("auto_role", "coinvolto"),
           "manual": bool((actor or {}).get("manual")), "note": (actor or {}).get("note", ""),
           "score": (actor or {}).get("score", 0), "connections": timeline.connection_summary(db, ip),
           "packets": packets, "counts": {k: v for k, v in tl["counts"].items() if v}}
    out["chronology"] = [{"ts": f.get("first"), "last": f.get("last"), "id": f["id"], "severity": f["severity"], "title": f["title"],
                          "phase": (actor or {}).get("phases") and next((p for p, ids in actor["phases"].items() if f["id"] in ids), ""),
                          "role": "sorgente" if f.get("src") == ip else "destinazione",
                          "other": f.get("dst") if f.get("src") == ip else f.get("src")}
                         for f in sorted(mine, key=lambda f: (f.get("first") is None, f.get("first") or 0))]
    if "zeek_conn" in names and {"id.orig_h", "id.resp_h", "id.resp_p"} <= cols:
        out["contacted"] = peers(db, ip, True, has_state)
        out["contacted_by"] = peers(db, ip, False, has_state)
        out["outcome"] = outcome(db, ip, has_state)
    if payload:
        shots = []
        for f in sorted((f for f in mine if f.get("uids") or (f.get("packet_filter") or {}).get("peer")), key=lambda f: SEV_ORDER.index(f["severity"]))[:3]:
            try:
                shots.append({"id": f["id"], "title": f["title"], "text": payload(f["id"])})
            except Exception as exc:  # il dossier resta valido anche senza payload
                shots.append({"id": f["id"], "title": f["title"], "text": f"non disponibile: {exc}"})
        out["payload"] = shots
    out["evidence"] = [e for e in stored.get("evidence", []) if ip in e.get("ips", [])][:8]
    out["steps"] = (actor or {}).get("steps", [])
    out["triage"] = [{"id": f["id"], "status": (f.get("triage") or {}).get("status", ""), "note": (f.get("triage") or {}).get("note", "")}
                     for f in mine if f.get("triage")]
    return out


def mac_matches(f: dict, mac: str) -> bool:
    flt = f.get("packet_filter") or {}
    return mac in (flt.get("mac"), flt.get("mac_peer"))


def build_mac(db, mac: str, items: list[dict], stored: dict, has_packets: bool, payload=None) -> dict:
    """Dossier di un indirizzo MAC (o BSSID): traffico di livello 2, IP visti con quel MAC, vicini, Wi-Fi e problemi."""
    mine = [f for f in items if mac_matches(f, mac)]
    out = {"kind": "mac", "ip": mac, "role": "coinvolto", "auto_role": "coinvolto", "manual": False, "note": "", "score": 0,
           "connections": None, "packets": None, "counts": {}, "contacted": None, "contacted_by": None, "outcome": None,
           "steps": [], "l2": None, "wifi": None}
    out["chronology"] = [{"ts": f.get("first"), "last": f.get("last"), "id": f["id"], "severity": f["severity"], "title": f["title"],
                          "phase": "", "role": "sorgente" if (f.get("packet_filter") or {}).get("mac") == mac else "destinazione",
                          "other": (f.get("packet_filter") or {}).get("mac_peer") if (f.get("packet_filter") or {}).get("mac") == mac
                          else (f.get("packet_filter") or {}).get("mac")}
                         for f in sorted(mine, key=lambda f: (f.get("first") is None, f.get("first") or 0))]
    out["triage"] = [{"id": f["id"], "status": (f.get("triage") or {}).get("status", ""), "note": (f.get("triage") or {}).get("note", "")}
                     for f in mine if f.get("triage")]
    out["evidence"] = [e for e in stored.get("evidence", []) if mac in (e.get("text", "") + " " + e.get("title", "")).lower()][:8]
    if has_packets:
        r = db.execute("SELECT count(*), min(ts), max(ts), sum(length), count(*) FILTER (WHERE eth_src = ?), "
                       "count(*) FILTER (WHERE eth_dst = ?) FROM pk.packets WHERE eth_src = ? OR eth_dst = ?", [mac] * 4).fetchone()
        if r and r[0]:
            ips = db.execute("SELECT ip, sum(n) FROM (SELECT src_ip ip, count(*) n FROM pk.packets WHERE eth_src = ? AND src_ip IS NOT NULL GROUP BY 1 "
                             "UNION ALL SELECT dst_ip, count(*) FROM pk.packets WHERE eth_dst = ? AND dst_ip IS NOT NULL GROUP BY 1) "
                             "GROUP BY 1 ORDER BY 2 DESC LIMIT 10", [mac, mac]).fetchall()
            peers_ = db.execute("SELECT CASE WHEN eth_src = ? THEN eth_dst ELSE eth_src END p, count(*) n FROM pk.packets "
                                "WHERE eth_src = ? OR eth_dst = ? GROUP BY 1 ORDER BY n DESC LIMIT 10", [mac] * 3).fetchall()
            protos = db.execute("SELECT coalesce(transport, 'altro'), count(*) FROM pk.packets WHERE eth_src = ? OR eth_dst = ? "
                                "GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [mac, mac]).fetchall()
            out["l2"] = {"packets": r[0], "first": r[1], "last": r[2], "bytes": r[3] or 0, "sent": r[4], "received": r[5],
                         "ips": [{"ip": i, "n": n} for i, n in ips], "peers": [{"mac": p, "n": n} for p, n in peers_ if p],
                         "protocols": [{"name": a, "n": n} for a, n in protos]}
        names = {r[0] for r in db.execute("SELECT table_name FROM information_schema.tables WHERE table_catalog = 'pk'").fetchall()}
        if "wifi" in names:
            w = db.execute("SELECT count(*), count(*) FILTER (WHERE kind IN ('deauth','disassoc')), count(*) FILTER (WHERE kind = 'eapol'), "
                           "count(*) FILTER (WHERE kind = 'probe_req') FROM pk.wifi WHERE sa = ? OR da = ? OR bssid = ?", [mac] * 3).fetchone()
            if w and w[0]:
                nets = db.execute("SELECT ssid, security, ciphers, channel, count(*) FROM pk.wifi WHERE bssid = ? AND kind IN ('beacon','probe_resp') "
                                  "AND ssid IS NOT NULL GROUP BY ALL ORDER BY 5 DESC LIMIT 5", [mac]).fetchall()
                clients = db.execute("SELECT CASE WHEN sa = ? THEN da ELSE sa END, count(*) FROM pk.wifi WHERE bssid = ? AND (sa = ? OR da = ?) "
                                     "AND kind NOT IN ('beacon') GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [mac, mac, mac, mac]).fetchall() if nets else []
                asked = db.execute("SELECT DISTINCT ssid FROM pk.wifi WHERE sa = ? AND kind = 'probe_req' AND ssid <> '' LIMIT 10", [mac]).fetchall()
                out["wifi"] = {"frames": w[0], "deauth": w[1], "eapol": w[2], "probes": w[3],
                               "networks": [{"ssid": a, "security": b, "ciphers": c, "channel": d, "frames": n} for a, b, c, d, n in nets],
                               "clients": [{"mac": a, "n": n} for a, n in clients if a],
                               "probed_ssids": [a[0] for a in asked]}
    if payload:
        shots = []
        for f in sorted((f for f in mine if f.get("packet_filter")), key=lambda f: SEV_ORDER.index(f["severity"]))[:3]:
            try:
                shots.append({"id": f["id"], "title": f["title"], "text": payload(f["id"])})
            except Exception as exc:
                shots.append({"id": f["id"], "title": f["title"], "text": f"non disponibile: {exc}"})
        out["payload"] = shots
    return out


def as_text(d: dict, limit: int = 3500) -> str:
    """Testo compatto per l'IA e per la chat."""
    if d.get("kind") == "mac":
        return as_text_mac(d, limit)
    lines = [f"HOST {d['ip']} ruolo: {d['role']}" + (f" (nota analista: {d['note']})" if d["note"] else "")]
    c = d.get("connections")
    if c:
        lines.append(f"Connessioni: {c['outgoing']} in uscita, {c['incoming']} in entrata, {c['peers']} host diversi")
        if c["ports_used"]:
            lines.append("Porte contattate: " + ", ".join(f"{p['port']}/{p['proto']} x{p['n']}" for p in c["ports_used"]))
    o = d.get("outcome")
    if o:
        lines.append(f"Esito connessioni in uscita: {o['established']} riuscite, {o['failed']} fallite/respinte su {o['total']}")
    if d["counts"]:
        lines.append("Eventi nei log: " + ", ".join(f"{k} {v}" for k, v in d["counts"].items() if k != "problema"))
    if d["chronology"]:
        lines.append("Problemi in ordine di tempo: " + "; ".join(
            f"{x['id']} [{x['severity']}] {x['title']} ({x['role']}{' ' + x['other'] if x['other'] else ''})" for x in d["chronology"][:12]))
    if d.get("contacted"):
        lines.append("Ha contattato: " + ", ".join(
            f"{p['peer']} ({p['conns']} conn" + (f", {p['ok']} riuscite" if p["ok"] is not None else "") + ")" for p in d["contacted"][:6]))
    if d.get("contacted_by"):
        lines.append("Contattato da: " + ", ".join(f"{p['peer']} ({p['conns']} conn)" for p in d["contacted_by"][:6]))
    for p in d.get("payload", [])[:3]:
        lines.append(f"Payload {p['id']}: " + str(p["text"])[:500].replace("\n", " "))
    for e in d["evidence"][:4]:
        lines.append(f"Prova salvata: {e['title']}: {e['text'][:200]}".replace("\n", " "))
    return "\n".join(lines)[:limit]


def as_text_mac(d: dict, limit: int) -> str:
    lines = [f"DISPOSITIVO (MAC) {d['ip']}"]
    l2 = d.get("l2")
    if l2:
        lines.append(f"Traffico: {l2['packets']} pacchetti ({l2['sent']} inviati, {l2['received']} ricevuti), {l2['bytes']} byte")
        if l2["ips"]:
            lines.append("IP visti con questo MAC: " + ", ".join(f"{x['ip']} ({x['n']})" for x in l2["ips"][:6]))
        if l2["peers"]:
            lines.append("MAC con cui parla: " + ", ".join(f"{x['mac']} ({x['n']})" for x in l2["peers"][:6]))
        lines.append("Protocolli: " + ", ".join(f"{x['name']} {x['n']}" for x in l2["protocols"]))
    else:
        lines.append("Nessun pacchetto con questo MAC nell'indice.")
    w = d.get("wifi")
    if w:
        lines.append(f"Wi-Fi: {w['frames']} frame, {w['deauth']} deauth/disassoc, {w['eapol']} EAPOL, {w['probes']} probe request")
        for n in w["networks"]:
            lines.append(f"Rete annunciata: {n['ssid']} sicurezza {n['security']} cifrari {n['ciphers']} canale {n['channel']}")
        if w["clients"]:
            lines.append("Client/AP in contatto: " + ", ".join(f"{x['mac']} ({x['n']})" for x in w["clients"][:6]))
        if w["probed_ssids"]:
            lines.append("Reti cercate: " + ", ".join(w["probed_ssids"]))
    if d["chronology"]:
        lines.append("Problemi in ordine di tempo: " + "; ".join(
            f"{x['id']} [{x['severity']}] {x['title']} ({x['role']}{' ' + x['other'] if x['other'] else ''})" for x in d["chronology"][:12]))
    for p in d.get("payload", [])[:3]:
        lines.append(f"Payload {p['id']}: " + str(p["text"])[:500].replace("\n", " "))
    for e in d["evidence"][:4]:
        lines.append(f"Prova salvata: {e['title']}: {e['text'][:200]}".replace("\n", " "))
    return "\n".join(lines)[:limit]


def to_json(d: dict) -> dict:
    return json.loads(json.dumps(d, default=str))
