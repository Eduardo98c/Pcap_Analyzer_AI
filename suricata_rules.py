"""Gestione delle regole di Suricata: fonti (suricata-update), elenco e eliminazione delle singole regole.

Tutto vive in `layers.SURI_RULES_DIR` (cartella suricata_rules/), montata nel contenitore Docker:
  rules/suricata.rules   le regole unite da suricata-update (è il file letto da Suricata nelle analisi)
  disable.conf           SID eliminati dall'utente: suricata-update non li rimette ai successivi aggiornamenti
  sources.json           fonti scelte e fonti personalizzate (URL)   catalog.json   elenco delle fonti gratuite
Solo il download delle regole usa la rete; l'analisi gira sempre con `--network none`.
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path

import cancel
import layers

DEFAULT_ENABLED = ["et/open"]
# usato finché non si aggiorna l'elenco dall'indice ufficiale (suricata-update list-sources --free)
FALLBACK = [
    {"id": "et/open", "vendor": "Proofpoint", "summary": "Emerging Threats Open: set generale (scansioni, exploit, malware, C2, web)", "license": "MIT"},
    {"id": "oisf/trafficid", "vendor": "OISF", "summary": "Identificazione del traffico (non cerca attacchi)", "license": "MIT"},
    {"id": "ptresearch/attackdetection", "vendor": "Positive Technologies", "summary": "Exploit, malware e C2", "license": "Custom"},
    {"id": "tgreen/hunting", "vendor": "tgreen", "summary": "Regole per la caccia alle minacce (più rumorose)", "license": "GPLv3"},
    {"id": "etnetera/aggressive", "vendor": "Etnetera", "summary": "Blocklist di indirizzi IP aggressivi", "license": "MIT"},
    {"id": "sslbl/ja3-fingerprints", "vendor": "abuse.ch", "summary": "Impronte JA3 di client TLS usati da malware", "license": "CC0"},
    {"id": "sslbl/ssl-fp-blacklist", "vendor": "abuse.ch", "summary": "Certificati SSL usati da botnet", "license": "CC0"},
    {"id": "stamus/lateral", "vendor": "Stamus Networks", "summary": "Movimento laterale in ambienti Windows", "license": "GPLv3"},
    {"id": "malsilo/win-malware", "vendor": "malsilo", "summary": "Comunicazioni di malware Windows", "license": "MIT"},
    {"id": "pawpatrules", "vendor": "pawpatrules", "summary": "Set della comunità", "license": "CC-BY-SA-4.0"},
]
ID_RX = re.compile(r"[A-Za-z0-9][\w.\-]*(/[\w.\-]+)?")
URL_RX = re.compile(r"https?://[^\s'\"`$;|&<>\\]+")
RULE_RX = re.compile(r"^\s*(alert|drop|reject|pass|rejectsrc|rejectdst|rejectboth)\s+(\S+)\s")
SID_RX = re.compile(r"\bsid\s*:\s*(\d+)")
MSG_RX = re.compile(r'\bmsg\s*:\s*"((?:[^"\\]|\\.)*)"')
CLASS_RX = re.compile(r"\bclasstype\s*:\s*([\w\-]+)")

lock = threading.Lock()
op: dict = {"status": "", "what": "", "log": "", "error": "", "started": 0.0, "secs": None}


def d() -> Path:
    return layers.SURI_RULES_DIR


def _read_json(name: str, default):
    try:
        return json.loads((d() / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(name: str, data) -> None:
    d().mkdir(parents=True, exist_ok=True)
    (d() / name).write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


# --------------------------------------------------------------------------- fonti
def load_state() -> dict:
    s = _read_json("sources.json", {})
    enabled = [x for x in s.get("enabled", DEFAULT_ENABLED) if isinstance(x, str) and ID_RX.fullmatch(x)]
    custom = [c for c in s.get("custom", []) if isinstance(c, dict) and ID_RX.fullmatch(str(c.get("name", ""))) and URL_RX.fullmatch(str(c.get("url", "")))]
    return {"enabled": enabled or list(DEFAULT_ENABLED), "custom": custom, "applied": s.get("applied")}


def catalog() -> dict:
    c = _read_json("catalog.json", None)
    if c and c.get("items"):
        return {"items": c["items"], "source": "indice ufficiale", "at": c.get("at")}
    return {"items": FALLBACK, "source": "elenco incorporato (non aggiornato)", "at": None}


def parse_sources(text: str) -> list[dict]:
    """Blocchi «Name: … / Vendor: … / Summary: … / License: …» di `suricata-update list-sources`; si scartano quelli a pagamento."""
    out = []
    for block in re.split(r"(?m)^Name:\s*", text)[1:]:
        lines = block.splitlines()
        item = {"id": lines[0].strip(), "vendor": "", "summary": "", "license": ""}
        extra = set()
        for ln in lines[1:]:
            m = re.match(r"\s+(Vendor|Summary|License|Parameters|Subscription|Obsolete|Replaces):\s*(.*)", ln)
            if m:
                k = m.group(1).lower()
                if k in item:
                    item[k] = m.group(2).strip()
                else:
                    extra.add(k)
        if ID_RX.fullmatch(item["id"]) and not ({"parameters", "subscription", "obsolete"} & extra):
            out.append(item)
    return out


def _docker(inner: str, network: bool) -> list:
    cmd = ["docker", "run", "--rm", "--name", cancel.container_name(), "--entrypoint", "/bin/sh"]
    if not network:
        cmd += ["--network", "none"]
    d().mkdir(parents=True, exist_ok=True)
    return cmd + ["--mount", f"type=bind,source={d().resolve()},target=/var/lib/suricata", layers.SURICATA_IMAGE, "-c", inner]


def refresh_catalog() -> dict:
    res = cancel.run(_docker("suricata-update update-sources 2>&1 | tail -n 3; suricata-update list-sources --free 2>&1", True))
    items = parse_sources((res.stdout or "") + "\n" + (res.stderr or ""))
    if not items:
        raise RuntimeError("Non sono riuscito a leggere l'elenco delle fonti (serve internet e Docker acceso). "
                           f"Esito: {((res.stdout or '') + (res.stderr or '')).strip()[-500:]}")
    _write_json("catalog.json", {"items": items, "at": time.time()})
    return {"fonti": len(items)}


def _script(enabled: list, custom: list, drop_custom: list, known: list, offline: bool) -> str:
    q = lambda s: "'" + str(s).replace("'", "'\\''") + "'"  # noqa: E731
    sh = ["D=/var/lib/suricata", "touch $D/disable.conf"]
    if not offline:
        sh.append("suricata-update update-sources 2>&1 | tail -n 2")
    for sid in known:
        if sid not in enabled:
            sh.append(f"suricata-update disable-source {q(sid)} >/dev/null 2>&1")
    for name in drop_custom:
        sh.append(f"suricata-update remove-source {q(name)} >/dev/null 2>&1")
    for sid in enabled:
        sh.append(f"suricata-update enable-source {q(sid)} 2>&1 | tail -n 2")
    for c in custom:
        sh.append(f"suricata-update add-source {q(c['name'])} {q(c['url'])} 2>&1 | tail -n 2")
    sh.append("suricata-update --no-test --disable-conf $D/disable.conf" + (" --offline" if offline else "") + " 2>&1 | tail -n 30")
    return "; ".join(sh)


def apply_sources(enabled: list, custom: list, offline: bool = False) -> dict:
    """Allinea suricata-update alla scelta (fonti attive + personalizzate) e rigenera suricata.rules."""
    if not enabled and not custom:
        raise ValueError("Scegli almeno una fonte (senza fonti suricata-update userebbe comunque ET Open)")
    st = load_state()
    prev_custom = {c["name"] for c in st["custom"]}
    known = sorted({x["id"] for x in catalog()["items"]} | set(st["enabled"]))
    drop = sorted(prev_custom - {c["name"] for c in custom})
    res = cancel.run(_docker(_script(enabled, custom, drop, known, offline), not offline))
    layers._rules_cache.clear()
    info = layers.suri_rules_info()
    log = ((res.stdout or "") + (res.stderr or "")).strip()
    if not info["present"]:
        raise RuntimeError(("Aggiornamento senza internet non riuscito: le regole non sono nella cache, scarica prima con internet. " if offline
                            else "Non sono riuscito a scaricare le regole: serve internet e Docker acceso. ") + f"Esito: {log[-600:]}")
    _write_json("sources.json", {"enabled": enabled, "custom": custom, "applied": {"at": time.time(), "enabled": enabled, "custom": [c["name"] for c in custom],
                                                                                    "offline": offline}})
    _parse_cache.clear()
    return {"rules": info["n"], "log": log[-1500:]}


# --------------------------------------------------------------------------- elenco e eliminazione delle regole
_parse_cache: dict = {}


def _rules_file() -> Path:
    return d() / "rules" / "suricata.rules"


def disabled_sids() -> list[int]:
    try:
        lines = (d() / "disable.conf").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return sorted({int(m.group(1)) for ln in lines if (m := re.fullmatch(r"\s*(?:\d+:)?(\d+)\s*(?:#.*)?", ln))})


def parsed() -> list[dict]:
    """Regole attive (non commentate) del file unito: sid, azione, protocollo, messaggio, classtype e testo (troncato)."""
    f = _rules_file()
    try:
        key = f.stat().st_mtime_ns
    except OSError:
        return []
    if _parse_cache.get("key") != key:
        items = []
        with f.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = RULE_RX.match(line)
                s = SID_RX.search(line) if m else None
                if not (m and s):
                    continue
                msg, cls = MSG_RX.search(line), CLASS_RX.search(line)
                items.append({"sid": int(s.group(1)), "action": m.group(1), "proto": m.group(2), "msg": (msg.group(1) if msg else "")[:200],
                              "classtype": cls.group(1) if cls else "", "rule": line.strip()[:700]})
        _parse_cache.clear()
        _parse_cache.update(key=key, items=items)
    return _parse_cache["items"]


def _match(r: dict, q: str, classtype: str, action: str) -> bool:
    if classtype and r["classtype"] != classtype:
        return False
    if action and r["action"] != action:
        return False
    if q:
        return q in r["msg"].lower() or q == str(r["sid"]) or q in r["classtype"].lower() or q in r["rule"].lower()
    return True


def browse(q: str = "", classtype: str = "", action: str = "", offset: int = 0, limit: int = 100) -> dict:
    items = parsed()
    ql = q.strip().lower()
    hit = [r for r in items if _match(r, ql, classtype, action)]
    cls: dict[str, int] = {}
    for r in items:
        cls[r["classtype"] or "-"] = cls.get(r["classtype"] or "-", 0) + 1
    off = max(int(offset), 0)
    return {"total": len(items), "filtered": len(hit), "offset": off, "items": hit[off:off + max(1, min(int(limit), 500))],
            "classtypes": sorted(cls.items(), key=lambda kv: -kv[1])[:60], "deleted": len(disabled_sids())}


def delete_rules(sids: list[int] | None = None, q: str = "", classtype: str = "", action: str = "", everything_matching: bool = False) -> int:
    """Toglie le regole dal file e ne annota i SID in disable.conf (restano fuori anche dopo un aggiornamento). Restituisce quante ne ha tolte."""
    if everything_matching:
        ql = q.strip().lower()
        want = {r["sid"] for r in parsed() if _match(r, ql, classtype, action)}
    else:
        want = {int(s) for s in (sids or [])}
    if not want:
        return 0
    f = _rules_file()
    if not f.exists():
        raise ValueError("Nessuna regola scaricata")
    kept, removed = [], 0
    with f.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = SID_RX.search(line) if RULE_RX.match(line) else None
            if m and int(m.group(1)) in want:
                removed += 1
                continue
            kept.append(line)
    tmp = f.with_suffix(".tmp")
    tmp.write_text("".join(kept), encoding="utf-8")
    tmp.replace(f)
    cur = set(disabled_sids())
    new = sorted(want - cur)
    if new:
        with (d() / "disable.conf").open("a", encoding="utf-8") as fh:
            fh.write("".join(f"{s}\n" for s in new))
    layers._rules_cache.clear()
    _parse_cache.clear()
    return removed


def restore_deleted() -> dict:
    """Svuota disable.conf e rigenera il file dalla cache (senza internet)."""
    (d() / "disable.conf").write_text("", encoding="utf-8")
    st = load_state()
    return apply_sources(st["enabled"], st["custom"], offline=True)


# --------------------------------------------------------------------------- operazioni in background (una alla volta)
def busy() -> bool:
    return op["status"] == "in corso"


def start(what: str, fn) -> None:
    with lock:
        if busy():
            raise RuntimeError("C'è già un'operazione sulle regole in corso: attendi la fine")
        op.update(status="in corso", what=what, log="", error="", started=time.time(), secs=None)

    def run():
        try:
            res = fn() or {}
            op.update(status="pronto", log=str(res.get("log") or ""), result=res)
        except cancel.Cancelled:
            op.update(status="", error="")
        except Exception as exc:
            op.update(status="errore", error=str(exc)[:900])
        finally:
            op["secs"] = round(time.time() - op["started"], 1)
    threading.Thread(target=run, daemon=True).start()
