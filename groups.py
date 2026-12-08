"""Regole di valutazione di gruppo (globali, valide per tutte le analisi).

Una regola dice: «tutti i problemi di questo tipo (opzionale: da questa sorgente o rete) → stato + nota».
Una valutazione fatta a mano su un singolo problema prevale sempre sulla regola.
Si salvano in valutazioni.json accanto a settings.json.
"""
import ipaddress
import json
import os
import tempfile
import uuid
from pathlib import Path

import settings
import triage

MAX_RULES = 200


def path() -> Path:
    return settings.PATH.parent / "valutazioni.json"


def clean(entries) -> list[dict]:
    if not isinstance(entries, list):
        raise ValueError("Elenco di regole non valido")
    if len(entries) > MAX_RULES:
        raise ValueError(f"Massimo {MAX_RULES} regole")
    out = []
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            raise ValueError(f"Regola {n}: formato non valido")
        kind = " ".join(str(e.get("kind", "")).split())[:200]
        if not kind:
            raise ValueError(f"Regola {n}: manca il tipo di problema")
        src = str(e.get("src") or "").strip()
        if src:
            try:
                src = str(ipaddress.ip_network(src, strict=False)) if "/" in src else str(ipaddress.ip_address(src))
            except ValueError:
                raise ValueError(f"Regola {n}: sorgente «{src}» non valida (IP o rete CIDR)")
        status = str(e.get("status") or "")
        if status not in triage.STATUSES:
            raise ValueError(f"Regola {n}: stato non valido")
        note = "".join(c for c in str(e.get("note") or "") if c in "\n\t" or ord(c) >= 32).strip()[:triage.MAX_NOTE]
        out.append({"id": str(e.get("id") or uuid.uuid4().hex[:8])[:16], "kind": kind, "src": src, "status": status, "note": note})
    return out


def load() -> list[dict]:
    try:
        return clean(json.loads(path().read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return []


def save(entries) -> list[dict]:
    entries = clean(entries)
    target = path()
    fd, tmp = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(entries, f, ensure_ascii=False, indent=1)
    os.replace(tmp, target)
    return entries


def matches(rule: dict, kind: str, src) -> bool:
    if rule["kind"] != kind:
        return False
    if not rule["src"]:
        return True
    try:
        net = ipaddress.ip_network(rule["src"], strict=False)
        return bool(src) and ipaddress.ip_address(src) in net
    except ValueError:
        return False


def find(rules: list[dict], kind: str, src) -> dict | None:
    """La regola più specifica: con sorgente prima di quella generica, tra pari l'ultima inserita."""
    hits = [r for r in rules if matches(r, kind, src)]
    if not hits:
        return None
    return sorted(hits, key=lambda r: bool(r["src"]))[-1]
