"""Valutazione dei problemi da parte dell'analista: confermato / falso positivo / da verificare + nota.

Si salva in triage.json accanto all'analisi, legato alla chiave stabile del problema (non a P1, P2...).
"""
import json
import os
import tempfile
import time
from pathlib import Path

STATUSES = ("confermato", "falso_positivo", "da_verificare")
LABELS = {"confermato": "Confermato", "falso_positivo": "Falso positivo", "da_verificare": "Da verificare"}
MAX_NOTE = 2000


def load(folder: Path) -> dict:
    try:
        data = json.loads((folder / "triage.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def set_many(folder: Path, keys: list[str], status: str, note: str) -> dict | None:
    """status vuoto e nota vuota = cancella la valutazione. Una sola scrittura atomica per tutte le chiavi."""
    if status and status not in STATUSES:
        raise ValueError("Stato non valido")
    note = "".join(c for c in str(note or "") if c in "\n\t" or ord(c) >= 32).strip()[:MAX_NOTE]
    data = load(folder)
    entry = {"status": status, "note": note, "ts": round(time.time())} if (status or note) else None
    for key in keys:
        if entry:
            data[key] = entry
        else:
            data.pop(key, None)
    fd, tmp = tempfile.mkstemp(dir=folder, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, folder / "triage.json")
    return entry


def set_entry(folder: Path, key: str, status: str, note: str) -> dict | None:
    return set_many(folder, [key], status, note)


def excluded(f: dict) -> bool:
    """Scartato dall'elenco attivo: falso positivo, oppure sorgente fidata senza una valutazione esplicita dell'analista
    (se l'analista ha scelto 'confermato' o 'da verificare', vale la sua decisione)."""
    status = (f.get("triage") or {}).get("status")
    return status == "falso_positivo" or (not status and bool(f.get("trusted")))


def apply(result: dict, triage: dict, is_trusted=None, rule_for=None) -> dict:
    """Copia dei risultati con valutazione e flag 'trusted' su ogni problema. I conteggi per gravità escludono
    falsi positivi e problemi di host fidati."""
    def entry(f):
        """Valutazione manuale; altrimenti quella della regola di gruppo più specifica (segnata rule=True)."""
        own = triage.get(f.get("key"))
        if own or not rule_for:
            return own
        rule = rule_for(f)
        if rule and not rule.get("src") and f.get("severity") == "critica":
            rule = None  # una regola «per tipo» scritta su problemi piccoli non nasconde i critici (es. la scansione da 60.000 porte)
        return {"status": rule["status"], "note": rule["note"], "rule": rule["id"], "ts": 0} if rule else None

    items = [{**f, "triage": entry(f), "trusted": bool(is_trusted and is_trusted(f.get("src")))}
             for f in result["items"]]
    active_items = [f for f in items if not excluded(f)]
    counts = {s: sum(f["severity"] == s for f in active_items) for s in result["counts"]}
    stats = {k: sum((f["triage"] or {}).get("status") == k for f in items) for k in STATUSES}
    stats["fidato"] = sum(bool(f["trusted"]) and not (f["triage"] or {}).get("status") for f in items)
    return {**result, "items": items, "counts": counts, "triage_counts": stats}


def active(result: dict) -> list[dict]:
    return [f for f in result["items"] if not excluded(f)]
