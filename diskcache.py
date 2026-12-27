"""Cache su disco dei calcoli pesanti (problemi, comportamenti, anomalie, servizi…): con tutti i livelli caricati e Zeek in persistenza, riaprire l'analisi o
riavviare l'app non deve rifare minuti di query. Un risultato vale finché non cambia la chiave (firma dei file di dati, impostazioni, livelli): se la chiave
non coincide, o il file è illeggibile, si ricalcola. Si salva solo ciò che JSON rappresenta senza perdite (niente `default=str`)."""
from __future__ import annotations

import json
import os
from pathlib import Path


def _norm(key):
    return json.loads(json.dumps(key, default=str, sort_keys=True))


def path_of(folder: Path, name: str) -> Path:
    return Path(folder) / f"cache_{name}.json"


def load(folder: Path, name: str, key):
    """Il risultato salvato, se la chiave coincide; altrimenti None."""
    try:
        d = json.loads(path_of(folder, name).read_text(encoding="utf-8"))
        return d["data"] if d.get("key") == _norm(key) else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def save(folder: Path, name: str, key, data) -> bool:
    try:
        text = json.dumps({"key": _norm(key), "data": data}, ensure_ascii=False)  # TypeError se contiene insiemi, oggetti, ecc.: non si salva
        p = path_of(folder, name)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, p)
        return True
    except (TypeError, ValueError, OSError):
        return False


def remove_all(folder: Path) -> None:
    for p in Path(folder).glob("cache_*.json"):
        try:
            p.unlink()
        except OSError:
            pass
