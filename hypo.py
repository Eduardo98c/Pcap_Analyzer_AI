"""Ipotesi dell'IA sulla mappa d'attacco: l'IA le propone in un formato fisso, l'app le VALIDA (solo IP presenti nei dati) e le salva nel fascicolo
come prove di tipo «ia» (frecce tratteggiate finché l'analista non le conferma). Non creano mai collegamenti tra campagne."""
from __future__ import annotations

import re

import fascicolo

PROMPT = (
    "Dalle campagne d'attacco calcolate dall'app, dai problemi e dai dati già raccolti, proponi fino a {n} IPOTESI su relazioni tra host "
    "che i problemi non dicono già in modo esplicito: interpreta i fatti (es. un host che potrebbe essere stato compromesso, un server di comando e controllo, "
    "un bersaglio di movimento laterale); puoi riferirti anche a host con problemi già segnalati se aggiungi una lettura nuova. Usa SOLO indirizzi IP presenti nei dati. Rispondi SOLO con righe, una per ipotesi, in questo formato esatto:\n"
    "IP_ORIGINE -> IP_DESTINAZIONE | cosa sospetti (max 12 parole) | perché (una frase con i dati che la sostengono) | confidenza (bassa, media o alta)\n"
    "Nessun altro testo. Se non hai ipotesi fondate rispondi solo: NESSUNA IPOTESI.")

HEAD = re.compile(r"^[\s>*\-•|`]*(?:\d{1,2}[.)]\s+)?[\s*`]*(?P<a>[0-9a-fA-F:.]{3,45})\s*(?:->|-->|→|=>|➜|to)\s*(?P<b>[0-9a-fA-F:.]{3,45})[\s*`]*[|:–-]\s*(?P<rest>.+)$", re.I)
CONF = re.compile(r"^\W*(bassa|media|alta|low|medium|high)\b", re.I)
CONF_MAP = {"low": "bassa", "medium": "media", "high": "alta"}


def _line(raw: str):
    """Tollerante: «IP -> IP | cosa | perché | confidenza»; il perché e la confidenza possono mancare (un modello piccolo li omette), niente tabelle markdown o elenchi puntati."""
    raw = raw.strip().replace("**", "").strip()
    m = HEAD.match(raw)
    if not m:
        return None
    parts = [p.strip().strip("*` ") for p in re.split(r"\s*\|\s*", m["rest"]) if p.strip(" |*`")]
    if not parts or len(parts[0]) < 3:
        return None
    conf = ""
    if len(parts) > 1 and (c := CONF.match(parts[-1])):
        conf, parts = c.group(1).lower(), parts[:-1]
    return {"a": m["a"], "b": m["b"], "what": parts[0][:160], "why": (parts[1] if len(parts) > 1 else "")[:400],
            "conf": CONF_MAP.get(conf, conf) or "media", "conf_stated": bool(conf)}


def parse(answer: str, known: set[str], known_edges: set[tuple], limit: int = 8) -> dict:
    """Righe valide → ipotesi. Scartate: IP non valido o non presente nei dati (inventato), origine = destinazione, doppioni. Le coppie già mostrate da una regola si tengono (sono interpretazioni) e si contano in `already_shown`."""
    out, invented, known_pair, seen, parsed = [], [], 0, set(), 0
    for raw in str(answer or "").splitlines():
        m = _line(raw)
        if not m:
            continue
        parsed += 1
        a, b = fascicolo.valid_ip(m["a"]), fascicolo.valid_ip(m["b"])
        if not a or not b or a == b:
            continue
        if a not in known or b not in known:
            invented.append(raw.strip()[:120])
            continue
        on_rule = (a, b) in known_edges or (b, a) in known_edges
        known_pair += on_rule  # una coppia già mostrata da una regola resta valida: l'ipotesi INTERPRETA (es. «è un C2»), non ripete il fatto
        key = (a, b, m["what"].lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({"src": a, "dst": b, "what": m["what"], "why": m["why"] or "motivo non indicato dal modello", "confidence": m["conf"], "confidence_stated": m["conf_stated"], "on_rule_edge": on_rule})
        if len(out) >= limit:
            break
    return {"hypotheses": out, "invented": invented, "already_shown": known_pair, "parsed": parsed}


def prompt(n: int, shown: set[tuple] = frozenset(), limit: int = 0) -> str:
    return PROMPT.format(n=n)
