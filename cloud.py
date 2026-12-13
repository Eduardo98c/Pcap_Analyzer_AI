"""Motore IA «cloud» (opzionale): Gemini, Claude, GPT o servizi compatibili OpenAI.

Tutto ciò che parte verso il servizio passa PRIMA da `anonymizer.py`: IP, MAC, email, nomi, host, password, token...
diventano valori falsi ma plausibili (lo stesso originale ha sempre lo stesso falso). La risposta viene poi riportata
ai valori originali, compresi gli argomenti delle funzioni che l'IA chiede di eseguire (cerca nei log, leggi payload...).
Le funzioni girano sempre in locale sui dati veri.

Regole:
- disattivato di default; si attiva solo con consenso esplicito;
- se l'anonimizzazione fallisce NON si invia nulla (fail closed);
- la chiave API sta solo in `ai_cloud.json` (escluso dallo zip), non viene mai scritta nei log né restituita dalle API.
"""
import contextvars
import copy
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict, deque
from pathlib import Path

import anonymizer

CONFIG_FILE = Path(__file__).resolve().parent / "ai_cloud.json"
TIMEOUT = 180
PROVIDERS = {
    "gemini": {"label": "Google Gemini", "base": "https://generativelanguage.googleapis.com/v1beta",
               "models": ["gemini-2.5-flash", "gemini-2.5-pro"]},
    "anthropic": {"label": "Anthropic Claude", "base": "https://api.anthropic.com/v1",
                  "models": ["claude-sonnet-5-5", "claude-haiku-5-5"]},
    "openai": {"label": "OpenAI GPT o compatibile (OpenRouter, Mistral, Groq...)", "base": "https://api.openai.com/v1",
               "models": ["gpt-4.1-mini", "gpt-4o-mini"]},
}
# Opzioni di anonimizzazione adatte ad analisi di rete: si cambiano date, numeri e hash solo se richiesto,
# perché porte, contatori, orari e uid di Zeek servono all'IA per ragionare.
FORENSIC = {"names": True, "spacy": False, "email": True, "phone": True, "ip": True, "ip_mask": True, "mac": True,
            "fiscal": True, "iban": True, "secrets": True, "kv": True, "sql": True, "sqlall": False, "urlcred": True,
            "hosts": True, "keep_known_hosts": True, "address": True, "ids": False, "dates": False,
            "dates_compact": False, "dates_time": False, "dates_years": False, "numbers": False, "entropy": False,
            "blobs": True, "blob_decode": True, "codes": False, "paths": True, "placeholders": False}
GROUPS = {  # raggruppamento delle opzioni nell'interfaccia
    "Persone e contatti": ["names", "spacy", "email", "phone", "address", "fiscal"],
    "Rete e sistemi": ["ip", "ip_mask", "mac", "hosts", "keep_known_hosts", "paths"],
    "Segreti e credenziali": ["secrets", "kv", "urlcred", "sql", "sqlall", "iban", "blobs", "blob_decode"],
    "Identificativi e codici": ["ids", "codes", "entropy"],
    "Date e numeri": ["dates", "dates_compact", "dates_time", "dates_years", "numbers"],
    "Aspetto dei valori": ["placeholders"],
}
PRESETS = {  # profili pronti (come i profili del programma originale)
    "forense": ("Forense (consigliato): IP, MAC, host, persone e segreti; date, numeri e uid restano leggibili", dict(FORENSIC)),
    "massima": ("Massima privacy: anche date, uuid/hash, stringhe casuali e codici; domini pubblici nascosti",
                {**FORENSIC, "dates": True, "dates_compact": True, "ids": True, "entropy": True, "codes": True,
                 "keep_known_hosts": False, "sqlall": True}),
    "minima": ("Minima: solo IP, MAC, email, password e token",
               {k: k in ("ip", "ip_mask", "mac", "email", "secrets", "kv", "urlcred") for k in FORENSIC}),
}
NUM_KEYS = {"decimals": [d for d, _ in anonymizer.NUM_DECIMALS], "mode": [d for d, _ in anonymizer.NUM_MODES]}
_lock = threading.RLock()
_memo: "OrderedDict[str, str]" = OrderedDict()
_last = deque(maxlen=6)  # ultime richieste inviate, già anonimizzate: servono all'utente per controllare
_engine = None


class CloudError(RuntimeError):
    pass


# ---------------------------------------------------------------- configurazione
def _defaults() -> dict:
    return {"enabled": False, "consent": False, "provider": "gemini", "model": "gemini-2.5-flash", "base": "",
            "key": "", "options": {}, "num": {}, "custom": "", "ignore": "",
            "session": "predefinita", "session_auto": True, "per_job": True, "confirm": True, "confirm_each": True, "log": True}


def load() -> dict:
    cfg = _defaults()
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            cfg.update({k: data[k] for k in cfg if k in data})
    except (OSError, ValueError):
        pass
    cfg["key"] = os.getenv("AI_CLOUD_KEY") or cfg["key"]
    return cfg


def save(cfg: dict) -> None:
    text = json.dumps({k: cfg.get(k) for k in _defaults()}, ensure_ascii=False, indent=1)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(CONFIG_FILE)


def ready(cfg: dict | None = None) -> bool:
    """Chiave e consenso presenti: la scheda «IA cloud» può funzionare anche se il cloud non è il motore predefinito."""
    cfg = cfg or load()
    return bool(cfg["consent"] and cfg["key"])


def active() -> bool:
    cfg = load()
    return bool(cfg["enabled"] and cfg["consent"] and cfg["key"])


def _label(text: str) -> str:
    return text.replace("↳", "").strip()


def public(cfg: dict | None = None) -> dict:
    """Configurazione senza la chiave (solo se c'è e le ultime 4 cifre)."""
    cfg = cfg or load()
    key = cfg.get("key") or ""
    opts = {**FORENSIC, **cfg.get("options", {})}
    labels = {k: _label(t) for k, t, _ in anonymizer.OPTIONS}
    num = {**anonymizer.DEFAULT_NUM, **cfg.get("num", {})}
    return {"enabled": bool(cfg["enabled"] and cfg["consent"]), "consent": bool(cfg["consent"]), "ready": ready(cfg),
            "provider": cfg["provider"], "model": cfg["model"], "base": cfg.get("base") or "",
            "custom": cfg.get("custom", ""), "ignore": cfg.get("ignore", ""),
            "key_set": bool(key), "key_tail": key[-4:] if len(key) >= 12 else "",
            "providers": {k: {"label": v["label"], "base": v["base"], "models": v["models"]} for k, v in PROVIDERS.items()},
            "groups": [{"name": g, "choices": [{"key": k, "label": labels[k], "on": bool(opts.get(k))} for k in keys if k in labels]}
                       for g, keys in GROUPS.items()],
            "presets": [{"key": k, "label": v[0]} for k, v in PRESETS.items()],
            "preset_values": {k: {o: bool(v[1].get(o)) for o in labels} for k, v in PRESETS.items()},
            "recommended": {o: bool(FORENSIC.get(o)) for o in labels},
            "num": num, "num_choices": {"decimals": anonymizer.NUM_DECIMALS, "mode": anonymizer.NUM_MODES},
            "session": cfg.get("session", "predefinita"), "session_auto": bool(cfg.get("session_auto", True)),
            "per_job": bool(cfg.get("per_job", True)),
            "confirm": bool(cfg.get("confirm", True)), "confirm_each": bool(cfg.get("confirm_each", True)),
            "log": bool(cfg.get("log", True)), "active": active()}


def update(body: dict) -> dict:
    cfg = load()
    if "provider" in body:
        if body["provider"] not in PROVIDERS:
            raise CloudError("Servizio sconosciuto")
        if body["provider"] != cfg["provider"]:
            cfg["provider"] = body["provider"]
            cfg["model"] = PROVIDERS[cfg["provider"]]["models"][0]
            cfg["base"] = ""
    if "model" in body:
        model = str(body["model"]).strip()
        if model and not re.fullmatch(r"[A-Za-z0-9._:/@\-]{1,100}", model):
            raise CloudError("Nome modello non valido")
        cfg["model"] = model or PROVIDERS[cfg["provider"]]["models"][0]
    if "base" in body:
        base = str(body["base"]).strip().rstrip("/")
        if base and not re.fullmatch(r"https://[A-Za-z0-9.\-]+(:\d+)?(/[A-Za-z0-9._~/\-]*)?", base):
            raise CloudError("L'indirizzo deve iniziare con https:// (i dati escono dal PC: niente connessioni non cifrate)")
        cfg["base"] = base
    if body.get("key"):  # una chiave vuota non cancella quella salvata: si usa "clear_key"
        cfg["key"] = str(body["key"]).strip()
    if body.get("clear_key"):
        cfg["key"] = ""
    allowed = {k for k, _, _ in anonymizer.OPTIONS}
    if body.get("preset"):
        if body["preset"] not in PRESETS:
            raise CloudError("Profilo sconosciuto")
        cfg["options"] = {k: bool(v) for k, v in PRESETS[body["preset"]][1].items() if k in allowed}
        reset()
    if isinstance(body.get("options"), dict):
        cfg["options"] = {**cfg.get("options", {}), **{k: bool(v) for k, v in body["options"].items() if k in allowed}}
        reset()
    if isinstance(body.get("num"), dict):
        num = {**anonymizer.DEFAULT_NUM, **cfg.get("num", {})}
        for k, v in body["num"].items():
            if k in NUM_KEYS and v in NUM_KEYS[k]:
                num[k] = v
            elif k in ("scale_pct", "min_digits") and isinstance(v, int) and 1 <= v <= 90:
                num[k] = v
            elif k == "skip_years":
                num[k] = bool(v)
        cfg["num"] = num
        reset()
    for name in ("session_auto", "per_job", "confirm", "confirm_each", "log"):
        if name in body:
            cfg[name] = bool(body[name])
    for name in ("custom", "ignore"):  # parole da anonimizzare sempre / da non toccare mai (una per riga)
        if name in body:
            text = str(body[name])
            if len(text) > 20000:
                raise CloudError("Elenco troppo lungo (massimo 20000 caratteri)")
            cfg[name] = "\n".join(line.strip() for line in text.splitlines() if line.strip())
            reset()
    if "consent" in body:
        cfg["consent"] = bool(body["consent"])
    if "enabled" in body:
        if body["enabled"] and not (cfg["consent"] and cfg["key"]):
            raise CloudError("Per attivare il motore cloud servono la chiave API e il consenso all'invio dei dati anonimizzati")
        cfg["enabled"] = bool(body["enabled"])
    env = os.getenv("AI_CLOUD_KEY")
    save({**cfg, "key": "" if env and cfg["key"] == env else cfg["key"]})  # la chiave dell'ambiente non si copia su disco
    return public(load())


# ---------------------------------------------------------------- anonimizzazione
_locked = False       # sessione attiva cifrata e non ancora sbloccata
_saved_rows = -1      # voci già scritte su disco
_passwords: dict = {}  # nome sessione -> password (solo in memoria)


def sess_dir() -> Path:
    return CONFIG_FILE.parent / "cloud_sessions"


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-]+", "-", str(name)).strip("-.")[:60] or "sessione"


def sess_path(name: str) -> Path:
    return sess_dir() / (_slug(name) + ".json")


def _write_session(name: str, state: dict, password: str | None, meta: dict | None = None) -> None:
    sess_dir().mkdir(parents=True, exist_ok=True)
    path = sess_path(name)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(anonymizer.session_dumps(state, password or None, {"kind": "cloud", **(meta or {})}), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)


def _engine_get():
    """Motore attivo: ricarica la mappatura della sessione scelta (se esiste), così i falsi restano gli stessi anche dopo un riavvio."""
    global _engine, _locked, _saved_rows
    if _engine is None:
        _engine = anonymizer.Anonymizer()
        _locked, _saved_rows = False, -1
        name = load().get("session", "predefinita")
        path = sess_path(name)
        if path.exists():
            try:
                text = path.read_text(encoding="utf-8")
                if anonymizer.session_is_encrypted(text) and name not in _passwords:
                    _locked = True
                else:
                    _engine.load_state(anonymizer.session_loads(text, _passwords.get(name)))
                    _saved_rows = len(_engine.faker.rows)
            except (OSError, anonymizer.SessionError, ValueError) as exc:
                raise CloudError(f"Sessione «{name}» non leggibile: {exc}") from exc
    return _engine


def autosave() -> None:
    """Salva la mappatura (se cambiata) nella sessione attiva: cifrata se la sessione ha una password."""
    global _saved_rows
    cfg = load()
    with _lock:
        if _engine is None or _locked or not cfg.get("session_auto", True) or len(_engine.faker.rows) == _saved_rows:
            return
        name = cfg.get("session", "predefinita")
        _write_session(name, _engine.faker.export_state(), _passwords.get(name))
        _saved_rows = len(_engine.faker.rows)


def sessions() -> list[dict]:
    out = []
    active_name = load().get("session", "predefinita")
    if sess_dir().exists():
        for path in sorted(sess_dir().glob("*.json"), key=lambda p: -p.stat().st_mtime):
            try:
                info = anonymizer.session_info(path.read_text(encoding="utf-8")) or {}
            except OSError:
                continue
            out.append({"name": path.stem, "entries": info.get("entries", 0), "encrypted": bool(info.get("encrypted")),
                        "created": info.get("created", ""), "active": path.stem == _slug(active_name),
                        "unlocked": path.stem in _passwords, "size": path.stat().st_size})
    if not any(x["active"] for x in out):
        out.insert(0, {"name": _slug(active_name), "entries": 0, "encrypted": False, "created": "", "active": True,
                       "unlocked": True, "size": 0})
    return out


def session_status() -> dict:
    with _lock:
        eng = _engine_get() if True else None
        return {"active": _slug(load().get("session", "predefinita")), "entries": len(eng.faker.rows), "locked": _locked,
                "duplicates": len(eng.faker.duplicates()), "sessions": sessions()}


def _switch(name: str, password: str | None = None, create: bool = True) -> dict:
    global _engine
    name = _slug(name)
    path = sess_path(name)
    if path.exists():
        try:
            text = path.read_text(encoding="utf-8")
            if anonymizer.session_is_encrypted(text):
                anonymizer.session_loads(text, password)  # verifica la password prima di cambiare
                _passwords[name] = password
        except anonymizer.SessionError as exc:
            raise CloudError(str(exc)) from exc
    elif not create:
        raise CloudError("Sessione inesistente")
    with _lock:
        autosave()
        cfg = load()
        cfg["session"] = name
        save(cfg)
        _engine = None
        _memo.clear()
        _engine_get()
        if not path.exists():
            _write_session(name, _engine.faker.export_state(), None)
            global _saved_rows
            _saved_rows = 0
    return session_status()


def session_use(name: str, password: str | None = None) -> dict:
    return _switch(name, password)


def session_for_job(job_id: str) -> dict:
    """Una sessione per analisi: stesse sostituzioni ogni volta che si riapre quella cattura."""
    name = "analisi-" + _slug(job_id)
    if _slug(load().get("session", "")) == name:
        return session_status()
    return _switch(name)


def session_save_as(name: str, password: str | None = None) -> dict:
    """Copia la mappatura attuale in una sessione con nome (con password facoltativa) e passa a quella."""
    global _engine, _saved_rows
    name = _slug(name)
    with _lock:
        state = _engine_get().faker.export_state()
        if _locked:
            raise CloudError("Sessione bloccata: sbloccala prima")
        _write_session(name, state, password)
        if password:
            _passwords[name] = password
        else:
            _passwords.pop(name, None)
        cfg = load()
        cfg["session"] = name
        save(cfg)
        _engine, _saved_rows = None, -1
        _memo.clear()
    return session_status()


def session_set_password(password: str | None) -> dict:
    """Cifra (o toglie la cifratura) alla sessione attiva."""
    with _lock:
        eng = _engine_get()
        if _locked:
            raise CloudError("Sessione bloccata: sbloccala prima")
        name = _slug(load().get("session", "predefinita"))
        _write_session(name, eng.faker.export_state(), password or None)
        if password:
            _passwords[name] = password
        else:
            _passwords.pop(name, None)
    return session_status()


def session_merge(name: str, password: str | None = None) -> dict:
    """Aggiunge alla sessione attiva le sostituzioni di un'altra (senza toccare quelle già presenti)."""
    path = sess_path(name)
    if not path.exists():
        raise CloudError("Sessione inesistente")
    try:
        state = anonymizer.session_loads(path.read_text(encoding="utf-8"), password or _passwords.get(_slug(name)))
    except anonymizer.SessionError as exc:
        raise CloudError(str(exc)) from exc
    with _lock:
        eng = _engine_get()
        if _locked:
            raise CloudError("Sessione bloccata: sbloccala prima")
        added, conflicts = eng.merge_state(state)
        _memo.clear()
        autosave()
    return {**session_status(), "aggiunte": added, "conflitti": conflicts}


def session_delete(name: str) -> dict:
    global _engine, _saved_rows
    path = sess_path(name)
    with _lock:
        if path.exists():
            path.unlink()
        _passwords.pop(_slug(name), None)
        if _slug(name) == _slug(load().get("session", "predefinita")):
            _engine, _saved_rows = None, -1
            _memo.clear()
    return session_status()


def forget() -> dict:
    """Svuota la mappatura della sessione attiva: da ora gli stessi dati avranno falsi diversi."""
    global _engine, _saved_rows
    with _lock:
        name = _slug(load().get("session", "predefinita"))
        sess_path(name).unlink(missing_ok=True)
        _passwords.pop(name, None)
        _engine, _saved_rows = None, -1
        _memo.clear()
    return session_status()


def import_terms(existing: str, text: str, mode: str = "word", split_words: bool = False) -> dict:
    """Elenco da CSV/TXT (una colonna o più) → righe pronte per «parole da anonimizzare» (senza doppioni)."""
    if len(text) > 2_000_000:
        raise CloudError("File troppo grande (massimo 2 MB)")
    rows = anonymizer.parse_table(text)
    header = anonymizer.guess_header(rows)
    terms = anonymizer.extract_terms(rows, None, header, split_words)
    merged, added, dup = anonymizer.merge_lines(existing, anonymizer.format_terms(terms, mode))
    return {"text": merged, "aggiunte": added, "gia_presenti": dup}


def options() -> dict:
    cfg = load()
    return {**anonymizer.DEFAULT_OPTS, **FORENSIC, **cfg.get("options", {}), "num": {**anonymizer.DEFAULT_NUM, **cfg.get("num", {})}}


def words() -> tuple[str, str]:
    """(da anonimizzare sempre, da non toccare mai). Sintassi per riga: testo | word:testo | name:testo | regex:espressione."""
    cfg = load()
    return cfg.get("custom", ""), cfg.get("ignore", "")


def reset() -> None:
    """Rilegge motore e memoria (da usare dopo aver cambiato opzioni o parole). La mappatura salvata resta."""
    global _engine
    with _lock:
        if _engine is not None:
            try:
                autosave()
            except (OSError, CloudError):
                pass
        _engine = None
        _memo.clear()


def anon(text: str) -> str:
    """Testo anonimizzato (con memoria: lo stesso testo non si rielabora). Se qualcosa va storto solleva errore."""
    if not text or not isinstance(text, str):
        return text
    with _lock:
        if text in _memo:
            _memo.move_to_end(text)
            return _memo[text]
        try:
            custom, ignore = words()
            eng = _engine_get()
            if _locked:
                raise CloudError("La sessione attiva è protetta da password: sbloccala nella scheda IA cloud")
            result = eng.run(text, options(), custom, ignore)
        except CloudError:
            raise
        except Exception as exc:  # fail closed: meglio nessuna risposta che dati in chiaro
            raise CloudError(f"Anonimizzazione non riuscita, nulla è stato inviato: {exc}") from exc
        _memo[text] = result.text
        if len(_memo) > 800:
            _memo.popitem(last=False)
        return result.text


def restore(text: str) -> str:
    if not text or not isinstance(text, str):
        return text
    with _lock:
        return _engine_get().restore(text) if not _locked else text


def restore_json(value):
    """Ripristina ogni stringa dentro a liste/dizionari (argomenti delle funzioni richieste dall'IA)."""
    if isinstance(value, str):
        return restore(value)
    if isinstance(value, list):
        return [restore_json(v) for v in value]
    if isinstance(value, dict):
        return {k: restore_json(v) for k, v in value.items()}
    return value


def mapping_size() -> int:
    with _lock:
        return len(_engine_get().faker.rows)


def anon_messages(messages: list[dict]) -> list[dict]:
    out = []
    for m in messages:
        m = copy.deepcopy(m)
        if isinstance(m.get("content"), str):
            m["content"] = anon(m["content"])
        for call in m.get("tool_calls") or []:
            fn = call.get("function", {})
            raw = fn.get("arguments")
            if isinstance(raw, str):
                fn["arguments"] = anon(raw)
            elif isinstance(raw, dict):
                fn["arguments"] = json.dumps(raw, ensure_ascii=False)
                fn["arguments"] = anon(fn["arguments"])
        out.append(m)
    autosave()
    return out


def preview(text: str) -> dict:
    """Mostra come verrebbe inviato un testo, senza inviare nulla."""
    clean = anon(text[:20000])
    autosave()
    check = check_outgoing(clean)
    return {"anonymized": clean, "restored": restore(clean), "avvisi": check["avvisi"], "sostituzioni": check["sostituzioni"], "esito": check["esito"]}


def last_requests() -> list[dict]:
    return list(_last)


# ---------------------------------------------------------------- chiamate ai servizi
def _post(url: str, headers: dict, body: dict, key: str) -> dict:
    data = json.dumps(body).encode()
    for attempt in range(3):
        req = urllib.request.Request(url, data, {"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as res:
                return json.load(res)
        except urllib.error.HTTPError as exc:
            text = exc.read()[:600].decode(errors="replace").replace(key, "***") if key else ""
            if exc.code in (429, 500, 502, 503, 529) and attempt < 2:
                time.sleep(3 * (attempt + 1) ** 2)
                continue
            hint = {401: " (chiave non valida)", 403: " (chiave senza permessi o area non supportata)",
                    404: " (modello o indirizzo non trovato)", 429: " (limite di richieste o credito esaurito)"}.get(exc.code, "")
            raise CloudError(f"Il servizio ha risposto {exc.code}{hint}: {text}") from None
        except (OSError, ValueError) as exc:
            if attempt < 2 and isinstance(exc, TimeoutError):
                continue
            raise CloudError(f"Servizio non raggiungibile: {str(exc).replace(key, '***') if key else exc}") from None
    raise CloudError("Servizio non raggiungibile")


def _get(url: str, headers: dict, key: str) -> dict:
    req = urllib.request.Request(url, None, headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as res:
            return json.load(res)
    except urllib.error.HTTPError as exc:
        raise CloudError(f"Il servizio ha risposto {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise CloudError(f"Servizio non raggiungibile: {str(exc).replace(key, '***') if key else exc}") from None


def _base(cfg) -> str:
    return (cfg.get("base") or PROVIDERS[cfg["provider"]]["base"]).rstrip("/")


def _tool_schema(tools):
    return [t["function"] for t in tools or []]


def _strip_schema(schema):
    """Gemini accetta solo un sottoinsieme di JSON Schema."""
    if isinstance(schema, dict):
        return {k: _strip_schema(v) for k, v in schema.items() if k not in ("additionalProperties", "$schema", "default")}
    if isinstance(schema, list):
        return [_strip_schema(v) for v in schema]
    return schema


def _args(call) -> dict:
    raw = call.get("function", {}).get("arguments")
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw or "{}")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def _call_openai(cfg, messages, tools, max_tokens, temperature):
    openai_com = "api.openai.com" in _base(cfg)
    body = {"model": cfg["model"], "messages": messages}
    body["max_completion_tokens" if openai_com else "max_tokens"] = max_tokens
    if not (openai_com and re.match(r"(o\d|gpt-5)", cfg["model"])):  # i modelli di ragionamento non accettano temperature
        body["temperature"] = temperature
    if tools:
        body["tools"] = tools
    data = _post(_base(cfg) + "/chat/completions", {"Authorization": "Bearer " + cfg["key"]}, body, cfg["key"])
    try:
        msg = data["choices"][0]["message"]
    except (KeyError, IndexError, TypeError):
        raise CloudError("Risposta non valida dal servizio") from None
    return {"content": msg.get("content") or "", "tool_calls": msg.get("tool_calls") or None}


def _call_anthropic(cfg, messages, tools, max_tokens, temperature):
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system" and isinstance(m.get("content"), str))
    turns = []
    for m in messages:
        if m["role"] == "system":
            continue
        if m["role"] == "tool":
            block = {"type": "tool_result", "tool_use_id": m.get("tool_call_id") or "x", "content": m.get("content") or ""}
            if turns and turns[-1]["role"] == "user" and isinstance(turns[-1]["content"], list):
                turns[-1]["content"].append(block)
            else:
                turns.append({"role": "user", "content": [block]})
        elif m["role"] == "assistant":
            blocks = [{"type": "text", "text": m["content"]}] if m.get("content") else []
            for c in m.get("tool_calls") or []:
                blocks.append({"type": "tool_use", "id": c.get("id") or "x", "name": c["function"]["name"], "input": _args(c)})
            turns.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "…"}]})
        else:
            if turns and turns[-1]["role"] == "user" and isinstance(turns[-1]["content"], str):
                turns[-1]["content"] += "\n\n" + (m.get("content") or "")
            else:
                turns.append({"role": "user", "content": m.get("content") or ""})
    body = {"model": cfg["model"], "max_tokens": max_tokens, "messages": turns, "temperature": temperature}
    if system:
        body["system"] = system
    if tools:
        body["tools"] = [{"name": f["name"], "description": f.get("description", ""), "input_schema": f.get("parameters")
                          or {"type": "object", "properties": {}}} for f in _tool_schema(tools)]
    data = _post(_base(cfg) + "/messages", {"x-api-key": cfg["key"], "anthropic-version": "2023-06-01"}, body, cfg["key"])
    text, calls = [], []
    for block in data.get("content") or []:
        if block.get("type") == "text":
            text.append(block.get("text", ""))
        elif block.get("type") == "tool_use":
            calls.append({"id": block.get("id"), "type": "function",
                          "function": {"name": block.get("name"), "arguments": json.dumps(block.get("input") or {})}})
    return {"content": "".join(text), "tool_calls": calls or None}


def _call_gemini(cfg, messages, tools, max_tokens, temperature):
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system" and isinstance(m.get("content"), str))
    names, contents = {}, []
    for m in messages:
        if m["role"] == "system":
            continue
        if m["role"] == "assistant":
            parts = [{"text": m["content"]}] if m.get("content") else []
            for c in m.get("tool_calls") or []:
                names[c.get("id")] = c["function"]["name"]
                part = {"functionCall": {"name": c["function"]["name"], "args": _args(c)}}
                if c.get("signature"):
                    part["thoughtSignature"] = c["signature"]
                parts.append(part)
            contents.append({"role": "model", "parts": parts or [{"text": "…"}]})
        elif m["role"] == "tool":
            part = {"functionResponse": {"name": names.get(m.get("tool_call_id"), "funzione"),
                                         "response": {"risultato": m.get("content") or ""}}}
            if contents and contents[-1]["role"] == "user" and any("functionResponse" in p for p in contents[-1]["parts"]):
                contents[-1]["parts"].append(part)
            else:
                contents.append({"role": "user", "parts": [part]})
        else:
            contents.append({"role": "user", "parts": [{"text": m.get("content") or ""}]})
    body = {"contents": contents, "generationConfig": {"temperature": temperature,
                                                       "maxOutputTokens": min(16000, max(1024, max_tokens) * 4)}}
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    if tools:
        body["tools"] = [{"functionDeclarations": [
            {"name": f["name"], "description": f.get("description", ""), **({"parameters": _strip_schema(f["parameters"])}
                                                                           if f.get("parameters", {}).get("properties") else {})}
            for f in _tool_schema(tools)]}]
    url = f"{_base(cfg)}/models/{cfg['model']}:generateContent"
    data = _post(url, {"x-goog-api-key": cfg["key"]}, body, cfg["key"])
    if data.get("promptFeedback", {}).get("blockReason"):
        raise CloudError("Richiesta bloccata dal servizio: " + str(data["promptFeedback"]["blockReason"]))
    try:
        parts = data["candidates"][0].get("content", {}).get("parts") or []
    except (KeyError, IndexError, TypeError):
        raise CloudError("Risposta non valida dal servizio") from None
    text, calls = [], []
    for p in parts:
        if p.get("thought"):
            continue
        if "text" in p:
            text.append(p["text"])
        elif "functionCall" in p:
            fc = p["functionCall"]
            call = {"id": f"call_{len(calls)}_{int(time.time() * 1000) % 100000}", "type": "function",
                    "function": {"name": fc.get("name"), "arguments": json.dumps(fc.get("args") or {})}}
            if p.get("thoughtSignature"):
                call["signature"] = p["thoughtSignature"]
            calls.append(call)
    return {"content": "".join(text), "tool_calls": calls or None}


CALLERS = {"openai": _call_openai, "anthropic": _call_anthropic, "gemini": _call_gemini}


# ---------------------------------------------------------------- controllo prima dell'invio
_log: "deque[dict]" = deque(maxlen=60)   # registro degli invii (solo in memoria: contiene anche i valori veri sostituiti)
_pending: dict[str, dict] = {}
_events: dict[str, threading.Event] = {}
_scope = contextvars.ContextVar("cloud_scope", default=None)
_entry_scope: dict[str, dict] = {}
_seq = 0
GATE_TIMEOUT = 900


def begin(label: str = "") -> None:
    """Apre una «richiesta»: il primo invio chiede conferma, i passaggi successivi (ricerche dell'IA nei log) partono da soli
    se il testo nuovo non contiene avvisi. Va chiamata nel thread che poi chiama complete()."""
    _scope.set({"label": label[:120], "seen": 0, "approved": False})


def _flat(messages: list[dict]) -> str:
    parts = []
    for m in messages:
        if isinstance(m.get("content"), str):
            parts.append(m["content"])
        for call in m.get("tool_calls") or []:
            raw = (call.get("function") or {}).get("arguments")
            parts.append(raw if isinstance(raw, str) else json.dumps(raw or {}, ensure_ascii=False))
    return "\n".join(parts)


def check_outgoing(text: str, limit: int = 40) -> dict:
    """Controllo di ciò che sta per uscire: parole tue ancora in chiaro, valori già sostituiti rimasti uguali,
    dati riconoscibili non anonimizzati (seconda scansione) e l'elenco delle sostituzioni presenti (vero → falso)."""
    warnings, low = [], text.lower()
    with _lock:
        eng = _engine_get()
        opts = options()
        custom, ignore = words()
        ign = {w.strip().lower() for w in ignore.splitlines() if w.strip()}
        for word in custom.splitlines():
            plain = re.sub(r"^(word|name):", "", word.strip(), flags=re.I)
            if word.lower().startswith("regex:") or len(plain) < 2 or plain.lower() in ign:
                continue
            i = low.find(plain.lower())
            if i != -1:
                warnings.append({"tipo": "parola tua", "valore": plain, "contesto": text[max(0, i - 40):i + len(plain) + 40]})
        subs = []
        for cat, orig, fake in eng.faker.rows:
            if cat == "num" or not fake or fake not in text:
                continue
            subs.append({"categoria": cat, "vero": orig, "falso": fake})
            if len(orig.strip()) >= 4 and orig.strip().lower() not in ign and not eng._is_known_fake(orig.strip()):
                i = low.find(orig.strip().lower())
                if i != -1:
                    warnings.append({"tipo": "valore ricomparso", "valore": orig, "contesto": text[max(0, i - 40):i + len(orig) + 40]})
        try:
            found, _, _ = eng.verify(((text, 0),), opts, custom, ignore, max_findings=limit)
            for f in found:
                if f.kind == "sospetto":
                    warnings.append({"tipo": f"sospetto ({f.cat})", "valore": f.value, "contesto": f.ctx})
        except Exception:  # la seconda scansione è un aiuto: non deve bloccare l'invio
            pass
    seen, uniq = set(), []
    for w in warnings:
        if (w["tipo"], w["valore"]) not in seen:
            seen.add((w["tipo"], w["valore"]))
            uniq.append(w)
    return {"avvisi": uniq[:limit], "sostituzioni": subs[:120], "esito": "ATTENZIONE" if uniq else "OK"}


def _summary(e: dict) -> dict:
    return {k: e[k] for k in ("id", "quando", "stato", "servizio", "modello", "richiesta", "passo", "caratteri", "esito", "n_avvisi", "n_messaggi") if k in e}


def outbox(light: bool = False) -> dict:
    cfg = load()
    with _lock:
        pend = list(_pending.values())
        return {"confirm": bool(cfg.get("confirm", True)), "confirm_each": bool(cfg.get("confirm_each", True)), "log_on": bool(cfg.get("log", True)), "ready": ready(cfg),
                "pending": [e["id"] for e in pend] if light else pend,
                "log": [] if light else [_summary(e) for e in _log]}


def outbox_entry(entry_id: str) -> dict:
    with _lock:
        for e in [*_pending.values(), *_log]:
            if e["id"] == entry_id:
                return e
    raise CloudError("Voce non trovata (il registro è solo in memoria)")


def decide(entry_id: str, approve: bool, hide: list[str] | None = None, rest: bool = False) -> dict:
    """Risposta dell'utente alla conferma. `hide`: parole da aggiungere a «da anonimizzare sempre» (l'invio viene annullato)."""
    if hide:
        cfg = load()
        words_now = [w for w in cfg.get("custom", "").splitlines() if w.strip()]
        for w in hide:
            w = str(w).strip()[:200]
            if w and w not in words_now:
                words_now.append(w)
        update({"custom": "\n".join(words_now)})
        approve = False
    with _lock:
        entry = _pending.get(entry_id)
        if not entry:
            raise CloudError("Questa richiesta non è più in attesa")
        entry["stato"] = "approvato" if approve else "annullato"
        if approve and rest and entry_id in _entry_scope:  # «invia anche i prossimi passi di questa richiesta» (salvo avvisi)
            _entry_scope[entry_id]["rest"] = True
        _events[entry_id].set()
    return {"ok": True, "stato": entry["stato"]}


def clear_log() -> None:
    with _lock:
        _log.clear()


def _gate(cfg: dict, safe: list[dict]) -> dict | None:
    """Conferma (se attiva) e registro. Restituisce la voce del registro da aggiornare dopo l'invio."""
    global _seq
    want_confirm, want_log = bool(cfg.get("confirm", True)), bool(cfg.get("log", True))
    each = bool(cfg.get("confirm_each", True))
    scope = _scope.get() or {"label": "Funzione dell'app (Spiega, bozze, conclusioni…)", "seen": 0, "approved": False, "single": True}
    scope["n"] = scope.get("n", 0) + 1
    sig = [_flat([m]) for m in safe]
    if scope["seen"] and sig[:scope["seen"]] != scope.get("sig", [])[:scope["seen"]]:
        scope["seen"] = 0  # non è il seguito della stessa conversazione: si ricontrolla tutto
    new = safe[scope["seen"]:] or safe[-1:]
    text = _flat(new)
    check = check_outgoing(text) if (want_confirm or want_log) else {"avvisi": [], "sostituzioni": [], "esito": "OK"}
    with _lock:
        _seq += 1
        entry = {"id": f"{int(time.time())}-{_seq}", "quando": time.strftime("%H:%M:%S"), "servizio": cfg["provider"], "modello": cfg["model"],
                 "richiesta": scope["label"], "passo": scope["n"], "caratteri": len(text), "n_messaggi": len(safe), "stato": "in attesa",
                 "messaggi": [{"ruolo": m["role"], "testo": (_flat([m]))[:12000]} for m in new],
                 "avvisi": check["avvisi"], "n_avvisi": len(check["avvisi"]), "sostituzioni": check["sostituzioni"], "esito": check["esito"]}
    needs_ok = want_confirm and not scope.get("skip") and (not scope["approved"] or check["avvisi"] or scope.get("single")
                                                          or (each and not scope.get("rest")))
    if needs_ok:
        ev = threading.Event()
        with _lock:
            _pending[entry["id"]] = entry
            _events[entry["id"]] = ev
            _entry_scope[entry["id"]] = scope
        decided = ev.wait(GATE_TIMEOUT)
        with _lock:
            _pending.pop(entry["id"], None)
            _events.pop(entry["id"], None)
            _entry_scope.pop(entry["id"], None)
            ok = decided and entry["stato"] == "approvato"
            if not ok:
                entry["stato"] = "annullato" if decided else "scaduto"
            if want_log or not ok:
                _log.appendleft(entry)
        if not ok:
            raise CloudError("Invio annullato: nulla è stato inviato al servizio cloud" if decided else "Invio scaduto senza conferma: nulla è stato inviato")
        scope["approved"] = True
    else:
        entry["stato"] = "automatico" if want_confirm else "inviato"
        if want_log:
            with _lock:
                _log.appendleft(entry)
    scope["seen"], scope["sig"] = len(safe), sig
    return entry


def complete(messages: list[dict], tools=None, max_tokens: int = 1000, temperature: float = 0.2) -> dict:
    """Come ai.complete(): messaggi con valori VERI in ingresso, risposta con valori VERI in uscita."""
    cfg = load()
    if not ready(cfg):
        raise CloudError("Motore cloud non configurato: servono chiave API e consenso")
    safe = anon_messages(messages)
    entry = _gate(cfg, safe)
    size = sum(len(m.get("content") or "") for m in safe)
    _last.appendleft({"quando": time.strftime("%H:%M:%S"), "servizio": cfg["provider"], "modello": cfg["model"],
                      "caratteri": size, "messaggi": [{"ruolo": m["role"], "testo": (m.get("content") or "")[:6000]} for m in safe[-4:]]})
    try:
        msg = CALLERS[cfg["provider"]](cfg, safe, tools, max_tokens, temperature)
    except Exception as exc:
        entry["stato"] = "errore"
        entry["errore"] = str(exc)[:300]
        raise
    entry["stato"] = "inviato" if entry["stato"] in ("approvato", "in attesa") else entry["stato"]
    calls = msg.get("tool_calls")
    if calls:
        for c in calls:  # gli argomenti con valori falsi tornano veri prima di eseguire la funzione in locale
            c["function"]["arguments"] = json.dumps(restore_json(_args(c)), ensure_ascii=False)
    return {"role": "assistant", "content": restore(msg.get("content") or ""), **({"tool_calls": calls} if calls else {})}


def list_models(cfg: dict | None = None) -> list[str]:
    cfg = cfg or load()
    if not cfg["key"]:
        raise CloudError("Inserisci prima la chiave API")
    if cfg["provider"] == "gemini":
        data = _get(_base(cfg) + "/models?pageSize=200", {"x-goog-api-key": cfg["key"]}, cfg["key"])
        return [m["name"].split("/", 1)[-1] for m in data.get("models", []) if "generateContent" in m.get("supportedGenerationMethods", [])]
    if cfg["provider"] == "anthropic":
        data = _get(_base(cfg) + "/models?limit=100", {"x-api-key": cfg["key"], "anthropic-version": "2023-06-01"}, cfg["key"])
        return [m["id"] for m in data.get("data", [])]
    data = _get(_base(cfg) + "/models", {"Authorization": "Bearer " + cfg["key"]}, cfg["key"])
    return sorted(m["id"] for m in data.get("data", []))


def test() -> dict:
    """Prova breve con dati finti: verifica chiave, modello e ripristino."""
    _scope.set({"label": "Prova del collegamento", "seen": 0, "approved": True, "skip": True})
    reply = complete([{"role": "user", "content": "Rispondi solo con questo indirizzo, senza altro testo: 192.168.77.31"}],
                     max_tokens=60)
    return {"ok": True, "reply": reply["content"][:200]}
