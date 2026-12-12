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
CHOICES = [  # opzioni mostrate nell'interfaccia: (chiave, descrizione)
    ("names", "Nomi e cognomi"),
    ("hosts", "Nomi host e domini"),
    ("keep_known_hosts", "Lascia in chiaro i domini pubblici noti (google.com, microsoft.com...): aiuta l'IA a capire"),
    ("entropy", "Stringhe ad alta entropia (uid, token sconosciuti): più privacy, ma l'IA non può citare gli uid"),
    ("ids", "UUID e hash (MD5, SHA): più privacy, ma niente confronto con liste di malware"),
    ("dates", "Date (le sposta: attenzione, i confronti temporali diventano meno chiari)"),
    ("placeholders", "Segnaposto [IP_1], [HOST_2] al posto dei valori falsi"),
]
_lock = threading.RLock()
_memo: "OrderedDict[str, str]" = OrderedDict()
_last = deque(maxlen=6)  # ultime richieste inviate, già anonimizzate: servono all'utente per controllare
_engine = None


class CloudError(RuntimeError):
    pass


# ---------------------------------------------------------------- configurazione
def _defaults() -> dict:
    return {"enabled": False, "consent": False, "provider": "gemini", "model": "gemini-2.5-flash", "base": "",
            "key": "", "options": {}}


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


def active() -> bool:
    cfg = load()
    return bool(cfg["enabled"] and cfg["consent"] and cfg["key"])


def public(cfg: dict | None = None) -> dict:
    """Configurazione senza la chiave (solo se c'è e le ultime 4 cifre)."""
    cfg = cfg or load()
    key = cfg.get("key") or ""
    options = {**FORENSIC, **cfg.get("options", {})}
    return {"enabled": bool(cfg["enabled"] and cfg["consent"]), "consent": bool(cfg["consent"]),
            "provider": cfg["provider"], "model": cfg["model"], "base": cfg.get("base") or "",
            "key_set": bool(key), "key_tail": key[-4:] if len(key) >= 12 else "",
            "providers": {k: {"label": v["label"], "base": v["base"], "models": v["models"]} for k, v in PROVIDERS.items()},
            "choices": [{"key": k, "label": t, "on": bool(options.get(k))} for k, t in CHOICES],
            "active": active()}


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
    if isinstance(body.get("options"), dict):
        allowed = {k for k, _ in CHOICES}
        cfg["options"] = {k: bool(v) for k, v in body["options"].items() if k in allowed}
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
def _engine_get():
    global _engine
    if _engine is None:
        _engine = anonymizer.Anonymizer()
    return _engine


def options() -> dict:
    return {**anonymizer.DEFAULT_OPTS, **FORENSIC, **load().get("options", {})}


def reset() -> None:
    """Dimentica la corrispondenza originale ↔ falso (i falsi cambiano). Da fare se si cambiano le opzioni."""
    global _engine
    with _lock:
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
            result = _engine_get().run(text, options())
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
        return _engine_get().restore(text)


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
        return len(getattr(_engine_get().faker, "map", {}) or {})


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
    return out


def preview(text: str) -> dict:
    """Mostra come verrebbe inviato un testo, senza inviare nulla."""
    clean = anon(text[:20000])
    return {"anonymized": clean, "restored": restore(clean)}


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


def complete(messages: list[dict], tools=None, max_tokens: int = 1000, temperature: float = 0.2) -> dict:
    """Come ai.complete(): messaggi con valori VERI in ingresso, risposta con valori VERI in uscita."""
    cfg = load()
    if not (cfg["enabled"] and cfg["consent"] and cfg["key"]):
        raise CloudError("Motore cloud non attivo")
    safe = anon_messages(messages)
    size = sum(len(m.get("content") or "") for m in safe)
    _last.appendleft({"quando": time.strftime("%H:%M:%S"), "servizio": cfg["provider"], "modello": cfg["model"],
                      "caratteri": size, "messaggi": [{"ruolo": m["role"], "testo": (m.get("content") or "")[:6000]} for m in safe[-4:]]})
    msg = CALLERS[cfg["provider"]](cfg, safe, tools, max_tokens, temperature)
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
    reply = complete([{"role": "user", "content": "Rispondi solo con questo indirizzo, senza altro testo: 192.168.77.31"}],
                     max_tokens=60)
    return {"ok": True, "reply": reply["content"][:200]}
