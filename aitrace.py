"""Traccia su file di ciò che l'IA fa: domanda, dati raccolti dall'app, strumenti chiamati, ogni chiamata al modello
(tempi, dimensione del prompt, risposta) e risposta finale. Serve a capire PERCHÉ una risposta è lenta o povera.

Formato di lavoro: una riga JSON per evento in <analisi>/<job>/ai_trace.jsonl; `render_md` la trasforma in un
unico file Markdown leggibile (con una diagnosi automatica in testa) da consegnare a chi deve rivedere il sistema.
Il file contiene dati della cattura (IP, URL, payload): password, token e cookie sono oscurati, ma va riletto prima di condividerlo."""
import contextvars
import json
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

FILE = "ai_trace.jsonl"
MAX_BYTES = 8_000_000          # oltre, si tengono solo le esecuzioni più recenti
KEEP_BYTES = 4_000_000
_lock = threading.Lock()
_run: contextvars.ContextVar = contextvars.ContextVar("aitrace_run", default=None)

SECRET_RE = re.compile(r"(?i)\b(password|passwd|pwd|pass|token|secret|api[_-]?key|authorization|cookie|set-cookie)(\s*[=:]\s*|\"\s*:\s*\")([^\s&\"';,]{2,})")
BASIC_RE = re.compile(r"(?i)\b(basic|bearer)\s+[A-Za-z0-9+/=._-]{8,}")


def redact(text) -> str:
    text = BASIC_RE.sub(lambda m: m[1] + " «omesso»", str(text))
    return SECRET_RE.sub(lambda m: f"{m[1]}{m[2]}«omesso»", text)


def _scrub(value):
    """Oscura i segreti in ogni testo dell'evento prima di scriverlo, qualunque campo lo contenga."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    return value


def clip(text, limit: int) -> str:
    text = redact(text)
    return text if len(text) <= limit else text[:limit] + f"\n… (+{len(text) - limit} caratteri non riportati)"


CHARS_PER_TOKEN = 2.3  # misurato su LM Studio con qwen3 su testo italiano pieno di IP e numeri (non 3,5 come per l'inglese)


def tokens(chars: int) -> int:
    return round(chars / CHARS_PER_TOKEN)


class Run:
    def __init__(self, directory: Path, kind: str, title: str):
        self.path = Path(directory) / FILE
        self.id = datetime.now(UTC).strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}"
        self.t0 = time.time()
        self.stage = ""
        self.last_prompt = ""
        self.kind, self.title = kind, title


def _write(run: Run, event: dict) -> None:
    line = json.dumps(_scrub({"run": run.id, "dt": round(time.time() - run.t0, 2), **event}), ensure_ascii=False, default=str)
    with _lock:
        try:
            run.path.parent.mkdir(parents=True, exist_ok=True)
            with run.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            if run.path.stat().st_size > MAX_BYTES:  # niente file infiniti: si scartano le esecuzioni più vecchie
                data = run.path.read_bytes()[-KEEP_BYTES:]
                data = data[data.find(b"\n") + 1:]
                run.path.write_bytes(data)
        except OSError:
            pass  # la traccia è un aiuto: non deve mai far fallire l'analisi


def begin(directory: Path, kind: str, title: str, **meta) -> Run:
    run = Run(directory, kind, title)
    _run.set(run)
    _write(run, {"k": "inizio", "tipo": kind, "titolo": clip(title, 300), "ts": datetime.now(UTC).isoformat(timespec="seconds"), **meta})
    return run


def step(kind: str, **data) -> None:
    run = _run.get()
    if run:
        if run.stage and "fase" not in data:
            data["fase"] = run.stage
        _write(run, {"k": kind, **data})


def stage(name: str) -> None:
    run = _run.get()
    if run:
        run.stage = name


def end(**data) -> None:
    run = _run.get()
    if run:
        _write(run, {"k": "fine", **data})
        _run.set(None)


def active() -> bool:
    return _run.get() is not None


def model_call(name: str, messages: list, extra: dict, out: dict | None, seconds: float, error: Exception | None = None) -> None:
    run = _run.get()
    if not run:
        return
    sizes = []
    for m in messages:
        n = len(str(m.get("content") or "")) + sum(len(str(c.get("function", {}).get("arguments", ""))) for c in (m.get("tool_calls") or []))
        sizes.append((m.get("role", "?"), n))
    tools_chars = len(json.dumps(extra.get("tools") or [], ensure_ascii=False))  # lo schema degli strumenti conta nel prompt a ogni chiamata
    chars = sum(n for _, n in sizes) + tools_chars
    last_user = next((str(m.get("content") or "") for m in reversed(messages) if m.get("role") == "user"), "")
    event = {"modello": name, "dur": round(seconds, 2), "prompt_car": chars, "prompt_tok_stimati": tokens(chars),
             "messaggi": sizes, "max_tokens": extra.get("max_tokens"), "strumenti_offerti": len(extra.get("tools") or []), "strumenti_car": tools_chars}
    if last_user and last_user != run.last_prompt:  # lo stesso testo non si ripete a ogni giro
        event["ultimo_messaggio_utente"] = clip(last_user, 7000)
        run.last_prompt = last_user
    if error is not None:
        event["errore"] = clip(f"{type(error).__name__}: {error}", 600)
    if out is not None:
        calls = out.get("tool_calls") or []
        event.update(finish=out.get("finish_reason"), usage=out.get("usage"),
                     risposta=clip(out.get("content") or "", 2500),
                     chiamate=[{"nome": c.get("function", {}).get("name"), "args": clip(c.get("function", {}).get("arguments", ""), 400)} for c in calls])
    step("modello", **event)


# ---------------------------------------------------------------- lettura

def read_runs(directory: Path) -> list[dict]:
    path = Path(directory) / FILE
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    runs: dict[str, dict] = {}
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        r = runs.setdefault(e.get("run", "?"), {"id": e.get("run", "?"), "events": []})
        r["events"].append(e)
    return list(runs.values())


def clear(directory: Path) -> None:
    with _lock:
        try:
            (Path(directory) / FILE).unlink()
        except OSError:
            pass


def diagnose(events: list[dict]) -> list[str]:
    """Osservazioni automatiche: dove va il tempo e cosa non ha funzionato."""
    calls = [e for e in events if e["k"] == "modello"]
    tools = [e for e in events if e["k"] == "strumento"]
    out = []
    end_ev = next((e for e in events if e["k"] == "fine"), None)
    total = (end_ev or events[-1])["dt"] if events else 0
    llm = sum(e.get("dur", 0) for e in calls)
    if calls:
        avg = sum(e["prompt_car"] for e in calls) / len(calls)
        slow = max(calls, key=lambda e: e.get("dur", 0))
        out.append(f"{len(calls)} chiamate al modello, {llm:.0f} s su {total:.0f} s totali ({(100 * llm / total) if total else 0:.0f}% del tempo è nel modello).")
        out.append(f"Prompt medio {avg:,.0f} caratteri (~{tokens(avg):,} token), massimo {max(e['prompt_car'] for e in calls):,}. "
                   "Su CPU o GPU piccola quasi tutto il tempo è la lettura del prompt: meno testo = risposta più rapida.".replace(",", "."))
        schema = max(e.get("strumenti_car", 0) for e in calls)
        if schema:
            out.append(f"Lo schema degli strumenti pesa {schema:,} caratteri (~{tokens(schema):,} token) e viene rinviato a ogni chiamata.".replace(",", "."))
        for e in calls:
            m = re.search(r"\((\d+) token\) e la richiesta ne richiede (\d+)", e.get("errore") or "")
            if m:
                out.append(f"Contesto del modello {m[1]} token, richiesti {m[2]}: {e['prompt_car'] / int(m[2]):.2f} caratteri per token (stima usata dall'app: {CHARS_PER_TOKEN}).")
                break
        out.append(f"Chiamata più lenta: {slow.get('dur', 0):.0f} s ({slow['prompt_car']:,} caratteri in ingresso, fase «{slow.get('fase') or '-'}»).".replace(",", "."))
        cut = [e for e in calls if e.get("finish") == "length"]
        if cut:
            out.append(f"{len(cut)} risposta/e interrotte per limite di token (finish_reason=length): il modello avrebbe scritto di più.")
        err = [e for e in calls if e.get("errore")]
        if err:
            out.append(f"{len(err)} chiamate in errore: " + " | ".join(dict.fromkeys(e["errore"][:140] for e in err)))
        slow_err = [e for e in err if "non ha risposto" in e["errore"] or "timed out" in e["errore"]]
        if slow_err:
            out.append(f"TIMEOUT: {len(slow_err)} chiamata/e senza risposta dopo {slow_err[0].get('dur', 0):.0f} s con ~{slow_err[0]['prompt_tok_stimati']:,} token in ingresso: "
                       "il tempo è la lettura del prompt, non la scrittura della risposta.".replace(",", "."))
        no_tool = [e for e in calls if not e.get("chiamate")]
        if len(calls) > 1 and tools and len(no_tool) == 1:
            out.append("Il modello ha chiamato strumenti prima di rispondere: se i dati già raccolti erano sufficienti questi giri sono tempo perso.")
    if tools:
        empty = [e for e in tools if e.get("vuoto")]
        out.append(f"{len(tools)} chiamate a strumenti ({sum(e.get('dur', 0) for e in tools):.1f} s), {len(empty)} senza risultati utili"
                   + (": " + ", ".join(sorted({e['nome'] for e in empty})) if empty else "") + ".")
    pack = next((e for e in events if e["k"] == "dati_raccolti"), None)
    if pack:
        out.append(f"L'app ha allegato {pack.get('car', 0)} caratteri di dati già correlati ({', '.join(pack.get('voci') or []) or 'nessuna voce'}).")
    elif any(e["k"] == "domanda" for e in events):
        out.append("Nessun dato pre-raccolto per questa domanda: il modello ha dovuto cercare da solo.")
    for e in events:
        if e["k"] == "nota" and e.get("tipo") in ("riprova_rifiuto", "continuazione", "risposta_forzata", "contesto_ridotto"):
            out.append("Evento: " + e.get("testo", e["tipo"]))
        if e["k"] == "verifica" and (e.get("ip") or e.get("id")):
            out.append("ATTENZIONE: la risposta cita " + ", ".join(filter(None, [("IP non presenti nei dati: " + ", ".join(e["ip"])) if e.get("ip") else "",
                                                                                 ("ID problema inesistenti: " + ", ".join(e["id"])) if e.get("id") else ""])) + ".")
    return out or ["Nessun dato sufficiente per una diagnosi."]


def _fence(text) -> str:
    return "````\n" + str(text).replace("````", "'''' ") + "\n````"


def render_md(directory: Path, which: str = "ultima", name: str = "") -> str:
    runs = read_runs(directory)
    if which not in ("tutte", "ultima"):
        runs = [r for r in runs if r["id"] == which]
    elif which == "ultima":
        runs = runs[-1:]
    else:
        runs = runs[-12:]
    head = [f"# Traccia dell'IA — {name or Path(directory).name}", "",
            "> Questo file elenca, per ogni domanda o analisi, cosa l'app ha raccolto, quali strumenti ha usato il modello, quanto è durata ogni chiamata e cosa ha risposto.",
            "> Contiene dati della cattura (IP, URL, testi dei payload). Password, token e cookie sono oscurati automaticamente, ma rileggilo prima di condividerlo.", ""]
    if not runs:
        return "\n".join(head + ["_Nessuna traccia registrata: fai una domanda alla chat o avvia l'analisi IA._"])
    out = head
    for r in runs:
        ev = r["events"]
        start = next((e for e in ev if e["k"] == "inizio"), ev[0])
        fine = next((e for e in ev if e["k"] == "fine"), None)
        out += [f"## Esecuzione {r['id']} — {start.get('tipo', '?')}: {start.get('titolo', '')}", ""]
        meta = {k: v for k, v in start.items() if k not in ("run", "dt", "k", "titolo", "tipo")}
        out += [f"- {k}: {v}" for k, v in meta.items()]
        out += [f"- durata totale: {fine['dt']:.1f} s" if fine else "- (esecuzione non terminata o interrotta)", "", "### Diagnosi automatica", ""]
        out += [f"- {line}" for line in diagnose(ev)]
        out += ["", "### Sequenza", ""]
        n = 0
        for e in ev:
            k, at = e["k"], f"+{e['dt']:.1f}s"
            fase = f" · {e['fase']}" if e.get("fase") else ""
            if k in ("inizio", "fine"):
                continue
            n += 1
            if k == "domanda":
                out += [f"**{n}. DOMANDA** ({at})", "", _fence(e.get("testo", "")), ""]
                if e.get("focus"):
                    out += [f"Problema in esame: {e['focus']}", ""]
            elif k == "intenti":
                out += [f"**{n}. Intenti riconosciuti** ({at}): " + (", ".join(f"{a}={b}" for a, b in e.items() if a not in ("k", "run", "dt", "fase")) or "nessuno"), ""]
            elif k == "dati_raccolti":
                out += [f"**{n}. Dati già raccolti dall'app** ({at}): {e.get('car', 0)} caratteri; voci: {', '.join(e.get('voci') or []) or 'nessuna'}", "",
                        _fence(clip(e.get("testo", ""), 5000)), ""]
            elif k == "contesto":
                out += [f"**{n}. Contesto di sistema** ({at}): {e.get('car', 0)} caratteri (~{tokens(e.get('car', 0))} token); "
                        f"problemi mostrati {e.get('problemi_mostrati', '?')} su {e.get('problemi_totali', '?')}; strumenti offerti: {', '.join(e.get('strumenti') or [])}", ""]
                if e.get("testo"):
                    out += ["<details><summary>testo del contesto</summary>", "", _fence(e["testo"]), "", "</details>", ""]
            elif k == "modello":
                out += [f"**{n}. Chiamata al modello**{fase} ({at}): {e.get('dur', 0):.1f} s · prompt {e.get('prompt_car', 0)} car (~{e.get('prompt_tok_stimati', 0)} token) · "
                        f"max_tokens {e.get('max_tokens')} · finish={e.get('finish')} · usage={e.get('usage')}"]
                if e.get("errore"):
                    out += [f"  - ERRORE: {e['errore']}"]
                if e.get("messaggi"):
                    out += ["  - messaggi: " + ", ".join(f"{r_}:{c}" for r_, c in e["messaggi"])]
                if e.get("ultimo_messaggio_utente"):
                    out += ["", "  Ultimo messaggio inviato (dati inclusi):", "", _fence(e["ultimo_messaggio_utente"])]
                for c in e.get("chiamate") or []:
                    out += [f"  - chiede lo strumento `{c['nome']}` con {c['args']}"]
                if e.get("risposta"):
                    out += ["", "  Risposta del modello:", "", _fence(e["risposta"])]
                out += [""]
            elif k == "strumento":
                out += [f"**{n}. Strumento `{e.get('nome')}`**{fase} ({at}): {e.get('dur', 0):.2f} s · argomenti {e.get('args')} · "
                        f"risultato {e.get('car', 0)} caratteri" + (" · **VUOTO**" if e.get("vuoto") else ""), "", _fence(e.get("risultato", "")), ""]
            elif k == "nota":
                out += [f"**{n}. Nota** ({at}): {e.get('testo', '')}", ""]
            elif k == "fase":
                out += [f"**{n}. Fase «{e.get('nome')}»** ({at})" + (f": {e.get('testo')}" if e.get("testo") else ""), ""]
                if e.get("ingresso"):
                    out += ["  Dati in ingresso:", "", _fence(e["ingresso"]), ""]
                if e.get("uscita"):
                    out += ["  Risultato:", "", _fence(e["uscita"]), ""]
            elif k == "verifica":
                out += [f"**{n}. Verifica automatica** ({at}): IP non presenti nei dati: {e.get('ip') or 'nessuno'}; ID inesistenti: {e.get('id') or 'nessuno'}", ""]
            elif k == "risposta":
                out += [f"**{n}. RISPOSTA FINALE** ({at}) — tempi {e.get('tempi')}", "", _fence(e.get("testo", "")), ""]
            elif k == "errore":
                out += [f"**{n}. ERRORE** ({at}): {e.get('testo')}", ""]
            else:
                out += [f"**{n}. {k}** ({at}): {json.dumps({a: b for a, b in e.items() if a not in ('k', 'run', 'dt')}, ensure_ascii=False, default=str)[:600]}", ""]
        out += ["---", ""]
    return "\n".join(out)
