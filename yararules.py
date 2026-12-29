"""Set di regole YARA scaricabili da GitHub (solo repository pubblici elencati qui sotto), installati in yara_rules/set-<id>/.

Si scarica l'archivio zip del ramo, si tengono solo i file .yar/.yara della cartella indicata, e si scartano (contandoli) quelli che non
compilano (moduli mancanti, sintassi vecchia). Niente viene eseguito: sono testo che YARA compila. L'app non invia mai file all'IA cloud.
"""
from __future__ import annotations

import io
import json
import re
import shutil
import time
import urllib.request
import zipfile
from pathlib import Path

import yarascan

MAX_ZIP = 80 * 1024 * 1024
MAX_FILES = 4000
MAX_FILE = 5 * 1024 * 1024
SETS_FILE = yarascan.RULES_DIR / "sets.json"
ID_RX = re.compile(r"[a-z0-9][a-z0-9\-]{0,40}")


def _yr(repo, ref, path, extra=None):
    return {"repo": repo, "ref": ref, "path": path, **(extra or {})}


CATALOG = [
    {"id": "signature-base", "name": "Signature-Base (Neo23x0)", "summary": "Malware, webshell, APT, exploit e hacktool: il set più usato nelle analisi forensi (~750 file)",
     "license": "Detection Rule License 1.1", "size": "medio", **_yr("Neo23x0/signature-base", "master", "yara/")},
    {"id": "yararules-malware", "name": "Yara-Rules · malware", "summary": "Famiglie di malware (community)", "license": "GPL-2.0", "size": "medio",
     **_yr("Yara-Rules/rules", "master", "malware/")},
    {"id": "yararules-maldocs", "name": "Yara-Rules · documenti malevoli", "summary": "Office/PDF con macro o exploit", "license": "GPL-2.0", "size": "piccolo",
     **_yr("Yara-Rules/rules", "master", "maldocs/")},
    {"id": "yararules-webshells", "name": "Yara-Rules · webshell", "summary": "Webshell PHP/ASP/JSP", "license": "GPL-2.0", "size": "piccolo",
     **_yr("Yara-Rules/rules", "master", "webshells/")},
    {"id": "yararules-cve", "name": "Yara-Rules · exploit CVE", "summary": "Documenti e file che sfruttano CVE note", "license": "GPL-2.0", "size": "piccolo",
     **_yr("Yara-Rules/rules", "master", "cve_rules/")},
    {"id": "yararules-exploitkits", "name": "Yara-Rules · exploit kit", "summary": "Pagine e payload degli exploit kit", "license": "GPL-2.0", "size": "piccolo",
     **_yr("Yara-Rules/rules", "master", "exploit_kits/")},
    {"id": "yararules-email", "name": "Yara-Rules · email", "summary": "Email di phishing e allegati sospetti", "license": "GPL-2.0", "size": "piccolo",
     **_yr("Yara-Rules/rules", "master", "email/")},
    {"id": "reversinglabs", "name": "ReversingLabs", "summary": "Ransomware, backdoor, trojan, infostealer (~300 file)", "license": "MIT", "size": "medio",
     **_yr("ReversingLabs/reversinglabs-yara-rules", "develop", "yara/")},
    {"id": "bartblaze", "name": "Bartblaze", "summary": "Crimeware, ransomware, APT, hacktool, generiche", "license": "MIT", "size": "piccolo",
     **_yr("bartblaze/Yara-rules", "master", "rules/")},
    {"id": "elastic", "name": "Elastic Protections", "summary": "Regole di Elastic Security (oltre 1000 file: la compilazione è lenta)", "license": "Elastic License 2.0 (uso non commerciale/interno)",
     "size": "grande", **_yr("elastic/protections-artifacts", "main", "yara/rules/")},
]
BY_ID = {c["id"]: c for c in CATALOG}


def folder(set_id: str) -> Path:
    return yarascan.RULES_DIR / f"set-{set_id}"


def load_sets() -> dict:
    try:
        return json.loads(SETS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_sets(data: dict) -> None:
    yarascan.RULES_DIR.mkdir(exist_ok=True)
    SETS_FILE.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def listing() -> list[dict]:
    inst = load_sets()
    return [{**{k: v for k, v in c.items() if k in ("id", "name", "summary", "license", "size", "repo")}, "installed": inst.get(c["id"])} for c in CATALOG]


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Pcap_Analyzer_AI"})
    with urllib.request.urlopen(req, timeout=60) as r:
        buf = io.BytesIO()
        while chunk := r.read(1 << 20):
            buf.write(chunk)
            if buf.tell() > MAX_ZIP:
                raise RuntimeError("Archivio troppo grande (oltre 80 MB): scaricamento interrotto")
        return buf.getvalue()


def _safe(parts: list[str]) -> bool:
    return bool(parts) and all(p and p not in (".", "..") and not p.startswith("/") and ":" not in p and "\\" not in p for p in parts)


def install_set(set_id: str, fetch=None) -> dict:
    fetch = fetch or _fetch
    c = BY_ID.get(set_id)
    if not c:
        raise ValueError("Set sconosciuto")
    url = f"https://codeload.github.com/{c['repo']}/zip/refs/heads/{c['ref']}"
    try:
        data = fetch(url)
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError(f"Download non riuscito da GitHub ({str(exc)[:160]}): serve internet") from exc
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise RuntimeError("Il file scaricato non è un archivio zip valido") from exc
    dest = folder(set_id)
    tmp = dest.with_name(dest.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    kept = skipped = 0
    errors: list[str] = []
    prefix = c["path"].strip("/") + "/"
    for info in zf.infolist():
        if info.is_dir() or not info.filename.lower().endswith((".yar", ".yara")):
            continue
        parts = info.filename.split("/")[1:]  # il primo livello è «repo-ramo»
        rel = "/".join(parts)
        if not _safe(parts) or not rel.startswith(prefix) or info.file_size > MAX_FILE:
            continue
        if kept + skipped >= MAX_FILES:
            errors.append(f"oltre {MAX_FILES} file: gli altri non sono stati letti")
            break
        sub = rel[len(prefix):]
        sub_parts = sub.split("/")
        sub_parts[-1] = re.sub(r"[^\w.\- ]", "_", sub_parts[-1])
        sub_parts = [re.sub(r"[^\w.\- ]", "_", x) or "_" for x in sub_parts]
        text = zf.read(info).decode("utf-8", errors="replace")
        if yarascan.yara is not None:
            try:
                yarascan.yara.compile(source=text, externals=yarascan.EXTERNALS)
            except Exception as exc:
                skipped += 1
                if len(errors) < 6:
                    errors.append(f"{sub}: {str(exc)[:100]}")
                continue
        out = tmp.joinpath(*sub_parts)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        kept += 1
    if not kept:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError("Nessun file di regole utilizzabile in questo set" + (f" ({skipped} non compilano: {errors[0]})" if errors else ""))
    shutil.rmtree(dest, ignore_errors=True)
    tmp.rename(dest)
    sets = load_sets()
    sets[set_id] = {"at": time.time(), "files": kept, "skipped": skipped, "errors": errors}
    save_sets(sets)
    yarascan._cache["sig"] = None
    return sets[set_id]


def delete_set(set_id: str) -> None:
    if not ID_RX.fullmatch(set_id):
        raise ValueError("Set non valido")
    shutil.rmtree(folder(set_id), ignore_errors=True)
    sets = load_sets()
    sets.pop(set_id, None)
    save_sets(sets)
    yarascan._cache["sig"] = None


# ---- operazione in background (una alla volta)
import threading

_lock = threading.Lock()
op: dict = {"status": "", "what": "", "error": "", "result": None, "secs": None, "started": 0.0}


def op_state() -> dict:
    return dict(op)


def start(what: str, fn, after=None) -> None:
    with _lock:
        if op["status"] == "in corso":
            raise RuntimeError("C'è già un download di regole in corso: attendi la fine")
        op.update(status="in corso", what=what, error="", result=None, secs=None, started=time.time())

    def run():
        try:
            op.update(result=fn())
            if after:
                op["what"] = what + " · compilo le regole…"
                after()
            op["status"] = "pronto"
        except Exception as exc:
            op.update(status="errore", error=str(exc)[:600])
        finally:
            op["secs"] = round(time.time() - op["started"], 1)
    threading.Thread(target=run, daemon=True).start()
