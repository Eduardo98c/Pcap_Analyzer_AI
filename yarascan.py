"""Analisi dei file trasferiti con regole YARA (opzionale, spenta di default).

Livelli: 1) elenco dei file visti da Zeek (gratis, senza estrarre nulla); 2) estrazione dei file di un flusso
con tshark (--export-objects) e scansione YARA; 3) scansione di tutti i flussi con file, in background.
I file estratti stanno in una cartella temporanea cancellata subito: restano solo hash, dimensione e riscontri.
Mai inviati a IA cloud: all'IA vanno solo metadati (nome, tipo, hash, regola).
"""
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

try:
    import yara  # type: ignore
except Exception:  # modulo assente: l'app funziona, solo senza YARA
    yara = None

ROOT = Path(__file__).parent
RULES_DIR = ROOT / "yara_rules"
MB = 1024 * 1024
DEFAULTS = {"enabled": False, "max_mb": 64, "total_mb": 1024, "off_files": [], "off_rules": []}
LIMITS = {"max_mb": (1, 512), "total_mb": (64, 8192)}
EXPORT_PROTOCOLS = ("http", "smb", "imf", "ftp-data", "tftp")
SEVERITIES = ("critica", "alta", "media", "bassa", "info")
RISKY = {"eseguibile": ("dosexec", "x-executable", "x-elf", "x-msdownload", "x-mach"), "script": ("script", "x-sh", "javascript", "x-php", "x-python", "powershell"),
         "documento": ("pdf", "msword", "ms-excel", "ms-powerpoint", "officedocument", "rtf", "vnd.ms-"), "archivio": ("zip", "rar", "x-7z", "gzip", "x-tar", "x-msi", "java-archive")}
UID = re.compile(r"[A-Za-z][A-Za-z0-9]{8,24}")
MAGIC = ((b"MZ", "eseguibile Windows (PE)"), (b"\x7fELF", "eseguibile Linux (ELF)"), (b"%PDF", "PDF"), (b"PK\x03\x04", "archivio ZIP/Office/JAR"),
         (b"\xd0\xcf\x11\xe0", "documento Office (OLE)"), (b"Rar!", "archivio RAR"), (b"7z\xbc\xaf", "archivio 7z"), (b"\x1f\x8b", "gzip"),
         (b"#!", "script"), (b"<?php", "script PHP"), (b"{\\rtf", "RTF"), (b"\xcf\xfa\xed\xfe", "eseguibile macOS"))


def available() -> bool:
    return yara is not None


def clean_config(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    out = dict(DEFAULTS)
    out["enabled"] = bool(raw.get("enabled", False))
    for k, (lo, hi) in LIMITS.items():
        try:
            out[k] = min(max(int(raw.get(k, DEFAULTS[k])), lo), hi)
        except (TypeError, ValueError):
            pass
    for k in ("off_files", "off_rules"):  # elenchi di nomi: file (percorso relativo) e regole ("file::regola")
        v = raw.get(k, [])
        out[k] = sorted({str(x)[:200] for x in v if isinstance(x, str)})[:5000] if isinstance(v, list) else []
    return out


def load_config(path: Path) -> dict:
    try:
        return clean_config(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return dict(DEFAULTS)


def save_config(path: Path, raw: dict) -> dict:
    cfg = clean_config({**load_config(path), **(raw if isinstance(raw, dict) else {})})
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return cfg


_cache: dict = {"sig": None, "rules": None, "errors": [], "inventory": {}}
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}


def rule_files() -> list[Path]:
    if not RULES_DIR.is_dir():
        return []
    return sorted(p for p in RULES_DIR.rglob("*") if p.is_file() and not p.is_symlink() and p.suffix.lower() in (".yar", ".yara") and p.stat().st_size < 5 * MB
                  and not any(x.endswith(".tmp") for x in p.relative_to(RULES_DIR).parts))


def rel(p: Path) -> str:
    return p.relative_to(RULES_DIR).as_posix()


def compile_rules(cfg: dict | None = None) -> dict:
    """Compila ogni file separatamente (una regola rotta è segnalata per nome e non blocca le altre) e salta i file disattivati.
    L'inventario elenca tutte le regole di ogni file, anche quelle spente."""
    cfg = cfg or DEFAULTS
    files = rule_files()
    off = set(cfg.get("off_files", []))
    sig = hashlib.sha1(("|".join(f"{p}:{p.stat().st_mtime_ns}:{p.stat().st_size}" for p in files) + "#" + ",".join(sorted(off))).encode()).hexdigest()[:12]
    if _cache["sig"] == sig:
        return _cache
    if yara is None:
        _cache.update(sig=sig, rules=None, errors=["Modulo yara-python non installato: pip install yara-python"],
                      inventory={rel(p): {"rules": [], "error": ""} for p in files}, ok=0)
        return _cache
    errors, good, inventory = [], {}, {}
    for p in files:
        name = rel(p)
        try:
            one = yara.compile(filepath=str(p), externals=EXTERNALS)
            info = []
            for r in one:
                meta = {str(k): v for k, v in (r.meta or {}).items()}
                info.append({"name": r.identifier, "description": str(meta.get("description", ""))[:160], "severity": str(meta.get("severity", "media")).lower(),
                             "tags": list(r.tags)[:4]})
            inventory[name] = {"rules": info, "error": ""}
            if name not in off:
                good[name] = str(p)
        except Exception as exc:
            inventory[name] = {"rules": [], "error": str(exc)[:160]}
            errors.append(f"{name}: {str(exc)[:160]}")
    rules = yara.compile(filepaths=good, externals=EXTERNALS) if good else None
    _cache.update(sig=sig, rules=rules, errors=errors, inventory=inventory, ok=len(good))
    return _cache


def status(cfg: dict) -> dict:
    c = compile_rules(cfg)
    off_rules = set(cfg["off_rules"])
    files = []
    for name, info in c["inventory"].items():
        rules = [{**r, "on": f"{name}::{r['name']}" not in off_rules} for r in info["rules"]]
        files.append({"file": name, "set": name.split("/")[0][4:] if name.startswith("set-") and "/" in name else "", "on": name not in cfg["off_files"], "error": info["error"], "rules": rules})
    active = sum(1 for f in files if f["on"] and not f["error"] for r in f["rules"] if r["on"])
    return {**cfg, "installed": yara is not None, "rules_dir": str(RULES_DIR), "files": files, "rules_ok": c.get("ok", 0), "rules_active": active,
            "rules_total": sum(len(f["rules"]) for f in files), "errors": c["errors"], "signature": c["sig"]}


def valid_rule_name(name: str) -> bool:
    return bool(re.fullmatch(r"[\w][\w .\-]{0,80}\.(yar|yara)", name)) and ".." not in name


def valid_rule_path(name: str) -> bool:
    """Nome semplice (file caricato a mano) oppure percorso dentro un set scaricato (set-<id>/sotto/cartella/file.yar)."""
    parts = name.split("/")
    return bool(re.fullmatch(r"[\w][\w .\-]{0,80}", parts[0].rsplit(".", 1)[0] if len(parts) == 1 else parts[0])) and all(
        re.fullmatch(r"[\w][\w .\-]{0,100}", x) and x not in ("..",) for x in parts) and name.lower().endswith((".yar", ".yara")) and (len(parts) == 1 or parts[0].startswith("set-"))


def add_rule_file(name: str, content: bytes) -> dict:
    """Carica un file di regole nella cartella (solo se si compila). Restituisce {'file', 'rules'} o solleva ValueError."""
    if yara is None:
        raise ValueError("yara-python non installato")
    if not valid_rule_name(name):
        raise ValueError("Nome non valido: usa lettere, numeri, spazi, punti, trattini ed estensione .yar o .yara")
    if len(content) > 2 * MB:
        raise ValueError("File troppo grande (massimo 2 MB)")
    try:
        text = content.decode("utf-8")
        compiled = yara.compile(source=text, externals=EXTERNALS)
    except UnicodeDecodeError:
        raise ValueError("Il file non è testo UTF-8")
    except Exception as exc:
        raise ValueError(f"Regole non valide: {str(exc)[:200]}")
    RULES_DIR.mkdir(exist_ok=True)
    (RULES_DIR / name).write_text(text, encoding="utf-8")
    _cache["sig"] = None
    return {"file": name, "rules": sum(1 for _ in compiled)}


def delete_rule_file(name: str) -> None:
    if not valid_rule_path(name) or not (RULES_DIR / name).is_file():
        raise ValueError("File non trovato")
    (RULES_DIR / name).unlink()
    _cache["sig"] = None


def sniff(head: bytes) -> str:
    for magic, name in MAGIC:
        if head.startswith(magic):
            return name
    return ""


def safe_name(name: str) -> str:
    return re.sub(r"[^\w.\- ()\[\]]", "_", str(name))[:120] or "senza nome"


def cleanup(path: Path, tries: int = 6) -> None:
    """Cancella una cartella temporanea. Su Windows l'antivirus può tenere un file per qualche istante (EICAR, malware): si riprova."""
    for i in range(tries):
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            return
        time.sleep(0.3)


def blocked_result(path: Path, exc: OSError) -> dict:
    """Il sistema operativo ha rifiutato di aprire il file (tipico di Windows Defender su un file riconosciuto come malevolo)."""
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    why = "Il sistema operativo ha impedito la lettura del file: di solito è l'antivirus che l'ha riconosciuto come malevolo e bloccato"
    return {"name": safe_name(path.name), "size": size, "sha256": "", "type": "", "partial": False, "scanned": 0, "blocked": True,
            "error": f"{why} ({str(exc)[:80]})", "matches": [{"rule": "Bloccato_dal_sistema", "namespace": "sistema", "tags": ["antivirus"], "severity": "alta",
                                                            "description": why, "strings": []}]}


def scan_data(path: Path, cfg: dict, budget: list | None = None) -> dict:
    """Hash, dimensione e riscontri YARA di un file. Oltre il limite si leggono i primi max_mb e si segnala 'parziale'."""
    try:
        size = path.stat().st_size
        limit = cfg["max_mb"] * MB
        take = min(size, limit)
        if budget is not None:
            take = min(take, max(budget[0], 0))
        with path.open("rb") as f:
            data = f.read(take)
        h = hashlib.sha256()
        if take < size:  # l'hash deve riguardare il file intero anche se la scansione è parziale
            with path.open("rb") as f:
                while chunk := f.read(4 * MB):
                    h.update(chunk)
        else:
            h.update(data)
    except OSError as exc:
        return blocked_result(path, exc)
    if budget is not None:
        budget[0] -= take
    out = {"name": safe_name(path.name), "size": size, "sha256": h.hexdigest(), "type": sniff(data[:16]), "partial": take < size, "scanned": take, "matches": []}
    return match_data(out, data, path.suffix, cfg)


def scan_bytes(data: bytes, name: str, cfg: dict) -> dict:
    """Come scan_data ma su dati già in memoria (nessun file su disco: utile ai test, e dove l'antivirus bloccherebbe il file)."""
    take = data[: cfg["max_mb"] * MB]
    out = {"name": safe_name(name), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "type": sniff(take[:16]), "partial": len(take) < len(data), "scanned": len(take), "matches": []}
    return match_data(out, take, Path(name).suffix, cfg)


def match_data(out: dict, data: bytes, suffix: str, cfg: dict) -> dict:
    comp = compile_rules(cfg)
    if comp["rules"] is None or not data:
        return out
    ext = suffix.lstrip(".").lower()[:10]
    try:
        hits = comp["rules"].match(data=data, timeout=30, externals={"filename": out["name"], "filepath": "", "extension": ext, "filetype": out["type"], "owner": ""})
    except Exception as exc:
        out["error"] = str(exc)[:160]
        return out
    off = set(cfg.get("off_rules", []))
    for m in [h for h in hits if f"{h.namespace}::{h.rule}" not in off][:20]:
        meta = {str(k): v for k, v in (m.meta or {}).items()}
        sev = str(meta.get("severity", "media")).lower()
        strings = []
        for s in (getattr(m, "strings", None) or [])[:3]:  # yara-python 4.3+: StringMatch; prima: tuple
            ident = getattr(s, "identifier", None) or (s[1] if isinstance(s, tuple) else "?")
            insts = getattr(s, "instances", None)
            sample = insts[0].matched_data[:40] if insts else (s[2][:40] if isinstance(s, tuple) else b"")
            strings.append(f"{ident}: {sample.decode('latin-1', 'replace')!r}"[:90])
        out["matches"].append({"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags)[:6], "severity": sev if sev in SEVERITIES else "media",
                               "description": str(meta.get("description", ""))[:200], "strings": strings})
    return out


def extract_and_scan(pcap: Path, tshark: str, cfg: dict, budget: list | None = None) -> dict:
    """Estrae i file di una mini cattura con tshark e li scansiona; cancella sempre i file estratti."""
    work = Path(tempfile.mkdtemp(prefix="pcapyara_"))
    files, notes = [], []
    try:
        for proto in EXPORT_PROTOCOLS:
            dest = work / proto
            dest.mkdir()
            try:
                subprocess.run([tshark, "-r", str(pcap), "-q", "--export-objects", f"{proto},{dest}"], capture_output=True, timeout=180, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                notes.append(f"{proto}: {str(exc)[:80]}")
                continue
            for p in sorted(dest.iterdir()):
                if not p.is_file() or p.is_symlink():
                    continue
                if budget is not None and budget[0] <= 0:
                    notes.append("tetto totale di scansione raggiunto")
                    return {"files": files, "notes": notes}
                res = scan_data(p, cfg, budget)
                res["protocol"] = proto
                files.append(res)
        return {"files": files, "notes": notes}
    finally:
        cleanup(work)


def risk_kind(mime: str, name: str = "") -> str:
    low = f"{mime} {name}".lower()
    for kind, keys in RISKY.items():
        if any(k in low for k in keys):
            return kind
    return ""


def uids_of(value) -> list[str]:
    return list(dict.fromkeys(UID.findall(str(value or ""))))[:6]


# ---- risultati su disco e problemi
def results_file(folder: Path) -> Path:
    return folder / "yara.json"


def load_results(folder: Path) -> dict:
    try:
        data = json.loads(results_file(folder).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and isinstance(data.get("flows"), dict) else {"flows": {}}
    except (OSError, ValueError):
        return {"flows": {}}


def save_results(folder: Path, data: dict) -> None:
    results_file(folder).write_text(json.dumps(data), encoding="utf-8")


def problems(folder: Path, cfg: dict | None = None) -> list[dict]:
    """Riscontri YARA come problemi (id Y1, Y2…), nello stesso formato delle regole.
    Un solo problema per file di un flusso, con tutte le regole che lo riguardano (gravità = la più alta): prima ce n'era uno per regola e lo stesso file ne generava decine."""
    import hashlib as _h
    out = []
    rank = {s: i for i, s in enumerate(SEVERITIES)}  # indice basso = più grave
    flows = load_results(folder)["flows"]
    for uid, entry in sorted(flows.items()):
        src, dst, first = entry.get("src"), entry.get("dst"), entry.get("first")
        for f in entry.get("files", []):
            ms = [m for m in f.get("matches", []) if not (cfg and (f"{m.get('namespace')}::{m['rule']}" in cfg["off_rules"] or m.get("namespace") in cfg["off_files"]))]
            if not ms:
                continue
            ms.sort(key=lambda m: (rank.get(m["severity"], len(rank)), m["rule"]))
            n = len(out) + 1
            key = _h.sha1(f"yara|{uid}|{f['sha256'] or f['name']}".encode()).hexdigest()[:12]
            names = [m["rule"] for m in ms]
            title = (f"Regola YARA «{names[0]}» sul file {f['name']}" if len(ms) == 1
                     else f"{len(ms)} regole YARA sul file {f['name']}: {', '.join(names[:3])}" + ("…" if len(names) > 3 else ""))
            detail = "\n".join(f"• {m['rule']} [{m['severity']}]: {m['description'] or 'corrispondenza con una regola YARA'}"
                               + (" — riscontri: " + "; ".join(m["strings"][:3]) if m["strings"] else "") for m in ms)
            out.append({"id": f"Y{n}", "severity": ms[0]["severity"], "category": "File", "title": title,
                        "meaning": f"Il contenuto del file corrisponde a {len(ms)} regola/e YARA. File di {f['size']} byte (sha256 {f['sha256'][:16]}…), trasferito via {f.get('protocol', '?')}"
                                   + (" (scansione parziale: file molto grande)" if f.get("partial") else "") + f".\n{detail}",
                        "action": "Non aprire il file. Cerca l'hash su un servizio di reputazione e verifica da dove è stato scaricato e chi lo ha ricevuto.",
                        "src": src, "dst": dst, "count": len(ms), "first": first, "last": first, "uids": [uid], "table": "zeek_conn", "search": uid,
                        "key": key, "yara": True, "rules": names})
    return out


def summary_text(res: dict, uid: str = "") -> str:
    files = res.get("files", [])
    if not files:
        return f"Flusso {uid}: nessun file estraibile (protocolli supportati: {', '.join(EXPORT_PROTOCOLS)})." + (" " + "; ".join(res.get("notes", [])) if res.get("notes") else "")
    lines = [f"Flusso {uid}: {len(files)} file"]
    for f in files[:15]:
        hit = "; ".join(f"{m['rule']} [{m['severity']}]" for m in f["matches"]) or "nessun riscontro YARA"
        lines.append(f"- {f['name']} ({f['size']} byte, {f['type'] or 'tipo ignoto'}, sha256 {f['sha256'][:16]}…{', PARZIALE' if f.get('partial') else ''}): {hit}")
    return "\n".join(lines)
