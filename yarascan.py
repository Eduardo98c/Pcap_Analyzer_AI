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
DEFAULTS = {"enabled": False, "max_mb": 64, "total_mb": 1024}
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


_cache: dict = {"sig": None, "rules": None, "errors": [], "files": []}
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}


def rule_files() -> list[Path]:
    if not RULES_DIR.is_dir():
        return []
    return sorted(p for p in RULES_DIR.rglob("*") if p.is_file() and p.suffix.lower() in (".yar", ".yara") and p.stat().st_size < 5 * MB)


def compile_rules() -> dict:
    """Compila ogni file separatamente: una regola rotta viene segnalata per nome e non blocca le altre."""
    files = rule_files()
    sig = hashlib.sha1("|".join(f"{p}:{p.stat().st_mtime_ns}:{p.stat().st_size}" for p in files).encode()).hexdigest()[:12]
    if _cache["sig"] == sig and _cache["rules"] is not None:
        return _cache
    errors, good = [], {}
    if yara is None:
        _cache.update(sig=sig, rules=None, errors=["Modulo yara-python non installato: pip install yara-python"], files=[p.name for p in files])
        return _cache
    for p in files:
        try:
            yara.compile(filepath=str(p), externals=EXTERNALS)
            good[f"r{len(good)}_{p.stem}"[:60]] = str(p)
        except Exception as exc:
            errors.append(f"{p.name}: {str(exc)[:160]}")
    rules = yara.compile(filepaths=good, externals=EXTERNALS) if good else None
    _cache.update(sig=sig, rules=rules, errors=errors, files=[p.name for p in files], ok=len(good))
    return _cache


def status(cfg: dict) -> dict:
    c = compile_rules() if yara else {"errors": ["Modulo yara-python non installato: pip install yara-python"], "files": [p.name for p in rule_files()], "sig": None}
    return {**cfg, "installed": yara is not None, "rules_dir": str(RULES_DIR), "rule_files": c.get("files", []), "rules_ok": c.get("ok", 0) if yara else 0,
            "errors": c.get("errors", []), "signature": c.get("sig")}


def sniff(head: bytes) -> str:
    for magic, name in MAGIC:
        if head.startswith(magic):
            return name
    return ""


def safe_name(name: str) -> str:
    return re.sub(r"[^\w.\- ()\[\]]", "_", str(name))[:120] or "senza nome"


def scan_data(path: Path, cfg: dict, budget: list | None = None) -> dict:
    """Hash, dimensione e riscontri YARA di un file. Oltre il limite si leggono i primi max_mb e si segnala 'parziale'."""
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
    if budget is not None:
        budget[0] -= take
    out = {"name": safe_name(path.name), "size": size, "sha256": h.hexdigest(), "type": sniff(data[:16]), "partial": take < size, "scanned": take, "matches": []}
    comp = compile_rules()
    if comp["rules"] is None or not data:
        return out
    ext = path.suffix.lstrip(".").lower()[:10]
    try:
        hits = comp["rules"].match(data=data, timeout=30, externals={"filename": out["name"], "filepath": "", "extension": ext, "filetype": out["type"], "owner": ""})
    except Exception as exc:
        out["error"] = str(exc)[:160]
        return out
    for m in hits[:20]:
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
        shutil.rmtree(work, ignore_errors=True)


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


def problems(folder: Path) -> list[dict]:
    """Riscontri YARA come problemi (id Y1, Y2…), nello stesso formato delle regole."""
    import hashlib as _h
    out = []
    flows = load_results(folder)["flows"]
    for uid, entry in sorted(flows.items()):
        src, dst, first = entry.get("src"), entry.get("dst"), entry.get("first")
        for f in entry.get("files", []):
            for m in f.get("matches", []):
                n = len(out) + 1
                key = _h.sha1(f"yara|{uid}|{f['sha256']}|{m['rule']}".encode()).hexdigest()[:12]
                what = m["description"] or "Il contenuto del file corrisponde a una regola YARA."
                out.append({"id": f"Y{n}", "severity": m["severity"], "category": "File", "title": f"Regola YARA «{m['rule']}» sul file {f['name']}",
                            "meaning": f"{what} File di {f['size']} byte (sha256 {f['sha256'][:16]}…), trasferito via {f.get('protocol', '?')}"
                                       + (" (scansione parziale: file molto grande)" if f.get("partial") else "") + ". Riscontri: " + ("; ".join(m["strings"]) or "-"),
                            "action": "Non aprire il file. Cerca l'hash su un servizio di reputazione e verifica da dove è stato scaricato e chi lo ha ricevuto.",
                            "src": src, "dst": dst, "count": 1, "first": first, "last": first, "uids": [uid], "table": "zeek_conn", "search": uid,
                            "key": key, "yara": True})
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
