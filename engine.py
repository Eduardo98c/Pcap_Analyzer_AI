"""PCAP -> Zeek (tutti i log) + indice pacchetti -> DuckDB.

Uso:  python engine.py cattura.pcap [-o analisi] [--no-zeek]
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import duckdb

import reader

ZEEK_IMAGE = os.getenv("ZEEK_IMAGE", "zeek/zeek:latest")

# Si copia il PCAP dentro il container e si scrivono i log lì: il disco
# condiviso Windows/Docker è lento. Script fisso, nessun nome utente dentro.
ZEEK_SCRIPT = (
    "set -e; mkdir /tmp/z; cp /data/input.pcap /tmp/input.pcap; cd /tmp/z; "
    "zeek -C -r /tmp/input.pcap LogAscii::use_json=T; "
    "find . -name '*.log' -exec cp {} /out/ \\;"
)


def find_tshark() -> str:
    for candidate in (os.getenv("TSHARK_PATH"), shutil.which("tshark"),
                      r"C:\Program Files\Wireshark\tshark.exe"):
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("tshark non trovato: installa Wireshark o imposta TSHARK_PATH")


def run_zeek(pcap: Path, log_dir: Path) -> float:
    start = time.perf_counter()
    cmd = ["docker", "run", "--rm", "--network", "none",
           "--mount", f"type=bind,source={pcap},target=/data/input.pcap,readonly",
           "--mount", f"type=bind,source={log_dir},target=/out",
           ZEEK_IMAGE, "sh", "-c", ZEEK_SCRIPT]
    res = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if res.returncode != 0:
        raise RuntimeError(f"Zeek fallito: {res.stderr.strip()[-1500:]}")
    return time.perf_counter() - start


def build_index(pcap: Path, work: Path, progress=lambda f: None) -> tuple[int, str]:
    """Indice pacchetti in packets.duckdb. Compare solo quando è completo."""
    tsv, tmp, final = work / "packets.tsv", work / "packets.tmp", work / "packets.duckdb"
    tmp.unlink(missing_ok=True)
    final.unlink(missing_ok=True)
    count, warning = reader.write_index(pcap, tsv, progress)
    columns = ", ".join(f"'{n}': '{t}'" for n, t in reader.COLUMNS.items())
    with duckdb.connect(str(tmp)) as db:
        db.execute(f"CREATE TABLE packets AS SELECT * FROM read_csv(?, delim='\\t', header=false, "
                   f"quote='', escape='', auto_detect=false, columns={{{columns}}})", [str(tsv)])
    tmp.replace(final)
    tsv.unlink()
    return count, warning


def build_zeek(pcap: Path, work: Path) -> dict[str, int]:
    """Esegue Zeek e carica i log in zeek.duckdb."""
    log_dir = work / "zeek"
    tmp, final = work / "zeek.tmp", work / "zeek.duckdb"
    shutil.rmtree(log_dir, ignore_errors=True)
    log_dir.mkdir(parents=True)
    tmp.unlink(missing_ok=True)
    final.unlink(missing_ok=True)
    run_zeek(pcap, log_dir)
    with duckdb.connect(str(tmp)) as db:
        counts = load_zeek_logs(db, log_dir)
    tmp.replace(final)
    return counts


def load_zeek_logs(db: duckdb.DuckDBPyConnection, log_dir: Path) -> dict[str, int]:
    """Ogni <nome>.log JSON diventa la tabella zeek_<nome>."""
    counts = {}
    for log in sorted(log_dir.glob("*.log")):
        if log.stat().st_size == 0:
            continue
        table = "zeek_" + "".join(c if c.isalnum() else "_" for c in log.stem)
        db.execute(f'CREATE TABLE "{table}" AS SELECT * FROM read_json(?, '
                   "format='newline_delimited', sample_size=-1)", [str(log)])
        counts[table] = db.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
    return counts


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze(pcap: Path, out_root: Path, use_zeek: bool = True, notify=lambda **kw: None,
            digest: str = "") -> dict:
    """notify(...) riceve gli aggiornamenti: Zeek è consultabile appena finisce."""
    pcap = pcap.resolve()
    if not pcap.is_file():
        raise RuntimeError(f"File non trovato: {pcap}")
    total = time.perf_counter()
    digest = digest or sha256(pcap)
    work = (out_root / digest[:16]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    report = {"sha256": digest, "folder": str(work), "warnings": [], "zeek_tables": {}}
    notify(sha256=digest, index="in corso", zeek="in corso" if use_zeek else "saltato")

    def index_stage():
        start = time.perf_counter()
        try:
            report["packets"], warning = build_index(
                pcap, work, lambda f: notify(progress=round(f * 100)))
            if warning:
                report["warnings"].append(warning)
            report["index_s"] = time.perf_counter() - start
            notify(index="pronto", packets=report["packets"], index_s=report["index_s"])
        except Exception as exc:  # il job deve sempre chiudersi con uno stato
            report["warnings"].append(f"Indice fallito: {exc}")
            notify(index="errore")

    def zeek_stage():
        start = time.perf_counter()
        try:
            report["zeek_tables"] = build_zeek(pcap, work)
            report["zeek_s"] = time.perf_counter() - start
            notify(zeek="pronto", zeek_tables=report["zeek_tables"], zeek_s=report["zeek_s"])
        except Exception as exc:
            report["warnings"].append(str(exc))
            notify(zeek="errore")

    with ThreadPoolExecutor(max_workers=2) as pool:
        if use_zeek:
            pool.submit(zeek_stage)
        else:
            (work / "zeek.duckdb").unlink(missing_ok=True)
        pool.submit(index_stage)
    report["total_s"] = time.perf_counter() - total
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Analizza un PCAP")
    ap.add_argument("pcap", type=Path)
    ap.add_argument("-o", "--out", type=Path, default=Path("analisi"))
    ap.add_argument("--no-zeek", action="store_true", help="solo indice pacchetti")
    args = ap.parse_args()
    try:
        r = analyze(args.pcap, args.out, not args.no_zeek)
    except (RuntimeError, OSError) as exc:
        print(f"ERRORE: {exc}", file=sys.stderr)
        return 1
    print(f"SHA-256   {r['sha256']}\nPacchetti {r.get('packets', 0):,}")
    for table, n in r["zeek_tables"].items():
        print(f"  {table:<22}{n:>10,}")
    for key, label in (("index_s", "Indice"), ("zeek_s", "Zeek"), ("total_s", "Totale")):
        if key in r:
            print(f"{label:<8}{r[key]:8.1f} s")
    print(f"Cartella  {r['folder']}")
    for w in r["warnings"]:
        print(f"ATTENZIONE: {w}", file=sys.stderr)
    return 2 if r["warnings"] else 0


if __name__ == "__main__":
    sys.exit(main())
