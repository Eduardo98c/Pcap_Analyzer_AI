"""Modalità «a livelli»: si carica solo ciò che serve (L2, L3, L4, L7 di base) e si applicano strumenti opzionali (Zeek, tshark, Suricata).

Il lavoro avviene nella stessa cartella delle analisi «complete» e usa gli stessi file e le stesse tabelle, così regole, schede e IA
funzionano in entrambe le modalità:
  <analisi>/<sha16>/packets.duckdb  tabelle base, l2, l3, l4, l7, packets (larga, compatibile), flows, webhits, wifi, tshark_pkts, suricata_alerts
  <analisi>/<sha16>/zeek.duckdb     log di Zeek (vuoto finché Zeek non viene applicato)
  <analisi>/<sha16>/layers.json     stato di livelli e strumenti (anche quali sono «persistenti»)

Un livello legge TUTTI i pacchetti (niente campionamento) ma scrive solo le colonne di quel livello. Quello che non è marcato
«persistente» viene scartato all'avvio successivo dell'app (cleanup).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import duckdb

import cancel
import reader
import webattacks
import wifi

LEVELS = ["L2", "L3", "L4", "L7"]
LABELS = {"L2": "Livello 2 · Ethernet, VLAN, ARP, Wi-Fi", "L3": "Livello 3 · IP, TTL, ICMP",
          "L4": "Livello 4 · porte, flag TCP, flussi", "L7": "Livello 7 · payload (posizione, impronta, entropia)"}
WHAT = {"L2": "MAC, tipo di frame, VLAN, ARP, Wi-Fi", "L3": "indirizzi IP, protocollo, TTL, ICMP",
        "L4": "porte, flag TCP, flussi ricostruiti", "L7": "lunghezza, primi byte, hash, entropia e testo del payload; attacchi web"}
BYTES_PER_PACKET = {"base": 40, "L2": 45, "L3": 50, "L4": 14, "L7": 150}  # stima per la memoria/disco
HEAD = 64
NO_L4 = {"tcp": "ip/6", "udp": "ip/17"}  # etichette dei pacchetti TCP/UDP quando il livello 4 non è caricato
TABLE_OF = {"L2": "l2", "L3": "l3", "L4": "l4", "L7": "l7"}
SCHEMA = {
    "base": {"frame": "BIGINT", "ts": "DOUBLE", "length": "INTEGER", "file_offset": "BIGINT", "caplen": "INTEGER", "linktype": "INTEGER"},
    "l2": {"frame": "BIGINT", "eth_src": "VARCHAR", "eth_dst": "VARCHAR", "ethertype": "INTEGER", "vlan": "INTEGER", "arp_op": "INTEGER",
           "arp_sha": "VARCHAR", "arp_spa": "VARCHAR", "arp_tpa": "VARCHAR"},
    "l3": {"frame": "BIGINT", "src_ip": "VARCHAR", "dst_ip": "VARCHAR", "transport": "VARCHAR", "ttl": "INTEGER", "icmp_type": "INTEGER", "icmp_code": "INTEGER"},
    "l4": {"frame": "BIGINT", "src_port": "INTEGER", "dst_port": "INTEGER", "tcp_flags": "INTEGER"},
    "l7": {"frame": "BIGINT", "payload_len": "INTEGER", "payload_head": "VARCHAR", "payload_sha": "VARCHAR", "entropy": "DOUBLE", "printable": "DOUBLE"},
}
# colonna di `packets` (stesso ordine di reader.COLUMNS) -> tabella di livello che la fornisce
SOURCE = {"src_ip": "l3", "dst_ip": "l3", "transport": "l3", "icmp_type": "l3", "icmp_code": "l3", "src_port": "l4", "dst_port": "l4", "tcp_flags": "l4",
          "arp_op": "l2", "arp_sha": "l2", "arp_spa": "l2", "arp_tpa": "l2", "eth_src": "l2", "eth_dst": "l2"}
file_lock = threading.RLock()
running: dict[str, dict] = {}  # job_id -> operazione in corso


# --------------------------------------------------------------------------- stato su disco
def state_path(work: Path) -> Path:
    return work / "layers.json"


def read_state(work: Path) -> dict:
    try:
        data = json.loads(state_path(work).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    data.setdefault("layers", {})
    data.setdefault("tools", {})
    return data


def write_state(work: Path, data: dict) -> None:
    with file_lock:
        tmp = state_path(work).with_suffix(".tmp")
        tmp.write_text(json.dumps(data, default=str), encoding="utf-8")
        tmp.replace(state_path(work))


def loaded(work: Path) -> list[str]:
    return [lv for lv, s in read_state(work)["layers"].items() if s.get("loaded")]


# --------------------------------------------------------------------------- lettura del pcap: un solo passaggio per i livelli richiesti
def _l2_extra(data: bytes, linktype: int):
    try:
        if linktype == 1:
            etype, pos = data[12] << 8 | data[13], 14
        elif linktype == 113:
            etype, pos = data[14] << 8 | data[15], 16
        else:
            return None, None
        vlan = None
        while etype in (0x8100, 0x88A8, 0x9100):
            vlan = (data[pos] << 8 | data[pos + 1]) & 0x0FFF
            etype, pos = data[pos + 2] << 8 | data[pos + 3], pos + 4
        return etype, vlan
    except IndexError:
        return None, None


def _ip_start(data: bytes, linktype: int):
    """(tipo, posizione dell'intestazione IP) o (None, 0)."""
    try:
        if linktype == 1:
            etype, pos = data[12] << 8 | data[13], 14
        elif linktype == 113:
            etype, pos = data[14] << 8 | data[15], 16
        elif linktype in (12, 101, 228, 229):
            etype, pos = (0x86DD if data[0] >> 4 == 6 else 0x0800), 0
        else:
            return None, 0
        while etype in (0x8100, 0x88A8, 0x9100):
            etype, pos = data[pos + 2] << 8 | data[pos + 3], pos + 4
        return etype, pos
    except IndexError:
        return None, 0


def l4_payload(data: bytes, linktype: int) -> bytes:
    """Dati sopra TCP/UDP (IPv4 e IPv6); vuoto se non c'è un payload o il pacchetto è un frammento non iniziale."""
    etype, pos = _ip_start(data, linktype)
    try:
        if etype == 0x0800:
            proto, ihl = data[pos + 9], (data[pos] & 0x0F) * 4
            if (data[pos + 6] & 0x1F) << 8 | data[pos + 7]:
                return b""
            total = data[pos + 2] << 8 | data[pos + 3]
            end = min(len(data), pos + total) if total >= ihl else len(data)
            pos += ihl
        elif etype == 0x86DD:
            proto, end = data[pos + 6], len(data)
            pos += 40
            while proto in (0, 43, 44, 51, 60):
                if proto == 44:
                    if (data[pos + 2] << 8 | data[pos + 3]) >> 3:
                        return b""
                    size = 8
                else:
                    size = (data[pos + 1] + 2) * 4 if proto == 51 else (data[pos + 1] + 1) * 8
                proto, pos = data[pos], pos + size
        else:
            return b""
        if proto == 6:
            return data[pos + (data[pos + 12] >> 4) * 4:end] if len(data) > pos + 12 else b""
        if proto == 17:
            return data[pos + 8:end]
    except IndexError:
        return b""
    return b""


_CLOG = [0.0] + [c * math.log2(c) for c in range(1, 4097)]  # c·log2(c) precalcolato: l'entropia diventa una somma di ricerche in tabella
_ASCII_HEAD = bytes(b if 32 <= b < 127 else 46 for b in range(256))
_PRINTABLE = bytes(range(32, 127)) + b"\t\n\r"


def _entropy(chunk: bytes) -> float:
    n = len(chunk)
    counts = Counter(chunk).values()
    if n <= 4096:
        return round(math.log2(n) - sum(map(_CLOG.__getitem__, counts)) / n, 2)
    return round(-sum(c / n * math.log2(c / n) for c in counts), 2)


def _head(payload: bytes) -> str:
    return payload[:HEAD].translate(_ASCII_HEAD).decode("ascii")


def scan(pcap: Path, levels: list[str], dest: Path, progress=lambda f: None, limit_bytes: int = 0, part: tuple | None = None) -> dict:
    """Un solo passaggio sul pcap: base.tsv sempre, più un file per ogni livello richiesto. limit_bytes>0: solo l'inizio (per le stime).
    part=(offset, primo pacchetto, quanti): legge solo quel blocco (usato dai processi paralleli, con la numerazione globale dei pacchetti)."""
    dest.mkdir(parents=True, exist_ok=True)
    want = set(levels)
    names = ["base"] + [TABLE_OF[lv] for lv in LEVELS if lv in want]
    # UTF-8 esplicito: su Windows il predefinito è cp1252 e DuckDB rifiuta il file («not utf-8 encoded»)
    handles = {n: (dest / f"{n}.tsv").open("w", newline="\n", encoding="utf-8", errors="replace", buffering=1 << 20) for n in names}
    wifi_out = (dest / "wifi.tsv").open("w", newline="\n", encoding="utf-8", errors="replace") if "L2" in want else None
    web_out = (dest / "web.tsv").open("w", newline="\n", encoding="utf-8", errors="replace") if "L7" in want else None
    size, count, web_hits, warning, last_off = max(pcap.stat().st_size, 1), (part[1] - 1 if part else 0), 0, "", 0
    start = time.perf_counter()
    w = {n: h.write for n, h in handles.items()}
    try:
        with contextlib.ExitStack() as stack:
            if part:
                source = reader.records_range(pcap, part[0], part[2])
            else:
                source = reader.records(stack.enter_context(pcap.open("rb", buffering=1 << 20)))
            for ts, length, offset, linktype, data in source:
                count += 1
                last_off = offset
                w["base"](f"{count}\t{ts:.9f}\t{length}\t{offset}\t{len(data)}\t{linktype}\n")
                fields = reader.decode(data, linktype)
                if "l2" in w:
                    etype, vlan = _l2_extra(data, linktype)
                    w["l2"]("\t".join("" if v is None else str(v) for v in (count, fields[12], fields[13], etype, vlan, fields[8], fields[9], fields[10], fields[11])) + "\n")
                    if wifi_out and linktype in wifi.LINKTYPES:
                        rec = wifi.record(data, linktype)
                        if rec:
                            wifi_out.write(wifi.tsv_line(count, ts, rec))
                if "l3" in w:
                    # ARP non è livello 3: i suoi indirizzi stanno nel livello 2 (altrimenti caricando solo L3 comparivano pacchetti ARP)
                    ip = (None, None, None) if fields[4] == "arp" else (fields[0], fields[1], fields[4])
                    w["l3"]("\t".join("" if v is None else str(v) for v in (count, ip[0], ip[1], ip[2], reader.ip_ttl(data, linktype), fields[6], fields[7])) + "\n")
                if "l4" in w:
                    w["l4"]("\t".join("" if v is None else str(v) for v in (count, fields[2], fields[3], fields[5])) + "\n")
                if "l7" in w:
                    payload = l4_payload(data, linktype) if fields[4] in ("tcp", "udp") else b""
                    if payload:
                        chunk = payload[:512]
                        printable = round(1 - len(chunk.translate(None, _PRINTABLE)) / len(chunk), 2)
                        ent = _entropy(chunk) if len(chunk) >= 16 else ""
                        w["l7"](f"{count}\t{len(payload)}\t{_head(payload)}\t{hashlib.sha1(payload).hexdigest()[:16]}\t{ent}\t{printable}\n")
                        if web_out and fields[4] == "tcp" and web_hits < webattacks.MAX_HITS and len(payload) > 20:
                            for ident, sample in webattacks.scan(payload, fields[3]):
                                web_out.write(webattacks.tsv_line(count, ts, fields[0], fields[1], fields[3], ident, sample))
                                web_hits += 1
                    else:
                        w["l7"](f"{count}\t0\t\t\t\t\n")
                if count % 100_000 == 0:
                    progress(offset / size)
                if limit_bytes and offset >= limit_bytes:
                    break
    except (reader.CaptureError, struct.error) as exc:
        if not count:
            raise
        warning = f"lettura interrotta dopo {count} pacchetti: {exc}"
    finally:
        for h in handles.values():
            h.close()
        for h in (wifi_out, web_out):
            if h:
                h.close()
    return {"packets": count - (part[1] - 1 if part else 0), "secs": time.perf_counter() - start, "warning": warning, "bytes_read": last_off, "web_hits": web_hits}


def workers() -> int:
    try:
        return max(1, min(int(os.getenv("PCAP_WORKERS") or (os.cpu_count() or 1)), 8))
    except ValueError:
        return 1


def scan_parallel(pcap: Path, levels: list[str], dest: Path, progress=lambda f: None, merge: bool = True) -> dict:
    """Come scan(), ma divide il file (pcap classico) in blocchi letti da più processi e riunisce i TSV nello stesso ordine: stesso risultato, tempo diviso per i core.
    Se il file non si può dividere (pcapng, pochi pacchetti) o i processi non partono, ripiega sul passaggio unico."""
    n = workers()
    chunks = reader.chunk_starts(pcap, n * 3) if n > 1 else None
    if not chunks:
        return scan(pcap, levels, dest, progress)
    import concurrent.futures
    dest.mkdir(parents=True, exist_ok=True)
    start = time.perf_counter()
    script = str(Path(__file__).with_name("layers_worker.py"))

    job = cancel.current()

    def run_part(i_chunk):
        i, chunk = i_chunk
        cancel.bind(job)  # i thread del pool non ereditano il legame con l'analisi
        arg = json.dumps({"pcap": str(pcap), "levels": levels, "dest": str(dest / f"part{i}"), "part": list(chunk)})
        out = cancel.run([sys.executable, script, arg], cwd=str(Path(__file__).parent))
        if out.returncode != 0:
            raise RuntimeError(out.stderr.strip()[-500:])
        return json.loads(out.stdout.strip().splitlines()[-1])
    try:
        results = [None] * len(chunks)
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
            futures = {pool.submit(run_part, (i, c)): i for i, c in enumerate(chunks)}
            for fut in concurrent.futures.as_completed(futures):
                results[futures[fut]] = fut.result()
                done += 1
                progress(done / len(chunks))
    except cancel.Cancelled:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except Exception:  # processi non avviabili (ambiente, antivirus…): si torna al passaggio unico, più lento ma identico
        shutil.rmtree(dest, ignore_errors=True)
        return scan(pcap, levels, dest, progress)
    names = ["base"] + [TABLE_OF[lv] for lv in LEVELS if lv in set(levels)]
    extra = [x for x, on in (("wifi", "L2" in levels), ("web", "L7" in levels)) if on]
    if merge:
        for name in names + extra:
            with (dest / f"{name}.tsv").open("wb") as out:
                for i in range(len(chunks)):
                    with (dest / f"part{i}" / f"{name}.tsv").open("rb") as src:
                        shutil.copyfileobj(src, out, 1 << 22)
        for i in range(len(chunks)):
            shutil.rmtree(dest / f"part{i}", ignore_errors=True)
    # senza riunire (caricamento dei livelli): DuckDB legge direttamente l'elenco dei blocchi in ordine, senza copiare decine di GB
    warns = [r["warning"] for r in results if r["warning"]]
    return {"packets": sum(r["packets"] for r in results), "secs": time.perf_counter() - start, "warning": warns[0] if warns else "",
            "bytes_read": pcap.stat().st_size, "web_hits": sum(r["web_hits"] for r in results)}



# --------------------------------------------------------------------------- costruzione delle tabelle
def tsv_files(dest: Path, name: str) -> list[str]:
    """I file di un livello: uno solo se riuniti, altrimenti i blocchi part0, part1… nell'ordine del pcap."""
    one = dest / f"{name}.tsv"
    if one.exists():
        return [str(one)]
    parts = sorted(dest.glob(f"part*/{name}.tsv"), key=lambda p: int(p.parent.name[4:]))
    return [str(p) for p in parts]


def tsv_size(dest: Path, name: str) -> int:
    return sum(Path(f).stat().st_size for f in tsv_files(dest, name))


def _create(db, name: str, tsv) -> None:
    files = tsv if isinstance(tsv, list) else [str(tsv)]
    cols = ", ".join(f"'{c}': '{t}'" for c, t in SCHEMA[name].items())
    db.execute(f'DROP TABLE IF EXISTS "{name}"')
    db.execute(f"CREATE TABLE \"{name}\" AS SELECT * FROM read_csv(?, delim='\\t', header=false, quote='', escape='', auto_detect=false, "
               f"columns={{{cols}}}, nullstr='')", [files])


def rebuild(db) -> None:
    """Tabella larga `packets` (stesse colonne e stesso ordine dell'indice classico): le colonne dei livelli non caricati sono NULL.
    Più la tabella dei flussi `flows` se c'è almeno il livello 3."""
    tabs = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
    if "base" not in tabs:
        db.execute("DROP TABLE IF EXISTS packets")
        db.execute("DROP TABLE IF EXISTS flows")
        return
    if "l3" in tabs:  # dati caricati prima di questa correzione: ARP non è IP
        db.execute("UPDATE l3 SET src_ip = NULL, dst_ip = NULL, transport = NULL WHERE transport = 'arp'")
    l2, l3 = "l2" in tabs, "l3" in tabs

    def ip_col(name, arp_col, plain):
        """ARP non è livello 3: i suoi indirizzi compaiono solo se il livello 2 è caricato."""
        if l2 and l3:
            return f"CASE WHEN l2.arp_op IS NOT NULL THEN {arp_col} ELSE {plain} END"
        if l2:
            return f"CASE WHEN l2.arp_op IS NOT NULL THEN {arp_col} END"
        return None  # solo L3 (o nessuno): la colonna viene da l3 così com'è
    l4 = "l4" in tabs

    def shown(col):
        """Senza il livello 4 «tcp»/«udp» non sono noti come tali: dall'IP si sa solo il numero di protocollo (6, 17), senza porte."""
        return col if l4 else f"CASE {col} WHEN 'tcp' THEN '{NO_L4['tcp']}' WHEN 'udp' THEN '{NO_L4['udp']}' ELSE {col} END"
    ip_expr = {"src_ip": ip_col("src_ip", "l2.arp_spa", "l3.src_ip"), "dst_ip": ip_col("dst_ip", "l2.arp_tpa", "l3.dst_ip"),
               "transport": ip_col("transport", "'arp'", shown("l3.transport")) or (shown("l3.transport") if l3 and not l4 else None)}
    cols = []
    for name, typ in reader.COLUMNS.items():
        if name in ("frame", "ts", "length", "file_offset", "caplen", "linktype"):
            cols.append(f"base.{name}")
        elif name in ip_expr and ip_expr[name]:
            cols.append(f"{ip_expr[name]} AS {name}")
        else:
            tab = SOURCE[name]
            cols.append(f"{tab}.{name}" if tab in tabs else f"NULL::{typ} AS {name}")
    joins = "".join(f" LEFT JOIN {t} ON {t}.frame = base.frame" for t in ("l2", "l3", "l4") if t in tabs)
    db.execute(f"CREATE OR REPLACE TABLE packets AS SELECT {', '.join(cols)} FROM base{joins} ORDER BY base.frame")
    if "l3" in tabs:
        port = "src_port" if "l4" in tabs else "NULL::INTEGER"
        dport = "dst_port" if "l4" in tabs else "NULL::INTEGER"
        flags = "coalesce(tcp_flags, 0)" if "l4" in tabs else "0"
        db.execute(f"""CREATE OR REPLACE TABLE flows AS
            SELECT src_ip, dst_ip, {port} AS src_port, {dport} AS dst_port, transport, min(ts) AS first_ts, max(ts) AS last_ts,
                   count(*) AS packets, sum(length) AS bytes,
                   count(*) FILTER (WHERE ({flags} & 18) = 2) AS syn, count(*) FILTER (WHERE ({flags} & 4) = 4) AS rst, count(*) FILTER (WHERE ({flags} & 1) = 1) AS fin
            FROM packets WHERE src_ip IS NOT NULL AND transport IN ('tcp', 'udp', 'ip/6', 'ip/17', 'icmp', 'icmpv6')
            GROUP BY src_ip, dst_ip, {port}, {dport}, transport""")
    else:
        db.execute("DROP TABLE IF EXISTS flows")
    if "webhits" not in tabs:
        db.execute("CREATE TABLE webhits (" + ", ".join(f"{n} {t}" for n, t in webattacks.COLUMNS.items()) + ")")


def _compact(path: Path) -> None:
    """DuckDB non restituisce lo spazio delle tabelle eliminate: si ricopia il database in un file nuovo, così scaricare un livello libera davvero disco."""
    new = path.with_suffix(".cmp")
    new.unlink(missing_ok=True)
    try:
        with duckdb.connect(":memory:") as db:
            db.execute(f"ATTACH '{path}' AS o (READ_ONLY)")
            db.execute(f"ATTACH '{new}' AS n")
            db.execute("COPY FROM DATABASE o TO n")
        if new.exists() and new.stat().st_size < path.stat().st_size:
            new.replace(path)
    except Exception:
        pass
    finally:
        new.unlink(missing_ok=True)
        path.with_suffix(".cmp.wal").unlink(missing_ok=True)


def _replace(tmp: Path, final: Path) -> None:
    """Sostituisce il file: su Windows può essere aperto da una richiesta in corso, quindi si riprova."""
    for attempt in range(40):
        try:
            tmp.replace(final)
            return
        except PermissionError:
            time.sleep(0.25)
    raise RuntimeError("packets.duckdb è in uso: riprova tra poco")


def memory() -> dict:
    """Memoria del processo (RSS) e, se si riesce, quella totale del PC."""
    out: dict = {"rss": 0, "total": 0}
    try:
        import psutil
        out["rss"] = psutil.Process().memory_info().rss
        out["total"] = psutil.virtual_memory().total
        out["available"] = psutil.virtual_memory().available
        return out
    except ImportError:
        pass
    try:
        if sys.platform.startswith("linux"):
            pages = int(Path("/proc/self/statm").read_text().split()[1])
            out["rss"] = pages * os.sysconf("SC_PAGE_SIZE")
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal"):
                    out["total"] = int(line.split()[1]) * 1024
                elif line.startswith("MemAvailable"):
                    out["available"] = int(line.split()[1]) * 1024
        elif sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            class PMC(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
            pmc = PMC()
            pmc.cb = ctypes.sizeof(PMC)
            # senza tipi espliciti l'handle a 64 bit viene troncato e la chiamata fallisce (si vedeva «0 B usati»)
            kernel, psapi = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("psapi", use_last_error=True)
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            if psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                out["rss"] = int(pmc.WorkingSetSize)

            class MS(ctypes.Structure):
                _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD), ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong), ("sullAvailExtendedVirtual", ctypes.c_ulonglong)]
            ms = MS()
            ms.dwLength = ctypes.sizeof(MS)
            kernel.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MS)]
            kernel.GlobalMemoryStatusEx(ctypes.byref(ms))
            out["total"], out["available"] = int(ms.ullTotalPhys), int(ms.ullAvailPhys)
    except Exception:
        pass
    return out


def memory_limit() -> int:
    """Tetto per i caricamenti (byte): LAYERS_MEM_LIMIT_MB, altrimenti il 60% della memoria del PC (0 = nessun tetto noto)."""
    env = os.getenv("LAYERS_MEM_LIMIT_MB")
    if env and env.isdigit():
        return int(env) * 1_000_000
    return int(memory().get("total", 0) * 0.6)


def estimate(pcap: Path, levels: list[str], work: Path | None = None, known_packets: int = 0) -> dict:
    """Tempo e dimensione attesi, misurati leggendo un campione dell'inizio del file."""
    import tempfile
    size = max(pcap.stat().st_size, 1)
    with tempfile.TemporaryDirectory(prefix="lv_est_") as tmp:
        r = scan(pcap, levels, Path(tmp), limit_bytes=min(size, 3_000_000))
    frac = min(1.0, max(r["bytes_read"], 1) / size) if r["bytes_read"] < size and r["packets"] else 1.0
    total_packets = int(r["packets"] / frac) if frac else r["packets"]
    secs = r["secs"] / frac
    if not known_packets:
        try:
            known_packets = reader.count_packets(pcap)
        except OSError:
            known_packets = 0
    if known_packets and r["packets"]:  # il numero reale di pacchetti si conosce già dall'apertura del file: l'estrapolazione dall'inizio può sbagliare del 20%
        total_packets, secs = known_packets, r["secs"] / r["packets"] * known_packets
    if known_packets and workers() > 1 and total_packets > 20_000:
        secs = secs / workers() * 1.15  # la lettura si divide fra i processi (con ~15% per riunire i blocchi e costruire le tabelle)
    per_packet = BYTES_PER_PACKET["base"] + sum(BYTES_PER_PACKET[lv] for lv in levels)
    return {"levels": levels, "packets": total_packets, "secs": round(secs, 1), "bytes": total_packets * per_packet,
            "sampled": frac < 1.0}


# --------------------------------------------------------------------------- carico e scarico dei livelli
_zeek_cache: dict = {}


def zeek_real(work: Path) -> dict | None:
    """Tabelle (con righe) realmente presenti in zeek.duckdb; {} se vuoto, None se non si riesce a leggere. Cache per (data, dimensione)."""
    path = work / "zeek.duckdb"
    try:
        stt = path.stat()
    except OSError:
        return {}
    key = (stt.st_mtime_ns, stt.st_size)
    hit = _zeek_cache.get(str(path))
    if hit and hit[0] == key:
        return hit[1]
    try:
        with duckdb.connect(str(path), read_only=True) as db:
            out = {t: db.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for (t,) in db.execute("SHOW TABLES").fetchall() if t.startswith("zeek_")}
    except Exception:
        return None
    _zeek_cache[str(path)] = (key, out)
    return out


def ensure_stub(work: Path) -> None:
    """Zeek vuoto: le schede e le regole che lo usano trovano zero tabelle (e lo dicono) invece di un errore."""
    work.mkdir(parents=True, exist_ok=True)
    stub = work / "zeek.duckdb"
    if not stub.exists():
        duckdb.connect(str(stub)).close()


def load(work: Path, pcap: Path, levels: list[str], progress=lambda f: None, notify=lambda **kw: None) -> dict:
    levels = [lv for lv in LEVELS if lv in levels]
    if not levels:
        raise ValueError("nessun livello indicato")
    final, tmp = work / "packets.duckdb", work / "packets.tmp"
    scratch = work / "lv_scan"
    shutil.rmtree(scratch, ignore_errors=True)
    t0 = time.perf_counter()
    try:
        result = scan_parallel(pcap, levels, scratch, progress, merge=False)
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)  # annullato o fallito: niente file temporanei, i livelli già caricati restano come prima
        raise
    cancel.check()
    t1 = time.perf_counter()
    tmp.unlink(missing_ok=True)
    if final.exists():
        _retry_os(lambda: shutil.copy2(final, tmp))
    stale: list[str] = []
    replaced = False  # si ricopia il database (_compact) solo se una tabella è stata sostituita o eliminata: aggiungerne di nuove non libera spazio
    with duckdb.connect(str(tmp)) as db:
        tabs = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
        replaced = any(TABLE_OF[lv] in tabs for lv in levels) or ("base" in tabs and result["packets"] != db.execute("SELECT count(*) FROM base").fetchone()[0])
        if "base" not in tabs or result["packets"] != db.execute("SELECT count(*) FROM base").fetchone()[0]:
            _create(db, "base", tsv_files(scratch, "base"))
            for lv in LEVELS:  # base nuova (file diverso o letto in modo diverso): i livelli già caricati non corrispondono più
                if lv not in levels and TABLE_OF[lv] in tabs:
                    db.execute(f'DROP TABLE IF EXISTS "{TABLE_OF[lv]}"')
                    stale.append(lv)
        for lv in levels:
            _create(db, TABLE_OF[lv], tsv_files(scratch, TABLE_OF[lv]))
        if "L2" in levels and tsv_size(scratch, "wifi"):
            wcols = ", ".join(f"'{n}': '{t}'" for n, t in wifi.COLUMNS.items())
            db.execute("DROP TABLE IF EXISTS wifi")
            db.execute(f"CREATE TABLE wifi AS SELECT * FROM read_csv(?, delim='\\t', header=false, quote='', escape='', auto_detect=false, columns={{{wcols}}}, ignore_errors=true)",
                       [tsv_files(scratch, "wifi")])
        if "L7" in levels:
            wb = ", ".join(f"'{n}': '{t}'" for n, t in webattacks.COLUMNS.items())
            db.execute("DROP TABLE IF EXISTS webhits")
            if tsv_size(scratch, "web"):
                db.execute(f"CREATE TABLE webhits AS SELECT * FROM read_csv(?, delim='\\t', header=false, quote='', escape='', auto_detect=false, columns={{{wb}}}, ignore_errors=true)",
                           [tsv_files(scratch, "web")])
            else:
                db.execute("CREATE TABLE webhits (" + ", ".join(f"{n} {t}" for n, t in webattacks.COLUMNS.items()) + ")")
        rebuild(db)
        rows = {lv: db.execute(f"SELECT count(*) FROM {TABLE_OF[lv]}").fetchone()[0] for lv in levels}
    shutil.rmtree(scratch, ignore_errors=True)
    if replaced:
        _compact(tmp)
    with file_lock:
        _replace(tmp, final)
    st = read_state(work)
    for lv in stale:
        st["layers"].setdefault(lv, {})["loaded"] = False
    for lv in levels:
        st["layers"][lv] = {**st["layers"].get(lv, {}), "loaded": True, "rows": rows[lv], "secs": round(t1 - t0, 1), "at": time.time(),
                            "persistent": st["layers"].get(lv, {}).get("persistent", False), "warning": result["warning"]}
    st["packets"] = result["packets"]
    st["web_hits"] = result["web_hits"] if "L7" in levels else st.get("web_hits", 0)
    write_state(work, st)
    notify(index="pronto", packets=result["packets"], index_s=round(t1 - t0, 1), layers_rev=time.time())
    return {"packets": result["packets"], "secs": round(time.perf_counter() - t0, 1), "rows": rows, "warning": result["warning"]}


def _retry_os(fn, what: str = "packets.duckdb"):
    """Su Windows il file può essere aperto da un'altra richiesta (PermissionError/WinError 32): si riprova per qualche secondo."""
    last = None
    for _ in range(40):
        try:
            return fn()
        except PermissionError as exc:
            last = exc
            time.sleep(0.25)
    raise RuntimeError(f"{what} è in uso da un'altra richiesta: riprova tra poco ({last})")


def unload(work: Path, levels: list[str], notify=lambda **kw: None) -> None:
    final, tmp = work / "packets.duckdb", work / "packets.tmp"
    st = read_state(work)
    for lv in levels:
        if lv in st["layers"]:
            st["layers"][lv]["loaded"] = False
            st["layers"][lv]["rows"] = 0
    if not final.exists():
        write_state(work, st)
        return
    tmp.unlink(missing_ok=True)
    _retry_os(lambda: shutil.copy2(final, tmp))
    drop_tools = False
    try:
        with duckdb.connect(str(tmp)) as db:
            for lv in levels:
                db.execute(f'DROP TABLE IF EXISTS "{TABLE_OF[lv]}"')
                if lv == "L2":
                    db.execute("DROP TABLE IF EXISTS wifi")
                if lv == "L7":
                    db.execute("DROP TABLE IF EXISTS webhits")
            left = [lv for lv in LEVELS if st["layers"].get(lv, {}).get("loaded")]
            if not left:
                for t in ("base", "packets", "flows", "webhits", "wifi", "tshark_pkts", "suricata_alerts"):
                    db.execute(f'DROP TABLE IF EXISTS "{t}"')
                drop_tools = True
            else:
                rebuild(db)
        if not left:
            tmp.unlink(missing_ok=True)
            _retry_os(lambda: final.unlink(missing_ok=True))
            notify(index="non caricato", packets=0, layers_rev=time.time())
        else:
            _compact(tmp)
            with file_lock:
                _replace(tmp, final)
            notify(layers_rev=time.time())
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    # lo stato si rilegge: nel frattempo può essere cambiato (strumenti applicati, persistenza) e non va sovrascritto con una copia vecchia
    fresh = read_state(work)
    for lv in levels:
        if lv in fresh["layers"]:
            fresh["layers"][lv]["loaded"] = False
            fresh["layers"][lv]["rows"] = 0
    if drop_tools:
        fresh["tools"].pop("tshark", None)
        fresh["tools"].pop("suricata", None)
    write_state(work, fresh)


def set_persistent(work: Path, names: list[str], value: bool) -> None:
    st = read_state(work)
    for n in names:
        if n in LEVELS:
            st["layers"].setdefault(n, {})["persistent"] = bool(value)
        elif n in st["tools"]:
            st["tools"][n]["persistent"] = bool(value)
    write_state(work, st)


def cleanup(work: Path) -> None:
    """All'avvio: scarta i livelli e gli strumenti non persistenti (la modalità a livelli non lascia dati a meno che tu lo chieda)."""
    st = read_state(work)
    drop = [lv for lv, s in st["layers"].items() if s.get("loaded") and not s.get("persistent")]
    if drop:
        unload(work, drop)
    st = read_state(work)
    if "zeek" in st["tools"] and not st["tools"]["zeek"].get("persistent"):
        (work / "zeek.duckdb").unlink(missing_ok=True)
        ensure_stub(work)
        st["tools"].pop("zeek", None)
        write_state(work, st)
    if "yara" in st["tools"] and not st["tools"]["yara"].get("persistent"):  # i riscontri YARA stanno in yara.json
        with contextlib.suppress(Exception):
            import yarascan
            yarascan.save_results(work.parent, {"flows": {}})
        st["tools"].pop("yara", None)
        write_state(work, st)
    # tshark e Suricata tengono i risultati in tabelle di packets.duckdb: se non sono «persistenti» vanno tolti anche quando i livelli restano
    st = read_state(work)
    gone = [t for t in ("tshark", "suricata") if t in st["tools"] and not st["tools"][t].get("persistent")]
    if gone:
        path = work / "packets.duckdb"
        if path.exists():
            with duckdb.connect(str(path)) as db:
                tables = {"tshark": "tshark_pkts", "suricata": "suricata_alerts"}
                for t in gone:
                    db.execute(f'DROP TABLE IF EXISTS "{tables[t]}"')
        for t in gone:
            st["tools"].pop(t, None)
        write_state(work, st)


def export_parquet(work: Path, folder: Path) -> list[str]:
    """Copia delle tabelle in Parquet compresso (leggibile da qualsiasi altro programma)."""
    out = []
    folder.mkdir(parents=True, exist_ok=True)
    for dbname in ("packets", "zeek"):
        path = work / f"{dbname}.duckdb"
        if not path.exists():
            continue
        with duckdb.connect(str(path), read_only=True) as db:
            for (t,) in db.execute("SHOW TABLES").fetchall():
                if db.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]:
                    dest = folder / f"{t}.parquet"
                    db.execute(f"COPY \"{t}\" TO '{str(dest).replace(chr(39), chr(39) * 2)}' (FORMAT parquet, COMPRESSION zstd)")
                    out.append(dest.name)
    return out


# --------------------------------------------------------------------------- strumenti
FLOWS_ONLY_SCRIPT = ("set -e; mkdir /tmp/z; cp /data/input.pcap /tmp/input.pcap; cd /tmp/z; "
                     "zeek -b -C -r /tmp/input.pcap base/protocols/conn base/frameworks/notice @ARGS@; find . -name '*.log' -exec cp {} /out/ \\;")
SURICATA_IMAGE = os.getenv("SURICATA_IMAGE", "jasonish/suricata:latest")
TOOLS = {
    "zeek": {"label": "Zeek", "levels": ["L3", "L4", "L7"], "requires": [], "cost": "alto (minuti su file grandi)",
             "what": "log di connessione e, con la preimpostazione «completo», dei protocolli applicativi (http, dns, ssl, file…); regole sui log",
             "options": {"preset": ["completo", "flussi"], "scope": "tutto il file oppure un host / intervallo di tempo (richiede L3)"}},
    "tshark": {"label": "tshark", "levels": ["L2", "L3", "L4", "L7"], "requires": ["L3"], "cost": "medio, solo su un sottoinsieme",
               "what": "campi decodificati (HTTP, DNS, TLS) di un host, flusso o intervallo", "options": {"scope": "host / intervallo di tempo / filtro di visualizzazione"}},
    "suricata": {"label": "Suricata", "levels": ["L3", "L4", "L7"], "requires": [], "cost": "alto",
                 "what": "allarmi a firma (regole ET Open, scaricate la prima volta e poi riusate) sul traffico IP; risultati nella scheda «Suricata»; nessun valore sul livello 2",
                 "options": {"update_rules": "scarica/aggiorna le regole (serve internet, solo per questo passaggio)"}},
    "yara": {"label": "YARA", "levels": ["L3", "L4", "L7"], "requires": [], "cost": "medio (dipende dal numero di file)",
             "what": "estrae i file trasferiti (da files.log di Zeek) e li scansiona con le regole YARA attive, scelte nella scheda «YARA»; i riscontri compaiono tra i Problemi (id Y…) e nella scheda File; i file estratti si cancellano subito",
             "options": {}},
}


_docker: dict = {"at": 0.0, "ok": False}


def docker_ok() -> bool:
    """Docker risponde? Il risultato vale 30 s (la verifica può essere lenta e la scheda Livelli si ridisegna spesso)."""
    if time.time() - _docker["at"] < 30:
        return _docker["ok"]
    try:
        ok = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, timeout=8).returncode == 0
    except Exception:
        ok = False
    _docker.update(at=time.time(), ok=ok)
    return ok


def tool_available(name: str) -> tuple[bool, str]:
    import engine
    if name == "zeek":
        return (docker_ok(), "Docker non risponde (Docker Desktop avviato?)")
    if name == "suricata":
        return (docker_ok(), "Docker non risponde (Docker Desktop avviato?)")
    if name == "yara":
        import yarascan
        return (yarascan.available(), "yara-python non è installato: pip install yara-python e riavvia l'app")
    if name == "tshark":
        try:
            engine.find_tshark()
            return True, ""
        except Exception as exc:
            return False, str(exc)
    return False, "strumento sconosciuto"


def tool_set(work: Path, name: str, **fields) -> None:
    st = read_state(work)
    st["tools"].setdefault(name, {}).update(fields)
    write_state(work, st)


def subset_frames(work: Path, scope: dict, limit: int = 3_000_000) -> list[tuple]:
    """Pacchetti (ts, length, offset, caplen, linktype) che rispondono a host / intervallo, dall'indice."""
    path = work / "packets.duckdb"
    if not path.exists():
        raise ValueError("per limitare a un host o a un intervallo serve almeno il livello 3 (o 2) caricato")
    where, args = [], []
    if scope.get("host"):
        where.append("(src_ip = ? OR dst_ip = ?)")
        args += [scope["host"], scope["host"]]
    if scope.get("start") is not None:
        where.append("ts >= ?")
        args.append(float(scope["start"]))
    if scope.get("end") is not None:
        where.append("ts <= ?")
        args.append(float(scope["end"]))
    with duckdb.connect(str(path), read_only=True) as db:
        if scope.get("host") and "l3" not in {r[0] for r in db.execute("SHOW TABLES").fetchall()}:
            raise ValueError("per limitare a un host serve il livello 3 caricato")
        rows = db.execute(f"SELECT ts, length, file_offset, caplen, linktype, frame FROM packets {'WHERE ' + ' AND '.join(where) if where else ''} "
                          f"ORDER BY frame LIMIT {int(limit)}", args).fetchall()
    return rows


def write_scope_pcap(pcap: Path, work: Path, scope: dict, dest: Path) -> tuple[Path, list[int]]:
    """Il pcap da dare allo strumento: l'originale, oppure un mini pcap con i soli pacchetti dell'ambito. Ritorna anche i numeri di frame originali."""
    if not any(scope.get(k) not in (None, "") for k in ("host", "start", "end")):
        return pcap, []
    rows = subset_frames(work, scope)
    if not rows:
        raise ValueError("nessun pacchetto nell'ambito indicato")
    reader.write_subset(pcap, [r[:5] for r in rows], dest)
    return dest, [r[5] for r in rows]


def run_zeek(work: Path, pcap: Path, options: dict, notify) -> dict:
    import engine
    scope = options.get("scope") or {}
    preset = options.get("preset", "completo")
    t0 = time.perf_counter()
    sub, frames = write_scope_pcap(pcap, work, scope, work / "scope.pcap")
    final, tmp = work / "zeek.duckdb", work / "zeek.tmp"
    info: dict = {}
    if sub == pcap and preset == "completo":
        counts = engine.build_zeek(pcap, work, None, info)
    else:
        log_dir = work / "zeek"
        shutil.rmtree(log_dir, ignore_errors=True)
        log_dir.mkdir(parents=True)
        tmp.unlink(missing_ok=True)
        script = engine.ZEEK_SCRIPT if preset == "completo" else FLOWS_ONLY_SCRIPT
        cmd = engine.docker_cmd(sub, log_dir, script)
        res = cancel.run(cmd)
        if res.returncode != 0:
            raise RuntimeError(f"Zeek fallito: {res.stderr.strip()[-1500:]}")
        with duckdb.connect(str(tmp)) as db:
            counts = engine.load_zeek_logs(db, [log_dir])
        with file_lock:
            _replace(tmp, final)
    shutil.rmtree(work / "zeek", ignore_errors=True)
    (work / "scope.pcap").unlink(missing_ok=True)
    notify(zeek="pronto", zeek_tables=counts, zeek_s=round(time.perf_counter() - t0, 1), layers_rev=time.time())
    return {"rows": sum(counts.values()), "tables": counts, "secs": round(time.perf_counter() - t0, 1), "preset": preset, "scope": scope}


TSHARK_FIELDS = ["frame.number", "frame.protocols", "http.host", "http.request.uri", "http.request.method", "http.response.code", "http.user_agent",
                 "dns.qry.name", "dns.qry.type", "tls.handshake.extensions_server_name", "ftp.request.command", "_ws.col.Info"]
TSHARK_COLUMNS = ["frame", "protocols", "http_host", "http_uri", "http_method", "http_code", "http_ua", "dns_qry", "dns_type", "tls_sni", "ftp_cmd", "info"]


def run_tshark(work: Path, pcap: Path, options: dict, notify) -> dict:
    import engine
    scope = options.get("scope") or {}
    t0 = time.perf_counter()
    sub, frames = write_scope_pcap(pcap, work, scope, work / "scope_tshark.pcap")
    cmd = [engine.find_tshark(), "-r", str(sub), "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    if options.get("filter"):
        cmd += ["-Y", str(options["filter"])[:300]]
    for f in TSHARK_FIELDS:
        cmd += ["-e", f]
    tsv = work / "tshark.tsv"
    seen = 0
    with tsv.open("w", newline="\n", encoding="utf-8") as out:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        cancel.register(proc)
        limit = int(options.get("limit") or 500_000)
        for line in proc.stdout:
            if seen % 2000 == 0 and cancel.is_cancelled():
                proc.kill()
                break
            v = line.rstrip("\n").split("\t")
            v += [""] * (len(TSHARK_FIELDS) - len(v))
            if frames:  # numero nel mini pcap -> numero nel pcap originale
                try:
                    v[0] = str(frames[int(v[0]) - 1])
                except (ValueError, IndexError):
                    continue
            v[-1] = v[-1][:200]
            out.write("\t".join(x.replace("\\", "/") for x in v) + "\n")
            seen += 1
            if seen >= limit:
                proc.kill()
                break
        proc.wait(timeout=60)
        cancel.unregister(proc)
        cancel.check()
    path, tmp = work / "packets.duckdb", work / "packets.tmp"
    if not path.exists():
        raise ValueError("per applicare tshark serve almeno il livello 3 caricato")
    tmp.unlink(missing_ok=True)
    _retry_os(lambda: shutil.copy2(path, tmp))
    cols = ", ".join(f"'{c}': '{'BIGINT' if c == 'frame' else 'VARCHAR'}'" for c in TSHARK_COLUMNS)
    with duckdb.connect(str(tmp)) as db:
        db.execute("DROP TABLE IF EXISTS tshark_pkts")
        db.execute(f"CREATE TABLE tshark_pkts AS SELECT * FROM read_csv(?, delim='\\t', header=false, quote='', escape='', auto_detect=false, columns={{{cols}}}, nullstr='')",
                   [str(tsv)])
    with file_lock:
        _replace(tmp, path)
    tsv.unlink(missing_ok=True)
    (work / "scope_tshark.pcap").unlink(missing_ok=True)
    notify(layers_rev=time.time())
    return {"rows": seen, "secs": round(time.perf_counter() - t0, 1), "scope": scope, "truncated": seen >= int(options.get("limit") or 500_000)}


SURI_RULES_DIR = Path(os.getenv("SURICATA_RULES_DIR") or Path(__file__).resolve().parent / "suricata_rules")
_rules_cache: dict = {}


def suri_rules_info() -> dict:
    """Regole ET Open già scaricate (cartella suricata_rules/): quante, e quando. Senza regole Suricata gira ma non genera MAI allarmi."""
    f = SURI_RULES_DIR / "rules" / "suricata.rules"
    try:
        mt = f.stat().st_mtime
    except OSError:
        return {"present": False, "n": 0, "updated": None}
    if _rules_cache.get("mt") != mt:
        n = 0
        with f.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                t = line.strip()
                if t and not t.startswith("#"):
                    n += 1
        _rules_cache.update(mt=mt, n=n)
    return {"present": _rules_cache["n"] > 0, "n": _rules_cache["n"], "updated": mt}


def update_suricata_rules() -> dict:
    """Scarica le regole con `suricata-update` (unico passaggio con rete) usando le fonti scelte nella scheda Suricata (di default ET Open)."""
    import suricata_rules as sr
    st = sr.load_state()
    sr.apply_sources(st["enabled"], st["custom"], offline=False)
    return suri_rules_info()


def parse_suri_rules(text: str) -> tuple[int | None, int]:
    """(regole caricate, regole fallite) dal log di Suricata, None se il log non lo dice."""
    m = re.search(r"(\d+) rules successfully loaded, (\d+) rules failed", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else (None, 0)


def run_suricata(work: Path, pcap: Path, options: dict, notify) -> dict:
    t0 = time.perf_counter()
    scope = options.get("scope") or {}
    rules = suri_rules_info()
    if options.get("update_rules") or not rules["present"]:
        rules = update_suricata_rules()
    sub, _ = write_scope_pcap(pcap, work, scope, work / "scope_suri.pcap")
    out_dir = work / "suricata"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir()
    inner = ("suricata -v -c /etc/suricata/suricata.yaml -S /var/lib/suricata/rules/suricata.rules -r /data/input.pcap -l /out -k none 2>&1")
    cmd = ["docker", "run", "--rm", "--name", cancel.container_name(), "--network", "none", "--entrypoint", "/bin/sh",
           "--mount", f"type=bind,source={sub},target=/data/input.pcap,readonly", "--mount", f"type=bind,source={out_dir},target=/out",
           "--mount", f"type=bind,source={SURI_RULES_DIR.resolve()},target=/var/lib/suricata,readonly", SURICATA_IMAGE, "-c", inner]
    res = cancel.run(cmd)
    eve = out_dir / "eve.json"
    log = (res.stdout or "") + (res.stderr or "")
    if res.returncode != 0 or not eve.exists():
        raise RuntimeError(f"Suricata fallito: {log.strip()[-1200:]}")
    loaded, failed = parse_suri_rules(log)
    if loaded == 0:
        raise RuntimeError("Suricata non ha caricato nessuna regola, quindi non può generare allarmi. Riprova con «scarica/aggiorna le regole». "
                           f"Log: {log.strip()[-500:]}")
    rows = []
    with eve.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("event_type") != "alert":
                continue
            a = e.get("alert", {})
            ts = e.get("timestamp", "")
            try:
                import datetime as dt
                epoch = dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
            except Exception:
                epoch = None
            extra = {k: e[k] for k in ("http", "dns", "tls", "smtp", "ssh", "fileinfo", "flow", "direction", "pkt_src", "community_id", "vlan") if e.get(k)}
            if a.get("metadata"):
                extra["metadata"] = a["metadata"]
            extra_s = json.dumps(extra, ensure_ascii=False)
            rows.append((epoch, e.get("src_ip"), e.get("dest_ip"), e.get("src_port"), e.get("dest_port"), e.get("proto"),
                         a.get("signature"), a.get("category"), a.get("severity"), a.get("signature_id"),
                         e.get("flow_id"), e.get("pcap_cnt"), a.get("rev"), a.get("action"), e.get("app_proto"),
                         (e.get("payload_printable") or "")[:2000], extra_s[:6000] if len(extra_s) > 6000 else extra_s))
    path, tmp = work / "packets.duckdb", work / "packets.tmp"
    if not path.exists():
        duckdb.connect(str(path)).close()
    tmp.unlink(missing_ok=True)
    _retry_os(lambda: shutil.copy2(path, tmp))
    with duckdb.connect(str(tmp)) as db:
        db.execute("DROP TABLE IF EXISTS suricata_alerts")
        db.execute("CREATE TABLE suricata_alerts (ts DOUBLE, src_ip VARCHAR, dst_ip VARCHAR, src_port INTEGER, dst_port INTEGER, proto VARCHAR, "
                   "signature VARCHAR, category VARCHAR, severity INTEGER, sid BIGINT, flow_id BIGINT, pcap_cnt BIGINT, rev INTEGER, action VARCHAR, "
                   "app_proto VARCHAR, payload_text VARCHAR, extra VARCHAR)")
        if rows:
            db.executemany("INSERT INTO suricata_alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    with file_lock:
        _replace(tmp, path)
    shutil.rmtree(out_dir, ignore_errors=True)
    (work / "scope_suri.pcap").unlink(missing_ok=True)
    notify(layers_rev=time.time())
    return {"rows": len(rows), "secs": round(time.perf_counter() - t0, 1), "scope": scope, "rules": loaded if loaded is not None else rules["n"], "rules_failed": failed}


RUNNERS = {"zeek": run_zeek, "tshark": run_tshark, "suricata": run_suricata}


def check_tool(work: Path, name: str, options: dict) -> None:
    if name not in TOOLS:
        raise ValueError("strumento sconosciuto")
    ok, why = tool_available(name)
    if not ok:
        raise ValueError(f"{TOOLS[name]['label']} non disponibile: {why}")
    if name == "yara":
        return  # i requisiti (Zeek, regole attive) li controlla l'API, che conosce l'analisi
    have = set(loaded(work))
    if name == "zeek" and not ({"L3", "L4", "L7"} & have):
        raise ValueError("Zeek lavora sui livelli caricati: carica prima almeno il livello 3")
    scope = options.get("scope") or {}
    needs = list(TOOLS[name]["requires"])
    if scope.get("host") or scope.get("start") is not None or scope.get("end") is not None:
        needs.append("L3" if scope.get("host") else "L2")
    missing = [lv for lv in needs if lv not in have and not (lv == "L2" and "L3" in have)]
    if missing:
        raise ValueError(f"{TOOLS[name]['label']} richiede prima il livello {', '.join(missing)}")


# --------------------------------------------------------------------------- catalogo, regole non eseguite
TABLE_DOC = {"base": "ogni pacchetto: orario, lunghezza, posizione nel file", "l2": "livello 2: MAC, VLAN, ARP", "l3": "livello 3: IP, protocollo, TTL, ICMP",
             "l4": "livello 4: porte e flag TCP", "l7": "livello 7: lunghezza, primi byte, hash, entropia del payload",
             "packets": "tabella unica dei pacchetti con le colonne dei livelli caricati (le altre sono NULL)", "flows": "flussi direzionali (IP, porte, protocollo, pacchetti, byte, SYN/RST/FIN)",
             "webhits": "attacchi web trovati nei payload (livello 7)", "wifi": "frame Wi-Fi", "tshark_pkts": "campi decodificati da tshark",
             "suricata_alerts": "allarmi di Suricata"}


_catalog_cache: dict = {}
_size_cache: dict = {}


def table_bytes(work: Path) -> dict:
    """Spazio realmente occupato su disco da ogni tabella di packets.duckdb (blocchi distinti x dimensione del blocco), compresso come lo scrive DuckDB.
    Serve a mostrare dimensioni misurate e non stimate; i blocchi sono condivisi pochissimo, la somma torna con il file a meno di qualche blocco."""
    path = work / "packets.duckdb"
    if not path.exists():
        return {}
    sig = (path.stat().st_mtime_ns, path.stat().st_size)
    hit = _size_cache.get(str(work))
    if hit and hit[0] == sig:
        return hit[1]
    out: dict = {}
    try:
        with duckdb.connect(str(path), read_only=True) as db:
            block = db.execute("SELECT block_size FROM pragma_database_size()").fetchone()[0] or 262144
            for (t,) in db.execute("SHOW TABLES").fetchall():
                n = db.execute(f'SELECT count(DISTINCT block_id) FROM pragma_storage_info(\'{t}\') WHERE block_id IS NOT NULL').fetchone()[0]
                out[t] = int(n) * int(block)
    except duckdb.Error:
        out = {}
    total, filesize = sum(out.values()), path.stat().st_size
    if total > filesize > 0:  # i blocchi parziali sono condivisi tra tabelle piccole: si riporta la somma al file reale
        out = {k: int(v * filesize / total) for k, v in out.items()}
    _size_cache[str(work)] = (sig, out)
    return out


def catalog(work: Path) -> list[dict]:
    sig = tuple((n, (work / f"{n}.duckdb").stat().st_mtime_ns, (work / f"{n}.duckdb").stat().st_size) for n in ("packets", "zeek") if (work / f"{n}.duckdb").exists())
    hit = _catalog_cache.get(str(work))
    if hit and hit[0] == sig:
        return hit[1]
    out = _catalog_build(work)
    _catalog_cache[str(work)] = (sig, out)
    return out


def _catalog_build(work: Path) -> list[dict]:
    out = []
    for dbname, prefix in (("packets", ""), ("zeek", "zk.")):
        path = work / f"{dbname}.duckdb"
        if not path.exists():
            continue
        try:
            with duckdb.connect(str(path), read_only=True) as db:
                for (t,) in db.execute("SHOW TABLES").fetchall():
                    n = db.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]
                    if not n and t != "webhits":
                        continue
                    cols = [r[0] for r in db.execute(f'DESCRIBE "{t}"').fetchall()]
                    out.append({"table": prefix + t, "db": dbname, "rows": n, "columns": cols,
                                "doc": TABLE_DOC.get(t, "log di Zeek" if t.startswith("zeek_") else "")})
        except duckdb.Error:
            continue
    return out


RULE_NEEDS = {  # regola dei pacchetti -> livelli necessari
    "web_attacks": ["L7"], "smurf": ["L3"], "broadcast_echo": ["L3"], "fraggle": ["L3", "L4"], "icmp_flood": ["L3"], "icmp_sweep": ["L3"], "icmp_large": ["L3"],
    "arp_spoof": ["L2"], "arp_multi_ip": ["L2"], "arp_scan": ["L2"], "syn_flood": ["L3", "L4"], "syn_only": ["L3", "L4"], "land_attack": ["L3", "L4"], "odd_flags": ["L3", "L4"], "scan_types": ["L3", "L4"], "ttl_anomaly": ["L3"], "icmp_unusual": ["L3"],
}
import tunnelrules  # noqa: E402
RULE_NEEDS.update(tunnelrules.NEEDS)


def not_run(work: Path) -> list[dict]:
    """Regole che NON sono state eseguite perché mancano livelli o strumenti: da mostrare sempre, mai un falso «nessun problema»."""
    import findings
    have = set(loaded(work))
    out = []
    for rule in findings.PACKET_RULES:
        need = RULE_NEEDS.get(rule.__name__, [])
        miss = [lv for lv in need if lv not in have]
        if miss:
            out.append({"rule": rule.__name__, "needs": f"livello {' e '.join(miss)}", "kind": "livello"})
    zeek_on = "zeek" in read_state(work)["tools"]
    if not zeek_on:
        names = sorted({rule.__name__ for _t, rule in findings.RULES})
        out.append({"rule": f"{len(names)} regole sui log di Zeek", "needs": "lo strumento Zeek", "kind": "strumento", "detail": ", ".join(names)})
    return out


# --------------------------------------------------------------------------- interrogazione in sola lettura (per l'IA e per i controlli)
FORBIDDEN = re.compile(r"\b(attach|detach|copy|export|import|install|load|pragma|call|create|drop|alter|insert|update|delete|set|use|checkpoint|vacuum|read_[a-z_]+|glob|"
                       r"write_[a-z_]+|parquet_scan|csv_scan|json_scan|getenv|current_setting|duckdb_[a-z_]+|pragma_[a-z_]+)\b", re.I)


def query(work: Path, sql: str, limit: int = 200, seconds: int = 10) -> dict:
    """Una sola SELECT sulle tabelle caricate (packets.duckdb, e i log di Zeek come zk.zeek_*). Mai scritture né accesso a file."""
    sql = sql.strip().rstrip(";").strip()
    if not re.match(r"(?is)^(select|with)\b", sql) or ";" in sql or FORBIDDEN.search(sql):
        raise ValueError("ammessa una sola istruzione SELECT (niente scritture, file o impostazioni)")
    path = work / "packets.duckdb"
    db = duckdb.connect(":memory:")
    try:
        if path.exists():
            db.execute(f"ATTACH '{str(path).replace(chr(39), chr(39) * 2)}' AS pk (READ_ONLY)")
        zeek = work / "zeek.duckdb"
        if zeek.exists():
            db.execute(f"ATTACH '{str(zeek).replace(chr(39), chr(39) * 2)}' AS zk (READ_ONLY)")
        # le tabelle di pk si usano senza prefisso
        if path.exists():
            db.execute("USE pk")
        db.execute("SET enable_external_access = false")
        timer = threading.Timer(seconds, db.interrupt)
        timer.start()
        try:
            cur = db.execute(f"SELECT * FROM ({sql}) LIMIT {int(limit)}")
            names = [d[0] for d in cur.description]
            rows = [dict(zip(names, r)) for r in cur.fetchall()]
        finally:
            timer.cancel()
    except duckdb.InterruptException as exc:
        raise ValueError(f"interrogazione troppo lenta (oltre {seconds} s)") from exc
    except duckdb.Error as exc:
        raise ValueError(str(exc).splitlines()[0]) from exc
    finally:
        db.close()
    return {"columns": names, "rows": rows, "limit": limit}


def read_packet(work: Path, pcap: Path, frame: int, max_bytes: int = 2000) -> dict:
    """Contenuto di un pacchetto letto dal file (livello 7: il payload non sta in memoria, si legge a richiesta)."""
    path = work / "packets.duckdb"
    if not path.exists():
        raise ValueError("nessun livello caricato")
    with duckdb.connect(str(path), read_only=True) as db:
        row = db.execute("SELECT file_offset, caplen, linktype, ts FROM base WHERE frame = ?", [int(frame)]).fetchone()
    if not row:
        raise ValueError(f"pacchetto {frame} inesistente")
    offset, caplen, linktype, ts = row
    with pcap.open("rb") as f:
        f.seek(offset)
        data = f.read(caplen)
    payload = l4_payload(data, linktype)
    shown = payload[:max_bytes]
    return {"frame": int(frame), "ts": ts, "payload_len": len(payload), "text": "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in shown),
            "hex": shown[:256].hex(" "), "truncated": len(payload) > max_bytes}


def search_payload(work: Path, pcap: Path, text: str, host: str = "", port: int | None = None, max_hits: int = 20, seconds: int = 20) -> list[dict]:
    """Cerca un testo nei payload leggendo il pcap (solo pacchetti con payload, dal livello 7)."""
    needle = text.encode("utf-8", "ignore").lower()
    if len(needle) < 3:
        raise ValueError("indica almeno 3 caratteri")
    path = work / "packets.duckdb"
    if not path.exists() or "L7" not in loaded(work):
        raise ValueError("serve il livello 7 caricato")
    where, args = ["l7.payload_len > 0"], []
    if host:
        where.append("(p.src_ip = ? OR p.dst_ip = ?)")
        args += [host, host]
    if port:
        where.append("(p.src_port = ? OR p.dst_port = ?)")
        args += [int(port), int(port)]
    with duckdb.connect(str(path), read_only=True) as db:
        join = "JOIN packets p ON p.frame = b.frame" if (host or port) else ""
        cur = db.execute(f"SELECT b.frame, b.file_offset, b.caplen, b.linktype FROM base b JOIN l7 ON l7.frame = b.frame {join} WHERE {' AND '.join(where)} ORDER BY b.frame", args)
        hits, t0 = [], time.time()
        with pcap.open("rb") as f:
            while True:
                batch = cur.fetchmany(5000)
                if not batch:
                    break
                for frame, offset, caplen, linktype in batch:
                    f.seek(offset)
                    payload = l4_payload(f.read(caplen), linktype)
                    i = payload.lower().find(needle)
                    if i >= 0:
                        ctx = payload[max(0, i - 40):i + len(needle) + 80]
                        hits.append({"frame": frame, "context": "".join(chr(b) if 32 <= b < 127 else "." for b in ctx)})
                        if len(hits) >= max_hits:
                            return hits
                if time.time() - t0 > seconds:
                    hits.append({"frame": None, "context": f"(ricerca interrotta dopo {seconds} s: risultati parziali)"})
                    return hits
    return hits


# --------------------------------------------------------------------------- ricerca semplice nei livelli caricati (per l'IA e per chi non scrive SQL)
FLAG_BITS = {"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32}


def search_levels(work: Path, pcap: Path, value: str, level: str = "") -> dict:
    """Cerca un IP, un MAC, una porta, un protocollo, un flag TCP o un testo in TUTTI i livelli caricati (o solo in quello indicato)."""
    import ipaddress
    value = str(value or "").strip()
    if not value:
        raise ValueError("indica cosa cercare (IP, MAC, porta, protocollo, flag o testo)")
    have = loaded(work)
    path = work / "packets.duckdb"
    if not have or not path.exists():
        raise ValueError("nessun livello caricato")
    wanted = [level.upper()] if str(level).upper() in LEVELS else list(LEVELS)
    out: dict = {"valore": value, "livelli_caricati": have, "livelli_non_caricati": [lv for lv in LEVELS if lv not in have], "risultati": {}}
    notes = out["risultati"]

    def sample(db, where, args, join=""):
        return [r[0] for r in db.execute(f"SELECT b.frame FROM base b {join} WHERE {where} ORDER BY b.frame LIMIT 10", args).fetchall()]

    def span(db, where, args, join=""):
        n, a, z = db.execute(f"SELECT count(*), min(b.ts), max(b.ts) FROM base b {join} WHERE {where}", args).fetchone()
        return int(n), a, z

    kind = None
    try:
        ipaddress.ip_address(value)
        kind = "ip"
    except ValueError:
        if re.fullmatch(r"(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", value):
            kind, value = "mac", value.lower().replace("-", ":")
        elif re.fullmatch(r"\d{1,5}", value):
            kind = "numero"
        elif value.lower() in FLAG_BITS:
            kind = "flag"
        elif re.fullmatch(r"(?i)tcp|udp|icmp|arp|icmpv6|igmp|gre|esp|sctp|ospf", value):
            kind = "protocollo"
        else:
            kind = "testo"
    out["tipo"] = kind
    with duckdb.connect(str(path), read_only=True) as db:
        tabs = {r[0] for r in db.execute("SHOW TABLES").fetchall()}
        j3 = "JOIN l3 ON l3.frame = b.frame"
        j4 = "JOIN l4 ON l4.frame = b.frame"
        if kind == "ip":
            if "L3" in wanted and "L3" in have:
                w = "(l3.src_ip = ? OR l3.dst_ip = ?)"
                a = [value, value]
                n, first, last = span(db, w, a, j3)
                src = db.execute("SELECT count(*) FROM l3 WHERE src_ip = ?", [value]).fetchone()[0]
                prot = db.execute("SELECT transport, count(*) FROM l3 WHERE src_ip = ? OR dst_ip = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 6", a).fetchall()
                ttl = db.execute("SELECT ttl, count(*) FROM l3 WHERE src_ip = ? AND ttl IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 5", [value]).fetchall()
                peers = db.execute("SELECT CASE WHEN src_ip = ? THEN dst_ip ELSE src_ip END p, count(*) FROM l3 WHERE src_ip = ? OR dst_ip = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [value, value, value]).fetchall()
                notes["L3"] = {"pacchetti": n, "come_sorgente": int(src), "come_destinazione": n - int(src), "primo_ts": first, "ultimo_ts": last, "protocolli": dict(prot),
                               "ttl_inviati": dict(ttl), "interlocutori_principali": dict(peers), "primi_frame": sample(db, w, a, j3)}
            if "L2" in wanted and "L2" in have:
                w = "(l2.arp_spa = ? OR l2.arp_tpa = ?)"
                a = [value, value]
                j2 = "JOIN l2 ON l2.frame = b.frame"
                n, first, last = span(db, w, a, j2)
                macs = db.execute("SELECT arp_sha, count(*) FROM l2 WHERE arp_spa = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 6", [value]).fetchall()
                eth = db.execute("SELECT eth_src, count(*) FROM l2 JOIN l3 ON l3.frame = l2.frame WHERE l3.src_ip = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 6", [value]).fetchall() if "l3" in tabs else []
                notes["L2"] = {"pacchetti_arp": n, "mac_che_annunciano_questo_ip": dict(macs), "mac_ethernet_dei_pacchetti_inviati": dict(eth), "primi_frame_arp": sample(db, w, a, j2)}
            if "L4" in wanted and "L4" in have and "l3" in tabs:
                ports = db.execute("SELECT l4.dst_port, count(*) FROM l4 JOIN l3 ON l3.frame = l4.frame WHERE l3.src_ip = ? AND l4.dst_port IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10", [value]).fetchall()
                srvp = db.execute("SELECT l4.src_port, count(*) FROM l4 JOIN l3 ON l3.frame = l4.frame WHERE l3.dst_ip = ? AND l4.dst_port IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 1", [value]).fetchall()
                if ports or srvp:
                    notes["L4"] = {"porte_di_destinazione_contattate": dict(ports), "porte_su_cui_riceve": dict(db.execute("SELECT l4.dst_port, count(*) FROM l4 JOIN l3 ON l3.frame = l4.frame WHERE l3.dst_ip = ? AND l4.dst_port IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [value]).fetchall())}
            if "L7" in wanted and "L7" in have and "l3" in tabs:
                n = db.execute("SELECT count(*), coalesce(sum(payload_len), 0), avg(entropy) FROM l7 JOIN l3 ON l3.frame = l7.frame WHERE (l3.src_ip = ? OR l3.dst_ip = ?) AND l7.payload_len > 0", [value, value]).fetchone()
                if n[0]:
                    notes["L7"] = {"pacchetti_con_payload": int(n[0]), "byte_di_payload": int(n[1]), "entropia_media": round(n[2], 2) if n[2] is not None else None,
                                   "suggerimento": "per vedere il contenuto: cerca_nei_payload(testo, ip) oppure leggi_pacchetto(frame)"}
        elif kind == "mac":
            if "L2" in have and "L2" in wanted:
                w = "(l2.eth_src = ? OR l2.eth_dst = ? OR l2.arp_sha = ?)"
                a = [value] * 3
                j2 = "JOIN l2 ON l2.frame = b.frame"
                n, first, last = span(db, w, a, j2)
                ips = db.execute("SELECT arp_spa, count(*) FROM l2 WHERE arp_sha = ? AND arp_spa <> '0.0.0.0' GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [value]).fetchall()
                ips2 = db.execute("SELECT l3.src_ip, count(*) FROM l2 JOIN l3 ON l3.frame = l2.frame WHERE l2.eth_src = ? AND l3.src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [value]).fetchall() if "l3" in tabs else []
                vl = db.execute("SELECT vlan, count(*) FROM l2 WHERE (eth_src = ? OR eth_dst = ?) AND vlan IS NOT NULL GROUP BY 1 LIMIT 5", [value, value]).fetchall()
                notes["L2"] = {"pacchetti": n, "primo_ts": first, "ultimo_ts": last, "ip_annunciati_con_ARP": dict(ips), "ip_visti_con_questo_mac": dict(ips2), "vlan": dict(vl), "primi_frame": sample(db, w, a, j2)}
        elif kind in ("numero", "flag", "protocollo"):
            if kind == "numero":
                port = int(value)
                if "L4" in have and "L4" in wanted:
                    w = "(l4.src_port = ? OR l4.dst_port = ?)"
                    a = [port, port]
                    n, first, last = span(db, w, a, j4)
                    hosts = db.execute("SELECT l3.src_ip, count(*) FROM l4 JOIN l3 ON l3.frame = l4.frame WHERE l4.dst_port = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [port]).fetchall() if "l3" in tabs else []
                    servers = db.execute("SELECT l3.dst_ip, count(*) FROM l4 JOIN l3 ON l3.frame = l4.frame WHERE l4.dst_port = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [port]).fetchall() if "l3" in tabs else []
                    notes["L4"] = {"pacchetti_con_questa_porta": n, "primo_ts": first, "ultimo_ts": last, "client_che_la_contattano": dict(hosts), "server_che_la_ricevono": dict(servers), "primi_frame": sample(db, w, a, j4)}
                if "L3" in have and "L3" in wanted:
                    t = db.execute("SELECT count(*) FROM l3 WHERE ttl = ?", [port]).fetchone()[0]
                    if t:
                        notes["L3"] = {f"pacchetti_con_TTL_{port}": int(t)}
                if "L2" in have and "L2" in wanted:
                    v = db.execute("SELECT count(*) FROM l2 WHERE vlan = ?", [port]).fetchone()[0]
                    if v:
                        notes["L2"] = {f"pacchetti_in_VLAN_{port}": int(v)}
            elif kind == "flag" and "L4" in have and "L4" in wanted:
                bit = FLAG_BITS[value.lower()]
                w = "(l4.tcp_flags & ?) = ?"
                a = [bit, bit]
                n, first, last = span(db, w, a, j4)
                only = db.execute("SELECT count(*) FROM l4 WHERE tcp_flags = ?", [bit]).fetchone()[0]
                tops = db.execute("SELECT l3.src_ip, count(*) FROM l4 JOIN l3 ON l3.frame = l4.frame WHERE (l4.tcp_flags & ?) = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 8", [bit, bit]).fetchall() if "l3" in tabs else []
                notes["L4"] = {f"pacchetti_con_flag_{value.upper()}": n, "solo_questo_flag": int(only), "sorgenti_principali": dict(tops), "primi_frame": sample(db, w, a, j4)}
            elif kind == "protocollo" and "L3" in have and "L3" in wanted:
                w = "l3.transport = ?"
                a = [value.lower()]
                n, first, last = span(db, w, a, j3)
                tops = db.execute("SELECT src_ip, count(*) FROM l3 WHERE transport = ? GROUP BY 1 ORDER BY 2 DESC LIMIT 8", a).fetchall()
                notes["L3"] = {"pacchetti": n, "primo_ts": first, "ultimo_ts": last, "sorgenti_principali": dict(tops), "primi_frame": sample(db, w, a, j3)}
        else:  # testo libero
            if len(value) >= 3 and "L7" in have and "L7" in wanted:
                notes["L7"] = {"trovati_nei_payload": search_payload(work, pcap, value)}
            like = f"%{value}%"
            for tab in ("tshark_pkts", "suricata_alerts"):
                if tab in tabs:
                    names = [r[0] for r in db.execute(f"DESCRIBE {tab}").fetchall() if "VARCHAR" in str(r[1])]
                    if names:
                        cond = " OR ".join(f'"{c}" ILIKE ?' for c in names)
                        cur = db.execute(f"SELECT * FROM {tab} WHERE {cond} LIMIT 10", [like] * len(names))
                        cols_ = [d[0] for d in cur.description]
                        rows = [{k: v for k, v in zip(cols_, r) if v not in (None, "")} for r in cur.fetchall()]
                        if rows:
                            notes[tab] = rows
    for lv in [k for k, v in notes.items() if isinstance(v, dict) and not any(x for x in v.values())]:
        del notes[lv]  # nessuna corrispondenza in quel livello
    for lv in wanted:
        if lv not in have:
            notes.setdefault(lv, "livello non caricato: non posso cercare qui")
    if not any(isinstance(v, (dict, list)) and v for v in notes.values()):
        out["esito"] = f"«{value}» non compare nei livelli caricati ({', '.join(have)})."
    return out


def summarize_level(work: Path, level: str) -> str:
    """Riassunto testuale dei grafici di un livello (classifiche, distribuzioni, anomalie) per l'IA."""
    import charts_layers
    level = str(level).upper()
    if level not in LEVELS:
        raise ValueError("livello da L2, L3, L4, L7")
    res = charts_layers.build(work, level)
    if not res["charts"]:
        return res["message"]
    lines = [f"RIASSUNTO {level}"]
    for c in res["charts"]:
        d = c["data"]
        if c["kind"] in ("bars", "donut", "columns"):
            body = "; ".join(f"{x['label']}: {x['value']}" for x in d[:12])
        elif c["kind"] == "table":
            body = " | ".join(", ".join(str(v) for v in r) for r in d["rows"][:10]) or "(vuota)"
            body = f"colonne {', '.join(d['columns'])}: " + body
        elif c["kind"] == "line":
            body = "serie nel tempo: " + ", ".join(f"{k} (max {max(v) if v else 0})" for k, v in d["series"].items())
        else:
            body = "mappa di calore (vedi la scheda Grafici)"
        lines.append(f"- {c['title']}: {body}" + (f" [{c['note']}]" if c.get("note") else ""))
    return "\n".join(lines)
