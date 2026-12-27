"""PCAP -> Zeek (tutti i log) + indice pacchetti -> DuckDB.

Uso:  python engine.py cattura.pcap [-o analisi] [--no-zeek]
"""
import argparse
import hashlib
import os
import shutil
import subprocess

import cancel
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import duckdb
import webattacks

import reader
import wifi

ZEEK_IMAGE = os.getenv("ZEEK_IMAGE", "zeek/zeek:latest")

# Si copia il PCAP dentro il container e si scrivono i log lì: il disco
# condiviso Windows/Docker è lento. Script fisso, nessun nome utente dentro.
ZEEK_SCRIPT = (
    "set -e; mkdir /tmp/z; cp /data/input.pcap /tmp/input.pcap; cd /tmp/z; "
    "zeek -C -r /tmp/input.pcap @ARGS@; "
    "find . -name '*.log' -exec cp {} /out/ \\;"
)


# --- Zeek in parallelo -------------------------------------------------------
# N processi Zeek nello stesso container: ognuno legge tutto il pcap ma tiene solo
# le coppie di IP la cui somma (simmetrica) degli ultimi due byte dà resto k.
# Le due direzioni di un flusso finiscono sempre nella stessa parte.
# ZEEK_PARTS=1 -> comportamento identico alla versione precedente.
PARALLEL_MIN_BYTES = 50_000_000
PARTS_SCRIPT = (
    "set -e; mkdir /tmp/z; cp /data/input.pcap /tmp/input.pcap; cd /tmp/z; pids=''; "
    "for k in {ids}; do mkdir p$k; "
    "(cd p$k && zeek -C -r /tmp/input.pcap -f \"$(cat /tmp/f$k)\" @ARGS@) & "
    "pids=\"$pids $!\"; done; rc=0; for p in $pids; do wait $p || rc=1; done; "
    "[ $rc = 0 ] || exit 1; "
    "for k in {ids}; do mkdir -p /out/p$k; cp p$k/*.log /out/p$k/ 2>/dev/null || true; done"
)


# Il hash si legge dai byte dell'IP con offset ASSOLUTI da inizio frame (ether[...]), una variante per ogni
# incapsulamento Ethernet che Zeek sa leggere: senza tag, VLAN, doppia VLAN (QinQ), PPPoE, un'etichetta MPLS.
# Così lo stesso flusso, visto con o senza incapsulamento, finisce nella stessa parte. Tutto ciò che non
# riconosciamo (tunnel GRE/IP-in-IP...) va intero nella parte 0.
def _tag(p: int) -> str:
    return f"(ether[{p}:2] = 0x8100 or ether[{p}:2] = 0x88a8 or ether[{p}:2] = 0x9100)"


# (spostamento rispetto al frame senza tag, condizione IPv4, condizione IPv6)
ENCAPS = [
    (0, "ether[12:2] = 0x0800", "ether[12:2] = 0x86dd"),
    (4, f"{_tag(12)} and ether[16:2] = 0x0800", f"{_tag(12)} and ether[16:2] = 0x86dd"),
    (8, f"{_tag(12)} and {_tag(16)} and ether[20:2] = 0x0800", f"{_tag(12)} and {_tag(16)} and ether[20:2] = 0x86dd"),
    (8, "ether[12:2] = 0x8864 and ether[20:2] = 0x0021", "ether[12:2] = 0x8864 and ether[20:2] = 0x0057"),
    (4, "ether[12:2] = 0x8847 and (ether[16] & 1) = 1 and (ether[18] & 0xf0) = 0x40",
     "ether[12:2] = 0x8847 and (ether[16] & 1) = 1 and (ether[18] & 0xf0) = 0x60"),
]


# Porte UDP di DHCP (67/68, 546/547). Le porte dei tunnel UDP (VXLAN, Teredo, GTP...) NON sono incluse: sono porte
# effimere possibili e, provandole, i weird aumentavano; restano i tunnel IP (proto 47, 4, 41).
SPECIAL_UDP = (67, 68, 546, 547)


def bpf_filter(k: int, n: int) -> str:
    """Filtro BPF della parte k di n (n potenza di 2, solo Ethernet). Ogni pacchetto va in una sola parte.

    Vanno tutti nella parte 0: DHCP/DHCPv6 (client e server hanno IP diversi), i tunnel IP (GRE, IP-in-IP,
    6in4: IP esterni diversi da quelli interni) e gli errori ICMP/ICMPv6. Questi ultimi toccano DUE flussi:
    la connessione ICMP (coppia di IP esterna) e il flusso originale che contengono (coppia interna). Non c'è
    un hash che li tenga insieme entrambi; si è visto che instradarli con la coppia interna spezzava le
    connessioni ICMP (+9 conn), quindi si tengono insieme tra loro nella parte 0.
    """
    # ATTENZIONE: in libpcap `and` e `or` hanno la STESSA precedenza (sinistra→destra): parentesi sempre esplicite.
    m, terms, known = n - 1, [], []
    for o, c4, c6 in ENCAPS:
        h4 = f"((ether[{28 + o}] + ether[{29 + o}] + ether[{32 + o}] + ether[{33 + o}]) & {m}) = {k}"
        h6 = f"((ether[{36 + o}] + ether[{37 + o}] + ether[{52 + o}] + ether[{53 + o}]) & {m}) = {k}"
        udp4 = " or ".join(f"ether[{p + o}:2] = {x}" for p in (34, 36) for x in SPECIAL_UDP)
        udp6 = " or ".join(f"ether[{p + o}:2] = {x}" for p in (54, 56) for x in SPECIAL_UDP)
        s4 = (f"ether[{23 + o}] = 47 or ether[{23 + o}] = 4 or ether[{23 + o}] = 41 or (ether[{23 + o}] = 1 and "
              f"(ether[{34 + o}] = 3 or ether[{34 + o}] = 4 or ether[{34 + o}] = 5 or ether[{34 + o}] = 11 or "
              f"ether[{34 + o}] = 12)) or ((ether[{14 + o}] & 0x0f) = 5 and ether[{23 + o}] = 17 and ({udp4}))")
        s6 = (f"ether[{20 + o}] = 47 or ether[{20 + o}] = 4 or ether[{20 + o}] = 41 or (ether[{20 + o}] = 58 and "
              f"ether[{54 + o}] >= 1 and ether[{54 + o}] <= 4) or (ether[{20 + o}] = 17 and ({udp6}))")
        known += [f"({c4})", f"({c6})"]
        if k == 0:
            terms += [f"(({c4}) and (({h4}) or ({s4})))", f"(({c6}) and (({h6}) or ({s6})))"]
        else:
            terms += [f"(({c4}) and ({h4}) and not ({s4}))", f"(({c6}) and ({h6}) and not ({s6}))"]
    if k == 0:
        terms.append(f"not ({' or '.join(known)})")
    return " or ".join(terms)


def choose_parts(pcap: Path, requested: str | int | None = None, marker: Path | None = None) -> int:
    """Numero di parti (potenza di 2). 1 = Zeek singolo, esatto (predefinito). auto/2/4/8 = parallelo, più veloce ma approssimato."""
    value = str(requested if requested is not None else os.getenv("ZEEK_PARTS", "1")).strip().lower()
    if value == "auto":
        if (marker and marker.exists()) or pcap.stat().st_size < PARALLEL_MIN_BYTES:
            return 1
        n = min(4, max(1, (os.cpu_count() or 2) // 2))
    else:
        n = max(1, int(value))
    return 1 << (n.bit_length() - 1)


def zeek_args() -> str:
    """Opzioni di Zeek. ZEEK_TIMERS=1: i timer scaduti si eseguono tutti subito (vedi sotto)."""
    args = "LogAscii::use_json=T"
    if os.getenv("ZEEK_TIMERS", "0") == "1":
        # Predefinito Zeek: al massimo 300 timer scaduti per pacchetto. Con centinaia di migliaia di connessioni
        # si accumula un arretrato e le connessioni vecchie restano "vive" più del dovuto: una nuova SYN con la
        # stessa quaterna viene fusa con la vecchia connessione. Il risultato allora dipende dal carico del
        # processo (un solo Zeek, o una parte del pcap, danno conteggi diversi). Senza limite è deterministico.
        args += " max_timer_expires=1000000"
    return args


def docker_cmd(pcap: Path, log_dir: Path, script: str) -> list[str]:
    """ZEEK_TMPFS=1: il lavoro temporaneo (copia del pcap e log) sta in RAM invece che sul disco virtuale di Docker."""
    cmd = ["docker", "run", "--rm", "--name", cancel.container_name(), "--network", "none"]
    if os.getenv("ZEEK_TMPFS", "0") == "1":
        cmd += ["--tmpfs", f"/tmp:rw,exec,size={os.getenv('ZEEK_TMPFS_SIZE', '4g')}"]
    return cmd + ["--mount", f"type=bind,source={pcap},target=/data/input.pcap,readonly",
                  "--mount", f"type=bind,source={log_dir},target=/out", ZEEK_IMAGE, "sh", "-c", script.replace("@ARGS@", zeek_args())]


def run_zeek_parts(pcap: Path, log_dir: Path, n: int) -> float:
    start = time.perf_counter()
    ids = " ".join(str(k) for k in range(n))
    # i filtri passano da file: nessun problema di virgolette dentro sh
    writes = "; ".join(f"printf %s '{bpf_filter(k, n)}' > /tmp/f{k}" for k in range(n))
    script = writes + "; " + PARTS_SCRIPT.format(ids=ids)
    res = cancel.run(docker_cmd(pcap, log_dir, script))
    if res.returncode != 0:
        raise RuntimeError(f"Zeek parallelo fallito: {res.stderr.strip()[-1500:]}")
    return time.perf_counter() - start


def find_tshark() -> str:
    for candidate in (os.getenv("TSHARK_PATH"), shutil.which("tshark"),
                      r"C:\Program Files\Wireshark\tshark.exe"):
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("tshark non trovato: installa Wireshark o imposta TSHARK_PATH")


def run_zeek(pcap: Path, log_dir: Path) -> float:
    start = time.perf_counter()
    cmd = docker_cmd(pcap, log_dir, ZEEK_SCRIPT)
    res = cancel.run(cmd)
    if res.returncode != 0:
        raise RuntimeError(f"Zeek fallito: {res.stderr.strip()[-1500:]}")
    return time.perf_counter() - start


def build_index(pcap: Path, work: Path, progress=lambda f: None, info: dict | None = None) -> tuple[int, str]:
    """Indice pacchetti in packets.duckdb. Compare solo quando è completo."""
    tsv, tmp, final = work / "packets.tsv", work / "packets.tmp", work / "packets.duckdb"
    tmp.unlink(missing_ok=True)
    final.unlink(missing_ok=True)
    t0 = time.perf_counter()
    wtsv = work / "wifi.tsv"
    webtsv = work / "web.tsv"
    count, warning = reader.write_index(pcap, tsv, progress, wtsv, webtsv)
    t1 = time.perf_counter()
    columns = ", ".join(f"'{n}': '{t}'" for n, t in reader.COLUMNS.items())
    with duckdb.connect(str(tmp)) as db:
        db.execute(f"CREATE TABLE packets AS SELECT * FROM read_csv(?, delim='\\t', header=false, "
                   f"quote='', escape='', auto_detect=false, columns={{{columns}}})", [str(tsv)])
        if wtsv.stat().st_size:  # catture Wi-Fi: reti, deautenticazioni, EAPOL
            wcols = ", ".join(f"'{n}': '{t}'" for n, t in wifi.COLUMNS.items())
            db.execute(f"CREATE TABLE wifi AS SELECT * FROM read_csv(?, delim='\\t', header=false, "
                       f"quote='', escape='', auto_detect=false, columns={{{wcols}}})", [str(wtsv)])
            if info is not None:
                info["wifi_frames"] = db.execute("SELECT count(*) FROM wifi").fetchone()[0]
    wtsv.unlink(missing_ok=True)
    with duckdb.connect(str(tmp)) as db:  # attacchi web trovati nei payload (XSS, SQLi, ...); la tabella c'è sempre, anche vuota
        wb = ", ".join(f"'{n}': '{t}'" for n, t in webattacks.COLUMNS.items())
        if webtsv.stat().st_size:
            db.execute(f"CREATE TABLE webhits AS SELECT * FROM read_csv(?, delim='\\t', header=false, quote='', escape='', "
                       f"auto_detect=false, columns={{{wb}}})", [str(webtsv)])
        else:
            db.execute("CREATE TABLE webhits (" + ", ".join(f"{n} {t}" for n, t in webattacks.COLUMNS.items()) + ")")
    webtsv.unlink(missing_ok=True)
    tmp.replace(final)
    tsv.unlink()
    if info is not None:
        info.update(read_s=round(t1 - t0, 1), load_s=round(time.perf_counter() - t1, 1))
    return count, warning


def ensure_web_hits(pcap: Path, packets_db: Path) -> bool:
    """Analisi create prima del rilevatore di attacchi web: aggiunge la tabella webhits senza rifare l'indice."""
    if not pcap.is_file() or not packets_db.is_file():
        return False
    with duckdb.connect(str(packets_db)) as db:
        if db.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'webhits'").fetchone()[0]:
            return False
        tsv = packets_db.parent / "web.tsv"
        reader.write_web(pcap, tsv)
        wb = ", ".join(f"'{n}': '{t}'" for n, t in webattacks.COLUMNS.items())
        if tsv.stat().st_size:
            db.execute(f"CREATE TABLE webhits AS SELECT * FROM read_csv(?, delim='\\t', header=false, quote='', escape='', "
                       f"auto_detect=false, columns={{{wb}}})", [str(tsv)])
        else:
            db.execute("CREATE TABLE webhits (" + ", ".join(f"{n} {t}" for n, t in webattacks.COLUMNS.items()) + ")")
        tsv.unlink(missing_ok=True)
    return True


def build_zeek(pcap: Path, work: Path, parts=None, info: dict | None = None) -> dict[str, int]:
    """Esegue Zeek (in parallelo se conviene) e carica i log in zeek.duckdb.

    Se la versione parallela fallisce o i risultati non sono coerenti, ripiega
    da sola su Zeek singolo e disattiva il parallelo (file .zeek_parallel_off).
    """
    info = info if info is not None else {}
    log_dir = work / "zeek"
    tmp, final = work / "zeek.tmp", work / "zeek.duckdb"
    marker = work.parent / ".zeek_parallel_off"
    n = choose_parts(pcap, parts, marker)

    def reset():
        shutil.rmtree(log_dir, ignore_errors=True)
        log_dir.mkdir(parents=True)
        tmp.unlink(missing_ok=True)
        final.unlink(missing_ok=True)

    counts = None
    if n > 1:
        try:
            reset()
            info["parts"] = n
            info["run_s"] = round(run_zeek_parts(pcap, log_dir, n), 1)
            dirs = sorted(d for d in log_dir.glob("p*") if d.is_dir())
            if len(dirs) != n:
                raise RuntimeError("log mancanti")
            with duckdb.connect(str(tmp)) as db:
                counts = load_zeek_logs(db, dirs, check_overlap=True)
        except Exception as exc:
            info["fallback"] = str(exc)[:300]
            info["parts"] = 1
            if "più parti" in str(exc):  # incoerenza dei dati: non riprovare più in automatico
                marker.write_text(str(exc)[:500])
            tmp.unlink(missing_ok=True)
            counts = None
    if counts is None:
        reset()
        info.setdefault("parts", 1)
        info["run_s"] = round(run_zeek(pcap, log_dir), 1)
        with duckdb.connect(str(tmp)) as db:
            counts = load_zeek_logs(db, [log_dir])
    tmp.replace(final)
    return counts


def load_zeek_logs(db: duckdb.DuckDBPyConnection, log_dir, check_overlap: bool = False) -> dict[str, int]:
    """Ogni <nome>.log JSON diventa la tabella zeek_<nome>.

    log_dir può essere una cartella o una lista di cartelle (parti parallele):
    i file con lo stesso nome vengono uniti.
    """
    dirs = [Path(d) for d in ([log_dir] if isinstance(log_dir, (str, Path)) else log_dir)]
    files: dict[str, list[str]] = {}
    for d in dirs:
        for log in sorted(d.glob("*.log")):
            if log.stat().st_size:
                files.setdefault(log.stem, []).append(str(log))
    if check_overlap and "conn" in files:
        dup = db.execute(
            "SELECT count(*) FROM (SELECT least(\"id.orig_h\", \"id.resp_h\") a, "
            "greatest(\"id.orig_h\", \"id.resp_h\") b FROM read_json(?, filename=true, "
            "format='newline_delimited', sample_size=-1) GROUP BY a, b "
            "HAVING count(DISTINCT filename) > 1)", [files["conn"]]).fetchone()[0]
        if dup:
            raise RuntimeError(f"{dup} coppie di IP presenti in più parti")
    counts = {}
    for stem, paths in sorted(files.items()):
        table = "zeek_" + "".join(c if c.isalnum() else "_" for c in stem)
        source = ("read_json(?, format='newline_delimited', sample_size=-1, union_by_name=true)")
        db.execute(f'CREATE TABLE "{table}" AS SELECT * FROM {source}', [paths])
        if len(paths) > 1 and stem == "x509":
            # Zeek logga ogni certificato una volta per processo: con più parti compare più volte
            cols = {r[0] for r in db.execute(f'DESCRIBE "{table}"').fetchall()}
            if "fingerprint" in cols:
                db.execute(f'CREATE TABLE "{table}_u" AS SELECT * FROM "{table}" QUALIFY '
                           f'row_number() OVER (PARTITION BY fingerprint ORDER BY ts) = 1')
                db.execute(f'DROP TABLE "{table}"')
                db.execute(f'ALTER TABLE "{table}_u" RENAME TO "{table}"')
        counts[table] = db.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
    return counts


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def analyze(pcap: Path, out_root: Path, use_zeek: bool = True, notify=lambda **kw: None,
            digest: str = "", zeek_parts=None) -> dict:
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

    idx_info: dict = {}
    zeek_info: dict = {}
    job = cancel.current()

    def index_stage():
        cancel.bind(job)  # i thread del pool non ereditano il legame con l'analisi (serve ad «Annulla»)
        start = time.perf_counter()
        try:
            def progress(f):
                cancel.check()
                notify(progress=round(f * 100))
            report["packets"], warning = build_index(pcap, work, progress, idx_info)
            if warning:
                report["warnings"].append(warning)
            report["index_s"] = time.perf_counter() - start
            report["index_info"] = idx_info
            notify(index="pronto", packets=report["packets"], index_s=report["index_s"],
                   index_info=idx_info)
        except cancel.Cancelled:
            return
        except Exception as exc:  # il job deve sempre chiudersi con uno stato
            report["warnings"].append(f"Indice fallito: {exc}")
            notify(index="errore")

    def zeek_stage():
        cancel.bind(job)
        start = time.perf_counter()
        try:
            report["zeek_tables"] = build_zeek(pcap, work, zeek_parts, zeek_info)
            report["zeek_info"] = zeek_info
            report["zeek_s"] = time.perf_counter() - start
            notify(zeek="pronto", zeek_tables=report["zeek_tables"], zeek_s=report["zeek_s"],
                   zeek_info=zeek_info)
        except cancel.Cancelled:
            return
        except Exception as exc:
            report["warnings"].append(str(exc))
            notify(zeek="errore")

    with ThreadPoolExecutor(max_workers=2) as pool:
        if use_zeek:
            pool.submit(zeek_stage)
        else:
            (work / "zeek.duckdb").unlink(missing_ok=True)
        pool.submit(index_stage)
    cancel.check()  # annullata durante le fasi: l'errore risale a run_job
    report["total_s"] = time.perf_counter() - total
    return report


def _diff_conn(ref_db, parallel_path: Path) -> list:
    """Flussi (coppia IP/porte/proto) con conteggio diverso tra Zeek singolo e parallelo."""
    try:
        ref_db.execute(f"ATTACH '{parallel_path}' AS par (READ_ONLY)")
        key = '"id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", proto'
        return ref_db.execute(
            f"SELECT coalesce(a.k, b.k), coalesce(a.n, 0), coalesce(b.n, 0) FROM "
            f"(SELECT ({key})::VARCHAR k, count(*) n FROM zeek_conn GROUP BY 1) a "
            f"FULL JOIN (SELECT ({key})::VARCHAR k, count(*) n FROM par.zeek_conn GROUP BY 1) b ON a.k = b.k "
            f"WHERE coalesce(a.n, 0) <> coalesce(b.n, 0) LIMIT 20").fetchall()
    except Exception as exc:
        return [f"confronto conn non riuscito: {exc}"]


def _diagnose(pcap: Path, diff_rows: list) -> None:
    """Per i flussi che differiscono mostra i pacchetti con tshark (VLAN, frammenti, tunnel...)."""
    import re
    try:
        tshark = find_tshark()
    except RuntimeError:
        return
    fields = ["frame.number", "frame.time_epoch", "vlan.id", "eth.src", "ip.src", "ip.dst", "frame.protocols", "ip.proto", "ip.id",
              "ip.flags.mf", "ip.frag_offset", "tcp.flags", "tcp.seq", "udp.srcport", "udp.dstport"]
    probes = []
    for row in diff_rows[:3]:
        m = re.match(r"\(([^,]+), (\d+), ([^,]+), (\d+), (\w+)\)", str(row[0]))
        if m:
            a, pa, b, pb, proto = m.groups()
            probes.append((f"flusso {a}:{pa} <-> {b}:{pb}",
                           f"ip.addr == {a} && ip.addr == {b} && {proto}.port == {pa} && {proto}.port == {pb}"))
    probes.append(("DHCP", "bootp"))
    for label, display in probes:
        print(f"  --- pacchetti: {label} (tshark, può richiedere un minuto)")
        cmd = [tshark, "-r", str(pcap), "-Y", display, "-T", "fields", "-E", "separator=|"]
        for f in fields:
            cmd += ["-e", f]
        # niente "-c": conta i pacchetti letti (non quelli trovati) e fermava la ricerca ai primi 40 del file
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
        lines = []
        for line in proc.stdout:
            lines.append(line.rstrip())
            if len(lines) >= 40:
                proc.kill()
                break
        err = proc.stderr.read()[-300:] if proc.poll() is not None else ""
        proc.wait()
        print("  " + "|".join(fields))
        for line in lines:
            print("  " + line)
        if not lines:
            print(f"  (nessun pacchetto trovato; {err.strip() or 'nessun errore'})")


def _explain(ref_db: Path, par_dirs: list[Path], par_db: Path, diff_rows: list) -> None:
    """Spiega le differenze con i soli log Zeek: quali parti hanno visto il flusso, con che storia, e i weird/dhcp diversi."""
    import re
    try:
        with duckdb.connect() as db:
            db.execute(f"ATTACH '{ref_db}' AS a (READ_ONLY)")
            db.execute(f"ATTACH '{par_db}' AS b (READ_ONLY)")
            cols = "uid, round(ts, 3) AS ts, round(duration, 3) AS dur, conn_state, history, orig_pkts, resp_pkts"
            files = [str(d / "conn.log") for d in par_dirs if (d / "conn.log").exists()]
            for row in diff_rows[:3]:
                m = re.match(r"\(([^,]+), (\d+), ([^,]+), (\d+), (\w+)\)", str(row[0]))
                if not m:
                    continue
                ip1, p1, ip2, p2, proto = m.groups()
                where = f'"id.orig_h" = ? AND "id.orig_p" = ? AND "id.resp_h" = ? AND "id.resp_p" = ? AND proto = ?'
                args = [ip1, int(p1), ip2, int(p2), proto]
                print(f"      --- flusso {ip1}:{p1} -> {ip2}:{p2} {proto}")
                for label, sql, extra in (("riferimento", f"SELECT {cols} FROM a.zeek_conn WHERE {where}", []),
                                          ("parallelo", f"SELECT filename, {cols} FROM read_json(?, filename=true, "
                                           f"format='newline_delimited', sample_size=-1, union_by_name=true) WHERE {where}", [files])):
                    for r in db.execute(sql, extra + args).fetchall():
                        print(f"        {label}: {r}")
            for table, col in (("zeek_weird", "name"), ("zeek_dhcp", "msg_types")):
                try:
                    diff = db.execute(
                        f"SELECT coalesce(x.k, y.k) AS k, coalesce(x.n, 0), coalesce(y.n, 0) FROM "
                        f"(SELECT CAST({col} AS VARCHAR) k, count(*) n FROM a.{table} GROUP BY 1) x FULL JOIN "
                        f"(SELECT CAST({col} AS VARCHAR) k, count(*) n FROM b.{table} GROUP BY 1) y ON x.k = y.k "
                        "WHERE coalesce(x.n, 0) <> coalesce(y.n, 0) ORDER BY 1 LIMIT 12").fetchall()
                except duckdb.Error:
                    continue
                for k, n1, n2 in diff:
                    print(f"      {table} diverso: {k}: riferimento {n1}, parallelo {n2}")
    except Exception as exc:
        print(f"      (spiegazione non riuscita: {exc})")


def verify(pcap: Path, r: dict) -> int:
    """Confronta i conteggi del run corrente con un Zeek singolo."""
    import tempfile
    print("Verifica: Zeek singolo in corso...")
    with tempfile.TemporaryDirectory() as tmp:
        log_dir = Path(tmp)
        t = run_zeek(pcap, log_dir)
        with duckdb.connect() as db:
            ref = load_zeek_logs(db, [log_dir])
            diff_rows = _diff_conn(db, Path(r["folder"]) / "zeek.duckdb")
    ignore = {"zeek_packet_filter", "zeek_loaded_scripts", "zeek_stats", "zeek_reporter"}
    bad = [(k, ref.get(k, 0), r["zeek_tables"].get(k, 0))
           for k in sorted(set(ref) | set(r["zeek_tables"]))
           if k not in ignore and ref.get(k, 0) != r["zeek_tables"].get(k, 0)]
    print(f"Zeek singolo: {t:.1f} s (parallelo: {r.get('zeek_s', 0):.1f} s)")
    for k, a, b in bad:
        print(f"  DIVERSO {k}: singolo {a:,} parallelo {b:,}")
    for row in diff_rows:
        print("  conn diversa (singolo, parallelo):", row)
    _diagnose(pcap, diff_rows)
    print("VERIFICA OK: conteggi identici" if not bad else "VERIFICA FALLITA: usa ZEEK_PARTS=1")
    return 0 if not bad else 3


def bench(pcap: Path, out_root: Path, fast: bool = False, tshark: bool = False) -> int:
    """Confronta, sul TUO pcap, i modi di eseguire Zeek: tempi e differenze rispetto a Zeek singolo.

    Il primo (singolo, disco normale) è il riferimento esatto. Serve a decidere con numeri se
    conviene la RAM (ZEEK_TMPFS=1) o il parallelo, e a mostrare i flussi che differiscono.
    """
    pcap = pcap.resolve()
    work = out_root.resolve() / "_bench"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    # (nome, tmpfs, parti, timer completi, indice del riferimento con cui confrontare)
    variants = [("singolo (riferimento)", "0", 1, "0", None), ("singolo, timer completi", "1", 1, "1", 0),
                ("parallelo 2, timer completi", "1", 2, "1", 1), ("parallelo 4, timer completi", "1", 4, "1", 1)]
    if fast:  # solo riferimento e parallelo 2: circa 3 minuti, basta per capire la differenza
        variants = [variants[0], ("parallelo 2", "1", 2, "0", 0)]
    refs: dict[int, tuple[Path, dict]] = {}
    diagnosed = False
    ignore = {"zeek_packet_filter", "zeek_loaded_scripts", "zeek_stats", "zeek_reporter"}
    print(f"File: {pcap.name} ({pcap.stat().st_size / 1e6:.0f} MB). Ogni prova dura quanto Zeek: servono alcuni minuti.")
    for i, (name, tmpfs, n, timers, ref_i) in enumerate(variants):
        folder = work / f"v{i}"
        folder.mkdir()
        os.environ["ZEEK_TMPFS"], os.environ["ZEEK_TIMERS"] = tmpfs, timers
        t0 = time.perf_counter()
        try:
            run_s = run_zeek(pcap, folder) if n == 1 else run_zeek_parts(pcap, folder, n)
            t1 = time.perf_counter()
            dirs = [folder] if n == 1 else sorted(d for d in folder.glob("p*") if d.is_dir())
            db_path = work / f"v{i}.duckdb"
            with duckdb.connect(str(db_path)) as db:
                counts = load_zeek_logs(db, dirs)
            load_s = time.perf_counter() - t1
        except Exception as exc:  # una variante che fallisce (es. poca RAM per tmpfs) non ferma le altre
            print(f"  [{i}] {name:<28} FALLITA: {str(exc)[:200]}")
            continue
        refs[i] = (db_path, counts)
        verdict = ""
        if ref_i is None or ref_i not in refs:
            verdict = "riferimento"
        else:
            ref_db, ref_counts = refs[ref_i]
            bad = [f"{k}: {ref_counts.get(k, 0):,} -> {counts.get(k, 0):,}" for k in sorted(set(ref_counts) | set(counts))
                   if k not in ignore and ref_counts.get(k, 0) != counts.get(k, 0)]
            verdict = f"IDENTICO a [{ref_i}]" if not bad else f"DIVERSO da [{ref_i}] (" + "; ".join(bad) + ")"
            if bad:
                with duckdb.connect(str(ref_db), read_only=True) as r:
                    diff = _diff_conn(r, db_path)
                for row in diff:
                    verdict += f"\n      conn diversa (riferimento, questa): {row}"
                _explain(ref_db, dirs, db_path, diff)
                if tshark and not diagnosed:
                    diagnosed = True
                    print(f"  [{i}] {name:<28} DIVERSO: guardo i pacchetti dei flussi diversi (tshark)...")
                    _diagnose(pcap, diff)
        print(f"  [{i}] {name:<28} Zeek {run_s:6.1f} s + caricamento {load_s:5.1f} s = {time.perf_counter() - t0:6.1f} s  {verdict}")
    shutil.rmtree(work, ignore_errors=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Analizza un PCAP")
    ap.add_argument("pcap", type=Path)
    ap.add_argument("-o", "--out", type=Path, default=Path("analisi"))
    ap.add_argument("--no-zeek", action="store_true", help="solo indice pacchetti")
    ap.add_argument("--zeek-parts", default=None, help="1 (esatto, predefinito) | auto | 2 | 4 | 8 (parallelo, approssimato); anche ZEEK_PARTS")
    ap.add_argument("--verify", action="store_true",
                    help="dopo l'analisi rilancia Zeek singolo e confronta i conteggi")
    ap.add_argument("--bench", action="store_true", help="misura i modi di eseguire Zeek sul tuo pcap (alcuni minuti)")
    ap.add_argument("--tshark", action="store_true", help="con --bench: mostra anche i pacchetti con tshark (lento)")
    ap.add_argument("--fast", action="store_true", help="con --bench: solo singolo e parallelo 2 (circa 3 minuti)")
    args = ap.parse_args()
    if args.bench:
        return bench(args.pcap, args.out, args.fast, args.tshark)
    try:
        r = analyze(args.pcap, args.out, not args.no_zeek, zeek_parts=args.zeek_parts)
    except (RuntimeError, OSError) as exc:
        print(f"ERRORE: {exc}", file=sys.stderr)
        return 1
    print(f"SHA-256   {r['sha256']}\nPacchetti {r.get('packets', 0):,}")
    for table, n in r["zeek_tables"].items():
        print(f"  {table:<22}{n:>10,}")
    for key, label in (("index_s", "Indice"), ("zeek_s", "Zeek"), ("total_s", "Totale")):
        if key in r:
            print(f"{label:<8}{r[key]:8.1f} s")
    if r.get("zeek_info"):
        print(f"Zeek: {r['zeek_info']}")
    if r.get("index_info"):
        print(f"Indice: {r['index_info']}")
    print(f"Cartella  {r['folder']}")
    if args.verify and not args.no_zeek:
        return verify(args.pcap.resolve(), r)
    for w in r["warnings"]:
        print(f"ATTENZIONE: {w}", file=sys.stderr)
    return 2 if r["warnings"] else 0


if __name__ == "__main__":
    sys.exit(main())
