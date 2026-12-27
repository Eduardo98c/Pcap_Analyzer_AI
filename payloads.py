"""Payload di una singola sessione: estratti per posizione, ridotti e oscurati prima di mostrarli o darli all'IA."""
import base64
import contextvars
import math
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import engine
import reader

# Profondità di lettura (pacchetti per sessione, byte per direzione, caratteri mostrati): si parte dal livello 0 e l'utente chiede «altri» a mano a mano.
DEPTHS = [(3000, 64 * 1024, 1500), (6000, 256 * 1024, 8000), (20000, 1 << 20, 40000), (60000, 4 << 20, 200000), (200000, 32 << 20, 2_000_000)]
MAX_DEPTH = len(DEPTHS) - 1
depth_var: contextvars.ContextVar = contextvars.ContextVar("payload_depth", default=0)


MODBUS_FUNC = {"1": "lettura coil", "2": "lettura ingressi discreti", "3": "lettura holding register", "4": "lettura input register", "5": "SCRITTURA singolo coil",
               "6": "SCRITTURA singolo registro", "15": "SCRITTURA più coil", "16": "SCRITTURA più registri", "22": "SCRITTURA con maschera", "23": "lettura/SCRITTURA registri",
               "43": "identificazione dispositivo"}


def limits() -> tuple:
    return DEPTHS[min(max(depth_var.get(), 0), MAX_DEPTH)]
FIELDS = ["frame.number", "tcp.seq_raw", "tcp.payload", "udp.payload", "modbus.func_code",
          "modbus.reference_num", "modbus.word_cnt", "modbus.regval_uint16", "dnp3.al.func"]
INDICATORS = [
    ("comandi di shell", r"(/bin/(ba)?sh\b|cmd\.exe|powershell|\bwget\s+http|\bcurl\s+http|chmod\s+\+x|/etc/passwd)"),
    ("possibile SQL injection", r"(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|'(\s|%20)*or(\s|%20)*'?1'?(\s|%20)*=)"),
    ("path traversal", r"(\.\./\.\./|%2e%2e%2f)"),
    ("script nella richiesta", r"(<script|%3cscript)"),
    ("lungo blocco base64", r"[A-Za-z0-9+/]{200,}={0,2}"),
    ("credenziali", r"(authorization:\s*basic|^PASS |[?&\s](password|passwd|pwd)=|password:\s)"),
]
REDACT = [
    (r"(?im)^((?:proxy-)?authorization:\s*\S+\s+)\S+", r"\1[oscurato]"),
    (r"(?im)^((?:set-)?cookie:\s*).+$", r"\1[oscurato]"),
    (r"(?m)^(PASS )[^\r\n]+", r"\1[oscurato]"),
    (r"(?i)((?:password|passwd|pwd|token|api_?key|secret)[\"']?\s*[=:]\s*[\"']?)[^&\s\"',;]+", r"\1[oscurato]"),
]


def redact(text: str) -> str:
    for pattern, repl in REDACT:
        text = re.sub(pattern, repl, text)
    return text


def entropy(data: bytes) -> float:
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values()) if data else 0.0


def indicators(data: bytes) -> list[str]:
    text = data.decode("latin-1")
    found = [name for name, rx in INDICATORS if re.search(rx, text, re.I | re.M)]
    if re.search(rb"MZ[\s\S]{60,300}?PE\x00\x00", data) or b"\x7fELF" in data:
        found.append("intestazione di un eseguibile")
    if data[:2] == b"\x16\x03" or data[:4] == b"SSH-":
        found.append("traffico cifrato (TLS/SSH): contenuto non leggibile")
    elif len(data) > 512 and entropy(data) > 7.2:
        found.append("entropia alta: dati cifrati o compressi")
    return found


def readable(data: bytes) -> str:
    text = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data).replace("\r", "")
    return re.sub(r"\.{8,}", "[...]", text)


B64_RX = re.compile(rb"[A-Za-z0-9+/_-]{24,}={0,2}")
BASIC_SHAPE = re.compile(r"^[^:\s]{1,40}:\S{1,80}$")


def b64_blocks(raw: bytes, max_blocks: int = 30) -> list[dict]:
    """Blocchi base64 trovati nel contenuto, già decodificati (testo oppure binario con anteprima esadecimale). I blocchi ripetuti sono contati una volta sola.
    Il testo decodificato passa dalle stesse regole di oscuramento; le intestazioni di autenticazione e i blocchi che sembrano «utente:password» non si mostrano."""
    out: list[dict] = []
    seen: dict = {}
    for m in B64_RX.finditer(raw):
        core = m.group().rstrip(b"=")
        if len(core) % 4 == 1:
            core = core[:-1]
        try:
            dec = base64.b64decode(core + b"=" * (-len(core) % 4), altchars=b"-_" if (b"-" in core or b"_" in core) else None)
        except ValueError:
            continue
        if len(dec) < 12 or len(set(core)) < 6:
            continue
        key = hash(dec)
        if key in seen:
            seen[key]["repeat"] += 1
            continue
        if len(out) >= max_blocks:
            break
        printable = sum(1 for b in dec if 32 <= b < 127 or b in (9, 10, 13)) / len(dec)
        text_kind = printable >= 0.85
        decoded_text = dec.decode("latin-1")
        before = raw[max(0, m.start() - 40):m.start()].lower()
        if b"authorization" in before or b"cookie" in before or (text_kind and BASIC_SHAPE.match(decoded_text)):
            shown = "[oscurato: credenziali o intestazione di autenticazione]"
        else:
            shown = redact(readable(dec))[:2000]
        item = {"offset": m.start(), "encoded": len(m.group()), "bytes": len(dec), "kind": "testo" if text_kind else "binario", "text": shown,
                "hex": dec[:48].hex(" "), "repeat": 1}
        seen[key] = item
        out.append(item)
    return out


def dissect(mini: Path) -> list[list[str]]:
    cmd = [engine.find_tshark(), "-n", "-r", str(mini), "-T", "fields", "-E", "occurrence=a",
           "-E", "aggregator=,", "-E", "separator=/t"]
    for field in FIELDS:
        cmd += ["-e", field]
    res = subprocess.run(cmd, capture_output=True, timeout=300)
    if res.returncode:
        raise RuntimeError(res.stderr.decode(errors="replace")[-500:])
    return [line.split("\t") for line in res.stdout.decode(errors="replace").splitlines()]


def extract_icmp(db, pcap: Path, ip: str, peer: str) -> dict:
    """Dati trasportati dagli ICMP tra due host, anche spezzati in frammenti IP (tunnel ICMP).
    Si leggono le intestazioni IP direttamente dal file: i frammenti si ricompongono per identificativo e offset."""
    result = {"uid": "-", "client": ip, "server": peer, "proto": "icmp", "streams": [], "industrial": [], "notes": []}
    max_packets, max_bytes, max_text = limits()
    rows = db.execute(
        "SELECT file_offset, caplen, linktype, frame, src_ip FROM packets WHERE transport = 'icmp' AND "
        "((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?)) ORDER BY frame LIMIT ?",
        [ip, peer, peer, ip, max_packets + 1]).fetchall()
    cut = len(rows) > max_packets
    if not rows:
        result["notes"].append("Nessun pacchetto ICMP tra questi due host nell'indice.")
        return result
    if cut:
        rows = rows[:max_packets]
        result["notes"].append(f"Molti pacchetti: esaminati i primi {max_packets}.")
    datagrams: dict[tuple, dict] = {}
    types: Counter = Counter()
    fragments = 0
    with pcap.open("rb") as f:
        for offset, caplen, linktype, frame, src in rows:
            f.seek(offset)
            parsed = reader.ip_payload(f.read(caplen), linktype)
            if not parsed or parsed[2] != 1:
                continue
            _, _, _, ident, frag_off, more, body = parsed
            d = datagrams.setdefault((src, ident), {"src": src, "frame": frame, "parts": [], "frames": []})
            d["parts"].append((frag_off, body))
            d["frames"].append(frame)
            fragments += bool(frag_off or more)
            if frag_off == 0 and body:
                types[body[0]] += 1
    streams = {ip: bytearray(), peer: bytearray()}
    frames = {ip: [], peer: []}
    gaps = 0
    sizes = []
    for d in sorted(datagrams.values(), key=lambda d: d["frame"]):
        whole, expected = bytearray(), 0
        for off, body in sorted(d["parts"]):
            if off != expected:
                gaps += 1
            whole += body
            expected = off + len(body)
        data = bytes(whole[8:])  # tolta l'intestazione ICMP (tipo, codice, checksum, id, sequenza)
        sizes.append(len(data))
        if data and len(streams[d["src"]]) < max_bytes:
            streams[d["src"]] += data[:max_bytes - len(streams[d["src"]])]
            frames[d["src"]] += d["frames"][:3]
    for who, direction in ((ip, "client"), (peer, "server")):
        raw = bytes(streams[who])
        if raw:
            text = redact(readable(raw))
            result["streams"].append({"direction": direction, "bytes": len(raw), "frames": frames[who][:20], "indicators": indicators(raw), "text": text[:max_text],
                                      "truncated": len(text) > max_text, "more": len(text) > max_text or len(raw) >= max_bytes or cut, "text_len": len(text), "b64": b64_blocks(raw)})
    names = {0: "echo reply", 8: "echo request", 3: "irraggiungibile", 11: "TTL scaduto", 5: "redirect"}
    result["notes"].append(
        f"{len(rows)} pacchetti ICMP in {len(datagrams)} datagrammi ({fragments} frammenti IP); tipi: "
        + (", ".join(f"{names.get(t, t)} x{n}" for t, n in types.most_common(4)) or "nessuno leggibile")
        + (f"; dati per datagramma: da {min(sizes)} a {max(sizes)} byte (un ping normale ne porta circa 32-56)" if sizes else ""))
    if gaps:
        result["notes"].append(f"{gaps} frammenti mancanti o fuori ordine: il testo può avere dei buchi.")
    if not result["streams"]:
        result["notes"].append("Gli ICMP non contengono dati oltre l'intestazione.")
    result["notes"].append("«client» = dati inviati da " + ip + ", «server» = dati inviati da " + peer + ".")
    return result


def extract(db, pcap: Path, conn: dict) -> dict:
    """conn = riga di zeek_conn. db = packets.duckdb."""
    a, b = conn["id.orig_h"], conn["id.resp_h"]
    ap, bp, proto = conn["id.orig_p"], conn["id.resp_p"], conn["proto"]
    result = {"uid": conn["uid"], "client": f"{a}:{ap}", "server": f"{b}:{bp}", "proto": proto,
              "streams": [], "industrial": [], "notes": []}
    if proto not in ("tcp", "udp"):
        result["notes"].append("Estrazione disponibile solo per TCP e UDP.")
        return result
    max_packets, max_bytes, max_text = limits()
    start = conn["ts"] - 0.001
    end = conn["ts"] + (conn.get("duration") or 60) + 1
    rows = db.execute(
        "SELECT ts, length, file_offset, caplen, linktype, frame, src_ip, src_port FROM packets "
        "WHERE transport = ? AND ts BETWEEN ? AND ? AND ((src_ip=? AND src_port=? AND dst_ip=? AND dst_port=?) "
        "OR (src_ip=? AND src_port=? AND dst_ip=? AND dst_port=?)) ORDER BY frame LIMIT ?",
        [proto, start, end, a, ap, b, bp, b, bp, a, ap, max_packets + 1]).fetchall()
    cut = len(rows) > max_packets
    if cut:
        rows = rows[:max_packets]
        result["notes"].append(f"Sessione lunga: esaminati i primi {max_packets} pacchetti.")
    if not rows:
        result["notes"].append("Nessun pacchetto corrispondente nell'indice.")
        return result
    with tempfile.TemporaryDirectory() as tmp:
        mini = Path(tmp) / "session.pcap"
        reader.write_subset(pcap, [r[:5] for r in rows], mini)
        lines = dissect(mini)

    data = {"client": bytearray(), "server": bytearray()}
    frames, seen = {"client": [], "server": []}, set()
    for row, line in zip(rows, lines):
        values = dict(zip(FIELDS, line + [""] * len(FIELDS)))
        frame = row[5]
        side = "client" if (row[6], row[7]) == (a, ap) else "server"
        if values["modbus.func_code"] or values["dnp3.al.func"]:
            if len(result["industrial"]) < 40:
                item = {"frame": frame, "da": side}
                item.update({k: values[k][:200] for k in FIELDS[4:] if values[k]})
                if values["modbus.func_code"]:
                    item["modbus_funzione"] = MODBUS_FUNC.get(values["modbus.func_code"].split(",")[0], "altra funzione")
                result["industrial"].append(item)
        payload = values["tcp.payload"] or values["udp.payload"]
        if not payload:
            continue
        chunk = bytes.fromhex(payload.split(",")[0].replace(":", ""))
        key = (side, values["tcp.seq_raw"], chunk)
        if proto == "tcp" and key in seen:  # ritrasmissione
            continue
        seen.add(key)
        if len(data[side]) < max_bytes:
            data[side] += chunk[:max_bytes - len(data[side])]
            frames[side].append(frame)

    for side, raw in data.items():
        if not raw:
            continue
        raw = bytes(raw)
        text = redact(readable(raw))
        if 23 in (bp, ap) and side == "client":
            text = "[input Telnet nascosto: può contenere password]"
        result["streams"].append({"direction": side, "bytes": len(raw), "frames": frames[side][:20],
                                  "indicators": indicators(raw), "text": text[:max_text], "truncated": len(text) > max_text,
                                  "more": len(text) > max_text or len(raw) >= max_bytes or cut, "text_len": len(text),
                                  "b64": [] if (23 in (bp, ap) and side == "client") else b64_blocks(raw)})
    if not result["streams"]:
        result["notes"].append("La sessione non contiene dati applicativi (solo intestazioni).")
    result["notes"].append("Contenuto in ordine di cattura, senza riassemblaggio completo.")
    return result


def conns_from_packets(db, ip: str, peer: str, proto: str = "", port=None, top: int = 3) -> list[dict]:
    """Sessioni TCP/UDP tra due host ricavate dalla sola tabella dei pacchetti (senza Zeek): le `top` con più byte.
    Stesso formato di una riga di zeek_conn, così `extract` funziona uguale."""
    cond = ["transport IN ('tcp', 'udp')", "((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?))"]
    params: list = [ip, peer, peer, ip]
    if proto in ("tcp", "udp"):
        cond[0] = "transport = ?"
        params.insert(0, proto)
    if port is not None:
        cond.append("(src_port = ? OR dst_port = ?)")
        params += [port, port]
    found = db.execute(
        "SELECT transport, src_ip, src_port, dst_ip, dst_port, min(ts), max(ts), sum(length), min(frame) FROM packets "
        f"WHERE {' AND '.join(cond)} GROUP BY 1, 2, 3, 4, 5", params).fetchall()
    flows: dict[tuple, dict] = {}
    for tr, sip, sp, dip, dp, t0, t1, size, first in found:
        key = (tr, *sorted(((sip, sp), (dip, dp))))
        f = flows.setdefault(key, {"t0": t0, "t1": t1, "size": 0, "first": first, "orig": (sip, sp, dip, dp)})
        f["size"] += size or 0
        f["t1"] = max(f["t1"], t1)
        if t0 < f["t0"] or (t0 == f["t0"] and first < f["first"]):
            f["t0"], f["first"], f["orig"] = t0, first, (sip, sp, dip, dp)  # il client è chi scrive per primo
    out = []
    for key, f in sorted(flows.items(), key=lambda kv: -kv[1]["size"])[:top]:
        a, ap, b, bp = f["orig"]
        out.append({"uid": f"pkt-{key[0]}-{a}:{ap}-{b}:{bp}", "ts": f["t0"], "duration": f["t1"] - f["t0"], "id.orig_h": a, "id.orig_p": ap,
                    "id.resp_h": b, "id.resp_p": bp, "proto": key[0]})
    return out
