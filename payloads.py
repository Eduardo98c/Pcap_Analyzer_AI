"""Payload di una singola sessione: estratti per posizione, ridotti e oscurati prima di mostrarli o darli all'IA."""
import math
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import engine
import reader

MAX_PACKETS = 3000      # pacchetti letti per sessione
MAX_BYTES = 64 * 1024   # byte esaminati per direzione
MAX_TEXT = 1500         # caratteri mostrati per direzione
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


def dissect(mini: Path) -> list[list[str]]:
    cmd = [engine.find_tshark(), "-n", "-r", str(mini), "-T", "fields", "-E", "occurrence=a",
           "-E", "aggregator=,", "-E", "separator=/t"]
    for field in FIELDS:
        cmd += ["-e", field]
    res = subprocess.run(cmd, capture_output=True, timeout=60)
    if res.returncode:
        raise RuntimeError(res.stderr.decode(errors="replace")[-500:])
    return [line.split("\t") for line in res.stdout.decode(errors="replace").splitlines()]


def extract_icmp(db, pcap: Path, ip: str, peer: str) -> dict:
    """Dati trasportati dagli ICMP tra due host, anche spezzati in frammenti IP (tunnel ICMP).
    Si leggono le intestazioni IP direttamente dal file: i frammenti si ricompongono per identificativo e offset."""
    result = {"uid": "-", "client": ip, "server": peer, "proto": "icmp", "streams": [], "industrial": [], "notes": []}
    rows = db.execute(
        "SELECT file_offset, caplen, linktype, frame, src_ip FROM packets WHERE transport = 'icmp' AND "
        "((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?)) ORDER BY frame LIMIT ?",
        [ip, peer, peer, ip, MAX_PACKETS + 1]).fetchall()
    if not rows:
        result["notes"].append("Nessun pacchetto ICMP tra questi due host nell'indice.")
        return result
    if len(rows) > MAX_PACKETS:
        rows = rows[:MAX_PACKETS]
        result["notes"].append(f"Molti pacchetti: esaminati i primi {MAX_PACKETS}.")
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
        if data and len(streams[d["src"]]) < MAX_BYTES:
            streams[d["src"]] += data[:MAX_BYTES - len(streams[d["src"]])]
            frames[d["src"]] += d["frames"][:3]
    for who, direction in ((ip, "client"), (peer, "server")):
        raw = bytes(streams[who])
        if raw:
            text = redact(readable(raw))
            result["streams"].append({"direction": direction, "bytes": len(raw), "frames": frames[who][:20],
                                      "indicators": indicators(raw), "text": text[:MAX_TEXT], "truncated": len(text) > MAX_TEXT})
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
    start = conn["ts"] - 0.001
    end = conn["ts"] + (conn.get("duration") or 60) + 1
    rows = db.execute(
        "SELECT ts, length, file_offset, caplen, linktype, frame, src_ip, src_port FROM packets "
        "WHERE transport = ? AND ts BETWEEN ? AND ? AND ((src_ip=? AND src_port=? AND dst_ip=? AND dst_port=?) "
        "OR (src_ip=? AND src_port=? AND dst_ip=? AND dst_port=?)) ORDER BY frame LIMIT ?",
        [proto, start, end, a, ap, b, bp, b, bp, a, ap, MAX_PACKETS + 1]).fetchall()
    if len(rows) > MAX_PACKETS:
        rows = rows[:MAX_PACKETS]
        result["notes"].append(f"Sessione lunga: esaminati i primi {MAX_PACKETS} pacchetti.")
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
                result["industrial"].append(item)
        payload = values["tcp.payload"] or values["udp.payload"]
        if not payload:
            continue
        chunk = bytes.fromhex(payload.split(",")[0].replace(":", ""))
        key = (side, values["tcp.seq_raw"], chunk)
        if proto == "tcp" and key in seen:  # ritrasmissione
            continue
        seen.add(key)
        if len(data[side]) < MAX_BYTES:
            data[side] += chunk[:MAX_BYTES - len(data[side])]
            frames[side].append(frame)

    for side, raw in data.items():
        if not raw:
            continue
        raw = bytes(raw)
        text = redact(readable(raw))
        if 23 in (bp, ap) and side == "client":
            text = "[input Telnet nascosto: può contenere password]"
        result["streams"].append({"direction": side, "bytes": len(raw), "frames": frames[side][:20],
                                  "indicators": indicators(raw), "text": text[:MAX_TEXT],
                                  "truncated": len(text) > MAX_TEXT})
    if not result["streams"]:
        result["notes"].append("La sessione non contiene dati applicativi (solo intestazioni).")
    result["notes"].append("Contenuto in ordine di cattura, senza riassemblaggio completo.")
    return result
