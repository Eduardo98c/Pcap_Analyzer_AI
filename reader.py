"""Lettore pcap/pcapng: legge solo le intestazioni e ricorda dove sta ogni pacchetto."""
import ipaddress
import os
import struct
from functools import lru_cache

import webattacks
import wifi

COLUMNS = {"frame": "BIGINT", "ts": "DOUBLE", "length": "INTEGER", "src_ip": "VARCHAR",
           "dst_ip": "VARCHAR", "src_port": "INTEGER", "dst_port": "INTEGER",
           "transport": "VARCHAR", "tcp_flags": "INTEGER", "icmp_type": "INTEGER",
           "icmp_code": "INTEGER", "arp_op": "INTEGER", "arp_sha": "VARCHAR",
           "arp_spa": "VARCHAR", "arp_tpa": "VARCHAR", "eth_src": "VARCHAR", "eth_dst": "VARCHAR",
           "file_offset": "BIGINT",
           "caplen": "INTEGER", "linktype": "INTEGER"}
MAX_CAPLEN = 16 * 1024 * 1024
PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
              b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}


class CaptureError(RuntimeError):
    pass


@lru_cache(maxsize=65536)
def ip_text(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


@lru_cache(maxsize=65536)
def mac_text(raw: bytes) -> str:
    return raw.hex(":")


def decode(data: bytes, linktype: int):
    """(src_ip, dst_ip, src_port, dst_port, transport, tcp_flags, icmp_type, icmp_code,
    arp_op, arp_sha, arp_spa, arp_tpa, eth_src, eth_dst); None dove non c'è. Per ARP src/dst sono
    mittente e destinatario. I MAC Ethernet ci sono solo con link-type Ethernet."""
    macs = (mac_text(data[6:12]), mac_text(data[0:6])) if linktype == 1 and len(data) >= 14 else (None, None)
    try:
        if linktype in wifi.LINKTYPES:         # Wi-Fi 802.11 (anche con radiotap): MAC sempre, IP nei dati non cifrati
            data, etype, pos, macs = wifi.l2(data, linktype)
            if etype is None:
                return (None,) * 12 + macs
        elif linktype == 1:                    # Ethernet
            etype, pos = data[12] << 8 | data[13], 14
        elif linktype == 113:                  # Linux cooked
            etype, pos = data[14] << 8 | data[15], 16
        elif linktype in (12, 101, 228, 229):  # IP senza livello 2
            etype, pos = (0x86DD if data[0] >> 4 == 6 else 0x0800), 0
        else:
            return (None,) * 12 + macs
        empty = (None,) * 12 + macs
        while etype in (0x8100, 0x88A8, 0x9100):  # VLAN
            etype, pos = data[pos + 2] << 8 | data[pos + 3], pos + 4
        first_fragment = True
        if etype == 0x0800:
            proto = data[pos + 9]
            src, dst = data[pos + 12:pos + 16], data[pos + 16:pos + 20]
            first_fragment = not ((data[pos + 6] & 0x1F) << 8 | data[pos + 7])
            pos += (data[pos] & 0x0F) * 4
        elif etype == 0x86DD:
            proto = data[pos + 6]
            src, dst = data[pos + 8:pos + 24], data[pos + 24:pos + 40]
            pos += 40
            while proto in (0, 43, 44, 51, 60):  # header di estensione
                if proto == 44:
                    first_fragment = not ((data[pos + 2] << 8 | data[pos + 3]) >> 3)
                    size = 8
                else:
                    size = (data[pos + 1] + 2) * 4 if proto == 51 else (data[pos + 1] + 1) * 8
                proto, pos = data[pos], pos + size
        elif etype == 0x0806:  # ARP su Ethernet/IPv4
            if data[pos + 4] != 6 or data[pos + 5] != 4:
                return empty
            spa, tpa = ip_text(data[pos + 14:pos + 18]), ip_text(data[pos + 24:pos + 28])
            return (spa, tpa, None, None, "arp", None, None, None, data[pos + 6] << 8 | data[pos + 7],
                    data[pos + 8:pos + 14].hex(":"), spa, tpa, *macs)
        else:
            return empty
        if len(src) not in (4, 16) or len(dst) != len(src):
            return empty
        src, dst = ip_text(src), ip_text(dst)
        name = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}.get(proto)
        sport = dport = flags = itype = icode = None
        if first_fragment and proto in (1, 58) and len(data) >= pos + 2:
            itype, icode = data[pos], data[pos + 1]
        if first_fragment and proto in (6, 17) and len(data) >= pos + 4:
            sport, dport = data[pos] << 8 | data[pos + 1], data[pos + 2] << 8 | data[pos + 3]
            if proto == 6 and len(data) > pos + 13:
                flags = data[pos + 13]
        return src, dst, sport, dport, name, flags, itype, icode, None, None, None, None, *macs
    except IndexError:  # pacchetto troncato
        return (None,) * 12 + macs


def ip_ttl(data: bytes, linktype: int):
    """TTL (IPv4) o hop limit (IPv6) del pacchetto; None se non è IP o è troncato."""
    try:
        if linktype == 1:
            etype, pos = data[12] << 8 | data[13], 14
        elif linktype == 113:
            etype, pos = data[14] << 8 | data[15], 16
        elif linktype in (12, 101, 228, 229):
            etype, pos = (0x86DD if data[0] >> 4 == 6 else 0x0800), 0
        else:
            return None
        while etype in (0x8100, 0x88A8, 0x9100):
            etype, pos = data[pos + 2] << 8 | data[pos + 3], pos + 4
        if etype == 0x0800:
            return data[pos + 8]
        if etype == 0x86DD:
            return data[pos + 7]
    except IndexError:
        return None
    return None


def ip_payload(data: bytes, linktype: int):
    """IPv4: (src, dst, protocollo, identificativo, offset del frammento in byte, altri frammenti, dati IP).
    None se non è IPv4 o il pacchetto è troncato."""
    try:
        if linktype == 1:
            etype, pos = data[12] << 8 | data[13], 14
        elif linktype == 113:
            etype, pos = data[14] << 8 | data[15], 16
        elif linktype in (12, 101, 228, 229):
            etype, pos = (0x86DD if data[0] >> 4 == 6 else 0x0800), 0
        else:
            return None
        while etype in (0x8100, 0x88A8, 0x9100):
            etype, pos = data[pos + 2] << 8 | data[pos + 3], pos + 4
        if etype != 0x0800 or data[pos] >> 4 != 4:
            return None
        ihl, total = (data[pos] & 0x0F) * 4, data[pos + 2] << 8 | data[pos + 3]
        flags_off = data[pos + 6] << 8 | data[pos + 7]
        end = min(len(data), pos + total) if total >= ihl else len(data)
        return (ip_text(data[pos + 12:pos + 16]), ip_text(data[pos + 16:pos + 20]), data[pos + 9],
                data[pos + 4] << 8 | data[pos + 5], (flags_off & 0x1FFF) * 8, bool(flags_off & 0x2000),
                data[pos + ihl:end])
    except IndexError:
        return None


def _records_pcap(f, magic):
    endian, unit = PCAP_MAGIC[magic]
    header = f.read(20)
    if len(header) < 20:
        raise CaptureError("intestazione pcap incompleta")
    linktype = struct.unpack(endian + "I", header[16:])[0] & 0xFFFF
    record = struct.Struct(endian + "IIII")
    offset = 24
    while True:
        head = f.read(16)
        if not head:
            return
        if len(head) < 16:
            raise CaptureError("file troncato")
        sec, frac, caplen, length = record.unpack(head)
        if caplen > MAX_CAPLEN:
            raise CaptureError("record non valido")
        data = f.read(caplen)
        if len(data) < caplen:
            raise CaptureError("file troncato")
        yield sec + frac * unit, length, offset + 16, linktype, data
        offset += 16 + caplen


def _records_pcapng(f):
    f.seek(0)
    offset, endian, interfaces = 0, "<", []
    while True:
        head = f.read(8)
        if not head:
            return
        if len(head) < 8:
            raise CaptureError("file troncato")
        extra = b""
        if head[:4] == b"\n\r\r\n":  # nuova sezione: cambia l'ordine dei byte
            extra = f.read(4)
            endian = "<" if extra == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        kind, size = struct.unpack(endian + "II", head)
        if size < 12 or size > MAX_CAPLEN + 65536 or size % 4:
            raise CaptureError("blocco pcapng non valido")
        body = extra + f.read(size - 8 - len(extra))
        if len(body) < size - 8:
            raise CaptureError("file troncato")
        if kind == 1:  # descrizione interfaccia
            linktype, unit, pos = struct.unpack_from(endian + "H", body)[0], 1e-6, 8
            while pos + 4 <= len(body) - 4:
                code, olen = struct.unpack_from(endian + "HH", body, pos)
                if code == 0:
                    break
                if code == 9 and olen:
                    v = body[pos + 4]
                    unit = 2.0 ** -(v & 127) if v & 128 else 10.0 ** -v
                pos += 4 + (olen + 3) // 4 * 4
            interfaces.append((linktype, unit))
        elif kind == 6:  # pacchetto
            iface, high, low, caplen, length = struct.unpack_from(endian + "IIIII", body)
            if iface >= len(interfaces) or caplen > len(body) - 24:
                raise CaptureError("pacchetto pcapng non valido")
            linktype, unit = interfaces[iface]
            yield ((high << 32) | low) * unit, length, offset + 28, linktype, body[20:20 + caplen]
        elif kind in (2, 3):
            raise CaptureError("blocco pcapng obsoleto o senza orario: converti il file con editcap")
        offset += size


_count_cache: dict = {}


def count_packets(path) -> int:
    """Numero esatto di pacchetti: salta da un'intestazione all'altra senza decodificare (pcap classico: ~2 s per 2 milioni); 0 se il formato non lo permette (pcapng)."""
    st = path.stat()
    key = (str(path), st.st_size, st.st_mtime_ns)
    if key in _count_cache:
        return _count_cache[key]
    n = 0
    with path.open("rb", buffering=1 << 20) as f:
        magic = f.read(4)
        if magic in PCAP_MAGIC:
            endian = PCAP_MAGIC[magic][0]
            f.seek(24)
            while True:
                head = f.read(16)
                if len(head) < 16:
                    break
                incl = struct.unpack(endian + "IIII", head)[2]
                if incl > 0x4000000:
                    n = 0
                    break
                f.seek(incl, 1)
                n += 1
    _count_cache.clear()
    _count_cache[key] = n
    return n


def chunk_starts(path, parts: int):
    """Pcap classico: [(offset del record, numero del primo pacchetto, pacchetti del blocco)] per dividere il file in `parts` blocchi; None se non è un pcap classico."""
    with path.open("rb", buffering=1 << 20) as f:
        magic = f.read(4)
        if magic not in PCAP_MAGIC:
            return None
        endian = PCAP_MAGIC[magic][0]
        f.seek(24)
        offsets, pos = [], 24
        while True:
            head = f.read(16)
            if len(head) < 16:
                break
            incl = struct.unpack(endian + "IIII", head)[2]
            if incl > MAX_CAPLEN:
                return None
            offsets.append(pos)
            f.seek(incl, 1)
            pos += 16 + incl
    total = len(offsets)
    if total < parts * 2:
        return None
    step = -(-total // parts)
    return [(offsets[i], i + 1, min(step, total - i)) for i in range(0, total, step)]


def records_range(path, offset: int, count: int):
    """Come records(), ma solo `count` pacchetti a partire dal record che inizia a `offset` (pcap classico)."""
    with path.open("rb", buffering=1 << 20) as f:
        magic = f.read(4)
        endian, unit = PCAP_MAGIC[magic]
        f.seek(20)
        linktype = struct.unpack(endian + "I", f.read(4))[0] & 0xFFFF
        record = struct.Struct(endian + "IIII")
        f.seek(offset)
        for _ in range(count):
            head = f.read(16)
            if len(head) < 16:
                return
            sec, frac, caplen, length = record.unpack(head)
            data = f.read(caplen)
            yield sec + frac * unit, length, offset + 16, linktype, data
            offset += 16 + caplen


def records(f):
    magic = f.read(4)
    if magic in PCAP_MAGIC:
        return _records_pcap(f, magic)
    if magic == b"\n\r\r\n":
        return _records_pcapng(f)
    raise CaptureError("il file non è un pcap o pcapng")


def write_index(pcap, tsv, progress=lambda fraction: None, wifi_tsv=None, web_tsv=None):
    """Scrive l'indice in TSV (e, se richiesto, le righe Wi-Fi in wifi_tsv e gli attacchi web trovati nei payload in web_tsv).
    Ritorna (pacchetti, avviso)."""
    size, count, warning, web_hits = max(pcap.stat().st_size, 1), 0, "", 0
    with pcap.open("rb", buffering=1 << 20) as f, tsv.open("w", newline="\n") as out, \
            (wifi_tsv.open("w", newline="\n") if wifi_tsv else open(os.devnull, "w")) as wout, \
            (web_tsv.open("w", newline="\n") if web_tsv else open(os.devnull, "w")) as webout:
        try:
            for ts, length, offset, linktype, data in records(f):
                count += 1
                if wifi_tsv and linktype in wifi.LINKTYPES:
                    rec = wifi.record(data, linktype)
                    if rec:
                        wout.write(wifi.tsv_line(count, ts, rec))
                fields = decode(data, linktype)
                out.write("\t".join("" if v is None else str(v) for v in (
                    count, f"{ts:.9f}", length, *fields, offset, len(data), linktype)) + "\n")
                if web_tsv and fields[4] == "tcp" and web_hits < webattacks.MAX_HITS:
                    ip = ip_payload(data, linktype)
                    if ip and ip[2] == 6 and not ip[4] and len(ip[6]) > 20:
                        tcp = ip[6]
                        body = tcp[(tcp[12] >> 4) * 4:] if len(tcp) > 12 else b""
                        for ident, sample in webattacks.scan(body, fields[3]):
                            webout.write(webattacks.tsv_line(count, ts, fields[0], fields[1], fields[3], ident, sample))
                            web_hits += 1
                if count % 100_000 == 0:
                    progress(offset / size)
        except (CaptureError, struct.error) as exc:
            if not count:
                raise CaptureError(str(exc)) from exc
            warning = f"lettura interrotta dopo {count} pacchetti: {exc}"
    return count, warning


def write_web(pcap, tsv):
    """Solo gli attacchi web (per analisi create prima del rilevatore): rilegge il PCAP senza rifare l'indice."""
    hits = 0
    with pcap.open("rb", buffering=1 << 20) as f, tsv.open("w", newline="\n") as out:
        try:
            for count, (ts, _length, _offset, linktype, data) in enumerate(records(f), 1):
                fields = decode(data, linktype)
                if fields[4] != "tcp" or hits >= webattacks.MAX_HITS:
                    continue
                ip = ip_payload(data, linktype)
                if ip and ip[2] == 6 and not ip[4] and len(ip[6]) > 20:
                    tcp = ip[6]
                    body = tcp[(tcp[12] >> 4) * 4:] if len(tcp) > 12 else b""
                    for ident, sample in webattacks.scan(body, fields[3]):
                        out.write(webattacks.tsv_line(count, ts, fields[0], fields[1], fields[3], ident, sample))
                        hits += 1
        except (CaptureError, struct.error):
            pass
    return hits


def write_subset(pcap, rows, dest):
    """Mini pcap dai pacchetti indicati: rows = [(ts, length, offset, caplen, linktype)]."""
    if len({r[4] for r in rows}) > 1:
        raise CaptureError("pacchetti di interfacce con tipi diversi")
    with pcap.open("rb") as src, dest.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, MAX_CAPLEN, rows[0][4]))
        for ts, length, offset, caplen, _ in rows:
            sec, nano = divmod(round(ts * 1e9), 1_000_000_000)
            src.seek(offset)
            out.write(struct.pack("<IIII", sec, nano, caplen, length) + src.read(caplen))
