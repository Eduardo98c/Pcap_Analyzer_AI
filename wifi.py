"""Frame Wi-Fi 802.11 (link-type 105 e radiotap 127): livello 2 per l'indice dei pacchetti e tabella `wifi`
con reti (beacon, probe response), deautenticazioni, autenticazioni ed EAPOL. Non decifra nulla."""
import struct

COLUMNS = {"frame": "BIGINT", "ts": "DOUBLE", "kind": "VARCHAR", "sa": "VARCHAR", "da": "VARCHAR",
           "bssid": "VARCHAR", "ssid": "VARCHAR", "channel": "INTEGER", "security": "VARCHAR",
           "ciphers": "VARCHAR", "group_cipher": "VARCHAR", "akm": "VARCHAR", "pmf": "INTEGER",
           "wps": "INTEGER", "reason": "INTEGER"}
LINKTYPES = (105, 127)
MGMT_KINDS = {0: "assoc_req", 1: "assoc_resp", 2: "reassoc_req", 3: "reassoc_resp", 4: "probe_req", 5: "probe_resp",
              8: "beacon", 10: "disassoc", 11: "auth", 12: "deauth"}
CIPHERS = {1: "WEP40", 2: "TKIP", 4: "CCMP", 5: "WEP104", 8: "GCMP", 9: "GCMP-256", 10: "CCMP-256"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE", 18: "OWE"}


def _mac(raw: bytes) -> str:
    return raw.hex(":")


def strip_radiotap(data: bytes, linktype: int) -> bytes:
    if linktype == 127 and len(data) >= 8:
        return data[struct.unpack_from("<H", data, 2)[0]:]
    return data


def header(data: bytes):
    """(tipo, sottotipo, flag, indirizzi, lunghezza intestazione) oppure None se troncato."""
    if len(data) < 10:
        return None
    ftype, subtype, flags = data[0] >> 2 & 3, data[0] >> 4, data[1]
    n = 24
    if ftype == 2:
        if flags & 3 == 3:
            n += 6
        if subtype & 8:
            n += 2
    if flags & 0x80 and (ftype == 0 or (ftype == 2 and subtype & 8)):
        n += 4  # campo HT Control
    if len(data) < min(n, 16):
        return None
    addrs = [_mac(data[i:i + 6]) for i in (4, 10, 16, 24) if len(data) >= i + 6]
    return ftype, subtype, flags, addrs, n


def l2(data: bytes, linktype: int):
    """(dati senza radiotap, ethertype o None, offset del livello 3, (mac sorgente, mac destinazione)).
    Solo i frame dati non cifrati con LLC/SNAP portano un livello 3 leggibile."""
    data = strip_radiotap(data, linktype)
    h = header(data)
    if not h:
        return data, None, 0, (None, None)
    ftype, subtype, flags, a, n = h
    if ftype == 0:  # gestione: trasmittente e ricevente
        return data, None, 0, (a[1], a[0]) if len(a) > 1 else (None, None)
    if ftype != 2:
        return data, None, 0, (None, None)
    to_ds, from_ds = flags & 1, flags >> 1 & 1
    if len(a) < 3:
        return data, None, 0, (None, None)
    if not to_ds and not from_ds:
        sa, da = a[1], a[0]
    elif to_ds and not from_ds:
        sa, da = a[1], a[2]
    elif from_ds and not to_ds:
        sa, da = a[2], a[0]
    else:
        sa, da = (a[3] if len(a) > 3 else a[1]), a[2]
    if subtype & 4 or flags & 0x40 or len(data) < n + 8 or data[n:n + 3] != b"\xaa\xaa\x03":
        return data, None, 0, (sa, da)
    return data, data[n + 6] << 8 | data[n + 7], n + 8, (sa, da)


def _suites(body: bytes, pos: int, table: dict, skip_group=False):
    """Elenco di suite (OUI di 3 byte + tipo) a partire da pos: (nomi, nuovo pos)."""
    if len(body) < pos + 2:
        return [], pos
    count = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    names = []
    for _ in range(min(count, 8)):
        if len(body) < pos + 4:
            break
        names.append(table.get(body[pos + 3], f"tipo {body[pos + 3]}"))
        pos += 4
    return names, pos


def _rsn(body: bytes, vendor: bool) -> dict:
    """RSN (WPA2/WPA3) o IE vendor WPA: gruppo, cifrari a coppie, AKM, capacità."""
    pos = 2  # versione
    out = {"group": "", "pairwise": [], "akm": [], "pmf": 0}
    if len(body) >= pos + 4:
        out["group"] = CIPHERS.get(body[pos + 3], f"tipo {body[pos + 3]}")
        pos += 4
    out["pairwise"], pos = _suites(body, pos, CIPHERS)
    out["akm"], pos = _suites(body, pos, AKMS)
    if not vendor and len(body) >= pos + 2:
        out["pmf"] = 1 if struct.unpack_from("<H", body, pos)[0] & 0xC0 else 0
    return out


def _tags(body: bytes) -> dict:
    out = {"ssid": None, "channel": None, "rsn": None, "wpa": None, "wps": 0}
    i = 0
    while i + 2 <= len(body):
        tag, size = body[i], body[i + 1]
        val = body[i + 2:i + 2 + size]
        i += 2 + size
        if tag == 0:
            out["ssid"] = val.decode("utf-8", "replace")
        elif tag == 3 and val:
            out["channel"] = val[0]
        elif tag == 48:
            out["rsn"] = _rsn(val, False)
        elif tag == 221 and val[:3] == b"\x00\x50\xf2" and len(val) > 4:
            if val[3] == 1:
                out["wpa"] = _rsn(val[4:], True)
            elif val[3] == 4:
                out["wps"] = 1
    return out


def clean(text) -> str:
    return "".join(c if c.isprintable() else " " for c in str(text or "")).strip()[:64]


def security(tags: dict, privacy: bool):
    """(sintesi, cifrari, cifrario di gruppo, AKM, PMF)."""
    rsn, wpa = tags["rsn"], tags["wpa"]
    if rsn:
        akm, ciphers = rsn["akm"], sorted(set(rsn["pairwise"]))
        if "SAE" in akm and "PSK" in akm:
            kind = "WPA2/WPA3-Personal"
        elif "SAE" in akm or "FT-SAE" in akm:
            kind = "WPA3-SAE"
        elif "OWE" in akm:
            kind = "OWE"
        elif any(a.startswith("802.1X") or a.startswith("FT-802") for a in akm):
            kind = "WPA2-Enterprise"
        else:
            kind = "WPA2-PSK" if "PSK" in akm or "PSK-SHA256" in akm or "FT-PSK" in akm else "WPA2"
        return kind, ",".join(ciphers), rsn["group"], ",".join(akm), rsn["pmf"]
    if wpa:
        return "WPA", ",".join(sorted(set(wpa["pairwise"]))), wpa["group"], ",".join(wpa["akm"]), 0
    return ("WEP" if privacy else "aperta"), "", "", "", 0


def record(data: bytes, linktype: int):
    """Riga per la tabella `wifi` (senza frame e ts) oppure None."""
    data = strip_radiotap(data, linktype)
    h = header(data)
    if not h:
        return None
    ftype, subtype, flags, a, n = h
    if ftype == 0 and subtype in MGMT_KINDS and len(a) >= 3:
        kind = MGMT_KINDS[subtype]
        base = {"kind": kind, "sa": a[1], "da": a[0], "bssid": a[2]}
        if kind in ("beacon", "probe_resp"):
            if len(data) < n + 12:
                return None
            privacy = bool(struct.unpack_from("<H", data, n + 10)[0] & 0x10)
            tags = _tags(data[n + 12:])
            sec, ciphers, group, akm, pmf = security(tags, privacy)
            return {**base, "ssid": clean(tags["ssid"]), "channel": tags["channel"], "security": sec, "ciphers": ciphers,
                    "group_cipher": group, "akm": akm, "pmf": pmf, "wps": tags["wps"]}
        if kind == "probe_req":
            return {**base, "ssid": clean(_tags(data[n:])["ssid"])}
        if kind in ("deauth", "disassoc") and len(data) >= n + 2:
            return {**base, "reason": struct.unpack_from("<H", data, n)[0]}
        if kind == "auth" and len(data) >= n + 2:
            return {**base, "security": "WEP (chiave condivisa)" if struct.unpack_from("<H", data, n)[0] == 1 else ""}
        if kind in ("assoc_req", "reassoc_req"):
            return {**base, "ssid": clean(_tags(data[n + (4 if kind == "assoc_req" else 10):])["ssid"])}
        return base
    if ftype == 2 and not flags & 0x40 and not subtype & 4 and len(data) >= n + 8 and data[n:n + 3] == b"\xaa\xaa\x03" \
            and data[n + 6:n + 8] == b"\x88\x8e" and len(a) >= 3:
        d = l2(data, 105)[3]  # EAPOL: scambio delle chiavi WPA (handshake)
        to_ds = flags & 1
        return {"kind": "eapol", "sa": d[0], "da": d[1], "bssid": a[0] if to_ds else a[1]}
    return None


def tsv_line(frame: int, ts: float, rec: dict) -> str:
    vals = [frame, f"{ts:.9f}"] + [rec.get(c, "") for c in list(COLUMNS)[2:]]
    return "\t".join("" if v is None else str(v) for v in vals) + "\n"
