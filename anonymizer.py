#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Motore di anonimizzazione (estratto da prompt_anonymizer.py, senza interfaccia grafica).

Sostituisce i dati sensibili con valori FALSI ma plausibili (stesso originale -> stesso falso) e permette di
riportare ai valori originali la risposta di un servizio esterno. Usato da Pcap_Analyzer_AI per il «motore cloud» dell'IA.
Solo libreria standard; spaCy opzionale (non usato dall'app).
"""
import atexit
import base64
import bisect
from array import array
import codecs
import datetime
import functools
import hashlib
import heapq
import hmac
import importlib
import ipaddress
import json
import math
import mmap
import os
import queue
import random
import re
import secrets
import shlex
import shutil
import socket
import string
import struct
import subprocess
import tempfile
import sys
import threading
import time
import uuid
import zipfile
import zlib
from collections import Counter, namedtuple
# @module: data_names | Dizionari statici: nomi/cognomi, liste di valori sicuri, dati per generare i falsi

# ----------------------------------------------------------------------------
# Dizionari
# ----------------------------------------------------------------------------
_FIRST = """Marco Mario Luca Giuseppe Giovanni Antonio Francesco Andrea Alessandro Luigi Paolo
Stefano Roberto Davide Matteo Simone Federico Lorenzo Riccardo Fabio Massimo Claudio Daniele
Michele Salvatore Vincenzo Angelo Carlo Enrico Gabriele Giorgio Pietro Alberto Fabrizio
Emanuele Nicola Franco Sergio Mauro Marcello Gianluca Domenico Tommaso Edoardo Giacomo
Filippo Leonardo Manuel Diego Valerio Cristian Christian Maurizio Raffaele Gianni Renato
Bruno Ugo Dario Samuele Alessio Mattia Nicolò Pasquale Rocco Silvio Walter Giulio Cesare
Marta Maria Anna Giulia Francesca Chiara Sara Laura Valentina Elena Martina Alessia
Federica Silvia Paola Roberta Elisa Simona Barbara Monica Daniela Cristina Claudia Stefania
Michela Serena Alessandra Giorgia Elisabetta Veronica Ilaria Eleonora Angela Lucia
Giovanna Teresa Patrizia Antonella Raffaella Manuela Cinzia Irene Beatrice Sofia
Alice Ginevra Greta Emma Giada Noemi Caterina Carla Katia Debora Tiziana Sabrina
Loredana Nadia Rita Gabriella Luisa Margherita Gianna Lorena Ornella
John James Robert Michael William David Richard Joseph Thomas Charles Daniel Matthew
Anthony Mark Paul Steven Andrew Kevin Brian George Edward Peter Jack Mary Patricia
Jennifer Linda Elizabeth Susan Jessica Sarah Karen Emily Hannah Olivia Sophie Pierre
Jean Hans Carlos Juan Jose Miguel Pedro Ana Anne Marie Jacques Michel Klaus Stefan""".split()

_LAST = """Rossi Russo Ferrari Esposito Bianchi Romano Colombo Ricci Marino Greco Bruno Gallo
Conti Mancini Giordano Rizzo Lombardi Moretti Barbieri Fontana Santoro Mariani Rinaldi
Caruso Ferrara Galli Martini Leone Longo Gentile Martinelli Vitale Lombardo Serra Coppola
D'Angelo Marchetti Parisi Ferraro Ferri Fabbri Bianco Marini Grasso Valentini Messina
Sala Gatti Pellegrini Palumbo Sanna Farina Rizzi Monti Cattaneo Morelli Amato Silvestri
Mazza Testa Grassi Pellegrino Carbone Giuliani Benedetti Barone Rossetti Caputo Montanari
Guerra Palmieri Bernardi Martino Maggi Rota Basile Piras Deluca Desantis Deangelis
Smith Johnson Williams Brown Jones Garcia Miller Davis Müller Schmidt Schneider Dubois
Martin Bernard Lopez Gonzalez Fernandez Taylor Anderson Wilson Moore Clark Walker""".split()

FIRST_NAMES = {n.title() for n in _FIRST}
LAST_NAMES = {n.title() for n in _LAST}

PARTICLES = {"de", "di", "del", "della", "dei", "degli", "dell", "da", "dal", "van", "von",
             "la", "lo", "le", "d"}

_STOP = """gennaio febbraio marzo aprile maggio giugno luglio agosto settembre ottobre novembre
dicembre lunedì martedì mercoledì giovedì venerdì sabato domenica january february march
april may june july august september october november december monday tuesday wednesday
thursday friday saturday sunday via viale piazza piazzale corso largo vicolo strada hotel
srl spa sas snc ltd inc gmbh llc select insert update delete from where table create alter
drop order group values into join left right inner outer having limit offset true false none
null string int integer class def import return public private static void name user admin
test data the and for not per con che come dove quando il gli un una nel nella sul sulla
ciao grazie buongiorno salve cordiali saluti please hello dear hi si no ok sql python java
json xml html http https mysql postgres oracle windows linux ubuntu docker error warning
info debug cliente utente nome cognome email password telefono indirizzo codice fiscale
database server host port token key secret id""".split()
STOP = {w.title() for w in _STOP}

FAKE_FIRST = """Elio Nora Ruben Alma Ivo Dora Livio Mirella Teodoro Lidia Orazio Bianca Gaspare
Fiamma Osvaldo Delia Ettore Vera Corrado Ornella Tullio Selene Amedeo Gilda Ignazio Perla
Aldo Ines Romeo Clelia Ottavio Berta Fausto Rina Lando Egle Nestore Marzia Ilario Sabina
Amos Elsa Nilo Tea Vito Lara Oreste Dalia Ciro Fedora""".split()
FAKE_LAST = """Verdelli Tarantola Ghiberti Sorrentini Bellandi Corvetto Pagliaro Mazzantini
Fornaciari Lucarelli Scarpellini Ventresca Occhipinti Tamburini Quadrelli Vercesi Folegatti
Gualandi Pettinari Rovelli Sbarbati Tonelli Ubaldini Vannucci Zampieri Baldelli Cesarini
Dallari Fabrizi Galimberti Landini Marchesini Nardelli Orlandini Pasquini Ridolfi Salvadori
Tedeschi Bonvicini Cavalieri Dragoni Filippini Gambacorta Iacobelli Lazzarini Maffei""".split()
FAKE_STREETS = ["dei Tigli", "dei Mandorli", "Aldo Pescatori", "dei Glicini", "Monte Verde",
                "delle Orchidee", "Carlo Emery", "San Benigno", "dei Cedri", "della Fornace",
                "Ugo Tiranti", "dei Mille Fiori", "Giuseppe Lanza", "delle Magnolie"]
FAKE_CITIES = ["Valmora", "Castelnero", "Rivalta Sesia", "Montebruno", "Pontedoro",
               "San Liberio", "Cervaro Alto", "Fontanile", "Borgoverde", "Alzano Piano"]

SAFE_USERS = {"root", "admin", "administrator", "postgres", "sa", "user", "guest", "default",
              "public", "test", "runner", "ubuntu", "all users", "shared", "mysql", "ec2-user"}
SAFE_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "google.com", "python.org",
              "pypi.org", "npmjs.com", "stackoverflow.com", "microsoft.com", "w3.org",
              "wikipedia.org", "docker.com", "mozilla.org", "apache.org", "oracle.com",
              "mysql.com", "postgresql.org", "openai.com", "anthropic.com", "example.com",
              "example.org", "example.net", "localhost")
CODE_ALLOW = {"SHA1", "SHA256", "SHA512", "SHA384", "UTF8", "UTF16", "UTF32", "IPV4", "IPV6",
              "HTTP2", "TLS12", "TLS13", "BASE64", "OAUTH2", "OPENID", "MD5SUM", "ISO8601",
              "VARCHAR2", "NVARCHAR2", "INT64", "INT32", "UINT64", "UINT32", "FLOAT64",
              "FLOAT32", "SHA224", "SHA3"}
TOKEN_PREFIXES = ("sk-ant-", "sk-proj-", "sk_live_", "sk_test_", "pk_live_", "pk_test_",
                  "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-",
                  "xoxa-", "xoxr-", "xoxs-", "AKIA", "ASIA", "AIza", "sk-", "eyJ")
# @module: checks | Validatori matematici: Luhn, IBAN, codice fiscale, entropia di Shannon

# ----------------------------------------------------------------------------
# Utilita'
# ----------------------------------------------------------------------------

def _cpus():
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return max(1, os.cpu_count() or 1)


def trie_regex(words):
    """Alternativa di molte stringhe come albero di prefissi: la ricerca resta lineare nel testo
    (una alternation piatta con migliaia di voci e' quadratica)."""
    trie = {}
    for w in words:
        node = trie
        for ch in w.lower():
            node = node.setdefault(ch, {})
        node[""] = True

    def build(node):
        end = "" in node
        alts = [re.escape(ch) + build(sub) for ch, sub in sorted(node.items()) if ch != ""]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return "(?:" + body + ")?" if end else body

    return build(trie)


class _EitherSet:
    """Evento 'annulla' che scatta se lo e' uno dei due."""
    def __init__(self, a, b):
        self.a, self.b = a, b

    def is_set(self):
        return bool(self.a is not None and self.a.is_set()) or self.b.is_set()


def shannon(s):
    c, n = Counter(s), len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def b64_plausible(v):
    """True se v (gia' trovato da RE_B64) sembra davvero un blob base64/base64url e non un identificatore o un percorso."""
    core = v.rstrip("=")
    n = len(core)
    up, lo, dg = any(c.isupper() for c in core), any(c.islower() for c in core), any(c.isdigit() for c in core)
    sym = "+" in v or v.endswith("=")
    if not ((dg and (up or lo)) or (up and lo and sym)):
        return False                                    # camelCase / parole / numeri puri
    if "/" in core and not ("+" in core or v.endswith("=")):
        if any(p.isalpha() and p.islower() and len(p) >= 3 for p in core.split("/")):
            return False                                # percorso
    parts = [p for p in re.split(r"[_\-]", core) if p]
    if len(parts) >= 3 and sum(1 for p in parts if re.fullmatch(r"[A-Za-z]{3,}|[A-Z]{2,}\d{1,4}|[a-z]{2,}\d{1,3}", p)) * 2 >= len(parts):
        return False                                    # snake_case / kebab-case / cipher suite (TLS_AES_128_GCM_SHA256)
    if re.fullmatch(r"\d{4}[-_]?\d{2}[-_]?\d{2}.*", core) and not (up and lo):
        return False
    return shannon(core) >= (3.7 if n < 32 else 4.0)


def b64_decode_text(v):
    """Se v e' base64 (anche url-safe, anche senza '=') di un testo leggibile restituisce (testo, urlsafe, padding), altrimenti None."""
    core = v.rstrip("=")
    urlsafe = ("-" in core or "_" in core)
    if urlsafe and ("+" in core or "/" in core):
        return None
    pad = len(v) - len(core)
    try:
        raw = base64.b64decode(core + "=" * (-len(core) % 4), altchars=b"-_" if urlsafe else None, validate=True)
        txt = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if len(txt) < 4 or sum(1 for c in txt if c.isprintable() or c in "\r\n\t") < 0.95 * len(txt):
        return None
    return txt, urlsafe, pad


def luhn_ok(digits):
    tot = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return tot % 10 == 0


def luhn_check_digit(payload):
    tot = 0
    for i, ch in enumerate(reversed(payload)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return (10 - tot % 10) % 10


def _iban_num(s):
    return int("".join(str(int(c, 36)) for c in s))


def iban_ok(s):
    s = s.replace(" ", "").upper()
    if not (15 <= len(s) <= 34 and s.isascii() and s.isalnum()):      # caratteri non ASCII: non e' un IBAN
        return False
    return _iban_num(s[4:] + s[:4]) % 97 == 1


_CF_ODD = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22,
           25, 24, 23]


def cf_check(s15):
    tot = 0
    for i, ch in enumerate(s15.upper()):
        v = ord(ch) - 48 if ch.isdigit() else ord(ch) - 65
        tot += _CF_ODD[v] if i % 2 == 0 else v
    return chr(65 + tot % 26)
# @module: constants | Costanti condivise: gruppi/colori, tema GUI, elenco opzioni, priorita', tuple di risultato, DEFAULT_OPTS


# ----------------------------------------------------------------------------
# Categorie, etichette, colori
# ----------------------------------------------------------------------------
GROUP = {
    "first": "name", "last": "name", "fullname": "name", "org": "name", "user": "name",
    "custom": "custom", "email": "contact", "phone": "contact", "address": "contact",
    "city": "contact", "zip": "contact", "ip": "net", "ipmask": "net", "ipv6": "net",
    "mac": "net",
    "host": "net", "secret": "secret", "cf": "id", "piva": "id", "date": "date",
    "time": "date", "num": "num",
    "iban": "fin", "card": "fin", "uuid": "code", "hash": "code", "code": "code",
    "sqlstr": "sql", "b64": "secret", "hexblob": "secret",
}
GROUP_LABEL = {
    "name": "Nomi", "contact": "Contatti/indirizzi", "net": "Rete", "secret": "Segreti",
    "id": "Identificativi", "fin": "Finanziari", "code": "Codici", "custom": "Personalizzati",
    "sql": "Letterali SQL", "date": "Date e orari", "num": "Numeri",
}
GROUP_COLOR = {
    "name": "#ffe0b8", "contact": "#c4e2ff", "net": "#c6f0dc", "secret": "#ffc4cf",
    "id": "#dccfff", "fin": "#fff0b3", "code": "#dfe4f2", "custom": "#ffcfe8",
    "sql": "#bdeef0", "date": "#e2f0b8", "num": "#d3dcff",
}

# Tema grafico: chiaro, bluastro, accenti indaco/turchese (niente grigio/nero spento)
THEME = {
    "bg": "#eef2fc", "card": "#fbfcff", "soft": "#e1e8fa", "soft_hi": "#d0dafb",
    "tab": "#dfe6f9", "border": "#cfd8f1", "fg": "#1e2a4f", "muted": "#66739a",
    "accent": "#5468ff", "accent_hi": "#4356ee", "accent2": "#14b8c8", "sel": "#c9d3ff",
    "warn": "#c2410c", "danger": "#c2255c",
}

OPTIONS = [
    ("placeholders", "Segnaposto [NOME_1], [IP_2]… invece di dati falsi", False),
    ("names", "Nomi e cognomi (dizionario + euristiche)", True),
    ("spacy", "Riconoscimento nomi con spaCy (se installato)", False),
    ("email", "Email", True),
    ("phone", "Numeri di telefono", True),
    ("ip", "Indirizzi IPv4 / IPv6", True),
    ("ip_mask", "IP parziali (10.10.10.x, 10.10.x.x, 10.x.x.x)", True),
    ("mac", "MAC address", True),
    ("fiscal", "Codice fiscale / Partita IVA", True),
    ("iban", "IBAN e carte di credito", True),
    ("secrets", "Chiavi API, token, JWT, chiavi private", True),
    ("kv", "Chiavi sensibili (password=, \"nome\": ...)", True),
    ("sql", "SQL: INSERT VALUES / WHERE / SET per colonna", True),
    ("sqlall", "SQL: TUTTI i letterali stringa (aggressivo)", False),
    ("urlcred", "URL con credenziali / connection string", True),
    ("hosts", "Hostname e domini", True),
    ("keep_known_hosts", "  ↳ ma non toccare domini pubblici noti (google.com, github.com…)", False),
    ("address", "Indirizzi stradali", True),
    ("ids", "UUID e hash", True),
    ("dates", "Date (tutti i formati)", True),
    ("dates_compact", "Date compatte (20240315) e Unix timestamp", True),
    ("dates_time", "Orari isolati (10:30, 10:30:15, 10:30 PM)", False),
    ("dates_years", "Anni isolati (1950-2049)", False),
    ("numbers", "Numeri (opzioni qui sotto)", False),
    ("entropy", "Stringhe ad alta entropia (token ignoti)", True),
    ("blobs", "Dati codificati/cifrati: base64, base64url, blocchi esadecimali, fingerprint (TLS, cookie, ticket…)", True),
    ("blob_decode", "  ↳ decodifica il base64 testuale e anonimizza anche il contenuto (Basic auth, JSON, XML…)", True),
    ("codes", "Codici alfanumerici MAIUSCOLI (es. AB12CD34)", True),
    ("paths", "Username nei percorsi (C:\\Users\\x, /home/x)", True),
]

# Priorita' (numero basso = vince in caso di sovrapposizione)
P = dict(custom=0, pem=1, token=2, conn=3, kv=4, email=5, iban=6, cf=7, piva=8, card=9,
         ip=10, mac=10, phone=11, address=12, host=13, ids=14, blob=14, entropy=15, code=16,
         names=17, spacy=18, sqlstr=19, date=11, num=20)

# Opzioni mostrate nella scheda "Date e numeri" invece che in "Rilevamento"
DATE_NUM_KEYS = {"dates", "dates_compact", "dates_time", "dates_years", "numbers"}

Match = namedtuple("Match", "start end cat prio extra")
Item = namedtuple("Item", "start end out_start out_end cat orig fake")
Result = namedtuple("Result", "text items")
Finding = namedtuple("Finding", "kind cat value count line ctx")
# @module: patterns | Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

# ----------------------------------------------------------------------------
# Espressioni regolari
# ----------------------------------------------------------------------------
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
RE_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)(?!\.\d)")
RE_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{3,39}(?![\w:])")
# IP mascherati: ottetti numerici seguiti da jolly (x, xx, xxx, X, *) solo in coda:
# 10.10.10.x  10.10.x.x  10.x.x.x  192.168.1.*
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_WILD = r"(?:[xX]{1,3}|\*)"
RE_IPMASK = re.compile(
    r"(?<![\w.])(?:" + r"\.".join([_OCT, _OCT, _OCT, _WILD]) + "|"
    + r"\.".join([_OCT, _OCT, _WILD, _WILD]) + "|"
    + r"\.".join([_OCT, _WILD, _WILD, _WILD]) + r")(?![\w*])(?!\.\d)")
RE_MAC = re.compile(
    r"(?<![\w:\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![\w:\-])"
    r"|(?<![\w.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![\w.])")
RE_CF = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]{6}[0-9LMNPQRSTUVlmnpqrstuv]{2}[ABCDEHLMPRSTabcdehlmprst]"
    r"[0-9LMNPQRSTUVlmnpqrstuv]{2}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{3}[A-Za-z](?![A-Za-z0-9])")
RE_PIVA = re.compile(
    r"(?i)(?:p\.?\s*iva|partita\s+iva|vat(?:\s+number)?|\biva)\s*[:.nr°]*\s*(?:IT)?\s*(\d{11})(?!\d)"
    r"|(?<![A-Za-z0-9])IT(\d{11})(?!\d)")
RE_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Za-z0-9])")
RE_CARD = re.compile(r"(?<![\d\-])(?:\d[ \-]?){12,18}\d(?![\d\-])")
RE_PHONE = re.compile(
    r"(?<![\w.])(?:(?:\+|00)39[ .\-]?)?3\d{2}[ .\-]?\d{3}[ .\-]?\d{3,4}(?![\w])"
    r"|(?<![\w.])(?:(?:\+|00)39[ .\-]?)?0\d{1,3}[ ./\-]\d{5,8}(?!\d)"
    r"|(?<![\w.])\+\d{1,3}[ .\-]?\(?\d{1,4}\)?(?:[ .\-]?\d{2,4}){2,4}(?!\d)")
RE_HOST = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|it|org|net|io|eu|dev|cloud|local|lan|internal|corp|intra|int|biz|info|edu|gov|co|uk|de|fr|es|ch|app|ai|xyz|online|site|tech|srl)\b")
RE_ADDRESS = re.compile(
    r"\b(?:Via|Viale|Piazza|Piazzale|Corso|Largo|Vicolo|Strada|Contrada|Località|Lungomare)\s+"
    r"(?:(?:dei|degli|delle|del|della|di|d'|dell')\s*)?[A-ZÀ-Ý][\w'’À-ÿ.]*"
    r"(?:\s+[A-ZÀ-Ý][\w'’À-ÿ.]*){0,3}(?:,?\s*(?:n\.?\s*)?\d{1,4}[A-Za-z]?)?"
    r"|\b\d{1,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b")
RE_UUID = re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b")
RE_HASH = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])")
RE_ENTROPY = re.compile(r"(?<![\w+=.\-])[A-Za-z0-9_\-+=]{20,}(?![\w+=\-])")
RE_B64 = re.compile(r"(?<![A-Za-z0-9+/_=\-])[A-Za-z0-9+/_\-]{24,}={0,2}(?![A-Za-z0-9+/_=\-])")
RE_BASIC = re.compile(r"\b(?:Basic|Negotiate|NTLM)\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])", re.I)
RE_HEXBLOB = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){16,}(?![0-9A-Za-z])")
RE_HEXCOLON = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{2}[:\-]){15,}[0-9A-Fa-f]{2}(?![0-9A-Za-z:])")
RE_CODE1 = re.compile(r"\b(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{7,24}\b")
RE_CODE2 = re.compile(r"\b[A-Z]{2,6}[-_/]\d{3,12}\b")
RE_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
RE_TOKENS = [
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9\-_]{16,}"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"),
]
RE_BEARER = re.compile(r"(?i)\b(?:Bearer|Basic)[ \t]+(?P<val>[A-Za-z0-9\-._~+/]{12,}=*)")
RE_CONN = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://(?P<user>[^\s:/@'\"]+):(?P<pw>[^\s@/'\"]+)@(?P<host>[^\s/:?#'\"]+)")
RE_QKV = re.compile(
    r"""(?P<key>["'`]?[A-Za-z_][\w.\-]{0,60}["'`]?)[ \t]*(?:=>|:=|[:=])[ \t]*(?P<q>["'`])(?P<val>(?:\\.|(?!(?P=q))[^\n\\])*)(?P=q)""")
RE_LKV = re.compile(
    r"""(?m)^(?P<pre>[ \t\-]*(?:export[ \t]+|set[ \t]+)?)(?P<key>[A-Za-z_][\w.\-]{0,60})[ \t]*(?P<sep>[:=])[ \t]*(?P<val>[^\s"'`#{\[<$%:@(][^\r\n#]*?)[ \t]*[,;]?[ \t]*$""")
# chiave=valore "in linea", anche a meta' frase o riga (es. «..., password=abc, ...»): conta solo se la chiave e' sensibile
RE_IKV = re.compile(
    r"""(?<![\w.\-])(?=(?P<key>[A-Za-z_][\w.\-]{0,60}))(?P=key)[ \t]*[:=][ \t]*(?![/\\])(?P<val>[^\s"'`,;&<>()\[\]{}#=]{2,})""")
RE_CLI = re.compile(
    r"""(?i)(?<![\w])--?(?:password|passwd|pwd|pass|token|secret|api[-_]?key|access[-_]?key)(?:=|[ \t]+)(?P<q>["']?)(?P<val>[^\s"']+)(?P=q)""")
# password scritta in prosa o in comandi di protocollo («con password Segreta123», «PASS secret123»): il valore deve sembrare una
# password (almeno 6 caratteri con una cifra o un simbolo), così parole comuni come «password dimenticata» non scattano
RE_PWPROSE = re.compile(
    r"""(?i)(?:(?<![\w])(?:password|passwd|pwd|passphrase|parola\s+d'ordine)\b[ \t]*(?:è|e'|is|=|:)?[ \t]+|(?m:^)[ \t]*PASS[ \t]+)(?P<val>(?=[^\s"'<>]*[\d!@#$%^&*_\-+])[^\s"'<>,;]{6,})""")
# «"password" = "valore"», «password: valore»: la chiave sensibile viene riconosciuta anche quando un'altra chiave la precede sulla stessa riga
# (tshark: «Form item: "password" = "x"»), caso in cui il rilevamento generico chiave=valore la scambia per il valore della chiave precedente
RE_QPW = re.compile(
    r"""(?i)["']?\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key)["']?[ \t]*(?:=>|:=|=|:)[ \t]*["']?(?P<val>[^\s"',;&<>]{3,})""")
RE_SQLPW = re.compile(r"""(?i)(?:IDENTIFIED[ \t]+BY|PASSWORD)[ \t]+(?P<q>['"])(?P<val>[^'"\n]+)(?P=q)""")
RE_INSERT = re.compile(r"(?i)INSERT\s+(?:IGNORE\s+)?INTO\s+[^\s(]+\s*\(([^)]*)\)\s*VALUES\s*")
RE_SQLSTR = re.compile(r"'((?:[^'\\\n]|''|\\.)*)'")
RE_PATH = re.compile(r"(?i)(?:[A-Z]:\\Users\\|/home/|/Users/)(?P<u>[^\\/\s\"'<>|:*?]+)")
RE_TITLE = re.compile(
    r"(?i)\b(?:Sig|Sigg|Signor|Signora|Signorina|Dott|Dottor|Dottoressa|Ing|Avv|Prof|Professor|"
    r"Geom|Rag|Arch|Mr|Mrs|Ms|Miss|Dr|Don|Cav|Egr|Spett)\.?(?:ssa|ra|na)?\.?[ \t]*$")
_CAP = r"[A-ZÀ-Ý](?:['’]?[A-Za-zÀ-ÿ])+"
RE_JOINED_NAME = re.compile(r"(?<![A-Za-z])([A-Za-z]{3,})([_.\-])(?=([A-Za-z]{3,})(?![A-Za-z]))")
RE_CAPSEQ = re.compile(r"(?<![\w@./\-])" + _CAP + r"(?:[ \t]+" + _CAP + r"){0,3}(?![\w@])")
RE_WORD = re.compile(r"[^\W\d_]+(?:['’][^\W\d_]+)?")

# ---- date e numeri ---------------------------------------------------------
DEFAULT_NUM = {"decimals": "all", "mode": "random", "scale_pct": 30, "min_digits": 2,
               "skip_years": True}
NUM_DECIMALS = [("all", "Censura anche i decimali"),
                ("int", "Censura solo la parte intera"),
                ("skip", "Ignora i numeri decimali")]
NUM_MODES = [("random", "Cifre casuali (stessa lunghezza)"),
             ("keep_first", "Mantieni la prima cifra"),
             ("scale", "Variazione ± % (stesso ordine di grandezza)")]

MONTHS = {
    "it": [("gennaio", "gen"), ("febbraio", "feb"), ("marzo", "mar"), ("aprile", "apr"),
           ("maggio", "mag"), ("giugno", "giu"), ("luglio", "lug"), ("agosto", "ago"),
           ("settembre", "set"), ("ottobre", "ott"), ("novembre", "nov"), ("dicembre", "dic")],
    "en": [("january", "jan"), ("february", "feb"), ("march", "mar"), ("april", "apr"),
           ("may", "may"), ("june", "jun"), ("july", "jul"), ("august", "aug"),
           ("september", "sep"), ("october", "oct"), ("november", "nov"), ("december", "dec")],
    "fr": [("janvier", "janv"), ("février", "févr"), ("mars", "mar"), ("avril", "avr"),
           ("mai", "mai"), ("juin", "juin"), ("juillet", "juil"), ("août", "août"),
           ("septembre", "sept"), ("octobre", "oct"), ("novembre", "nov"), ("décembre", "déc")],
    "de": [("januar", "jan"), ("februar", "feb"), ("märz", "mär"), ("april", "apr"),
           ("mai", "mai"), ("juni", "jun"), ("juli", "jul"), ("august", "aug"),
           ("september", "sep"), ("oktober", "okt"), ("november", "nov"), ("dezember", "dez")],
    "es": [("enero", "ene"), ("febrero", "feb"), ("marzo", "mar"), ("abril", "abr"),
           ("mayo", "may"), ("junio", "jun"), ("julio", "jul"), ("agosto", "ago"),
           ("septiembre", "sep"), ("octubre", "oct"), ("noviembre", "nov"), ("diciembre", "dic")],
}
MONTH_LOOKUP = {}
for _lang, _rows in MONTHS.items():
    for _i, (_full, _abbr) in enumerate(_rows):
        MONTH_LOOKUP.setdefault(_full, (_lang, _i, "full"))
        MONTH_LOOKUP.setdefault(_abbr, (_lang, _i, "abbr"))
# "may" e' anche un verbo inglese: lo accetto solo se c'e' un anno ("5 may 2024")
for _w, _v in (("sett", ("it", 8, "abbr")), ("setiembre", ("es", 8, "full")),
               ("may", ("en", 4, "abbr"))):
    MONTH_LOOKUP[_w] = _v
_MF = "|".join(re.escape(w) for w in sorted(
    (w for w, v in MONTH_LOOKUP.items() if v[2] == "full"), key=len, reverse=True))
_MA = "|".join(re.escape(w) for w in sorted(
    (w for w, v in MONTH_LOOKUP.items() if v[2] == "abbr"), key=len, reverse=True))

_PRE = r"(?<![\w.:/\-+])"
_D = r"(?:0?[1-9]|[12]\d|3[01])"
_DS = _D + r"(?:\s?(?:º|°|ª|st|nd|rd|th|er)|\.)?"
_SEP = r"(?:\s+(?:of|di|de|del)\s+|\s*[\-/]\s*|\s+)"
_YS = r"(?:,?\s+|\s*[\-/]\s*|\s+(?:di|de|del|of)\s+)"
_Y = r"(?:19|20)\d{2}"
_TIME_OPT = (r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?"
             r"(?:\s?(?:Z|[+-]\d{2}(?::?\d{2})?))?)?")

# 2024-03-15, 2024/03/15, 2024.03.15 (+ orario/fuso opzionale)
RE_D_ISO = re.compile(
    _PRE + r"(?:19|20)\d{2}([/.\-])(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])"
    r"(?!\d|[/.\-]\d)" + _TIME_OPT)
# 15/03/2024, 15-3-24, 03/15/2024, 15.03.2024 (validato nel codice)
RE_D_DMY = re.compile(
    _PRE + r"(\d{1,2})([/.\-])(\d{1,2})\2((?:19|20)\d{2}|\d{2})(?!\d|[/.\-]\d)" + _TIME_OPT)
# 15 marzo 2024, 1° gennaio, March 15th, 2024, 15-mar-2024, marzo 2024, 5 Sept. 2023 ...
RE_D_TEXT = [
    re.compile(_PRE + _DS + _SEP + r"(?:" + _MF + r")\b(?:" + _YS + _Y + r"(?!\d))?", re.I),
    re.compile(_PRE + _DS + _SEP + r"(?:" + _MA + r")\b\.?" + _YS + _Y + r"(?!\d)", re.I),
    re.compile(_PRE + r"(?:" + _MF + r")\b\.?\s+" + _DS + r"(?!\d)(?:" + _YS + _Y + r"(?!\d))?",
               re.I),
    re.compile(_PRE + r"(?:" + _MA + r")\b\.?\s+" + _DS + r"(?!\d)" + _YS + _Y + r"(?!\d)", re.I),
    re.compile(_PRE + r"(?:" + _MF + r"|" + _MA + r")\b\.?(?:,?\s+|\s*[\-/]\s*)" + _Y + r"(?!\d)",
               re.I),
]
# 20240315, 20240315T103000Z, 20240315_103000
RE_D_COMPACT = re.compile(
    r"(?<![\w.])(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"(?:T\d{6}Z?|_\d{6})?(?!\w)")
# Unix timestamp in secondi (10 cifre) o millisecondi (13), anni ~2011-2033
RE_D_EPOCH = re.compile(r"(?<![\w.])1[3-9]\d{8}(?:\d{3})?(?!\w)")
RE_TIME = re.compile(
    r"(?<![\w:.])(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:[.,]\d{1,6})?)?"
    r"(?:\s?[AaPp]\.?[Mm]\.?)?(?![\w:])")
RE_YEAR = re.compile(r"(?<![\w.,/:\-])(?:19[5-9]\d|20[0-4]\d)(?!\w)(?![.,]\d)")
# numeri: 42, 1.234,56, 1,234,567.89, 3.14 (non versioni 1.2.3, non pezzi di date/orari)
RE_NUM = re.compile(
    r"(?<![\w.,/:])(?<!\d-)(\d{1,3}(?:[.,']\d{3})+|\d+)(?:[.,](\d+))?"
    r"(?!\d)(?![.,]\d|[:/]\d|-\d)")
# @module: faker | Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

PLACEHOLDER = re.compile(r"^(?:[\*xX•#\-_.]+|null|none|true|false|nan|undefined|nil|\?)$", re.I)

KEY_CATS = [
    ("secret", {"password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "apikey",
                "credential", "credentials", "bearer", "salt", "psw", "pswd", "privatekey",
                "accesskey", "secretkey", "authtoken"}),
    ("email", {"email", "mail", "pec", "emailaddress"}),
    ("phone", {"phone", "telefono", "tel", "cell", "cellulare", "mobile", "fax", "telephone",
               "whatsapp"}),
    ("iban", {"iban"}),
    ("cf", {"cf", "codicefiscale", "fiscalcode", "taxcode", "codfiscale", "ssn"}),
    ("piva", {"piva", "vat", "partitaiva", "vatnumber"}),
    ("card", {"cardnumber", "creditcard", "ccnumber", "pan", "cvv", "cvc"}),
    ("last", {"cognome", "surname", "lastname", "lname", "familyname"}),
    ("first", {"nome", "firstname", "fname", "givenname", "forename"}),
    ("fullname", {"name", "fullname", "nominativo", "owner", "customer", "cliente", "author",
                  "autore", "referente", "intestatario", "destinatario", "mittente", "contact",
                  "contatto", "employee", "dipendente", "paziente", "patient"}),
    ("address", {"address", "indirizzo", "street", "addr", "via", "residenza", "domicilio"}),
    ("city", {"city", "citta", "comune", "town", "localita"}),
    ("zip", {"zip", "cap", "postcode", "postalcode"}),
    ("user", {"user", "username", "login", "utente"}),
    ("date", {"birth", "nascita", "dob", "birthdate", "datanascita"}),
    ("host", {"host", "hostname", "server", "domain", "dominio"}),
]
NON_PERSON = {"table", "file", "column", "class", "schema", "database", "db", "module", "package",
              "function", "field", "key", "type", "path", "dir", "image", "project", "app",
              "service", "env", "tag", "label", "node", "container", "bucket", "repo", "host",
              "variable", "var", "param", "parameter", "property", "attribute", "index", "view",
              "constraint", "role", "group", "team", "city", "plugin", "job", "task", "branch"}


@functools.lru_cache(maxsize=4096)
def key_category(key):
    k = key.strip("\"'`").split(".")[-1]
    k = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k).lower()
    words = [w for w in re.split(r"[^a-z0-9]+", k) if w]
    joined = "".join(words)
    for cat, vocab in KEY_CATS:
        hit = joined in vocab or any(w in vocab for w in words) or \
            (cat == "secret" and any(s in joined for s in ("apikey", "secretkey", "accesskey",
                                                           "privatekey", "clientsecret", "authtoken")))
        if not hit:
            continue
        if cat in ("fullname", "first", "last") and any(w in NON_PERSON for w in words):
            continue
        if cat in ("user", "fullname", "first", "last") and "agent" in words:      # User-Agent non e' una persona
            continue
        return cat
    return None


def is_stop_word(t):
    return t in STOP


def person_shape(v):
    return bool(re.fullmatch(r"[^\W\d_][^\W\d_ .'’\-]*(?:[ .'’\-]+[^\W\d_][^\W\d_ .'’\-]*){0,3}", v.strip())) \
        and len(v) <= 60


# ----------------------------------------------------------------------------
# Generatore di dati falsi (coerente)
# ----------------------------------------------------------------------------
LOWER_KEY = {"email", "host", "user"}

# etichette dei segnaposto ([NOME_1], [IP_2]...) per categoria
PH_LABEL = {
    "first": "NOME", "last": "COGNOME", "fullname": "NOME", "email": "EMAIL", "phone": "TEL",
    "ip": "IP", "ipmask": "IP", "ipv6": "IP", "mac": "MAC", "cf": "CF", "piva": "PIVA",
    "iban": "IBAN", "card": "CARTA", "uuid": "UUID", "hash": "HASH", "address": "INDIRIZZO",
    "city": "CITTA", "zip": "CAP", "host": "HOST", "user": "UTENTE", "org": "AZIENDA",
    "custom": "ENTITA", "sqlstr": "VALORE", "date": "DATA", "time": "ORA", "num": "NUM",
    "secret": "SEGRETO", "code": "CODICE", "b64": "BLOB", "hexblob": "BLOB",
}


class Faker:
    def __init__(self):
        self.rng = random.Random()
        self.map = {}       # (cat, orig) -> fake
        self.reverse = {}   # fake.lower() -> (orig, cat)
        self.rows = []      # (cat, orig, fake)
        self.counter = Counter()
        self.text_l = ""
        self.num_opts = dict(DEFAULT_NUM)
        self.ipmap = {}     # prefisso IPv4 originale -> ottetto falso
        self.ipused = {}    # prefisso IPv4 falso -> ottetti gia' usati
        self.avoid = frozenset()    # IP originali da non usare come falsi (es. tutti quelli di una cattura)
        self.text_nums = set()
        self.glued = set()   # falsi numerici seguiti dai decimali originali (modo "solo intera")
        self.loaded = False            # True se la mappatura arriva da una sessione caricata
        self.placeholders = False      # True: [NOME_1], [IP_2]... invece di dati plausibili
        self.ph_counter = Counter()

    def set_text(self, text, light=False):
        if light or len(text) > LIGHT_TEXT:
            # testi grandi: niente controllo "il falso compare gia' nel testo" (costerebbe
            # una scansione completa del testo per ogni valore sostituito)
            self.text_l, self.text_nums = "", set()
            return
        self.text_l = text.lower()
        # numeri (e loro parti) presenti nel testo: un falso uguale a uno di questi
        # renderebbe ambiguo il ripristino
        toks = re.findall(r"\d+(?:[.,']\d+)*", text)
        self.text_nums = set(toks) | {x for t in toks for x in re.split(r"[.,']", t)}

    # -- utilita' ----------------------------------------------------------
    def _unique(self, gen):
        for _ in range(80):
            f = gen()
            low = f.lower()
            if low not in self.reverse and low not in self.text_l:
                return f
        return gen() + str(self.rng.randint(10, 99))

    def _rand_like(self, s, hexmode=False):
        r, out = self.rng, []
        for ch in s:
            if ch.isdigit():
                out.append(r.choice(string.digits))
            elif ch.isalpha():
                if hexmode:
                    c = r.choice("abcdef")
                    out.append(c.upper() if ch.isupper() else c)
                else:
                    out.append(r.choice(string.ascii_uppercase if ch.isupper() else string.ascii_lowercase))
            else:
                out.append(ch)
        return "".join(out)

    def fake_like(self, s):
        for p in TOKEN_PREFIXES:
            if s.startswith(p) and len(s) > len(p):
                return p + self.fake_like(s[len(p):])
        return self._rand_like(s)

    def _ph(self, label):
        """Segnaposto numerato per etichetta: [NOME_1], [NOME_2]..."""
        while True:
            self.ph_counter[label] += 1
            f = f"[{label}_{self.ph_counter[label]}]"
            if f.lower() not in self.reverse:
                return f

    # -- nomi ----------------------------------------------------------------
    def _name_token(self, tok, kind):
        key = ("name", tok.lower())
        if key not in self.map:
            pool = FAKE_FIRST if kind == "first" else FAKE_LAST
            if self.placeholders:
                f = self._ph("NOME" if kind == "first" else "COGNOME")
            else:
                f = self._unique(lambda: self.rng.choice(pool))
            self.map[key] = f
            orig = tok.title() if tok.isupper() else tok
            self.reverse[f.lower()] = (orig, "name")
            self.rows.append(("name", tok, f))
        f = self.map[key]
        if f.startswith("["):
            return f
        if tok.isupper() and len(tok) > 1:
            return f.upper()
        if tok.islower():
            return f.lower()
        return f

    def _tokens(self, orig, kind):
        idx = [0]

        def rep(m):
            t = m.group()
            if t.lower() in PARTICLES or len(t) < 2:
                return t
            k = kind or ("first" if idx[0] == 0 else "last")
            idx[0] += 1
            return self._name_token(t, k)
        return RE_WORD.sub(rep, orig)

    # -- API -------------------------------------------------------------------
    def fake(self, cat, orig):
        if cat in ("first", "last"):
            return self._tokens(orig, cat)
        if cat == "fullname":
            return self._tokens(orig, None)
        key = (cat, orig.lower() if cat in LOWER_KEY else orig)
        if key in self.map:
            return self.map[key]
        if self.placeholders:
            label = "IP" if (cat == "host" and RE_IPV4.fullmatch(orig)) else PH_LABEL.get(cat, cat.upper())
            f = self._ph(label)
        else:
            f = self._gen(cat, orig)
            for _ in range(40):
                if f.lower() not in self.reverse or cat in ("ipmask", "num"):
                    break
                f = self._gen(cat, orig)
        self.map[key] = f
        self.reverse[f.lower()] = (orig, cat)
        self.rows.append((cat, orig, f))
        return f

    # -- sessione (salvataggio/ripresa della mappatura) -------------------------
    def export_state(self):
        return {
            "rows": [list(r) for r in self.rows],
            "glued": sorted(self.glued),
            "counter": dict(self.counter),
            "ph_counter": dict(self.ph_counter),
            "ipmap": [[list(k), v] for k, v in self.ipmap.items()],
            "ipused": [[list(k), sorted(v)] for k, v in self.ipused.items()],
            "num_opts": dict(self.num_opts),
            "placeholders": self.placeholders,
        }

    def import_state(self, st):
        """Ricostruisce mappe dirette e inverse a partire dalle righe (cat, originale, falso)."""
        self.map, self.reverse, self.rows = {}, {}, []
        for cat, orig, fake in st.get("rows", []):
            if not (isinstance(cat, str) and isinstance(orig, str) and isinstance(fake, str)):
                raise ValueError("riga di mappatura non valida")
            if cat == "name":
                self.map[("name", orig.lower())] = fake
                self.reverse[fake.lower()] = (orig.title() if orig.isupper() else orig, "name")
            else:
                self.map[(cat, orig.lower() if cat in LOWER_KEY else orig)] = fake
                self.reverse[fake.lower()] = (orig, cat)
            self.rows.append((cat, orig, fake))
        self.glued = {str(x) for x in st.get("glued", [])}
        self.counter = Counter({str(k): int(v) for k, v in (st.get("counter") or {}).items()})
        self.ph_counter = Counter({str(k): int(v) for k, v in (st.get("ph_counter") or {}).items()})
        self.ipmap = {tuple(k): int(v) for k, v in st.get("ipmap", [])}
        self.ipused = {tuple(k): {int(x) for x in v} for k, v in st.get("ipused", [])}
        if isinstance(st.get("num_opts"), dict):
            self.num_opts = {**DEFAULT_NUM, **st["num_opts"]}
        self.placeholders = bool(st.get("placeholders"))
        self.loaded = True

    def duplicates(self):
        """Falsi assegnati a piu' originali (ripristino ambiguo): {falso: [originali]}. Vuoto = mappatura sana."""
        seen = {}
        for _cat, orig, fake in self.rows:
            seen.setdefault(fake.lower(), []).append(orig)
        return {f: o for f, o in seen.items() if len(set(o)) > 1}

    def merge_state(self, st):
        """Aggiunge a questa mappatura le voci di un'altra sessione senza toccare quelle gia' presenti.
        Un conflitto (stesso originale con falso diverso, o stesso falso per originali diversi) tiene la voce
        attuale. Restituisce (aggiunte, conflitti)."""
        other = Faker()
        other.import_state(st)
        added = conflicts = 0
        for cat, orig, fake in other.rows:
            key = ("name", orig.lower()) if cat == "name" else (cat, orig.lower() if cat in LOWER_KEY else orig)
            if key in self.map:
                if self.map[key] != fake:
                    conflicts += 1
                continue
            if fake.lower() in self.reverse:
                conflicts += 1
                continue
            self.map[key] = fake
            self.reverse[fake.lower()] = ((orig.title() if orig.isupper() else orig) if cat == "name" else orig, cat)
            self.rows.append((cat, orig, fake))
            added += 1
        self.glued |= other.glued
        for k, v in other.counter.items():
            self.counter[k] = max(self.counter[k], v)
        for k, v in other.ph_counter.items():
            self.ph_counter[k] = max(self.ph_counter[k], v)
        for k, v in other.ipmap.items():
            self.ipmap.setdefault(k, v)
        for k, v in other.ipused.items():
            self.ipused.setdefault(k, set()).update(v)
        return added, conflicts

    def restore_spans(self, text, numbers=True):
        """[(inizio, fine, originale)] non sovrapposti: dove nel testo ci sono falsi e con cosa sostituirli."""
        key = (len(self.reverse), len(self.glued), bool(numbers))
        cache = getattr(self, "_rs_cache", None)
        if cache is None or cache[0] != key:
            fakes = [f for f, (_, c) in self.reverse.items() if numbers or c != "num"]
            if not fakes:
                self._rs_cache = (key, [])
                return []
            plain = [f for f in fakes if f not in self.glued]
            glued = [f for f in fakes if f in self.glued]
            pats = []
            # Un falso numerico NON va ripristinato dentro a un altro numero (es. "3" in "3.14"),
            # tranne quando e' nato attaccato ai decimali originali ("solo parte intera"):
            # per quelli (self.glued) il lookahead sui decimali non si applica.
            # Alberi di prefissi (ricerca lineare nel testo anche con decine di migliaia di falsi);
            # i falsi molto lunghi (blob) restano fuori dall'albero, per non annidare migliaia di livelli.
            for group, tail in ((plain, r"(?![\w])(?![.,]\d)"), (glued, r"(?![\w])")):
                short = [f for f in group if len(f) <= 100]
                longf = sorted((f for f in group if len(f) > 100), key=len, reverse=True)
                alts = ([trie_regex(short)] if short else []) + [re.escape(f) for f in longf]
                if alts:
                    pats.append(re.compile(r"(?<![\w])(?<!\d[.,])(?:" + "|".join(alts) + r")" + tail, re.I))
            self._rs_cache = cache = (key, pats)
        pats = cache[1]
        if not pats:
            return []

        def rep(m):
            orig, cat = self.reverse[m.group().lower()]
            if cat == "name" and not m.group().startswith("["):
                g = m.group()
                if g.isupper() and len(g) > 1:
                    return orig.upper()
                if g.islower():
                    return orig.lower()
            return orig
        hits = []
        for pat in pats:
            hits.extend(pat.finditer(text))
        hits.sort(key=lambda m: (m.start(), -(m.end() - m.start())))
        out, pos = [], 0
        for m in hits:
            if m.start() < pos:
                continue
            out.append((m.start(), m.end(), rep(m)))
            pos = m.end()
        return out

    def restore(self, text, numbers=True, stats=None):
        """stats: lista [n] che, se data, conta i valori originali reinseriti."""
        spans = self.restore_spans(text, numbers)
        if not spans:
            return text
        if stats is not None:
            stats[0] += len(spans)
        out, pos = [], 0
        for a, b, r in spans:
            out.append(text[pos:a])
            out.append(r)
            pos = b
        out.append(text[pos:])
        return "".join(out)

    # -- numeri, date, orari ---------------------------------------------------
    def _fake_num(self, orig):
        o = {**DEFAULT_NUM, **self.num_opts}
        r = self.rng
        pos = [i for i, c in enumerate(orig) if c.isdigit()]
        if not pos:
            return orig
        d = "".join(orig[i] for i in pos)
        n_dig = len(d)
        mode = o["mode"]
        if n_dig == 1 and mode in ("keep_first", "scale"):
            mode = "random"      # con una sola cifra non c'e' margine di variazione
        nd = d
        for _ in range(30):
            if mode == "scale":
                pct = max(1, min(90, int(o["scale_pct"])))
                f = 1 + r.choice([-1, 1]) * r.uniform(pct / 200, pct / 100)
                val = int(d)
                new = int(round(val * f))
                if new == val:
                    new = val + 1 if val < 10 ** n_dig - 1 else val - 1
                new = max(0, min(10 ** n_dig - 1, new))
                nd = str(new).zfill(n_dig)
                if d[0] != "0" and nd[0] == "0":
                    nd = "1" + nd[1:]
            else:
                out = []
                for k, ch in enumerate(d):
                    if k == 0 and mode == "keep_first":
                        out.append(ch)
                    elif k == 0 and ch != "0":
                        out.append(r.choice("123456789"))
                    else:
                        out.append(r.choice(string.digits))
                nd = "".join(out)
            if nd != d:
                break
        it = iter(nd)
        return "".join(next(it) if c.isdigit() else c for c in orig)

    def _shift_year(self, y):
        ny = y + self.rng.choice([-1, 1]) * self.rng.randint(1, 6)
        ny = max(1950, min(2049, ny))
        return ny if ny != y else y - 1

    def _fake_time(self, s):
        """Sostituisce la prima ora hh:mm[:ss] trovata in s con una casuale valida."""
        if not s:
            return s
        r = self.rng
        ampm = re.search(r"[AaPp]\.?[Mm]", s) is not None

        def rep(m):
            hh = r.randint(1, 12) if ampm else r.randint(0, 23)
            out = f"{hh:0{len(m.group(1))}d}:{r.randint(0, 59):02d}"
            if m.group(3) is not None:
                out += f":{r.randint(0, 59):02d}"
            return out
        return re.sub(r"(\d{1,2}):(\d{2})(?::(\d{2}))?", rep, s, count=1)

    def _fake_numdate(self, d):
        r = self.rng
        parts = re.split(r"([/.\-])", d)
        nums, seps = parts[0::2], parts[1::2]
        if len(nums) != 3:
            return self._rand_like(d)
        widths = [len(x) for x in nums]
        vals = [int(x) for x in nums]
        if widths[0] == 4:
            roles = ("y", "m", "d")
        elif vals[0] > 12:
            roles = ("d", "m", "y")
        elif vals[1] > 12:
            roles = ("m", "d", "y")
        else:
            roles = ("d", "m", "y")        # ambiguo: assumo giorno/mese (stile italiano)
        out = []
        for role, w, v in zip(roles, widths, vals):
            if role == "y":
                if w == 4:
                    nv = self._shift_year(v)
                else:
                    nv = self._shift_year(2000 + v if v < 50 else 1900 + v) % 100
            elif role == "m":
                nv = r.randint(1, 9) if w == 1 else r.randint(1, 12)
            else:
                nv = r.randint(1, 9) if w == 1 else r.randint(1, 28)
            out.append(str(nv).zfill(w))
        res = out[0]
        for s, x in zip(seps, out[1:]):
            res += s + x
        return res

    def _fake_textdate(self, s):
        r = self.rng
        s2 = re.sub(r"(?<!\d)(?:19|20)\d{2}(?!\d)",
                    lambda m: str(self._shift_year(int(m.group()))), s)

        def month(m):
            w = m.group()
            info = MONTH_LOOKUP.get(w.lower())
            if not info:
                return w
            lang, idx, kind = info
            ni = r.choice([i for i in range(12) if i != idx])
            full, abbr = MONTHS[lang][ni]
            new = full if kind == "full" else abbr
            if w.isupper() and len(w) > 1:
                return new.upper()
            return new.capitalize() if w[0].isupper() else new
        s2 = re.sub(r"[^\W\d_]+", month, s2)

        def day(m):
            old, suf = m.group(1), m.group(2) or ""
            nd = r.randint(1, 28)
            if suf.lower() in ("st", "nd", "rd", "th"):
                suf = "th" if 10 <= nd % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(nd % 10, "th")
            num = f"{nd:02d}" if len(old) == 2 and old.startswith("0") else str(nd)
            return num + suf
        return re.sub(r"(?<!\d)(0?[1-9]|[12]\d|3[01])(º|°|ª|st|nd|rd|th|er)?(?!\d)", day, s2,
                      count=1)

    def _fake_date(self, orig):
        r = self.rng
        s = orig
        if re.fullmatch(r"1\d{9}(?:\d{3})?", s):                      # Unix timestamp
            ms = len(s) == 13
            v = int(s) // (1000 if ms else 1)
            nv = v + r.choice([-1, 1]) * r.randint(30, 900) * 86400 + r.randint(0, 86399)
            return str(nv * 1000 + r.randint(0, 999)) if ms else str(nv)
        m = re.fullmatch(r"((?:19|20)\d{2})(\d{2})(\d{2})((?:T\d{6}Z?|_\d{6})?)", s)
        if m:                                                          # 20240315[T103000Z]
            rest = m.group(4)
            if rest:
                rest = (rest[0] + f"{r.randint(0, 23):02d}{r.randint(0, 59):02d}"
                        f"{r.randint(0, 59):02d}" + ("Z" if rest.endswith("Z") else ""))
            return f"{self._shift_year(int(m.group(1))):04d}{r.randint(1, 12):02d}" \
                   f"{r.randint(1, 28):02d}{rest}"
        if re.fullmatch(r"(?:19|20)\d{2}", s):                        # anno isolato
            return str(self._shift_year(int(s)))
        m = re.match(r"^(\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4})(.*)$", s, re.S)
        if m:
            return self._fake_numdate(m.group(1)) + self._fake_time(m.group(2))
        if re.search(r"[^\W\d_]", s):
            out = self._fake_textdate(s)
            return out if out != s else self._rand_like(s)
        return self._rand_like(s)

    # -- IPv4 gerarchici: stesso prefisso originale -> stesso prefisso falso ------
    # Cosi' 10.10.10.x, 10.10.10.5 e 10.10.x.x restano coerenti tra loro (stessa
    # sottorete). La rete di origine privata resta privata, ma il primo ottetto
    # cambia sempre, altrimenti "10.x.x.x" resterebbe identico all'originale.
    _IP_POOL = {10: (172, 192), 172: (10, 192), 192: (10, 172)}
    _IP_DOC = {203: (0, 113), 198: (51, 100)}      # reti di documentazione (RFC 5737)

    def _fake_ip_parts(self, parts):
        out = []
        for i, v in enumerate(parts):
            if v is None:                           # jolly: resta com'e'
                out.append(None)
                continue
            key = tuple(parts[:i + 1])
            f = self.ipmap.get(key)
            if f is None:
                f = self._pick_octet(i, v, out)
                self.ipmap[key] = f
            out.append(f)
        return out

    def _ip_taken(self, f):
        """Un IP falso non deve ripetere un falso gia' dato, ne' un originale gia' mappato o da evitare."""
        return f.lower() in self.reverse or ("ip", f) in self.map or f in self.avoid

    def _ip_overflow(self, parts):
        """Falso unico quando la gerarchia per prefissi ha esaurito lo spazio (molti IP): privato resta privato,
        pubblico va in 198.18.0.0/15 poi 100.64.0.0/10 (intervalli riservati, mai usati da host reali)."""
        r = self.rng
        a, b = parts[0], parts[1]
        priv = a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
        for k in range(2000):
            if priv:
                c = r.choice(self._IP_POOL.get(a, (10, 172, 192)))
                f = (f"{c}.{r.randint(16, 31)}" if c == 172 else "192.168" if c == 192 else f"10.{r.randint(0, 255)}")
            elif k < 1200:
                f = f"198.{r.choice((18, 19))}"
            else:
                f = f"100.{r.randint(64, 127)}"
            f = f"{f}.{r.randint(0, 255)}.{r.randint(1, 254)}"
            if not self._ip_taken(f):
                return f
        n = 0                                        # spazio quasi pieno: scansione ordinata
        while True:
            n += 1
            f = f"100.{64 + (n >> 16) % 64}.{(n >> 8) & 255}.{n & 255 or 1}"
            if not self._ip_taken(f):
                return f

    def _pick_octet(self, i, v, out):
        r = self.rng
        if i == 0:
            return r.choice(self._IP_POOL.get(v) or tuple(x for x in (203, 198) if x != v))
        cls = out[0]
        if cls in self._IP_DOC and i <= 2:
            return self._IP_DOC[cls][i - 1]
        if cls == 192 and i == 1:
            return 168
        if i == 3 and v in (0, 255):                # indirizzo di rete / broadcast
            return v
        lo, hi = (16, 31) if (cls == 172 and i == 1) else ((1, 254) if i == 3 else (0, 255))
        used = self.ipused.setdefault(tuple(out), set())
        if len(used) >= hi - lo + 1:                # fratelli esauriti: ricomincio il ciclo
            used.clear()
        f = r.randint(lo, hi)
        for _ in range(300):
            f = r.randint(lo, hi)
            if f in used:
                continue
            if i == 3 and (".".join(map(str, out + [f])) in self.text_l or
                           ".".join(map(str, out + [f])) in self.avoid):
                continue
            break
        used.add(f)
        return f

    # -- generatori per categoria ------------------------------------------
    def _gen(self, cat, orig):
        r = self.rng
        n = self.counter
        n[cat] += 1
        if cat == "host" and RE_IPV4.fullmatch(orig):
            cat = "ip"
        if cat == "num":
            fallback = None
            for _ in range(60):
                f = self._fake_num(orig)
                if f == orig or f.lower() in self.reverse:
                    continue
                if f in self.text_nums:      # coinciderebbe con un numero del testo
                    fallback = fallback or f
                    continue
                return f
            return fallback or f
        if cat == "date":
            return self._unique(lambda: self._fake_date(orig))
        if cat == "time":
            return self._unique(lambda: self._fake_time(orig))
        if cat == "email":
            def g():
                f, l = r.choice(FAKE_FIRST).lower(), r.choice(FAKE_LAST).lower()
                return f"{f}.{l}{r.randint(1, 99)}@example.com"
            return self._unique(g)
        if cat == "ip":
            toks = orig.split(".")
            if len(toks) != 4 or not all(t.isdigit() and int(t) < 256 for t in toks):
                return self._gen("code", orig)         # «IP» malformato (es. campo corrotto di un pcap)
            parts = [int(t) for t in toks]
            f = ".".join(str(x) for x in self._fake_ip_parts(parts))
            return self._ip_overflow(parts) if self._ip_taken(f) else f
        if cat == "ipmask":
            toks = orig.split(".")
            fp = self._fake_ip_parts([int(t) if t.isdigit() else None for t in toks])
            return ".".join(t if f is None else str(f) for t, f in zip(toks, fp))
        if cat == "ipv6":
            h = lambda: f"{r.randint(1, 65535):x}"
            if "::" in orig:
                return self._unique(lambda: f"2001:db8::{h()}:{h()}")
            return self._unique(lambda: "2001:db8:" + ":".join(h() for _ in range(6)))
        if cat == "mac":
            def g():
                s = self._rand_like(orig, hexmode=True)
                if ":" in orig or "-" in orig:
                    s = ("02" if not orig[:2].isupper() else "02") + s[2:]
                return s
            return self._unique(g)
        if cat == "cf":
            def g():
                cons = "BCDFGHJKLMNPQRSTVWXYZ"
                s = "".join(r.choice(cons) for _ in range(6))
                s += f"{r.randint(50, 99):02d}" + r.choice("ABCDEHLMPRST") + f"{r.randint(1, 28):02d}"
                s += r.choice("ABCDEFGHILMZ") + f"{r.randint(1, 999):03d}"
                s += cf_check(s)
                return s.lower() if orig.islower() else s
            return self._unique(g)
        if cat == "piva":
            if not re.fullmatch(r"\d{11}", orig):
                return self.fake_like(orig)

            def g():
                d = [r.randint(0, 9) for _ in range(7)] + [0, 0, r.randint(1, 9)]
                s = 0
                for i, x in enumerate(d):
                    if i % 2 == 0:
                        s += x
                    else:
                        s += x * 2 - 9 if x * 2 > 9 else x * 2
                return "".join(map(str, d)) + str((10 - s % 10) % 10)
            return self._unique(g)
        if cat == "iban":
            compact = orig.replace(" ", "")
            if not (compact.isascii() and compact.isalnum() and len(compact) >= 6):
                return self._gen("code", orig)                      # non e' un vero IBAN (byte spuri in un pcap/file corrotto)
            cc = compact[:2]

            def g():
                bban = self._rand_like(compact[4:])
                chk = 98 - _iban_num(bban + cc + "00") % 97
                new = f"{cc}{chk:02d}{bban}"
                out, j = [], 0
                for ch in orig:
                    if ch == " ":
                        out.append(" ")
                    else:
                        out.append(new[j])
                        j += 1
                return "".join(out)
            return self._unique(g)
        if cat == "card":
            digs = re.sub(r"\D", "", orig)
            if not 13 <= len(digs) <= 19:
                return self.fake_like(orig)

            def g():
                payload = digs[0] + "".join(r.choice(string.digits) for _ in range(len(digs) - 2))
                new = payload + str(luhn_check_digit(payload))
                out, j = [], 0
                for ch in orig:
                    if ch.isdigit():
                        out.append(new[j])
                        j += 1
                    else:
                        out.append(ch)
                return "".join(out)
            return self._unique(g)
        if cat == "phone":
            m = re.match(r"^(\+39|0039|\+\d{1,2}|0|3)", orig)
            keep = len(m.group()) if m else 1
            if m and m.group() in ("+39", "0039"):
                m2 = re.match(r"^(?:\+39|0039)[ .\-]?(3|0)?", orig)
                keep = m2.end() if m2 else keep
            head, tail = orig[:keep], orig[keep:]
            return self._unique(lambda: head + self._rand_like(tail))
        if cat == "uuid":
            return self._unique(lambda: (lambda u: u.upper() if orig.isupper() else u)(
                str(uuid.UUID(int=r.getrandbits(128), version=4))))
        if cat == "hash":
            return self._unique(lambda: self._rand_like(orig, hexmode=True))
        if cat == "address":
            def g():
                prefix = orig.split()[0]
                tail = re.search(r"(,?\s*(?:n\.?\s*)?)(\d{1,4}[A-Za-z]?)$", orig)
                if re.match(r"\d", orig):  # indirizzo anglosassone
                    return f"{r.randint(1, 999)} Maple Grove Street"
                s = f"{prefix} {r.choice(FAKE_STREETS)}"
                if tail:
                    s += f"{tail.group(1)}{r.randint(1, 99)}"
                return s
            return self._unique(g)
        if cat == "city":
            return self._unique(lambda: r.choice(FAKE_CITIES))
        if cat == "zip":
            return self._unique(lambda: self._rand_like(orig))
        if cat == "host":
            if "." in orig:
                return self._unique(lambda: f"host{r.randint(1, 999):03d}.example.com")
            return self._unique(lambda: f"host{r.randint(1, 999):03d}")
        if cat == "user":
            return self._unique(lambda: f"user{r.randint(100, 9999)}")
        if cat == "org":
            return f"Azienda_{n[cat]:02d}"
        if cat == "custom":
            return f"ENTITA_{n[cat]:02d}"
        if cat == "sqlstr":
            return f"valore_{n[cat]:03d}"
        if cat == "hexblob":
            return self._unique(lambda: self._rand_like(orig, hexmode=True))
        if cat in ("secret", "code", "b64"):
            return self._unique(lambda: self.fake_like(orig))
        return self._unique(lambda: self.fake_like(orig))
# @module: textio | Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione


# ----------------------------------------------------------------------------
# Motore
# ----------------------------------------------------------------------------
# ----------------------------------------------------------------------------
# Elaborazione a blocchi (file grandi)
# ----------------------------------------------------------------------------
CHUNK_CHARS = 1_000_000        # dimensione indicativa di ogni blocco elaborato
MAX_CHUNK_CHARS = 32_000_000   # oltre questa si taglia comunque (es. una riga enorme)
LIGHT_TEXT = 2_000_000         # sopra: niente controllo anti-collisione sul testo intero
LARGE_TEXT = 1_500_000         # la GUI passa a thread + blocchi oltre questa lunghezza
PREVIEW_CHARS = 300_000        # risultati enormi: nella finestra solo l'anteprima
MAP_VIEW_MAX = 3000            # righe di mappatura mostrate nella tabella


class Cancelled(Exception):
    pass
# @module: session | Salvataggio/caricamento (con password opzionale) della mappatura originale->falso


# ----------------------------------------------------------------------------
# Sessione: mappatura salvabile (opzionalmente cifrata con password)
# ----------------------------------------------------------------------------
SESSION_FORMAT = "prompt-anonymizer-session"
KDF_ITER = 400_000


class SessionError(Exception):
    pass


def _keystream_xor(key, nonce, data):
    """Cifratura a flusso: keystream = HMAC-SHA256(chiave, nonce || contatore)."""
    out = bytearray()
    n = (len(data) + 31) // 32
    for i in range(n):
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
    ks = bytes(out[:len(data)])
    return (int.from_bytes(data, "big") ^ int.from_bytes(ks, "big")).to_bytes(len(data), "big") if data else b""


def _derive(password, salt, iters):
    k = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=64)
    return k[:32], k[32:]


def session_dumps(state, password=None, meta=None):
    """Stato del Faker -> testo JSON (cifrato se password non vuota). meta: tipo (pcap/cartella/testo), origine…
    L'origine (nome del file) resta dentro la parte cifrata; in chiaro solo tipo, data e numero di voci."""
    meta = dict(meta or {})
    meta["created"] = time.strftime("%Y-%m-%d %H:%M:%S")
    meta["entries"] = len(state.get("rows", []))
    payload = {"format": SESSION_FORMAT, "version": 1, "created": meta["created"], "meta": meta, "state": state}
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if not password:
        return json.dumps(payload, ensure_ascii=False, indent=1)
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(16)
    ke, km = _derive(password, salt, KDF_ITER)
    ct = _keystream_xor(ke, nonce, zlib.compress(raw, 6))
    head = {"format": SESSION_FORMAT, "version": 1, "encrypted": True,
            "kdf": "pbkdf2-sha256", "iterations": KDF_ITER, "cipher": "hmac-sha256-ctr+zlib",
            "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
            "kind": str(meta.get("kind", ""))[:20], "entries": meta["entries"], "created_at": meta["created"]}
    mac = hmac.new(km, json.dumps(head, sort_keys=True).encode() + ct, hashlib.sha256).digest()
    head["ciphertext"] = base64.b64encode(ct).decode()
    head["mac"] = base64.b64encode(mac).decode()
    return json.dumps(head, indent=1)


def session_info(text):
    """Dati leggibili senza password: {encrypted, kind, entries, created, source}. None se non e' una sessione."""
    try:
        d = json.loads(text)
    except ValueError:
        return None
    if isinstance(d, list):
        return {"encrypted": False, "kind": "mappatura", "entries": len(d), "created": "", "source": ""}
    if not isinstance(d, dict) or d.get("format") != SESSION_FORMAT:
        return None
    if d.get("encrypted"):
        return {"encrypted": True, "kind": str(d.get("kind", "")), "entries": int(d.get("entries", 0) or 0),
                "created": str(d.get("created_at", "")), "source": ""}
    m = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    st = d.get("state") if isinstance(d.get("state"), dict) else {}
    return {"encrypted": False, "kind": str(m.get("kind", "")), "created": str(m.get("created", d.get("created", ""))),
            "entries": int(m.get("entries", len(st.get("rows", [])))), "source": str(m.get("source", ""))}


def session_is_encrypted(text):
    try:
        d = json.loads(text)
    except ValueError:
        return False
    return isinstance(d, dict) and bool(d.get("encrypted"))


def session_loads(text, password=None):
    """Testo JSON -> stato del Faker. Accetta anche la vecchia esportazione [{tipo,originale,falso}]."""
    try:
        d = json.loads(text)
    except ValueError as e:
        raise SessionError("Il file non e' un JSON valido.") from e
    if isinstance(d, list):          # esportazione semplice della mappatura
        try:
            return {"rows": [[x["tipo"], x["originale"], x["falso"]] for x in d]}
        except (KeyError, TypeError) as e:
            raise SessionError("Formato di mappatura non riconosciuto.") from e
    if not isinstance(d, dict) or d.get("format") != SESSION_FORMAT:
        raise SessionError("Non e' un file di sessione di Prompt Anonymizer.")
    if d.get("encrypted"):
        if not password:
            raise SessionError("Il file e' protetto da password.")
        try:
            salt, nonce = base64.b64decode(d["salt"]), base64.b64decode(d["nonce"])
            ct, mac = base64.b64decode(d["ciphertext"]), base64.b64decode(d["mac"])
            iters = int(d["iterations"])
            if not 1000 <= iters <= 5_000_000:
                raise ValueError
        except (KeyError, ValueError, TypeError) as e:
            raise SessionError("File di sessione danneggiato.") from e
        ke, km = _derive(password, salt, iters)
        head = {k: v for k, v in d.items() if k not in ("ciphertext", "mac")}
        want = hmac.new(km, json.dumps(head, sort_keys=True).encode() + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(want, mac):
            raise SessionError("Password errata o file modificato.")
        try:
            d = json.loads(zlib.decompress(_keystream_xor(ke, nonce, ct)).decode("utf-8"))
        except (ValueError, zlib.error) as e:
            raise SessionError("File di sessione danneggiato.") from e
    st = d.get("state")
    if not isinstance(st, dict):
        raise SessionError("File di sessione senza dati.")
    return st
# @module: textio


def text_blocks(text, size=CHUNK_CHARS):
    n = len(text) or 1
    for i in range(0, len(text), size):
        yield text[i:i + size], min(1.0, (i + size) / n)


def open_text_source(path, size=CHUNK_CHARS):
    """Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
    I byte non decodificabili sono conservati (surrogateescape): dove non si sostituisce
    nulla il file in uscita e' identico all'originale, line-ending compresi."""
    with open(path, "rb") as f:
        head = f.read(4)
    enc, bom, errors = "utf-8", b"", "surrogateescape"
    if head.startswith(codecs.BOM_UTF8):
        bom = codecs.BOM_UTF8
    elif head.startswith(codecs.BOM_UTF16_LE):
        enc, bom, errors = "utf-16-le", codecs.BOM_UTF16_LE, "replace"
    elif head.startswith(codecs.BOM_UTF16_BE):
        enc, bom, errors = "utf-16-be", codecs.BOM_UTF16_BE, "replace"
    total = max(1, os.path.getsize(path))

    def gen():
        dec = codecs.getincrementaldecoder(enc)(errors=errors)
        done = len(bom)
        with open(path, "rb") as f:
            f.read(len(bom))
            while True:
                b = f.read(size)
                if not b:
                    break
                done += len(b)
                s = dec.decode(b)
                if s:
                    yield s, min(1.0, done / total)
            tail = dec.decode(b"", final=True)
            if tail:
                yield tail, 1.0
    return gen(), enc, bom, errors


def chunk_stream(blocks, size=CHUNK_CHARS):
    """Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
    o su una riga vuota), cosi' INSERT multi-riga e chiavi PEM non vengono spezzati."""
    def cut_point(b):
        start = int(len(b) * 0.6)
        for sep in ("\n\n", ";\n", "\n"):
            i = b.rfind(sep, start)
            if i != -1:
                return i + len(sep)
        i = b.rfind("\n")
        return i + 1 if i > 0 else 0

    buf = ""
    for block, frac in blocks:
        buf += block
        while len(buf) >= size:
            cut = cut_point(buf)
            if cut and buf.count("-----BEGIN", 0, cut) != buf.count("-----END", 0, cut):
                cut = 0                      # dentro a una chiave PEM: continuo a leggere
            if not cut:
                if len(buf) < MAX_CHUNK_CHARS:
                    break
                cut = len(buf)
            yield buf[:cut], frac
            buf = buf[cut:]
    if buf:
        yield buf, 1.0

GROUP_KEYS = list(GROUP_COLOR)


def line_starts(s):
    """Offset di inizio di ogni riga (righe separate da \\n)."""
    out = [0]
    i = s.find("\n")
    while i != -1:
        out.append(i + 1)
        i = s.find("\n", i + 1)
    return out


class ChangeIndex:
    """Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
    posizione (riga/colonna) prima e dopo, lunghezza e gruppo. Serve alla revisione
    prima/dopo di file grandi senza tenere in memoria i testi."""
    def __init__(self):
        self.in_line = array("I"); self.in_col = array("I"); self.in_len = array("I")
        self.out_line = array("I"); self.out_col = array("I"); self.out_len = array("I")
        self.in_end = array("I"); self.out_end = array("I"); self.grp = array("B")
        self.delta = array("i")
        self.base_in = 0
        self.base_out = 0
        self.total_in = 0
        self.total_out = 0

    def __len__(self):
        return len(self.in_line)

    def add_chunk(self, chunk, res):
        si, so = line_starts(chunk), line_starts(res.text)
        bis = bisect.bisect_right
        for it in res.items:
            li = bis(si, it.start) - 1
            lo = bis(so, it.out_start) - 1
            ei = bis(si, max(it.start, it.end - 1)) - 1
            eo = bis(so, max(it.out_start, it.out_end - 1)) - 1
            self.in_line.append(self.base_in + li)
            self.in_col.append(it.start - si[li])
            self.in_len.append(it.end - it.start)
            self.out_line.append(self.base_out + lo)
            self.out_col.append(it.out_start - so[lo])
            self.out_len.append(it.out_end - it.out_start)
            self.in_end.append(self.base_in + ei)
            self.out_end.append(self.base_out + eo)
            self.delta.append(eo + self.base_out - ei - self.base_in)
            self.grp.append(GROUP_KEYS.index(GROUP.get(it.cat, "code")) if
                            GROUP.get(it.cat, "code") in GROUP_KEYS else 0)
        self.base_in += chunk.count("\n")
        self.base_out += res.text.count("\n")

    # riga originale <-> riga anonimizzata (esatta dove non ci sono sostituzioni)
    def out_line_for(self, line):
        i = bisect.bisect_right(self.in_end, line) - 1
        return line + (self.delta[i] if i >= 0 else 0)

    def in_line_for(self, line):
        i = bisect.bisect_right(self.out_end, line) - 1
        return line - (self.delta[i] if i >= 0 else 0)

    def range_in(self, a, b):
        """Indici delle sostituzioni che iniziano nelle righe originali [a, b)."""
        return bisect.bisect_left(self.in_line, a), bisect.bisect_left(self.in_line, b)

    def range_out(self, a, b):
        return bisect.bisect_left(self.out_line, a), bisect.bisect_left(self.out_line, b)

    @staticmethod
    def _find(lines, cols, lens, ends, line, col):
        lo, hi = bisect.bisect_left(lines, line), bisect.bisect_right(lines, line)
        # ultima voce della riga che inizia a col <= col (ricerca binaria sulle colonne)
        a, b = lo, hi
        while a < b:
            m = (a + b) // 2
            if cols[m] <= col:
                a = m + 1
            else:
                b = m
        j = a - 1
        if j >= lo and col < cols[j] + max(1, lens[j]):
            return j
        if j < lo and lo > 0 and ends[lo - 1] >= line > lines[lo - 1]:
            return lo - 1            # voce multi-riga iniziata prima
        if j >= lo and ends[j] > line:
            return None
        return None

    def find_in(self, line, col):
        """Sostituzione che copre la posizione originale (riga, col) o None."""
        return self._find(self.in_line, self.in_col, self.in_len, self.in_end, line, col)

    def find_out(self, line, col):
        return self._find(self.out_line, self.out_col, self.out_len, self.out_end, line, col)


class TextLines:
    """Righe di un testo in memoria (stessa interfaccia di FileLines)."""
    def __init__(self, text):
        ls = text.split("\n")
        if ls and ls[-1] == "":
            ls.pop()
        self._l = ls
        self.n = len(ls)

    def lines(self, a, b):
        return self._l[max(0, a):min(b, self.n)]


class FileLines:
    """Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe)."""
    STEP = 512

    def __init__(self, path, enc="utf-8", errors="surrogateescape", bom=b"", tick=None):
        self.path, self.enc, self.errors = path, enc, errors
        self.offs = [len(bom)]
        n = 0
        pos = len(bom)
        last = b"\n"
        with open(path, "rb") as f:
            f.seek(pos)
            while True:
                blk = f.read(1 << 22)
                if not blk:
                    break
                i = blk.find(b"\n")
                while i != -1:
                    n += 1
                    if n % self.STEP == 0:
                        self.offs.append(pos + i + 1)
                    i = blk.find(b"\n", i + 1)
                pos += len(blk)
                last = blk[-1:]
                if tick:
                    tick()
        self.n = n + (0 if last == b"\n" else 1)

    def lines(self, a, b):
        b = min(b, self.n)
        a = max(0, a)
        if a >= b:
            return []
        k = a // self.STEP
        skip = a - k * self.STEP
        need = skip + (b - a)
        data = bytearray()
        cnt = 0
        with open(self.path, "rb") as f:
            f.seek(self.offs[k])
            while cnt < need:
                blk = f.read(1 << 20)
                if not blk:
                    break
                data += blk
                cnt += blk.count(b"\n")
        parts = data.decode(self.enc, "surrogateescape" if self.enc == "utf-8" else "replace").split("\n")
        return parts[skip:skip + (b - a)]


def find_line(src, needle, start, stop=None, step=2000, tick=None):
    """Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None"""
    stop = src.n if stop is None else min(stop, src.n)
    needle = needle.lower()
    a = start
    while a < stop:
        b = min(stop, a + step)
        for k, ln in enumerate(src.lines(a, b)):
            c = ln.lower().find(needle)
            if c != -1:
                return a + k, c
        a = b
        if tick:
            tick(a)
    return None


_TERM_CACHE = {}
# @module: terms | Termini personalizzati (word:/name:/regex:), import da CSV/TXT, unione di liste


def term_patterns(terms, whole=False, batch=500):
    """Regex compilate (in gruppi) per una lista di termini letterali, senza distinzione
    di maiuscole. Molti termini (liste importate) restano veloci: poche alternative per regex."""
    uniq = {}
    for t in terms:
        if t:
            uniq.setdefault(t.lower(), t)
    if not uniq:
        return []
    key = (whole, tuple(sorted(uniq)))
    hit = _TERM_CACHE.get(key)
    if hit is not None:
        return hit
    ordered = sorted(uniq.values(), key=lambda t: (-len(t), t.lower()))
    pats = []
    for i in range(0, len(ordered), batch):
        body = "|".join(re.escape(t) for t in ordered[i:i + batch])
        pats.append(re.compile((r"(?<!\w)(?:" + body + r")(?!\w)") if whole else body, re.I))
    if len(_TERM_CACHE) >= 6:
        _TERM_CACHE.pop(next(iter(_TERM_CACHE)))
    _TERM_CACHE[key] = pats
    return pats


# ----------------------------------------------------------------------------
# Import di elenchi (CSV / TXT) nei termini da sostituire
# ----------------------------------------------------------------------------
def read_text_guess(path, limit=64_000_000):
    """Legge un file di testo indovinando la codifica (UTF-8/UTF-16 con BOM, altrimenti cp1252)."""
    with open(path, "rb") as f:
        raw = f.read(limit)
    if raw.startswith(codecs.BOM_UTF8):
        return raw[3:].decode("utf-8", "replace")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def parse_table(text):
    """Testo CSV/TSV/TXT -> lista di righe (liste di celle). Separatore indovinato;
    un elenco semplice (un nome per riga) diventa una sola colonna."""
    import csv
    import io
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return []
    sample = "\n".join(lines[:50])
    delim = None
    try:
        d = csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
        # accetto il separatore solo se compare con lo stesso numero di campi nella maggior parte delle righe
        counts = [len(next(csv.reader([l], delimiter=d))) for l in lines[:50]]
        if max(counts) > 1 and counts.count(Counter(counts).most_common(1)[0][0]) >= 0.8 * len(counts):
            delim = d
    except csv.Error:
        pass
    if delim is None:
        return [[l.strip()] for l in lines]
    return [[c.strip() for c in row] for row in csv.reader(io.StringIO("\n".join(lines)), delimiter=delim)]


NAME_COLUMN_HINTS = ("nome", "cognome", "name", "cliente", "customer", "azienda", "company", "ragione",
                     "dipendente", "employee", "progetto", "project", "nominativo", "società", "societa")


def guess_header(rows):
    """True se la prima riga sembra un'intestazione (celle testuali, nessuna cifra)."""
    if len(rows) < 2 or len(rows[0]) < 2:
        return False
    return all(c and not any(ch.isdigit() for ch in c) for c in rows[0])


def guess_column(rows, header):
    if header and rows:
        for i, c in enumerate(rows[0]):
            if any(h in c.lower() for h in NAME_COLUMN_HINTS):
                return i
    return 0


def extract_terms(rows, column=None, header=False, split_words=False, min_len=3):
    """column=None -> tutte le colonne. Restituisce i termini unici (ordine di apparizione)."""
    seen, out = set(), []
    for r in rows[1:] if header else rows:
        cells = r if column is None else ([r[column]] if column < len(r) else [])
        for c in cells:
            c = " ".join(c.split())
            parts = [c]
            if split_words:
                parts += [w for w in RE_WORD.findall(c) if w.lower() not in PARTICLES]
            for t in parts:
                if len(t) >= min_len and t.lower() not in seen:
                    seen.add(t.lower())
                    out.append(t)
    return out


def format_terms(terms, mode="word"):
    """mode: 'word' (parola intera), 'name' (come nome di persona), 'plain' (testo semplice)."""
    pre = {"word": "word:", "name": "name:"}.get(mode, "")
    return [pre + t for t in terms]


def merge_lines(existing, new_lines):
    """Aggiunge new_lines al testo di una lista (una voce per riga) senza duplicati.
    Restituisce (nuovo_testo, aggiunte, gia_presenti)."""
    have = {l.strip().lower() for l in existing.splitlines() if l.strip()}
    add, dup = [], 0
    for l in new_lines:
        k = l.strip().lower()
        if not k or k in have:
            dup += 1
            continue
        have.add(k)
        add.append(l.strip())
    base = existing.rstrip("\n")
    txt = (base + "\n" if base else "") + "\n".join(add) + ("\n" if add else "")
    return (txt if add else existing), len(add), dup
# @module: engine | Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica


_POOL = {"pool": None, "n": 0}


def pool_size():
    """Processi per il rilevamento in parallelo: un core resta libero per la sostituzione (e per la GUI)."""
    return max(0, min(6, _cpus() - 1))


def detect_pool():
    """Pool di processi (avvio 'spawn': sicuro con la GUI e con l'exe di PyInstaller) oppure None."""
    n = pool_size()
    if n < 2 or os.environ.get("PA_NO_POOL"):
        return None
    if _POOL["pool"] is not None:
        return _POOL["pool"]
    try:
        import concurrent.futures as cf
        import multiprocessing as mp
        _POOL["pool"] = cf.ProcessPoolExecutor(max_workers=n, mp_context=mp.get_context("spawn"))
        atexit.register(lambda: _POOL["pool"] and _POOL["pool"].shutdown(wait=False, cancel_futures=True))
        return _POOL["pool"]
    except Exception:
        return None


_WORKER_ANON = []


def _detect_worker(args):
    """Eseguita in un processo figlio: solo rilevamento (nessuno stato condiviso)."""
    text, opts, custom_lines = args
    if not _WORKER_ANON:
        _WORKER_ANON.append(Anonymizer())
    return _WORKER_ANON[0]._detect(text, opts, custom_lines)


class Anonymizer:
    def __init__(self):
        self.faker = Faker()
        self._nlp = None
        self.spacy_error = None
        self._spacy_tried = False

    def reset(self):
        self.faker = Faker()
        self.mode_reset = False

    def load_state(self, st):
        f = Faker()
        f.import_state(st)
        self.faker = f

    # -- spaCy opzionale -----------------------------------------------------
    def _load_spacy(self):
        if self._spacy_tried:
            return self._nlp
        self._spacy_tried = True
        try:
            # import dinamico: evita che PyInstaller includa spaCy (enorme) nell'exe
            spacy = importlib.import_module("spacy")
        except Exception:
            self.spacy_error = ("spaCy non installato.\n pip install spacy\n "
                                "python -m spacy download it_core_news_sm")
            return None
        for name in ("it_core_news_sm", "it_core_news_md", "xx_ent_wiki_sm", "en_core_web_sm"):
            try:
                self._nlp = spacy.load(name)
                return self._nlp
            except Exception:
                continue
        self.spacy_error = "Nessun modello spaCy trovato.\n python -m spacy download it_core_news_sm"
        return None

    # -- rilevatori ------------------------------------------------------------
    def _detect(self, text, o, custom_lines):
        ms = []

        def add(s, e, cat, prio, extra=None):
            if e > s:
                ms.append(Match(s, e, cat, prio, extra))

        # termini personalizzati: «testo» (ovunque), «word:testo» (solo parola intera),
        # «name:testo» (parola intera, sostituita con un nome di persona finto), «regex:...»
        plain, words, names = [], [], []
        for line in custom_lines:
            line = line.strip()
            if not line:
                continue
            low = line.lower()
            if low.startswith("regex:"):
                try:
                    pat = re.compile(line[6:])
                except re.error:
                    continue
                for m in pat.finditer(text):
                    add(m.start(), m.end(), "custom", P["custom"])
            elif low.startswith("word:"):
                words.append(line[5:].strip())
            elif low.startswith("name:"):
                names.append(line[5:].strip())
            else:
                plain.append(line)
        for terms, whole, cat in ((plain, False, "custom"), (words, True, "custom"),
                                  (names, True, "fullname")):
            for pat in term_patterns(terms, whole):
                for m in pat.finditer(text):
                    add(m.start(), m.end(), cat, P["custom"])
        if o.get("secrets"):
            for m in RE_PEM.finditer(text):
                add(m.start(), m.end(), "secret", P["pem"])
            for rx in RE_TOKENS:
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "secret", P["token"])
            for m in RE_BEARER.finditer(text):
                v = m.group("val")
                if re.search(r"\d", v):
                    add(m.start("val"), m.end("val"), "secret", P["token"])
            for m in RE_CLI.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
            for m in RE_SQLPW.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
            for m in RE_PWPROSE.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
            for m in RE_QPW.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
        if o.get("urlcred"):
            for m in RE_CONN.finditer(text):
                if m.group("user").lower() not in SAFE_USERS:
                    add(m.start("user"), m.end("user"), "user", P["conn"])
                add(m.start("pw"), m.end("pw"), "secret", P["conn"])
                h = m.group("host")
                if h.lower() != "localhost" and not h.startswith("127."):
                    add(m.start("host"), m.end("host"), "host", P["conn"])
        if o.get("kv"):
            self._detect_kv(text, add)
        if o.get("sql"):
            self._detect_inserts(text, add)
        if o.get("email"):
            for m in RE_EMAIL.finditer(text):
                if not m.group().lower().endswith(("@example.com", "@example.org", "@example.net")):
                    add(m.start(), m.end(), "email", P["email"])
        if o.get("iban"):
            for m in RE_IBAN.finditer(text):
                if iban_ok(m.group()):
                    add(m.start(), m.end(), "iban", P["iban"])
            for m in RE_CARD.finditer(text):
                digs = re.sub(r"\D", "", m.group())
                if 13 <= len(digs) <= 19 and digs[0] in "23456" and luhn_ok(digs):
                    add(m.start(), m.end(), "card", P["card"])
        if o.get("fiscal"):
            for m in RE_CF.finditer(text):
                add(m.start(), m.end(), "cf", P["cf"])
            for m in RE_PIVA.finditer(text):
                g = 1 if m.group(1) else 2
                add(m.start(g), m.end(g), "piva", P["piva"])
        if o.get("ip"):
            for m in RE_IPV4.finditer(text):
                v = m.group()
                if v in ("0.0.0.0", "127.0.0.1", "255.255.255.255") or v.startswith("255."):
                    continue
                add(m.start(), m.end(), "ip", P["ip"])
            for m in RE_IPV6.finditer(text):
                v = m.group()
                if v.count(":") < 2 or not re.search(r"\d", v):
                    continue
                try:
                    ip = ipaddress.IPv6Address(v)
                except ValueError:
                    continue
                if ip.is_loopback or ip.is_unspecified or v.lower().startswith("2001:db8"):
                    continue
                add(m.start(), m.end(), "ipv6", P["ip"])
        if o.get("ip_mask"):
            for m in RE_IPMASK.finditer(text):
                add(m.start(), m.end(), "ipmask", P["ip"])
        if o.get("mac"):
            for m in RE_MAC.finditer(text):
                add(m.start(), m.end(), "mac", P["mac"])
        if o.get("phone"):
            for m in RE_PHONE.finditer(text):
                digs = re.sub(r"\D", "", m.group())
                if 8 <= len(digs) <= 15:
                    add(m.start(), m.end(), "phone", P["phone"])
        if o.get("address"):
            for m in RE_ADDRESS.finditer(text):
                add(m.start(), m.end(), "address", P["address"])
        if o.get("hosts"):
            for m in RE_HOST.finditer(text):
                v = m.group().lower()
                if v == "localhost":
                    continue
                if o.get("keep_known_hosts") and any(v == s or v.endswith("." + s) for s in SAFE_HOSTS):
                    continue
                add(m.start(), m.end(), "host", P["host"])
        if o.get("ids"):
            for m in RE_UUID.finditer(text):
                add(m.start(), m.end(), "uuid", P["ids"])
            for m in RE_HASH.finditer(text):
                add(m.start(), m.end(), "hash", P["ids"])
        if o.get("entropy"):
            for m in RE_ENTROPY.finditer(text):
                v = m.group()
                if not (re.search(r"\d", v) and re.search(r"[A-Za-z]", v)):
                    continue
                if "_" in v and v == v.lower():
                    continue
                if shannon(v) >= 3.4:
                    add(m.start(), m.end(), "secret", P["entropy"])
        if o.get("blobs"):
            for m in RE_BASIC.finditer(text):
                add(m.start(1), m.end(1), "b64", P["token"], "basic")
            for m in RE_B64.finditer(text):
                if b64_plausible(m.group()):
                    add(m.start(), m.end(), "b64", P["blob"])
            for rx in (RE_HEXBLOB, RE_HEXCOLON):
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "hexblob", P["blob"])
        if o.get("codes"):
            for rx in (RE_CODE1, RE_CODE2):
                for m in rx.finditer(text):
                    if m.group() not in CODE_ALLOW:
                        add(m.start(), m.end(), "code", P["code"])
        if o.get("paths"):
            for m in RE_PATH.finditer(text):
                if m.group("u").lower() not in SAFE_USERS:
                    add(m.start("u"), m.end("u"), "user", P["conn"])
        if any(o.get(k) for k in ("dates", "dates_compact", "dates_time", "dates_years")):
            self._detect_dates(text, o, add)
        if o.get("names"):
            self._detect_names(text, add)
        if o.get("spacy"):
            nlp = self._load_spacy()
            if nlp is not None:
                for ent in nlp(text).ents:
                    if ent.label_ in ("PER", "PERSON"):
                        add(ent.start_char, ent.end_char, "fullname", P["spacy"])
                    elif ent.label_ == "ORG":
                        add(ent.start_char, ent.end_char, "org", P["spacy"])
        if o.get("sqlall"):
            for m in RE_SQLSTR.finditer(text):
                v = m.group(1)
                if len(v) >= 2 and not re.fullmatch(r"[\d\-:./ TZ+,]+", v):
                    add(m.start(1), m.end(1), "sqlstr", P["sqlstr"])
        if o.get("numbers"):
            self._detect_numbers(text, o, add)
        # Un valore riconosciuto come segreto va nascosto ovunque compaia nello stesso testo (es. tshark scrive la password sia nella riga
        # «Form item: "password" = "x"» sia in «Value: x»): senza questo passaggio resterebbe leggibile nella seconda.
        secrets_seen = {text[m.start:m.end] for m in ms if m.cat == "secret" and len(text[m.start:m.end]) >= 4}
        for val in secrets_seen:
            for m in re.finditer(r"(?<![\w])" + re.escape(val) + r"(?![\w])", text):
                if not any(x.start <= m.start() and m.end() <= x.end for x in ms if x.cat == "secret"):
                    add(m.start(), m.end(), "secret", P["kv"])
        return ms

    def _detect_dates(self, text, o, add):
        pd = P["date"]
        if o.get("dates"):
            for m in RE_D_ISO.finditer(text):
                add(m.start(), m.end(), "date", pd)
            for m in RE_D_DMY.finditer(text):
                a, sep, b, y = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
                if not (1 <= a <= 31 and 1 <= b <= 31 and (a <= 12 or b <= 12)):
                    continue
                if len(y) == 2 and sep == ".":   # 3.10.12 e' quasi sempre una versione
                    continue
                add(m.start(), m.end(), "date", pd)
            for rx in RE_D_TEXT:
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "date", pd)
        if o.get("dates_compact"):
            for rx in (RE_D_COMPACT, RE_D_EPOCH):
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "date", pd)
        if o.get("dates_time"):
            for m in RE_TIME.finditer(text):
                add(m.start(), m.end(), "time", pd)
        if o.get("dates_years"):
            for m in RE_YEAR.finditer(text):
                add(m.start(), m.end(), "date", pd)

    def _detect_numbers(self, text, o, add):
        n = {**DEFAULT_NUM, **(o.get("num") or {})}
        min_d = int(n["min_digits"])
        for m in RE_NUM.finditer(text):
            intp, dec = m.group(1), m.group(2)
            if len(re.sub(r"\D", "", m.group(0))) < min_d:
                continue
            if dec is not None and n["decimals"] == "skip":
                continue
            if n["skip_years"] and dec is None and re.fullmatch(r"(?:19|20)\d{2}", intp):
                continue
            end = m.end(1) if (dec is not None and n["decimals"] == "int") else m.end()
            add(m.start(), end, "num", P["num"])

    def _detect_kv(self, text, add):
        def handle(key, s, e, quoted):
            v = text[s:e]
            if not v.strip() or PLACEHOLDER.match(v.strip()) or len(v.strip()) < 2:
                return
            if v.lstrip().startswith(("$", "{{", "${", "<", "%", ":", "@", "?")):
                return
            cat = key_category(key)
            if not cat:
                return
            if cat in ("first", "last", "fullname"):
                if not person_shape(v):
                    return
            if cat == "user" and (v.lower() in SAFE_USERS or v.isdigit()):
                return
            if cat == "host" and (v.lower() in ("localhost",) or v.startswith("127.")):
                return
            if cat in ("secret",) and not quoted and ("(" in v or " " in v.strip()):
                return
            add(s, e, cat, P["kv"])

        for m in RE_QKV.finditer(text):
            handle(m.group("key"), m.start("val"), m.end("val"), True)
        for m in RE_LKV.finditer(text):
            v = m.group("val").rstrip(",; \t")
            if "(" in v:
                continue
            cat = key_category(m.group("key"))
            # il valore non quotato finisce alla prima virgola/punto e virgola;
            # per email, utente e host anche al primo spazio
            v = re.split(r"[,;]", v)[0].rstrip()
            if cat in ("email", "user", "host"):
                v = v.split()[0] if v.split() else ""
            handle(m.group("key"), m.start("val"), m.start("val") + len(v), False)
        for m in RE_IKV.finditer(text):
            handle(m.group("key"), m.start("val"), m.end("val"), False)

    def _detect_inserts(self, text, add):
        n = len(text)
        for m in RE_INSERT.finditer(text):
            cols = [c.strip().strip('`"[]').lower() for c in m.group(1).split(",")]
            i = m.end()
            while i < n:
                while i < n and text[i] in " \t\r\n,":
                    i += 1
                if i >= n or text[i] != "(":
                    break
                i += 1
                idx = 0
                while i < n:
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                    if i < n and text[i] == "'":
                        start = i + 1
                        i += 1
                        while i < n:
                            if text[i] == "'":
                                if i + 1 < n and text[i + 1] == "'":
                                    i += 2
                                    continue
                                break
                            if text[i] == "\\":
                                i += 1
                            i += 1
                        end = i
                        i += 1
                        if idx < len(cols):
                            val = text[start:end]
                            cat = key_category(cols[idx])
                            if cat and val.strip() and not PLACEHOLDER.match(val.strip()):
                                ok = True
                                if cat in ("first", "last", "fullname") and not person_shape(val):
                                    ok = False
                                if cat == "user" and val.lower() in SAFE_USERS:
                                    ok = False
                                if ok:
                                    add(start, end, cat, P["kv"])
                    else:
                        depth = 0
                        while i < n and not (depth == 0 and text[i] in ",)"):
                            if text[i] == "(":
                                depth += 1
                            elif text[i] == ")":
                                depth -= 1
                            i += 1
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                    if i < n and text[i] == ",":
                        i += 1
                        idx += 1
                        continue
                    if i < n and text[i] == ")":
                        i += 1
                    break

    def _detect_names(self, text, add):
        # nome_cognome / nome.cognome / nome-cognome (nomi di file, percorsi, account): entrambe le parti note
        for m in RE_JOINED_NAME.finditer(text):
            a, sep, b = m.group(1), m.group(2), m.group(3)
            ta, tb = a.title(), b.title()
            if is_stop_word(ta) or is_stop_word(tb):
                continue
            ka, kb = ta in FIRST_NAMES, tb in FIRST_NAMES
            la, lb = ta in LAST_NAMES, tb in LAST_NAMES
            if (ka and (kb or lb)) or (la and kb):
                add(m.start(1), m.end(1), "first" if ka else "last", P["names"])
                add(m.start(3), m.end(3), "last" if (lb or not kb) else "first", P["names"])
        for m in RE_CAPSEQ.finditer(text):
            toks = [(t.group(), m.start() + t.start(), m.start() + t.end())
                    for t in RE_WORD.finditer(m.group())]
            if not toks:
                continue
            titled = bool(RE_TITLE.search(text[max(0, m.start() - 20):m.start()]))

            def is_part(t):
                return t.lower() in PARTICLES

            def is_stop(t):
                return t.title() in STOP

            known = [(t.title() in FIRST_NAMES or t.title() in LAST_NAMES) and not is_stop(t)
                     for t, _, _ in toks]
            if not titled and not any(known):
                continue
            n = len(toks)
            mark = [False] * n
            for i, (t, _, _) in enumerate(toks):
                if is_part(t) or is_stop(t) or len(t) < 2:
                    continue
                if known[i] or titled:
                    mark[i] = True
            if not titled:
                base = mark[:]
                for i, (t, _, _) in enumerate(toks):
                    if mark[i] or is_part(t) or is_stop(t) or len(t) < 3:
                        continue
                    if t.isupper() or not (t[1:].islower() or "'" in t or "’" in t):
                        continue
                    j = i - 1
                    while j >= 0 and is_part(toks[j][0]):
                        j -= 1
                    k = i + 1
                    while k < n and is_part(toks[k][0]):
                        k += 1
                    if (j >= 0 and base[j]) or (k < n and base[k]):
                        mark[i] = True
            prev_kind = None
            for i, (t, s, e) in enumerate(toks):
                if not mark[i]:
                    continue
                tt = t.title()
                kf, kl = tt in FIRST_NAMES, tt in LAST_NAMES
                if i == 0 or prev_kind is None:
                    kind = "last" if (kl and not kf) else "first"
                else:
                    kind = "first" if (kf and not kl and prev_kind == "last") else "last"
                prev_kind = kind
                add(s, e, kind, P["names"])

    # -- API pubblica ----------------------------------------------------------
    def run(self, text, opts, custom="", ignore="", reset=False, scope=None, force=None,
            protect=None, light=False, pre=None):
        """scope:   [(start, end)] -> il rilevamento automatico vale solo li' (resto intatto)
        force:   [(start, end)] -> queste parti vengono sempre sostituite
        protect: [(start, end)] -> queste parti non vengono mai toccate"""
        if reset:
            self.reset()
        want_ph = bool(opts.get("placeholders"))
        if want_ph != self.faker.placeholders and self.faker.rows and not self.faker.loaded:
            # cambio di stile (falsi <-> segnaposto): la mappatura vecchia riprodurrebbe lo stile
            # precedente per i valori gia' visti, quindi riparto da zero
            self.faker = Faker()
            self.mode_reset = True
        self.faker.set_text(text, light)
        self.faker.num_opts = {**DEFAULT_NUM, **(opts.get("num") or {})}
        self.faker.placeholders = bool(opts.get("placeholders"))
        ign = {w.strip().lower() for w in ignore.splitlines() if w.strip()}
        ms = pre if pre is not None else self._detect(text, opts, custom.splitlines())
        ms = [m for m in ms if text[m.start:m.end].lower() not in ign]

        def merged(ranges):
            """Intervalli ordinati e uniti: il controllo di sovrapposizione diventa logaritmico (pcap con migliaia di span)."""
            out = []
            for a, b in sorted((r[0], r[1]) for r in ranges):
                if out and a <= out[-1][1]:
                    out[-1][1] = max(out[-1][1], b)
                else:
                    out.append([a, b])
            return [x[0] for x in out], [x[1] for x in out]

        def overlaps(m, rng):
            starts, ends = rng
            i = bisect.bisect_left(starts, m.end) - 1          # ultimo intervallo che inizia prima della fine di m
            return i >= 0 and ends[i] > m.start
        if scope:
            scope_m = merged(scope)
            ms = [m for m in ms if overlaps(m, scope_m)]
        for fr in force or []:
            s, e = max(0, fr[0]), min(len(text), fr[1])
            fcat = fr[2] if len(fr) > 2 else "custom"
            while s < e and text[s].isspace():
                s += 1
            while e > s and text[e - 1].isspace():
                e -= 1
            if e > s:
                ms.append(Match(s, e, fcat, -1, None))
        if protect:
            prot_m = merged(protect)
            ms = [m for m in ms if not overlaps(m, prot_m)]
        ms.sort(key=lambda m: (m.prio, -(m.end - m.start), m.start))
        taken = bytearray(len(text))
        acc = []
        for m in ms:
            if any(taken[m.start:m.end]):
                continue
            taken[m.start:m.end] = b"\x01" * (m.end - m.start)
            acc.append(m)
        acc.sort(key=lambda m: m.start)
        pieces, items, pos, outlen = [], [], 0, 0
        for m in acc:
            orig = text[m.start:m.end]
            if m.cat == "b64" and opts.get("blob_decode") and not self.faker.placeholders:
                fake = self._fake_b64(orig, m.extra, opts, custom, ignore)
            else:
                fake = self.faker.fake(m.cat, orig)
            if m.cat == "num" and re.match(r"[.,]\d", text[m.end:m.end + 2]):
                self.faker.glued.add(fake.lower())
            pieces.append(text[pos:m.start])
            outlen += m.start - pos
            items.append(Item(m.start, m.end, outlen, outlen + len(fake), m.cat, orig, fake))
            pieces.append(fake)
            outlen += len(fake)
            pos = m.end
        pieces.append(text[pos:])
        return Result("".join(pieces), items)

    def restore(self, text, numbers=True, stats=None):
        return self.faker.restore(text, numbers, stats)

    _b64_depth = 0

    def _fake_b64(self, orig, extra, opts, custom, ignore):
        """Falso per un blob base64: se contiene testo leggibile lo si anonimizza dentro e si ricodifica
        (stessa variante e padding); il blob intero e' registrato nella mappatura, quindi il ripristino lo riporta all'originale."""
        f = self.faker
        key = ("b64", orig)
        if key in f.map:
            return f.map[key]
        dec = b64_decode_text(orig) if self._b64_depth < 3 else None
        if dec is None:
            return f.fake("b64", orig)
        txt, urlsafe, pad = dec
        if extra == "basic" and ":" in txt:
            u, pw = txt.split(":", 1)
            new = f.fake("user", u) + ":" + f.fake("secret", pw)
        else:
            save = (f.text_l, f.text_nums)
            self._b64_depth += 1
            try:
                new = self.run(txt, opts, custom, ignore, light=True).text
            finally:
                self._b64_depth -= 1
                f.text_l, f.text_nums = save
        if new == txt:
            return orig                                  # contenuto innocuo: il blob resta com'e'
        enc = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(new.encode("utf-8")).decode()
        enc = enc if pad else enc.rstrip("=")
        f.map[key] = enc
        f.reverse[enc.lower()] = (orig, "b64")
        f.rows.append(("b64", orig, enc))
        return enc

    def merge_state(self, st):
        return self.faker.merge_state(st)

    def process(self, blocks, sink, opts, custom="", ignore="", reset=False, progress=None,
                cancel=None, index=None):
        """Elabora un flusso di testo a blocchi: sink(str) riceve ogni blocco gia' anonimizzato.
        La mappatura e' condivisa tra i blocchi (stesso originale -> stesso falso ovunque).
        Restituisce un Counter {categoria: sostituzioni}; solleva Cancelled se cancel e' attivo."""
        if reset:
            self.reset()
        counts = Counter()
        pool, pending, n_chunk = None, [], 0
        det_opts = {k: v for k, v in opts.items()}
        custom_lines = custom.splitlines()

        def finish(chunk, frac, res):
            sink(res.text)
            if index is not None:
                index.add_chunk(chunk, res)
            counts.update(it.cat for it in res.items)
            if progress:
                progress(frac)

        def drain(upto):
            """Elabora, nell'ordine, i blocchi il cui rilevamento e' pronto (la sostituzione resta sequenziale)."""
            nonlocal pool
            while len(pending) > upto:
                chunk, frac, fut = pending.pop(0)
                pre = None
                try:
                    pre = fut.result()
                except Cancelled:
                    raise
                except Exception:                      # pool rotto: si prosegue in un solo processo
                    pool = None
                    self._pool_off = True
                finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True, pre=pre))
        try:
            for chunk, frac in chunk_stream(blocks):
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                n_chunk += 1
                if pool is None and n_chunk > 2 and not self._pool_off and not opts.get("spacy"):
                    pool = detect_pool()
                    self._pool_off = pool is None
                if pool is not None:
                    try:
                        pending.append((chunk, frac, pool.submit(_detect_worker, (chunk, det_opts, custom_lines))))
                    except Exception:
                        pool = None
                        self._pool_off = True
                        drain(0)
                        finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True))
                        continue
                    drain(max(1, pool_size() + 1))
                else:
                    drain(0)
                    finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True))
            drain(0)
        except BaseException:
            for _c, _f, fut in pending:
                fut.cancel()
            raise
        if progress:
            progress(1.0)
        return counts

    _pool_off = False


    # -- verifica finale ---------------------------------------------------------
    def _is_known_fake(self, value):
        """True se value e' un falso (o fatto di soli falsi) generato in questa sessione."""
        known = self.faker.reverse
        low = value.lower()
        if low in known:
            return True
        toks = [t.lower() for t in RE_WORD.findall(value) if len(t) >= 2]
        toks = [t for t in toks if t not in PARTICLES]
        return bool(toks) and all(t in known for t in toks)

    def verify(self, blocks, opts, custom="", ignore="", progress=None, cancel=None,
               max_findings=500):
        """Seconda scansione dell'OUTPUT. Segnala:
          - «sospetto»: i rilevatori (stesse opzioni del profilo) trovano ancora un dato che non
            e' uno dei falsi generati;
          - «residuo»: un valore originale gia' sostituito altrove compare ancora tal quale.
        Restituisce (lista di Finding, troncato, note)."""
        o = dict(opts)
        o["placeholders"] = False
        fresh = Anonymizer()
        fresh._nlp, fresh._spacy_tried = self._nlp, True
        ign = {w.strip().lower() for w in ignore.splitlines() if w.strip()}
        rows = {}
        for cat, orig, _ in self.faker.rows:
            ov = orig.strip()
            if cat != "num" and len(ov) >= 4 and ov.lower() not in ign and \
                    not self._is_known_fake(ov):
                rows.setdefault(ov.lower(), ov)
        notes = []
        leak = list(rows.items())
        leak_limit = 3000
        found, trunc, base, seen_chars = {}, False, 0, 0
        for chunk, frac in chunk_stream(blocks):
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            starts = line_starts(chunk)
            seen_chars += len(chunk)

            def add(kind, cat, value, pos):
                nonlocal trunc
                key = (kind, value)
                if key in found:
                    found[key][0] += 1
                    return
                if len(found) >= max_findings:
                    trunc = True
                    return
                ln = bisect.bisect_right(starts, pos) - 1
                end = chunk.find("\n", starts[ln])
                ctx = chunk[starts[ln]:end if end != -1 else len(chunk)].strip()
                if len(ctx) > 160:
                    ctx = ctx[:160] + "…"
                found[key] = [1, base + ln + 1, ctx, cat]
            res = fresh.run(chunk, o, custom, ignore, light=True)
            for it in res.items:
                if it.cat == "num" or self._is_known_fake(it.orig):
                    continue
                add("sospetto", it.cat, it.orig, it.start)
            if leak and len(leak) <= leak_limit and seen_chars <= 6_000_000:
                tl = chunk.lower()
                for low, orig in leak:
                    i, n = tl.find(low), 0
                    while i != -1 and n < 5:
                        a, b = i, i + len(low)
                        if (a == 0 or not (tl[a - 1].isalnum() or tl[a - 1] == "_")) and \
                                (b >= len(tl) or not (tl[b].isalnum() or tl[b] == "_")):
                            add("residuo", "orig", chunk[a:b], a)
                            n += 1
                        i = tl.find(low, i + 1)
            base += chunk.count("\n")
            if progress:
                progress(frac)
        if leak and (len(leak) > leak_limit or seen_chars > 6_000_000):
            notes.append("Controllo dei valori originali rimasti saltato (mappatura o testo troppo grandi).")
        out = [Finding(k[0], v[3], k[1], v[0], v[1], v[2]) for k, v in found.items()]
        # niente doppioni: lo stesso valore come «residuo» e «sospetto», o una parte di un
        # valore gia' segnalato sulla stessa riga (es. «Rossi» dentro a un'email)
        by_line = {}
        for f in out:
            by_line.setdefault(f.line, []).append(f)
        keep = []
        for f in out:
            low = f.value.lower()
            dup = any(g is not f and (
                (len(g.value) > len(f.value) and low in g.value.lower()) or
                (g.value.lower() == low and f.kind == "sospetto" and g.kind == "residuo"))
                for g in by_line[f.line])
            if not dup:
                keep.append(f)
        keep.sort(key=lambda f: (f.line, f.kind))
        return keep, trunc, notes
# @module: constants


DEFAULT_OPTS = {k: d for k, _, d in OPTIONS}
