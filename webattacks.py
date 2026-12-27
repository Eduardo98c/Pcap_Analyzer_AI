"""Attacchi web nei dati delle richieste (URI, intestazioni, corpo POST): Zeek non registra i corpi, qui si leggono i payload.

Si esaminano solo i payload diretti verso porte web o che iniziano con un metodo HTTP (le risposte dei server contengono
<script> del tutto normali). Il testo viene decodificato (%xx fino a due volte) prima del confronto. Limite: una firma
spezzata fra due segmenti TCP non viene vista, e il rilevamento dice che c'è un tentativo, non che sia riuscito."""
import re
from urllib.parse import unquote

WEB_PORTS = {80, 81, 591, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8082, 8088, 8090, 8888, 9000, 9090}  # niente 443/8443: cifrato
METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ", b"TRACE ", b"CONNECT ", b"PROPFIND ")
MAX_SCAN = 4096
MAX_HITS = 50_000

# (id, nome, gravità di base, descrizione breve, espressione su testo minuscolo e decodificato)
SIGNATURES = [
    ("xss", "XSS", "media", "script o gestori di eventi HTML inseriti nella richiesta",
     r"<\s*script|javascript\s*:|\bon(error|load|mouseover|focus|click|toggle|begin)\s*=|<\s*(iframe|svg|img|body|details)[^>]{0,80}\bon\w+\s*=|"
     r"document\.(cookie|location|write)|\b(alert|prompt|confirm)\s*\(|<\s*/?\s*script"),
    ("sqli", "SQL injection", "media", "frammenti SQL tipici (UNION SELECT, OR 1=1, SLEEP, information_schema)",
     r"union(\s|\+|/\*.*?\*/)+(all(\s|\+)+)?select|['\"]\s*or\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\bor\s+1\s*=\s*1|\band\s+1\s*=\s*[12]\b|"
     r"\bsleep\s*\(\s*\d|benchmark\s*\(|waitfor\s+delay|information_schema|;\s*(drop|truncate)\s+table|extractvalue\s*\(|updatexml\s*\(|"
     r"load_file\s*\(|into\s+(out|dump)file|xp_cmdshell|pg_sleep"),
    ("traversal", "Path traversal", "media", "risalita di cartelle o file di sistema richiesti",
     r"(\.\.[/\\]){2,}|\.\.%2f|/etc/(passwd|shadow)|windows[/\\]win\.ini|boot\.ini|/proc/self/environ|web-inf/web\.xml"),
    ("cmdi", "Command injection", "alta", "comandi di shell concatenati a un parametro",
     r"[;|`]\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python|perl|powershell|ping)(?=\s+\S|\s*$|\s*[;|`&)])|"
     r"\$\(\s*(id|whoami|uname|cat|curl|wget)\b|&&\s*(cat|id|whoami|wget|curl)(?=\s+\S|\s*$)|/bin/(ba)?sh\b|cmd(\.exe)?\s*/c\b"),
    ("log4shell", "Log4Shell / JNDI", "alta", "stringa ${jndi:...} (CVE-2021-44228), anche offuscata",
     r"\$\{\s*(\$\{[^}]*\}|[^}]){0,20}j\s*(\$\{[^}]*\}|[^}]){0,12}n\s*(\$\{[^}]*\}|[^}]){0,12}d\s*(\$\{[^}]*\}|[^}]){0,12}i\s*[:}]|\$\{jndi:"),
    ("shellshock", "Shellshock", "alta", "funzione Bash nelle intestazioni (CVE-2014-6271)", r"\(\s*\)\s*\{\s*[:;]\s*;?\s*\}\s*;"),
    ("ssrf", "SSRF / protocolli insoliti", "media", "richieste verso metadata cloud, loopback o schemi file/gopher",
     r"169\.254\.169\.254|metadata\.google\.internal|(url|uri|path|dest|redirect|file|src)=(file|gopher|dict|ftp)://|(url|uri|dest|redirect)=https?://(127\.|localhost|10\.|192\.168\.)"),
    ("webshell", "Codice server / webshell", "alta", "codice PHP/JSP eseguibile o parametri tipici di webshell",
     r"<\?php|<\?=|\beval\s*\(\s*(base64_decode|\$_(get|post|request))|base64_decode\s*\(|\bsystem\s*\(\s*\$_|\$_(get|post|request)\s*\[[^\]]*\]\s*\)\s*;|passthru\s*\(|"
     r"runtime\.getruntime\(\)\.exec|processbuilder"),
    ("ssti", "Template injection", "media", "espressioni di template ({{7*7}}, ${7*7}, #{...})",
     r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|\{\{\s*(config|self|request)\b[^}]*\}\}|__class__\s*\.\s*__mro__"),
    ("xxe", "XXE", "media", "entità XML esterne", r"<!entity[^>]{0,200}(system|public)|<!doctype[^>]{0,100}\[\s*<!entity"),
    ("tool", "Strumento di attacco web", "media", "User-Agent o firme di scanner e tool offensivi",
     r"user-agent:[^\n]{0,80}(sqlmap|nikto|acunetix|nessus|wpscan|dirbuster|gobuster|nuclei|masscan|zgrab|havij|netsparker|burp|"
     r"nmap scripting engine|hydra|feroxbuster|wfuzz|ffuf)"),
]
COMPILED = [(i, n, s, d, re.compile(p, re.S)) for i, n, s, d, p in SIGNATURES]
CHEAP = re.compile(rb"[<{$%`;|(\x27\x22]")
WORDS = (b"cookie=", b"sid=", b"token=", b"session", b"?c=", b"&c=", b"union", b"jndi", b"sqlmap", b"nikto", b"1=1", b"sleep", b"../", b"etc/pass")  # ricerche di sottostringhe: molto più rapide di un'alternanza
SECRET = re.compile(r"(?i)((?:password|passwd|pwd|token|api_?key|secret|cookies?|sid|session\w*|authorization:\s*\S+)[\"']?\s*[=:]\s*[\"']?\??)[^&\s\"',;]+")
# Frammenti che devono comparire perché valga la pena di applicare l'espressione completa (le più lente).
GATES = {
    "xss": ("<", "javascript", "alert", "prompt", "confirm", "document.", "onerror", "onload", "onmouse", "onfocus", "onclick", "ontoggle", "onbegin"),
    "sqli": ("select", "'", '"', "sleep", "benchmark", "waitfor", "information_schema", "drop", "truncate", "extractvalue", "updatexml",
             "load_file", "outfile", "dumpfile", "xp_cmdshell", "pg_sleep", "1=1", "1=2"),
    "ssrf": ("169.254", "metadata.google", "=file:", "=gopher:", "=dict:", "=ftp:", "=http"),
    "webshell": ("<?", "eval", "base64_decode", "system(", "$_", "passthru", "runtime", "processbuilder"),
}
KIND = {i: (n, s, d) for i, n, s, d, _ in COMPILED}
KIND["cookieexfil"] = ("Cookie inviato in un parametro (XSS riuscito?)", "alta",
                       "un cookie o token di sessione viaggia nell'URL di una richiesta, tipica esfiltrazione di un XSS già eseguito nel browser della vittima")
EXFIL_ALWAYS = {"cookie", "cookies", "document.cookie", "stolen", "stolencookie"}
EXFIL_CROSS = {"c", "session", "sessionid", "sid", "phpsessid", "jsessionid", "token", "auth"}  # solo se la pagina di origine è un altro sito
REQUEST = re.compile(r"^(?:get|post|put)\s+(\S+)", re.M)
HEADER = re.compile(r"^(host|origin|referer):\s*(?:https?://)?([^/\s:]+)", re.M)


def exfil(text: str):
    """Richiesta con un cookie nell'URL: parametro «cookie=…» sempre; «session/token/c=…» solo se Origin/Referer è un altro host."""
    m = REQUEST.search(text)
    if not m or "?" not in m.group(1) and "&" not in m.group(1):
        return None
    heads = {}
    for k, v in HEADER.findall(text[: text.find("\r\n\r\n") if "\r\n\r\n" in text else len(text)]):
        heads.setdefault(k, v)
    cross = any(heads.get(k) and heads.get("host") and heads[k] != heads["host"] for k in ("origin", "referer"))
    for name, value in re.findall(r"[?&;]([\w.\-]{1,30})=+\??([\w%.\-+/=]{8,})", m.group(1)):
        if name in EXFIL_ALWAYS or (cross and name in EXFIL_CROSS):
            return clean(m.group(0))[:140] + (" [origine diversa dall'host]" if cross else "")
    return None


def candidate(payload: bytes, dst_port) -> bool:
    """Prefiltro economico: solo richieste verso porte web o che iniziano con un metodo HTTP, con almeno un carattere sospetto."""
    if len(payload) < 6 or not 32 <= payload[0] < 127 or payload.startswith(b"HTTP/"):  # vuoto, binario/TLS o risposta
        return False
    if dst_port not in WEB_PORTS and not payload.startswith(METHODS):
        return False
    head = payload[:MAX_SCAN]
    if CHEAP.search(head):
        return True
    low = head.lower()
    return any(w in low for w in WORDS)


def clean(text: str) -> str:
    return "".join(c if c.isprintable() else " " for c in SECRET.sub(r"\1[oscurato]", text)).strip()


def scan(payload: bytes, dst_port=None) -> list[tuple[str, str]]:
    """[(id firma, estratto)] per un payload; vuoto se non è un candidato o non c'è nulla."""
    if not candidate(payload, dst_port):
        return []
    raw = payload[:MAX_SCAN].decode("latin-1")
    once = unquote(raw)
    text = unquote(once).lower().replace("+", " ") if "%" in raw else raw.lower().replace("+", " ")
    hits = []
    for ident, _name, _sev, _desc, rx in COMPILED:
        if ident in GATES and not any(g in text for g in GATES[ident]):
            continue
        m = rx.search(text)
        if m:
            a = max(0, m.start() - 40)
            hits.append((ident, clean(text[a:m.end() + 60])[:180]))
    sample = exfil(text)
    if sample:
        hits.append(("cookieexfil", sample))
    return hits


def tsv_line(frame, ts, src, dst, port, ident, sample) -> str:
    sample = re.sub(r"[^\x20-\x7e]", ".", str(sample))  # il campione viene dal payload: byte binari o non-UTF-8 non devono finire nel TSV
    return f"{frame}\t{ts:.9f}\t{src}\t{dst}\t{port if port is not None else ''}\t{ident}\t{sample}\n"


COLUMNS = {"frame": "BIGINT", "ts": "DOUBLE", "src_ip": "VARCHAR", "dst_ip": "VARCHAR", "dst_port": "INTEGER",
           "kind": "VARCHAR", "sample": "VARCHAR"}
