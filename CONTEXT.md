# Pcap_Analyzer_AI - contesto tecnico completo

Documento pensato per essere passato a un'altra AI (o a Claude in una nuova sessione) per dare il contesto
del progetto. Aggiornato all'ultima modifica; il codice resta la fonte di verità. Per l'uso da parte
dell'utente vedi `README.md`.

## 1. Cos'è
Web app **locale** (solo 127.0.0.1) per l'analisi forense di file `.pcap`/`.pcapng`/`.cap`, riscritta da zero in
sostituzione di un tool precedente (FastAPI + Next.js + Tshark/Zeek/Suricata, troppo lento: analisi completa
3-4 minuti su 200 MB e dati incompleti). Obiettivo: **un solo flusso** "carica -> parsing -> problemi -> analisi IA
-> report", senza scelte di modalità.

Utente: lavora su Windows (Docker Desktop, Wireshark, LM Studio), usa Antigravity/Claude per sviluppare, parla
italiano. L'interfaccia, i messaggi e i report sono **in italiano**. Caso di test reale: `4SICS-GeekLounge-151022.pcap`
(2.274.747 pacchetti, ~943.000 connessioni Zeek, traffico industriale con Modbus e DNP3).

## 2. Stack e dipendenze
- Python 3.10+ (non usare API 3.11+: es. `hashlib.file_digest` ha già causato un errore all'utente).
- FastAPI + uvicorn (backend), DuckDB (dati), ReportLab (PDF). `requirements.txt`: duckdb, fastapi, uvicorn, reportlab.
- Strumenti esterni: **Zeek** via Docker (`zeek/zeek:latest`), **tshark** (solo per dettaglio pacchetto e payload).
- IA locale opzionale: LM Studio, API compatibile OpenAI su `http://127.0.0.1:1234`.
- Frontend: HTML + JavaScript vanilla + CSS, **nessun build e nessun Node**. Test: unittest (+ scapy, httpx).
- Scelte deliberate: niente Suricata (rimosso: rallentava e il flusso "Flussi" lo ignorava già), niente pandas né
  `List[Dict]` in RAM, niente Next.js/React.

## 3. Struttura dei file
```
Pcap_Analyzer_AI/
├── app.py            Web app FastAPI: job, API REST, cache, thread di background (407 righe)
├── engine.py         Orchestrazione: Zeek (Docker) + indice pacchetti -> DuckDB; CLI
├── reader.py         Lettore pcap/pcapng in Python puro: legge solo le intestazioni, ricorda l'offset
├── findings.py       Regole di rilevamento -> problemi con gravità (Zeek + pacchetti)
├── payloads.py       Estrazione mirata dei payload di una sessione, indicatori, oscuramento
├── ai.py             Client LM Studio: analisi, spiegazione payload, chat con tool calling
├── report.py         Generazione PDF (tecnico e con IA)
├── static/
│   ├── index.html    Pagina unica (sidebar + main + due dialog)
│   ├── app.js        Interfaccia (vanilla JS, solo textContent, mai innerHTML)
│   └── style.css     Tema chiaro, sidebar scura
├── tests/test_engine.py   8 test (unittest)
├── requirements.txt, README.md, CONTEXT.md
└── analisi/          (creata a runtime) dati delle analisi
```
Dati per analisi: `analisi/<job_id>/` contiene `capture.pcap` (copia del file caricato), `job.json` (stato),
`ai.json` (analisi IA, se fatta) e `<sha256[:16]>/` con `packets.duckdb`, `zeek.duckdb`, `zeek/*.log` (log JSON grezzi).

## 4. Flusso dei dati
1. `POST /api/jobs` (corpo = file grezzo, header `x-pcap-analyzer: 1`): salva in streaming, calcola SHA-256,
   verifica la magic number, crea il job e avvia `run_job` in un thread.
2. `engine.analyze` lancia **in parallelo** (ThreadPoolExecutor, 2 worker):
   - `build_zeek`: `docker run --rm --network none` con il pcap montato in sola lettura; dentro il container
     copia il pcap in `/tmp`, esegue `zeek -C -r ... LogAscii::use_json=T` (Zeek **completo**, niente `-b`, niente
     filtri) e copia i `*.log` in `/out`; poi ogni log diventa la tabella `zeek_<nome>` in `zeek.duckdb`.
   - `build_index`: `reader.write_index` scrive un TSV (un pacchetto per riga, **senza payload**) che viene caricato in
     `packets.duckdb` (tabella `packets`). Il file definitivo compare solo a caricamento completato (scrittura su `.tmp`
     poi rename), così non si leggono indici parziali.
3. `notify(**kw)` aggiorna `job.json` a ogni passo: `zeek` e `index` valgono `in corso`/`pronto`/`errore`/`saltato`;
   la UI fa polling ogni 1,5 s e mostra le sezioni appena i dati sono pronti (Zeek prima dell'indice).
4. `GET .../findings` esegue `findings.detect` (cache per job, ricalcolata quando l'indice diventa pronto).
5. Payload, dettaglio pacchetto: letti **on demand** usando `file_offset`/`caplen` dall'indice per costruire un mini
   pcap (`reader.write_subset`) che tshark dissezione. Non si rilegge mai l'intero file.
6. IA e report: usano solo problemi, righe di log e payload già estratti.

Stato job (`job.json`): `id, name, status (in corso|completato|errore), size, sha256, index, zeek, progress, packets,
index_s, zeek_s, zeek_tables {tabella: righe}, warnings[], total_s`. Al riavvio i job `in corso` diventano `errore`.

## 5. Modello dati (DuckDB)
`packets.duckdb` / tabella `packets` (colonne in `reader.COLUMNS`, l'ordine deve combaciare con `write_index`):
`frame, ts, length, src_ip, dst_ip, src_port, dst_port, transport (tcp|udp|icmp|icmpv6|arp|NULL), tcp_flags (bitmask
FIN=1 SYN=2 RST=4 PSH=8 ACK=16 URG=32 ECE=64 CWR=128), icmp_type, icmp_code, arp_op, arp_sha, arp_spa, arp_tpa,
file_offset, caplen, linktype`. Per ARP `src_ip`/`dst_ip` sono IP mittente/destinatario. Le porte mancano per i frammenti IP
successivi al primo. Supporto link-type: Ethernet (+VLAN), Linux cooked, raw IP; IPv4/IPv6 con header di estensione.
`zeek.duckdb`: una tabella per log, es. `zeek_conn, zeek_dns, zeek_http, zeek_ssl, zeek_ssh, zeek_ftp, zeek_files,
zeek_modbus, zeek_dnp3, zeek_notice, zeek_weird`. Colonne con punto, es. `"id.orig_h"`: vanno **quotate**. Zeek JSON
omette i campi vuoti, quindi alcune colonne possono non esistere (vedi `findings.OPTIONAL`).

## 6. API REST (app.py)
Tutte sotto `/api`. Gli endpoint che modificano stato richiedono l'header `x-pcap-analyzer: 1` (difesa da richieste di altri siti).
| Metodo e percorso | Funzione |
|---|---|
| POST `/jobs?name=` | crea analisi (corpo = file) |
| GET `/jobs`, GET/DELETE `/jobs/{id}` | elenco, stato, eliminazione (non se in corso) |
| GET `/jobs/{id}/overview` | top sorgenti/destinazioni/porte/servizi/stati, timeline (60 intervalli), tabelle |
| GET `/jobs/{id}/logs/{table}?q&page&sort&desc` | log Zeek paginati (100/pagina), ricerca per parole in AND |
| GET `/jobs/{id}/packets?ip&peer&port&sport&proto&start&end&page` | pacchetti; con `ip`+`peer` filtra la conversazione nei due sensi |
| GET `/jobs/{id}/packets/{frame}` | dettaglio con `tshark -V -x` su un mini pcap |
| GET `/jobs/{id}/findings` | `{items, counts, skipped}` |
| GET `/jobs/{id}/payload?ref=` | payload di un problema (`P3`) o di una sessione (uid Zeek) |
| POST `/jobs/{id}/payload/explain` | spiegazione IA del payload |
| GET `/ai` | stato di LM Studio (`online`, `model`) |
| POST/GET `/jobs/{id}/ai` | avvia / legge l'analisi IA (thread, stato in memoria + `ai.json`) |
| POST `/jobs/{id}/chat` | chat con IA (storia nel client, ultimi 8 messaggi) |
| GET `/jobs/{id}/report?with_ai=` | PDF; con `with_ai=true` richiede l'analisi IA già pronta (altrimenti 409) |
Il server usa `TrustedHostMiddleware` (127.0.0.1, localhost) e ascolta solo su 127.0.0.1:8000.

## 7. Problemi (findings.py)
Ogni regola è una funzione `rule(db)` che produce dizionari via `finding()` / `pfinding()`: `id (P1..), severity
(critica|alta|media|bassa), category, title, meaning, action, src, dst, count, first, last, uids[], table, search`
(+ `packet_filter` per le regole sui pacchetti, con `table="packets"`). La gravità è decisa **dalle regole, non da
Zeek**. `detect(db, packets_path)` attacca `packets.duckdb` come `pk` (sola lettura), esegue le regole ed
elenca in `skipped` quelle fallite. Soglie attuali (stime, da tarare):
- Zeek: scansione porte (>=20 porte, alta); scansione rete (>=20 host stessa porta, alta); forza bruta SSH (>=10
  falliti, alta) e FTP (>=10 risposte 530, alta); credenziali in chiaro FTP/HTTP (alta); Telnet (media); servizio OT
  (porte 102, 502, 20000, 44818) raggiunto da IP pubblico (critica); scritture Modbus (alta); errori Modbus >=5 (media);
  DNP3 riavvio/arresto (critica) e write/select/operate (alta); eseguibili in `files.log` (alta); upload >50 MB verso
  l'esterno (media); beaconing (>=20 connessioni, intervallo medio >=10 s, variazione <10%, media); DNS con nomi
  >60 caratteri (>=20, media); NXDOMAIN >=100 (bassa); `notice.log` (alta/media/bassa); `weird.log` (bassa).
- Pacchetti: smurf (>=50 risposte echo da >=10 host verso un IP che non ha inviato richieste in proporzione, alta);
  echo verso broadcast `.255` (>=5, alta); fraggle (UDP 7/19 verso broadcast, alta); ICMP flood (>=1000 e >=100/s,
  media); echo con length >800 (>=20, media); ARP spoofing (stesso IP con >=2 MAC in risposte ARP, alta); scansione
  ARP (>=50 IP, media); SYN flood (>=1000 SYN e >=100/s verso stesso IP:porta, alta); flag TCP NULL/Xmas (>=10, media).
- Il riconoscimento del broadcast è euristico (indirizzi che finiscono per .255).
- Per aggiungere una regola: scrivere la funzione, aggiungerla a `RULES` (Zeek, con la tabella richiesta) o `PACKET_RULES`,
  aggiungere un test. Se usa colonne facoltative di Zeek, inserirle in `OPTIONAL`.

## 8. Payload (payloads.py)
`extract(db_packets, pcap, riga_conn)`: prende i pacchetti della 5-tupla nella finestra temporale, max 3000 pacchetti,
costruisce un mini pcap, lo fa leggere a tshark (campi `tcp.payload`, `tcp.seq_raw`, campi Modbus/DNP3), scarta le
ritrasmissioni, tiene max 64 KB per direzione. Restituisce per direzione: byte, frame, **indicatori** (comandi shell,
SQL injection, path traversal, script, base64 lungo, credenziali, eseguibili, TLS/SSH, entropia >7.2), testo leggibile
(max 1500 caratteri) **oscurato** (Authorization, Cookie, `PASS`, parametri password/token...), messaggi industriali.
Input Telnet del client sempre nascosto. Non c'è riassemblaggio completo dei flussi. TLS/SSH restano illeggibili.
Max 3 sessioni per problema (`read_payload`).

## 9. IA (ai.py)
- Config: `AI_ENDPOINT` (default `http://127.0.0.1:1234`, accetta anche suffisso `/v1`), `AI_MODEL` (default: primo
  modello non-embedding caricato). Timeout 300 s, temperatura 0,2.
- `report`: **una chiamata per problema** (i primi 8 per gravità; per critica/alta include il payload compatto) poi una
  sintesi per il responsabile. Pensata per modelli con contesto piccolo (4-8k token). Risultato in `ai.json`.
- `chat`: tool calling con `cerca_log(tabella, testo)` e `leggi_payload(riferimento)`; massimo 4 giri e 3 chiamate
  per giro; se il modello non supporta i tool si ripete senza. Se la domanda cita "payload" e un ID (`P3`) il
  payload viene allegato direttamente (funziona anche senza tool calling).
- Sicurezza: il system prompt dichiara i dati dei log "non fidati"; `safe_rows` toglie `password, arg, cookie,
  post_body`; i blocchi `<think>` vengono rimossi. L'IA è **opzionale**: senza, tutto il resto funziona.

## 10. Report (report.py)
`build(job, findings, overview, ai=None)` -> PDF A4 con ReportLab: intestazione, conteggi per gravità, (sintesi IA),
dettaglio fino a 200 problemi, top sorgenti/porte/servizi, limiti. Tutto il testo passa da `escape` e da un filtro dei
caratteri di controllo (i contenuti arrivano dal traffico o dal modello). Due versioni: **tecnico** (senza IA) e **con IA**.

## 11. Interfaccia (static/app.js)
Menu: Riepilogo, Problemi, Flussi, Log Zeek, Pacchetti, Assistente IA, Report. Stato globale in `state`.
`draw()` mostra la sezione solo quando i dati necessari sono pronti. Dal problema: "Vedi le evidenze" (log o pacchetti
filtrati), "Analizza payload", "Chiedi all'IA". Dai Flussi: clic su una riga -> pacchetti della conversazione ->
"Analizza payload" / dettaglio pacchetto. **Regola ferrea: i dati del PCAP si scrivono solo con `textContent`**
(helper `el()`), mai `innerHTML`: il contenuto è ostile. Brand Consulthink non applicato (esiste `brand-guidelines.md`
nel vecchio progetto).

## 12. Come si testa
`python -m unittest discover tests` (richiede scapy, httpx, tshark). Test: `test_reader_matches_tshark` (il lettore dà gli
stessi IP/porte/lunghezze/orari di tshark su pcap e pcapng), `test_truncated_and_invalid`, `test_zeek_json_loader`,
`test_findings`, `test_report_and_ai` (LM Studio simulato), `test_payload` (oscuramento, ritrasmissioni, Modbus),
`test_packet_rules` (smurf, ARP, SYN flood, caso legittimo non segnalato), `test_api_flow` (API completa con Zeek simulato).
**Zeek reale non è testato in sandbox** (niente Docker): l'utente l'ha provato sul suo PC.

## 13. Stato verificato
- Provato dall'utente su Windows: Zeek completo sul pcap da 2,2 M pacchetti (log di 18 tipi, 942.954 connessioni; 103 s),
  flussi e pacchetti "funzionano bene"; la prima versione dell'indice con tshark richiedeva 208 s.
- Misurato in sandbox (pcap sintetico 2,27 M pacchetti): indice con `reader.py` ~7-11 s; regole sui pacchetti <1 s;
  regole Zeek su 943.000 connessioni sintetiche 0,3 s.
- Provato solo con dati e modello IA **simulati**: interfaccia completa, chat, report PDF, payload, regole.
- **Non ancora verificato su dati reali:** qualità delle regole (falsi positivi/negativi), risposte del modello locale,
  tempi di estrazione payload sul file vero, rilevamento sul PCAP smurf dell'utente.

## 14. Limiti noti
pcapng con blocchi obsoleti/senza orario non supportati; nessun riassemblaggio TCP completo; TLS/SSH illeggibili;
IPv6 e ICMPv6 solo parzialmente sfruttati nelle regole; nessuna autenticazione (app solo locale); Zeek single-thread
(103 s sul file di prova da 2,2 milioni di pacchetti, sul PC dell'utente); la copia del PCAP resta in `analisi/` finché non si elimina l'analisi; regole
euristiche senza firme di malware (Suricata eventualmente come passaggio opzionale futuro).

## 15. Idee in coda
Suricata opzionale in background; scarico del pcap di una sessione; regole su TLS (certificati scaduti, SNI), DNS
tunneling più fine, movimenti laterali; grafici di rete; pulizia automatica dei dati vecchi; applicare il brand
Consulthink; split del pcap per flusso per parallelizzare Zeek su file multi-GB.

## 16. Convenzioni per chi modifica il codice
- Testi per l'utente in italiano; commenti brevi. Niente dipendenze nuove senza motivo.
- Non scrivere dati del PCAP in `innerHTML`; non passare input utente a shell o a SQL concatenato (usare parametri;
  i nomi di tabella/colonna vengono verificati contro l'elenco reale).
- Nuove colonne dell'indice: aggiornare insieme `reader.COLUMNS`, l'ordine in `write_index`/`decode`, e avvisare che i
  vecchi indici vanno rigenerati.
- Ogni modifica: eseguire i test e aggiornare questo file e il README.
