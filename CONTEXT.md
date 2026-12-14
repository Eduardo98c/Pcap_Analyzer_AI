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
- Python **3.11+** (l'utente ha la 3.13.8). Provato su 3.11, 3.13, 3.14 e 3.15 beta. Dalla 3.10 alla 3.11 l'indice dei pacchetti è circa il 30% più veloce. Usa pure API 3.11+ (`hashlib.file_digest`, `datetime.UTC`).
- FastAPI + uvicorn (backend), DuckDB (dati), ReportLab (PDF). `requirements.txt`: duckdb, fastapi, uvicorn, reportlab.
- Strumenti esterni: **Zeek** via Docker (`zeek/zeek:latest`), **tshark** (solo per dettaglio pacchetto e payload).
- IA locale opzionale: LM Studio, API compatibile OpenAI su `http://127.0.0.1:1234`.
- Frontend: HTML + JavaScript vanilla + CSS, **nessun build e nessun Node**. Test: unittest (+ scapy, httpx).
- Scelte deliberate: niente Suricata (rimosso: rallentava e il flusso "Flussi" lo ignorava già), niente pandas né
  `List[Dict]` in RAM, niente Next.js/React.

## 3. Struttura dei file
```
Pcap_Analyzer_AI/
├── app.py            Web app FastAPI: job, API REST, cache, thread di background
├── engine.py         Orchestrazione: Zeek (Docker) + indice pacchetti -> DuckDB; CLI
├── reader.py         Lettore pcap/pcapng in Python puro: legge solo le intestazioni, ricorda l'offset
├── findings.py       Regole di rilevamento -> problemi con gravità (Zeek + pacchetti)
├── payloads.py       Estrazione mirata dei payload di una sessione, indicatori, oscuramento
├── ai.py             Client LM Studio: analisi, spiegazione payload, chat con tool calling
├── report.py         Generazione PDF (tecnico e con IA, con sezione Fascicolo)
├── fascicolo.py      Fascicolo dell'indagine: attori, ruoli, fasi, prove, passi, memoria per la chat
├── dossier.py        Dossier di un host (domande in fila, senza IA) e testo compatto per l'IA
├── groups.py         Regole di valutazione di gruppo (globali, valutazioni.json)
├── static/
│   ├── index.html    Pagina unica (sidebar + main + due dialog)
│   ├── app.js        Interfaccia (vanilla JS, solo textContent, mai innerHTML)
│   └── style.css     Tema chiaro, sidebar scura
├── tests/test_engine.py   26 test (unittest)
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
eth_src, eth_dst (MAC, solo link-type Ethernet), file_offset, caplen, linktype`. Per ARP `src_ip`/`dst_ip` sono IP mittente/destinatario. Le porte mancano per i frammenti IP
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
| GET `/jobs/{id}/overview` | top sorgenti/destinazioni/porte/servizi/stati, timeline (60 intervalli, con byte se Zeek li ha), tabelle |
| GET `/jobs/{id}/charts` | host per byte (inviati/ricevuti), servizi, protocolli, istogrammi di durata e byte per connessione (in cache) |
| GET `/jobs/{id}/network?limit&host&problems` | mappa host: nodi e archi principali per byte (limit 10-400), gravità per nodo; `host` = solo vicini |
| GET `/jobs/{id}/matrix` | matrice tra sottoreti /24 (prime 12 + "altre"), in cache |
| GET `/jobs/{id}/l2?limit` | mappa dei MAC, associazioni MAC-IP, IP privati con più MAC (richiede l'indice con `eth_src`, altrimenti 409) |
| GET `/jobs/{id}/logs/{table}?q&page&sort&desc` | log Zeek paginati (100/pagina), ricerca per parole in AND |
| GET `/jobs/{id}/packets?ip&peer&port&sport&proto&start&end&mac&page` | pacchetti; con `ip`+`peer` filtra la conversazione nei due sensi |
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
Menu: Riepilogo, Problemi, Rete, Livello 2, Flussi, Log Zeek, Pacchetti, Assistente IA, Report. Stato globale in `state`.
Grafici **senza librerie** (offline): barre e istogrammi in DOM/CSS, ciambelle con `conic-gradient`, mappe in SVG con una disposizione
a molle scritta in JS (`layout`, Fruchterman-Reingold, 250 iterazioni, ripetibile) e zoom/spostamento con rotella e trascinamento
(`graphView`). Riepilogo: timeline con interruttore connessioni/byte e striscia dei periodi con problemi, host per byte,
servizi, protocolli, istogrammi, stati. Rete: mappa host (filtri: numero di collegamenti, solo host con problemi, vicini di un
IP) + matrice /24. Livello 2: mappa dei MAC (arancione = probabile router con >=10 IP), tabelle dispositivi e IP con più MAC.
Tutti i dati dei grafici si calcolano **on demand** con una query ciascuno: nulla in più al caricamento.
`draw()` mostra la sezione solo quando i dati necessari sono pronti. Dal problema: "Vedi le evidenze" (log o pacchetti
filtrati), "Analizza payload", "Chiedi all'IA". Dai Flussi: clic su una riga -> pacchetti della conversazione ->
"Analizza payload" / dettaglio pacchetto. **Regola ferrea: i dati del PCAP si scrivono solo con `textContent`**
(helper `el()`), mai `innerHTML`: il contenuto è ostile. Brand Consulthink non applicato (esiste `brand-guidelines.md`
nel vecchio progetto).

## 12. Come si testa
`python -m unittest discover tests` (richiede scapy, httpx, tshark). Test: `test_reader_matches_tshark` (il lettore dà gli
stessi IP/porte/lunghezze/orari di tshark su pcap e pcapng), `test_truncated_and_invalid`, `test_zeek_json_loader`,
`test_findings`, `test_report_and_ai` (LM Studio simulato), `test_payload` (oscuramento, ritrasmissioni, Modbus),
`test_packet_rules` (smurf, ARP, SYN flood, caso legittimo non segnalato), `test_charts_with_bytes` (grafici con byte e durate), `test_api_flow` (API completa con Zeek simulato, comprese rete, matrice e MAC).
**Zeek reale non è testato in sandbox** (niente Docker): l'utente l'ha provato sul suo PC.

## 13. Stato verificato
- Provato dall'utente su Windows: Zeek completo sul pcap da 2,2 M pacchetti (log di 18 tipi, 942.954 connessioni; 103 s),
  flussi e pacchetti "funzionano bene"; la prima versione dell'indice con tshark richiedeva 208 s.
- Misurato in sandbox (dati sintetici): indice di 2,27 M pacchetti con `reader.py` ~11-13 s (con MAC); regole sui pacchetti <1 s;
  regole Zeek su 943.000 connessioni 0,3 s; overview/charts 0,13 s, matrice 0,2 s, mappa host con 300 archi 0,5 s.
- Provato solo con dati e modello IA **simulati**: interfaccia completa, chat, report PDF, payload, regole.
- **Non ancora verificato su dati reali:** qualità delle regole (falsi positivi/negativi), risposte del modello locale,
  tempi di estrazione payload sul file vero, rilevamento sul PCAP smurf dell'utente.

## 14. Limiti noti
pcapng con blocchi obsoleti/senza orario non supportati; nessun riassemblaggio TCP completo; TLS/SSH illeggibili;
IPv6 e ICMPv6 solo parzialmente sfruttati nelle regole; i MAC esistono solo per cattura Ethernet (non Linux cooked/raw IP) e non c'è il nome del produttore (OUI); nessuna autenticazione (app solo locale); Zeek single-thread
(103 s sul file di prova da 2,2 milioni di pacchetti, sul PC dell'utente); la copia del PCAP resta in `analisi/` finché non si elimina l'analisi; regole
euristiche senza firme di malware (Suricata eventualmente come passaggio opzionale futuro).

## 15. Idee in coda
Suricata opzionale in background; scarico del pcap di una sessione; regole su TLS (certificati scaduti, SNI), DNS
tunneling più fine, movimenti laterali; statistiche DNS/HTTP/TLS (domini, user agent, SNI); produttore dei MAC (OUI);
trascinamento dei nodi nelle mappe; pulizia automatica dei dati vecchi; applicare il brand Consulthink; split del pcap
per flusso per parallelizzare Zeek su file multi-GB.

## 16. Convenzioni per chi modifica il codice
- Testi per l'utente in italiano; commenti brevi. Niente dipendenze nuove senza motivo.
- Non scrivere dati del PCAP in `innerHTML`; non passare input utente a shell o a SQL concatenato (usare parametri;
  i nomi di tabella/colonna vengono verificati contro l'elenco reale).
- Nuovi grafici: una query per grafico in un endpoint dedicato, con limiti sul numero di righe; niente librerie esterne.
- Nuove colonne dell'indice: aggiornare insieme `reader.COLUMNS`, l'ordine in `write_index`/`decode`, e avvisare che i
  vecchi indici vanno rigenerati.
- Ogni modifica: eseguire i test e aggiornare questo file e il README.

## 17. Zeek parallelo (engine.py)
- `choose_parts(pcap, requested, marker)`: `ZEEK_PARTS` (predefinito 1 = esatto; auto/2/4/8 = parallelo) -> potenza di 2 (max 4, meta' dei core); 1 se pcap < 50 MB o marker `analisi/.zeek_parallel_off` presente.
- `bpf_filter(k, n)`: parte k = `((ip[14]+ip[15]+ip[18]+ip[19]) & n-1) = k` (idem IPv6); il traffico non-IP va alla parte 0. Simmetrico: le due direzioni restano insieme.
- `run_zeek_parts`: un solo container, n `zeek -C -r input.pcap -f <bpf>` in background, log in `zeek/p<k>/`.
- `load_zeek_logs(db, dirs, check_overlap)`: unisce i `*.log` omonimi (`union_by_name`); con overlap controlla che nessuna coppia di IP di conn stia in piu' parti.
- `build_zeek(pcap, work, parts, info)`: su errore/overlap ripiega su `run_zeek` singolo e scrive il marker. `info` -> `zeek_info` (parts, run_s, fallback) nel job; `index_info` (read_s, load_s).
- CLI: `--zeek-parts`, `--verify` (confronto conteggi con Zeek singolo, exit 3 se diversi).
- Rollback: `ZEEK_PARTS=1` o zip `Pcap_Analyzer_AI_prima_del_parallelo.zip`.
- Stato: logica e script shell testati con Zeek finto; NON verificato con Zeek reale (da fare con `--verify` sul 4SICS; tempi attesi Zeek ~30-35 s, totale ~40 s, poi il collo di bottiglia e' l'indice).


## 18. Correzioni dopo il test sul 4SICS
- Byte: `app.byte_cols(cols)` preferisce `orig_ip_bytes/resp_ip_bytes`; orig_bytes (seq TCP) gonfiava a 145 GB. `findings.large_upload` usa la stessa colonna.
- `histogram()` aggiunge "senza durata" per le conn con duration NULL (S0/REJ).
- Parallelo: DHCP (porte 67/68/546/547) tutto nella parte 0; x509 deduplicato per fingerprint tra le parti; `--verify` stampa i flussi conn con conteggio diverso.
- Misure utente (4SICS, parallelo 4): Zeek 52,3 s (run 40,6), indice 41,5 s (lettura 38,3), totale 53,2 s. Differenze osservate prima dei fix: conn +1, weird +1 (causa ignota), dhcp 10 vs 7, x509 15 vs 5.

## 19. Seconda tornata (verify sul 4SICS + cambio modello)
- Il verify dell'utente mostrava ancora dhcp 10 / x509 15: stava usando la versione senza i fix (nessuna riga "conn diversa" stampata). Va rilanciato con il nuovo zip.
- Causa probabile conn+1/weird+1: in BPF `ip` non matcha i pacchetti con tag VLAN, che finivano tutti nella parte 0, mentre gli stessi flussi senza tag andavano per hash. Ora `bpf_filter` ha un solo `vlan` (ultimo) con lo stesso hash; verificato con tcpdump (somme uguali, flusso con/senza tag nella stessa parte). Ipotesi, da confermare col verify.
- Marker `.zeek_parallel_off` solo per overlap di coppie IP; altri errori = fallback solo per quel run.
- IA: `ai.models()` (usa /api/v0/models con stato loaded, fallback /v1/models); `ai.model(preferred)` riletto a ogni chiamata; menu modello in UI (localStorage "model"), passato come `model` a /api/ai?model=, POST ai, chat, payload/explain. Tool `cerca_problemi`; `search_rows` normalizza il nome tabella, errore con elenco tabelle, fallback parola per parola; risultati vuoti restituiscono un suggerimento al modello.

## 20. Parallelo: esito e decisione
- Verify utente dopo i fix VLAN/DHCP/x509: x509 ok (5); restano conn +1 (flusso 192.168.2.22:32823 -> 192.168.88.115:443 tcp: 1 singolo, 2 parallelo), weird +1, dhcp 10 vs 7. Causa non identificata (ipotesi: tunnel/DHCP con tag VLAN, timer di Zeek legati al tempo di rete del processo).
- Tempi parallelo molto variabili: Zeek 52 s -> 61 s -> 70 s (singolo 84-100 s). Decisione: predefinito ora = Zeek singolo esatto (`ZEEK_PARTS=1`); parallelo opt-in.
- `--verify` ora esegue `_diagnose`: tshark sui flussi diversi e sul DHCP (campi: vlan.id, ip.id, frammenti, flag TCP, seq...). Per indagare ancora: `--zeek-parts 4 --verify` e leggere queste righe.

## 21. Land/SYN, varietà, approfondimento pacchetti
- findings.py: regole pacchetti `land_attack` (src=dst e porte uguali, loopback escluso; seconda query: src=dst senza porte uguali, media) e `syn_only` (>=50 SYN verso dst:porta con SYN >= 90% dei pacchetti TCP verso quella destinazione; salta quelli già coperti da syn_flood). Helper `kind(f)`, `kinds(items)` (riepilogo per tipo), `pick(items, n)` (round-robin per tipo).
- ai.py: `report()` usa `rules.pick(findings, MAX_FINDINGS)` (env AI_MAX_FINDINGS, def. 12); sintesi e contesto chat includono `kinds()`; nuovo tool chat `cerca_pacchetti` (callback `packets`, solo se fornito); `chat(..., preferred, packets)`.
- app.py: `packet_sample(job_id, flt, limit)`; `run_ai(..., deep)`: se deep aggiunge `pacchetti_di_esempio` per problema (packet_filter, oppure src/dst) e payload anche per gravità bassa; POST /api/jobs/{id}/ai accetta `{model, deep}`.
- report.py: tabella "Tipi di problema"; elenco dettaglio variato oltre 200.
- UI: casella "Approfondisci anche con i pacchetti" (state.deep).

## 22. Domande rapide (quick.py)
- `quick.QUESTIONS` (18): chiave, etichetta, tabella, colonne richieste, builder SQL(c), needs_bytes. `available(db)`, `run(db, key)`, `schema(db)`; `byte_cols` vive qui (app.byte_cols e' un alias). Mai colonne password.
- API: GET /api/jobs/{id}/quick (elenco con available) e /quick/{key} ({title, columns, rows, note}).
- Chat: nuovo tool `statistiche(nome)`, contesto con tabelle e colonne reali (`columns_of`), istruzione di non promettere SQL/finestre; `ai.chat(..., preferred, packets, quick, columns)`.
- UI: card "Domande rapide" nella sezione Assistente IA, tabella risultato e pulsante "Fai commentare all'IA" (riempie la bozza della chat).
- Causa del problema: l'IA elencava capacita' inesistenti (zeek_email, window(1h), src_ip/dest_ip, state) perche' non conosceva le colonne e i tool.

## 23. Domande rapide estese e "Chiedi all'IA" con prove
- quick.py: `PACKET_QUESTIONS` (14, su pk.packets), `GROUPS`/`group_of`, `has_packets(db)`; totale 32 domande. `quick.run` gestisce entrambe; `statistiche` (tool chat) include anche le pk_*.
- app.py: `quick_db(job_id)` (Zeek se c'e' + indice collegato come `pk`); `suggestions(job_id)` -> GET /api/jobs/{id}/suggestions ({text, focus?}); `packet_summary`, `evidence_for(job_id, f, deep)` (usata da run_ai e dalla chat); chat accetta `focus` (ID problema): allega problema+prove (deep sempre acceso) via `ai.chat(..., attach=)`.
- ai.py: contesto con colonne reali anche di pk.packets; `attach` aggiunto all'ultimo messaggio utente.
- UI: `sendChat(text, focus)` top-level (usata da Problemi, suggerimenti, risultati rapidi, casella); `state.busy`; pulsanti raggruppati; scroll all'ultima risposta. Provato con Playwright e IA finta: nessun errore JS, il prompt contiene riepilogo e campione pacchetti.

## 24. Bug fix: errore 500 al primo uso della chat
- Causa: `ATTACH ... AS pk` vale per l'intera istanza DuckDB (condivisa tra le connessioni allo stesso file): richieste concorrenti (quick, suggestions, findings, chat) fallivano con "database with name pk already exists". Riprodotto: 54 richieste su 80 in errore.
- Fix: `db_lock` (RLock) in `quick_db` e `get_findings`, `DETACH DATABASE IF EXISTS pk` prima e dopo l'uso. Test `test_concurrent_quick_requests`.
- Gestore globale delle eccezioni (JSON con tipo e messaggio, traccia nel terminale); `ai.call` cattura anche `http.client.HTTPException`.

## 25. Velocita' di Zeek: stato e `--bench`
- Misure utente (4SICS, 200 MB): singolo ~100 s (Zeek ~85-90 s + copia/caricamento ~10 s), indice ~40 s in parallelo ad esso. Il collo di bottiglia esatto e' Zeek single-thread.
- I semafori/lock non servono: le differenze del parallelo vengono dallo stato interno di Zeek (DHCP xid, cache x509, weird sampling, flussi tunnelizzati/VLAN) e dalla partizione del pcap, non da race.
- Nuovo: `docker_cmd()` con `ZEEK_TMPFS=1` (tmpfs /tmp, `ZEEK_TMPFS_SIZE`), DHCP con tag VLAN nella parte 0 (bpf_filter), `engine.bench()` / `--bench` (singolo, singolo+tmpfs, parallelo 2 e 4: tempi, IDENTICO/DIVERSO, flussi conn diversi). Predefinito invariato: Zeek singolo esatto.
- Da fare dopo i numeri dell'utente: adottare la variante piu' veloce identica; se il parallelo resta diverso, analizzare il flusso 192.168.2.22:32823 -> 192.168.88.115:443 con la diagnostica tshark.

## 26. Esito bench e nuovo filtro BPF
- Bench utente (209 MB): singolo 108 s; singolo+tmpfs 101 s identico; parallelo 2 = 60 s e parallelo 4 = 47 s ma con conn +1 (flusso 192.168.2.22:32823 -> 192.168.88.115:443 tcp visto 2 volte), weird +1, dhcp 8 (2 parti) / 10 (4 parti) invece di 7. x509 ora identico (dedup per fingerprint).
- Diagnosi: il difetto compare gia' con 2 parti e il dhcp dipende da n => pacchetti instradati male da `ip`/`vlan`, non una gara. Ipotesi: incapsulamenti non riconosciuti (QinQ, MPLS, PPPoE, tunnel).
- `bpf_filter` riscritto: offset assoluti `ether[...]` per 5 incapsulamenti (`ENCAPS`: senza tag, VLAN, QinQ, PPPoE, MPLS 1 etichetta) x IPv4/IPv6; DHCP e tunnel (`SPECIAL_UDP`, proto 47/4/41) nella parte 0 insieme al resto non riconosciuto (`not (...)`). Solo Ethernet: con altri linktype il filtro non compila e `build_zeek` ripiega su Zeek singolo.
- `bench` stampa `_diagnose` (tshark con `frame.protocols`) al primo confronto differente.
- Test `test_bpf_partition_is_exact_across_encapsulations` (tcpdump): ogni pacchetto in una sola parte, stesso flusso con/senza incapsulamento nella stessa parte, DHCP e GRE nella parte 0. Distribuzione su many.pcap invariata (4SICS-like: 486796/648303/489070/650578).
- Prossimo passo: l'utente rilancia `--bench`; se il parallelo risulta IDENTICO si puo' renderlo predefinito (anche con tmpfs).

## 27. Terzo bench: timer di Zeek
- Bench 3 (209 MB): singolo 103,6 s; singolo+tmpfs 98,8 s identico; parallelo 2 = 63 s (conn +1 stesso flusso, dhcp 8, weird 1.684); parallelo 4 = 47 s (conn +1, dhcp 10, weird 1.686). Il nuovo filtro con porte UDP di tunnel aveva peggiorato i weird (+2/+4 vs +1): porte rimosse da `SPECIAL_UDP`. La diagnosi tshark e' uscita vuota (stderr non mostrato): ora stampa codice e stderr.
- Ipotesi: `max_timer_expires` (predefinito 300 timer/pacchetto) crea arretrato di timer con molte conn: il risultato dipende dal carico del processo, quindi lo Zeek singolo non e' un riferimento canonico (la porta riusata 32823 viene fusa in una sola conn). Fix da provare: `ZEEK_TIMERS=1` -> `zeek ... max_timer_expires=1000000` (`zeek_args()`, sostituzione di `@ARGS@` negli script).
- `bench`: 4 varianti con riferimento per ciascuna ([0] standard; [1] singolo timer completi vs [0]; [2],[3] parallelo vs [1]). Se Zeek rifiuta l'assegnazione la variante e' FALLITA con stderr.
- Se [2]/[3] IDENTICI a [1]: rendere predefiniti ZEEK_TIMERS=1, ZEEK_TMPFS=1 e parti=auto (e aggiornare il marker/fallback); altrimenti guardare la diagnosi.

## 28. Quarto bench: timer scartati
- Bench 4: [0] singolo 109,4 s; [1] singolo con timer completi 97,0 s IDENTICO a [0] (ipotesi `max_timer_expires` scartata); [2] parallelo 2 = 61,6 s e [3] parallelo 4 = 47,5 s, entrambi DIVERSI da [1]: conn +1 (192.168.2.22:32823 -> 192.168.88.115:443 tcp), dhcp 8/10, weird 1.684/1.686.
- Bug nella diagnosi: tshark `-c 40` limitava i pacchetti LETTI; ora lettura in streaming con stop a 40 righe trovate. Nuova `_explain`: righe conn del flusso nel riferimento e nei file delle parti (con nome file), weird per nome e dhcp per msg_types diversi, tutto dai log (niente tshark).
- `--bench --fast`: solo singolo e parallelo 2.
- Prossimo passo: dall'output di `_explain` capire se le due conn stanno in parti diverse (instradamento) o nella stessa (flusso spezzato da Zeek), e quali weird/dhcp cambiano.

## 29. Cause trovate (bench --fast con _explain)
- dhcp/weird: ogni DHCP 192.168.88.55:68 -> 192.168.143.254:67 riceve un ICMP unreachable da 21.2.2.2 con dentro il pacchetto originale (`eth:ip:icmp:ip:udp:dhcp`); Zeek lo associa al flusso interno, il filtro lo instradava con gli IP esterni. Fix: `bpf_filter` instrada gli errori ICMP (v4 tipi 3,4,5,11,12; v6 tipi 1-4) con gli IP interni (offset 42+o / 62+o) ed esclude gli errori dal termine "esterno"; se l'interno e' DHCP/tunnel -> parte 0. Verificato con tcpdump nel test di partizione (v4 e v6, con VLAN/QinQ/MPLS/PPPoE) e somme invariate su many.pcap.
- conn +1: flusso 192.168.2.22:32823 -> 192.168.88.115:443; tutti i pacchetti in una sola parte. RST-ACK del server a +5,2 s dall'RST dell'originatore: singolo = stessa conn (history ShADaFRr, RSTR, 72,3 s); parallelo = conn separata `^r` RSTRH. Differenza di scadenza del timer di chiusura (tcp_reset_delay 5 s) tra processo molto carico e processo leggero; ZEEK_TIMERS=1 non incide. Non e' un errore di instradamento.
- Bench: tshark ora opzionale (`--tshark`); la diagnosi tshark completa durava ~4 minuti.
- Prossimo passo: bench --fast: atteso conn +1 e weird +1 (stesso flusso), dhcp identico. Poi decidere se accettare questa tolleranza documentata per rendere predefinito il parallelo.

## 30. Zeek parallelo: instradamento ICMP (tentativo fallito) e stato attuale
- Tentativo: instradare gli errori ICMP/ICMPv6 con la coppia IP *interna* (quella del pacchetto citato). Risultato bench: conn 942.954 → 942.963 (+9: le connessioni ICMP sulla coppia esterna si spezzavano tra parti), weird e dhcp non migliorati. **Annullato.**
- Ora: errori ICMP (v4 tipi 3,4,5,11,12; v6 tipi 1–4), DHCP/DHCPv6 (porte 67/68/546/547) e tunnel IP (proto 47/4/41) vanno **tutti nella parte 0**; il resto per hash simmetrico della coppia IP.
- Bug trovato: in libpcap `and` e `or` hanno la **stessa precedenza** (sinistra→destra). Servono sempre parentesi esplicite in `bpf_filter` (test `test_bpf_partition_is_exact_across_encapsulations` verifica ogni pacchetto in una sola parte con tcpdump).
- Residuo noto del parallelo: conn +1 (timer reset a 5,2 s: in singolo l'RST-ACK si attacca alla vecchia conn, in parallelo crea una conn RSTRH), weird +≥1, dhcp 7 vs 8/10. Il default resta **Zeek singolo esatto** (~95–100 s; ~90 s con `ZEEK_TMPFS=1`). Parallelo (`ZEEK_PARTS=auto|2|4|8`) è opt-in (~47–60 s) con tolleranza documentata.
- Verifica: `python engine.py file.pcap --bench --fast`.

## 31. Documentazione
- `README.md` riscritto (indice, installazione passo passo, screenshot, configurazione, licenza Apache 2.0 con link al LICENSE su GitHub). Screenshot in `docs/img/` generati da una cattura sintetica con Zeek simulato (script non incluso nel progetto). Aggiunto `.gitignore` (analisi/, pcap, venv). Il file `LICENSE` non è nello zip: sta nel repository GitHub.

## 32. Valutazione dei problemi (triage) e cronologia host
- `findings.stable_key(f)`: sha1 di categoria|titolo|src|dst|tabella (12 caratteri), campo `key` di ogni problema. Gli ID P1, P2... cambiano se cambiano le regole; la chiave no. Serve a ritrovare le valutazioni.
- `triage.py`: `triage.json` in `analisi/<id>/` (scrittura atomica), `{key: {status, note, ts}}`, stati `confermato | falso_positivo | da_verificare`, nota ≤ 2000 caratteri. `apply()` aggiunge `triage` a ogni problema e ricalcola `counts` **senza i falsi positivi** (`triage_counts` li conta). `active()` esclude i falsi positivi.
- `app.get_findings()` restituisce sempre i problemi con triage; `active_items()` è l'elenco usato da IA (analisi e chat), suggerimenti, colori della mappa Rete e report. `PUT /api/jobs/{id}/triage/{key}` (header `x-pcap-analyzer`, body `{status, note}`; status vuoto + nota vuota = cancella) azzera la cache `memo`.
- `report.py`: tabella "Valutazione dell'analista", stato e nota per problema, sezione "Scartati come falsi positivi"; conteggi e tipi sono solo degli attivi.
- `timeline.py` + `GET /api/jobs/{id}/host/{ip}?types=&offset=&limit=&desc=`: unisce, per ogni tabella Zeek con `id.orig_h`, le righe dove l'IP è origine o destinazione (fino a 5000 per tabella, poi paginazione) e i problemi attivi che lo coinvolgono; restituisce `events`, `counts` per tipo, `total`, `summary` (connessioni, byte IP, porte, pacchetti dall'indice via `pk.packets`). Testi formattati per tabella in `fmt()`; l'interfaccia li scrive solo con `textContent`.
- UI (`static/app.js`): scheda "Host" (`hostView`, `openHost(ip)`), pulsanti "Host <ip>" nelle schede dei problemi, "Cronologia host" nel pannello nodo della Rete, IP cliccabili nelle tabelle Flussi/Log (`td.ipcell`); filtri di stato nei Problemi (`state.status`). Il contatore del menu esclude i falsi positivi.
- Test: `test_triage_and_host_timeline` (20 test in totale). Screenshot nuovi: `docs/img/02b-falsi-positivi.png`, `09-host-attaccante.png`, `09b-host-timeline.png`.

## 33. Perimetro, host fidati, direzione, "applica a tutti i simili"
- `settings.py`: `settings.json` accanto all'app (globale, ignorato da git, scrittura atomica; `PATH` sovrascrivibile nei test; `state()` rilegge solo se il file cambia). Due liste: `perimeter` `[{net, name}]` e `trusted` `[{net, note}]` (IP o CIDR, massimo 500 voci, validate con `ipaddress`, errori in italiano → HTTP 400). `State`: `custom`, `is_mine`, `is_external`, `is_trusted`, `direction(orig, resp, proto, history) -> (label, uncertain)`, `install(db)` (tabella temporanea `ipclass(ip, mine, ext)` con gli IP distinti di `zeek_conn` classificati in Python; le regole SQL la usano con `mine_sql()/ext_sql()`. Niente UDF Python in DuckDB: richiedono numpy e davano `'numpy' is required` dove non è installato), `direction_where(value)`, `version` (hash delle liste).
- Semantica: perimetro vuoto = regex `LOCAL` di prima (reti private, loopback, multicast... "locali"); perimetro impostato = mio solo ciò che è in lista, esterno = tutto il resto tranne loopback/link-local/multicast/unspecified/broadcast (né mio né esterno → direzione "altro"). Direzione: inbound = esterno→mio, outbound = mio→esterno, interna, esterna, altro. "Incerta" = TCP con `history` che non inizia con `S`.
- `findings.PERIM` + `use_settings(state)`: `internal()/external()` producono `settings.mine_sql()/ext_sql()` se c'è un perimetro (le regole OT, upload voluminoso, beaconing e la domanda rapida "destinazioni esterne" lo seguono). `app.current_settings()` aggiorna `PERIM` a ogni uso; `get_findings` mette in cache per `(index pronto, settings.version)` quindi cambiare le liste ricalcola le regole **subito, senza rifare Zeek**. `PUT /api/settings` svuota `cache` e `memo`.
- Host fidati: `triage.apply(result, triage, is_trusted)` aggiunge `trusted` ai problemi la cui **sorgente** è fidata; `triage.excluded(f)` = falso positivo, oppure fidato senza valutazione esplicita (una valutazione `confermato`/`da_verificare` prevale). Conteggi, IA, suggerimenti, mappa e PDF usano solo gli attivi; `triage_counts.fidato` li conta. Il PDF riporta perimetro e host fidati usati (`result["settings"]`) e lista gli scartati con motivo.
- API: `GET/PUT /api/settings`, `GET /api/jobs/{id}/directions` (conteggi per direzione e incerte), `GET /api/jobs/{id}/logs/zeek_conn?direction=inbound|outbound|interna|esterna|altro|incerta` (+ colonna calcolata `direzione`, con `?` se incerta), `POST /api/jobs/{id}/triage-similar` `{key, status, note, same_source}` (stesso `findings.kind`, una sola scrittura di `triage.json` con `triage.set_many`). Nella cronologia host le connessioni mostrano `[direzione]`.
- UI: scheda "Perimetro" (due textarea, una voce per riga `net  nome`, "Salva e rianalizza", effetto sull'analisi aperta), filtro direzione nei Flussi, tag "Host fidato" e vista "Host fidati" nei Problemi, pulsante "Applica a tutti i simili" con casella "solo stessa sorgente".
- Test: `test_perimeter_trusted_hosts_and_similar` (21 test in totale). Screenshot: `10-perimetro.png`, `02c-host-fidati.png`, `05b-flussi-inbound.png`.

## 34. Autotest (`selftest.py`) e regole di flood per secondo
- `selftest.py`: harness da eseguire in locale (Zeek e LM Studio veri). Usa `TestClient` in-process con `app.DATA` e `settings.PATH` su una cartella temporanea (non tocca analisi né liste dell'utente), `app.jobs/cache` svuotati. `build_pcap()` genera con scapy sessioni TCP complete (handshake, dati, FIN), DNS, ARP, ICMP e scenari noti elencati in `EXPECTED` (scansione porte/rete, forza bruta e credenziali FTP, Basic Auth HTTP, Telnet, Modbus esposto + scritture, beaconing 24×30 s, DNS lungo, ARP spoofing/scan, SYN flood, Land, flag anomali, smurf, ICMP flood, eseguibile via HTTP facoltativo). `--simulate-zeek` (solo sviluppo) sostituisce `engine.run_zeek` con log JSON equivalenti derivati dagli stessi scenari.
- Esiti: `PASS`, `WARN` (comportamento atteso mancante: può essere regola o dato sintetico), `FAIL` (errore HTTP, eccezione, formato errato, incoerenza), `SKIP` (dipendenza mancante). Ogni controllo registra durata, note, traceback e la traccia stderr dell'app (`Tee`). Richieste > 5 s vanno nella tabella dei tempi.
- Gruppi: Ambiente, Pipeline (upload valido/non valido/senza header, attesa Zeek+indice), Dati (overview, grafici, rete, matrice, L2), Log (ogni tabella: pagina/ordinamento/ricerca; direzioni sommano al totale), Pacchetti (filtri, dettaglio tshark), Problemi (campi, chiavi uniche, conteggi, rilevamenti attesi, «vedi evidenze» per ogni problema, payload), Domande rapide (tutte + suggerimenti), Host, Valutazione (falso positivo, note, simili, ripristino, PDF), Perimetro (validazione, direzioni, host fidati, ripristino), Report PDF, IA (raggiungibilità, analisi, report con IA, 5+ domande in chat con parole attese, focus su problema, più turni, suggerimenti, spiegazione payload, più modelli; frasi «non riesco a trovare…» = avviso), Interfaccia con `--ui` (Playwright: ogni scheda, errori JS/console/HTTP ≥ 500, valutazione, host, flussi, perimetro; screenshot degli errori in `selftest_report/screens/`), Pulizia.
- Output: `selftest_report/report.md` (errori con traccia, avvisi, ambiente, tempi, note, risposte IA), `report.json`, `ai_risposte.md`, `report_tecnico.pdf`, `report_ia.pdf`. Exit code 1 se ci sono FAIL.
- Scoperto con l'harness: `syn_flood` e `icmp_flood` misuravano la velocità sull'intera durata del gruppo (dst/porta, src/dst): un'ondata breve in una cattura lunga non scattava. Ora ≥100 pacchetti/s per singolo secondo e ≥1000 in totale in quei secondi (`test_flood_burst_inside_long_capture`).

## 35. Esito del primo autotest reale (4SICS, Zeek vero, LM Studio con qwen3-4b e granite-4.0-h-tiny)
Risultato: 51 ok, 1 errore, 1 avviso. Zeek 100 s, analisi IA 154 s, 18/18 domande suggerite provate.
Correzioni fatte in `ai.py`:
- **Contesto piccolo** (LM Studio a 8192 token): `complete()` riconosce l'errore `exceeds the available context size` e solleva `ContextError(used, limit)`; `chat()` riprova fino a 3 volte riducendo `scale` (elenco problemi, storico, prove allegate, risultati strumenti) in proporzione a limit/used. Se non basta, messaggio chiaro «aumenta la Context Length in LM Studio».
- **Problema in esame non presente nell'elenco** (le risposte su P52/P56 dicevano «non presente»): l'elenco nel prompt ora è `rules.pick` (tipi variati, non i primi 40 tutti scansioni) più i problemi citati nella domanda (`P\d+`), più l'elenco dei tipi con quantità.
- **Modelli che scrivono `<tool_call>{...}</tool_call>` come testo**: `text_tool_calls()` li converte in vere chiamate; se resta del testo di questo tipo viene tolto dalla risposta.
`selftest.py`: tshark cercato con `engine.find_tshark()` (come l'app, anche fuori dal PATH); tolto l'avviso numpy (non più necessario).
Test: `test_chat_small_context_text_tool_call_and_cited_problem` (23 test totali).
Limiti noti dei modelli piccoli: risposte generiche su alcune domande suggerite (es. «credenziali in chiaro» cerca nel posto sbagliato); ora vedono l'elenco dei tipi, ma un modello da 4B resta limitato.

### 35b. Secondo autotest (pcap sintetico, versione precedente alle correzioni di 35)
Risultato: 54 ok, 2 avvisi, 1 errore (ancora il contesto da 8192 token, già corretto in 35). Altre correzioni:
- `cerca_problemi` ora cerca anche per **gravità** («critica», «alta»…): prima rispondeva «nessun problema critico» perché il testo gravità non era cercabile.
- Regola «forza bruta FTP» non scattata con 12 PASS rifiutati (530) in un pcap sintetico con Zeek reale: causa ancora ignota. `selftest.py` ora scrive nel report una diagnostica (prime 15 righe di `zeek_ftp`: comando, reply_code, utente) quando la regola manca: serve il nuovo `report.md` per capire se Zeek registra una riga per sessione o un reply_code diverso.
- granite stampava `<tool_call>` come risposta: già gestito da `text_tool_calls` (35).

### 35c. Risposta vuota dopo le ricerche
Caso reale: «Ricostruisci in ordine cronologico cosa è successo» → il modello (4B) faceva solo chiamate a strumenti e non scriveva testo, quindi la risposta risultava vuota («Il modello non ha prodotto una risposta utile»). Ora `_chat` in `ai.py`, se dopo i giri di ricerca la risposta visibile è vuota, fa un'ultima chiamata senza strumenti («Rispondi ora usando solo i dati raccolti, se non bastano dì cosa manca»). Test: `test_chat_empty_answer_after_tools_gets_final_call` (24 test totali).


## 36. Fascicolo, dossier, regole di gruppo, memoria della chat
Richiesta: valutazione unica per problemi uguali, meno scollegamento tra payload/IA/chat, una «mappa di investigazione» leggera.
Scelta: logica deterministica (niente IA per i fatti: i modelli da 4B ragionano male su molti dati); l'IA racconta.
- `fascicolo.py`: `build(items, stored)` calcola dai problemi **attivi** gli attori. Per ogni IP: punteggio per gravità (critica 8, alta 4, media 2, bassa 1) come sorgente di categorie di attacco (`ATTACK`: Ricognizione, Denial of service, Accessi, Livello 2) o sospette (`SUSPECT`), come bersaglio (peso 0,5 nel totale). Ruolo automatico: attaccante se att ≥ 4; sospetto se att > 0 o sus ≥ 4; bersaglio se solo destinazione; altrimenti coinvolto. Ruolo manuale (attaccante/sospetto/bersaglio/normale) prevale. Fasi da `CATEGORY_PHASE` (Ricognizione, Accesso, Controllo e dati, Impatto, Altro). `clusters` = attori con lo stesso ruolo e gli stessi tipi di problema. Passi da verificare per categoria (`NEXT_STEPS`) + «cronologia», spuntabili. `memory_text()` = riassunto (≤1800 caratteri) per il prompt della chat. Archivio: `analisi/<id>/caso.json` (`roles`, `evidence` max 200, `done`, `qa` ultime 30 domande della chat).
- `dossier.py`: `build(db, ip, ...)` → ruolo, connessioni (`timeline.connection_summary`), pacchetti, conteggi per log, cronologia dei problemi, `contacted`/`contacted_by` (top 8 con riuscite/fallite da `conn_state`: riuscite SF,S1,S2,S3,RSTO,RSTR; fallite S0,REJ,RSTOS0,SH,SHR,RSTRH), `outcome`, payload opzionale (3 problemi più gravi con UID), prove, passi. `as_text()` = testo compatto.
- `groups.py` + `triage.apply(..., rule_for)`: regola = tipo (`findings.kind`) + sorgente opzionale (IP o CIDR) → stato + nota; la più specifica vince; la valutazione manuale vince sulla regola; la voce `triage` di un problema ha `rule=<id>` se viene da una regola. File globale `valutazioni.json` accanto a `settings.json` (`settings.PATH.parent`). Cambiare le regole non rilancia Zeek (si applica dopo la cache dei problemi); `memo.clear()`.
- API: `GET /api/jobs/{id}/case`, `PUT .../case/role`, `POST .../case/evidence`, `DELETE .../case/evidence/{eid}`, `PUT .../case/step`, `GET .../dossier/{ip}?payload=`, `POST .../dossier/{ip}/ai`, `GET/PUT /api/rules`, `POST .../rule` (`scope` tipo|sorgente|rete). Tutte le scritture richiedono l'header `x-pcap-analyzer`.
- Chat (`ai.chat`): parametri `case_text` (nel prompt, scalato dal ripiego sul contesto) e `dossier` (nuovo strumento `dossier_host(ip)`); dopo ogni risposta `fascicolo.remember_qa`. `ai.conclude_host()` per la conclusione IA del dossier.
- UI: scheda «Fascicolo» (attori, gruppi, roadmap, note/prove, ultime domande) e `dossierView` (8 sezioni); pulsante «Aggiungi al fascicolo» (`pin()`) su risposte della chat, dettagli dell'analisi IA, spiegazione e testo dei payload; in ogni problema «Salva come regola» con ambito; regole elencate in Perimetro; pulsante «Dossier» nella cronologia host. PDF: sezione «Fascicolo dell'indagine».
- Test: `test_case_file_group_rules_and_dossier`, `test_chat_receives_case_memory_and_dossier_tool` (26 totali). Autotest: gruppo «Fascicolo» (3 controlli), «IA» (conclusione sul dossier, memoria della chat), UI (scheda e dossier). Gli screenshot nel README sono `11-fascicolo.png` e `12-dossier-host.png`.
- Limiti: i ruoli sono euristici (il punteggio non è una prova); in `selftest` le regole usano una cartella temporanea, non toccano le tue.

## 37. Problemi non rilevati: ICMP, payload di conversazione, problemi manuali
- **Regola `icmp_large` riscritta** (`findings.py`): i frammenti IP non iniziali hanno `icmp_type` NULL (il reader lo lascia vuoto ma `transport` resta `icmp`), quindi la regola conta tutti i pacchetti ICMP della coppia e somma i byte; così rileva i tunnel ICMP frammentati.
- **Payload senza sessione Zeek:** `reader.ip_payload` + `payloads.extract_icmp(db, pcap, a, b)` ricompongono i frammenti per (sorgente, IP id) e offset, tolgono l'intestazione ICMP di 8 byte. `app.flow_payload(job, ip, peer, proto, port)` per ogni coppia restituisce sessioni Zeek se esistono, altrimenti ICMP/altro dai pacchetti. Endpoint: `GET .../flow-payload?ip&peer&proto&port`, `POST .../flow-payload/explain` (IA). `read_payload` ripiega su questa via quando il problema non ha `uids` ma ha `packet_filter` con ip+peer.
- **Problemi manuali** (`fascicolo.py`: `clean_problem`, `add_problem`, `delete_problem`, `manual_items`, `draft`): salvati in `caso.json` (`manual`, max 100), id `M1, M2…`, campi `manual: true`, `origin: analista|ia`, `packet_filter`. Si uniscono dopo la cache dei problemi in `get_findings` (come le regole di gruppo), entrano in triage, fascicolo e report. Endpoint: `POST .../problems`, `DELETE .../problems/{mid}`, `POST .../problem-draft` (`ai` false = regole sui conteggi di conversazione, true = `ai.draft_problem` con JSON severity/category/title/meaning/action; se l'IA fallisce ripiega sulle regole e restituisce `ai_error`).
- **UI:** il modulo «Segnala un problema non rilevato» (IP A/B, protocollo, porta, «Bozza automatica», «Bozza con IA», «Leggi il payload», «Salva come problema») sta in un riquadro a comparsa in cima alla scheda **Problemi**; la scheda Fascicolo mostra sempre il campo «Apri il dossier», note/prove e ultime domande, anche senza attori. La classe CSS dei chip delle fasi è `.phase` (`.chip` è dei chip di stato Zeek/Pacchetti: un conflitto li rendeva bianco su bianco). Nei Pacchetti, con ip+altro host: «Payload della conversazione» e «Segnala come problema» (apre Problemi con la bozza pronta; filtri Altro host e Protocollo aggiunti). `showPayload` accetta `{flow}`; `pin()` accetta gli IP; i problemi con `packet_filter` mostrano «Analizza payload»; i manuali hanno il tag «Manuale» e «Elimina problema manuale». Dopo il salvataggio `state.notice` mostra l'esito.
- Test: `test_icmp_tunnel_payload_manual_problem_and_draft` (27 totali). Autotest: «Problema manuale, bozza e payload della conversazione». Screenshot: `docs/img/13-segnala-problema.png`.
- Da fare/osservato: regola di ripiego per forza bruta FTP quando Zeek non registra i 530; nomi delle funzioni Modbus nel testo dei payload; etichette «Completate/Respinte» (il completamento TCP non è un login riuscito); alleggerire il prompt della chat (latenza 80–150 s su modello 4B).

### 37b. Problemi solo a livello 2 (interfacce/MAC senza IP)
- `GET .../packets` accetta `mac` e `mac_peer` (`valid_mac`, anche con `-`): con entrambi filtra la conversazione nei due sensi (`eth_src/eth_dst`); l'elenco mostra il MAC quando manca l'IP e restituisce `eth_src/eth_dst`.
- `POST .../problem-draft` con `mac`/`mac_peer` e senza IP usa `fascicolo.draft_l2` (categoria «Livello 2», statistiche dai pacchetti) oppure l'IA (`ai=true`). `clean_problem` valida `filter.mac/mac_peer` (formato aa:bb:cc:dd:ee:ff); `conversation_stats` li conta. Il problema manuale ha `src/dst` nulli, `packet_filter` con i MAC e `search` che li contiene; non compare tra gli *attori* del fascicolo (che sono IP) ma è nei Problemi, nei conteggi, nel report e si valuta come gli altri. Il payload non è disponibile (solo tra due IP).
- UI: il riquadro «Segnala un problema» ha i campi MAC A/MAC B e «Vedi i pacchetti»; nei Pacchetti i filtri MAC A/MAC B, il protocollo `arp` e «Segnala come problema» anche per soli MAC. Il test `test_icmp_tunnel_payload_manual_problem_and_draft` copre anche questo caso.

## 38. Wi-Fi 802.11, memoria dei campi, nuovo aspetto
- **`wifi.py` (nuovo):** legge frame 802.11 con link-type 105 e radiotap 127. `l2()` dà MAC (sorgente/destinazione), ethertype e offset del livello 3 per i frame dati non cifrati con LLC/SNAP; `record()` estrae per beacon/probe response SSID, canale, sicurezza (aperta, WEP, WPA, WPA2-PSK/Enterprise, WPA3-SAE, OWE), cifrari a coppie e di gruppo, AKM, PMF, WPS; per probe request l'SSID cercato; per deauth/disassoc il codice motivo; per auth l'algoritmo; per i frame dati l'EAPOL (handshake). Non decifra.
- **Indice:** `reader.decode` usa `wifi.l2` (quindi `eth_src/eth_dst` e, nei dati in chiaro, gli IP sono valorizzati anche per Wi-Fi); `reader.write_index(..., wifi_tsv)` scrive le righe Wi-Fi e `engine.build_index` crea la tabella `wifi` in `packets.duckdb` (colonne in `wifi.COLUMNS`) e `index_info["wifi_frames"]`.
- **Regole (`findings.WIFI_RULES`, categoria «Wi-Fi», deauth in «Denial of service»):** `wifi_security` (aperta, WEP, solo WPA, TKIP, WPS), `wifi_deauth` (≥15 frame per sorgente/destinatario), `wifi_eviltwin` (stesso SSID con sicurezza diversa da più BSSID), `wifi_karma` (un AP risponde a ≥5 SSID), `wifi_handshake` (≥4 EAPOL), `wifi_wep_auth`. I problemi hanno `src/dst` nulli e `packet_filter` con `mac`/`mac_peer` (non compaiono tra gli attori del fascicolo, che sono IP). Nuova categoria «Wi-Fi» in `fascicolo.CATEGORIES/CATEGORY_PHASE/NEXT_STEPS` e nel modulo «Segnala un problema». Zeek non analizza 802.11: le regole Wi-Fi leggono solo l'indice dei pacchetti.
- **API/UI:** `GET .../wifi` (reti, conteggio eventi, SSID cercati dai client); scheda «Wi-Fi» (visibile solo se `wifi_frames` > 0) con tabella reti colorata per sicurezza.
- **Memoria dei campi:** `keep(chiave, nodo)`/`forget(prefisso)` in `app.js` salvano in memoria e in `localStorage` (`pcap-inputs:<job>`) ciò che si scrive: modulo «Segnala un problema» (anche stato aperto e origine IA), note e ricerca dossier del fascicolo, note di valutazione di ogni problema (`triage.<key>`). Si azzerano dopo il salvataggio; aprendo il modulo da una conversazione i valori passati sostituiscono quelli ricordati.
- **Aspetto:** `style.css` riscritto (token di colore, tema chiaro/scuro automatico, barra laterale con gruppi Analisi/Traffico/Strumenti, schede con ombre leggere, pulsanti e campi con focus ring, tabelle con intestazione fissa). Classi invariate, tranne `.phase` per le fasi del fascicolo (`.chip` è dei chip di stato). Screenshot aggiornati: 01, 11–14 (gli altri nel README hanno ancora il vecchio stile).
- Test: `test_wifi_80211_networks_deauth_and_mac_only_decode` (28 totali). Non verificato con un pcap Wi-Fi reale (solo frame sintetici con scapy) né nel selftest.
- Cattura senza log Zeek (es. solo Wi-Fi): le schede Flussi/Log Zeek mostrano un avviso invece di chiedere `zeek_conn` (che dava 404 «Log non presente»); Log Zeek ripiega sulla prima tabella disponibile.
- **Pacchetto singolo:** `app.packet_text` (dissezione tshark + indirizzi), `GET .../packets/{frame}` ora restituisce anche `info`; `POST .../packets/{frame}/explain` → `ai.explain_packet` (usa `ai.packet_digest`, che toglie dump esadecimale, righe di bit e livelli molto annidati). Nella finestra del pacchetto (`#detail-tools`): «Spiega con l'IA», «Aggiungi il pacchetto/la spiegazione al fascicolo», «Segnala come problema» (precompila IP o MAC) e «Pacchetti di questi MAC». I file statici sono serviti con `Cache-Control: no-cache`.

## 39. Scansioni raggruppate per sorgente
- `findings.scans` sostituisce `port_scan` e `host_scan`: **un solo problema per sorgente** (prima uno per coppia sorgente/destinazione e uno per porta: uno scanner da 60.000 porte ne generava centinaia). Si considerano le connessioni fallite non ICMP; scansione di porte se un bersaglio ha ≥20 porte provate, di rete se una porta è provata su ≥20 host, «porte su N host» se entrambe (dst vuoto).
- Gravità proporzionale (`scan_severity` sul numero di porte o host): ≥5000 critica, ≥500 alta, ≥100 media, altrimenti bassa. Titoli: «Scansione di porte: N porte provate», «Scansione di porte: P porte su H host», «Scansione di rete sulla porta X: N host» (stesso `kind`, quindi regole di gruppo e «applica a tutti i simili» invariati). Una scansione piccola (es. 25 porte) è «bassa» e il ruolo calcolato è «sospetto», non «attaccante».
- Test: `test_scans_are_grouped_per_source_with_scaled_severity` (29 totali); attese dei test esistenti adattate alla nuova gravità. Possibile estensione: soglie configurabili in Perimetro.

- **Soglia e gravità (aggiornamento):** una sorgente è segnalata solo se `max(porte distinte, host distinti) ≥ SCAN_MIN` (predefinito `findings.DEFAULT_SCAN_MIN = 100`, regolabile in Perimetro → «Soglia delle scansioni», salvata in `settings.json` come `scan_min`, 20–65535; `settings.save(..., scan_min="keep")` la conserva se non indicata; `GET/PUT /api/settings` la espongono). Gravità: <500 bassa, ≥500 media, ≥1000 alta, ≥10000 critica. Una sorgente che prova porte diverse su molti host (≥20 host e ≥50 porte) è «Scansione di porte: P porte su H host» e conta con il massimo tra porte e host (prima finiva come «sulla porta X: N host», media). I test impostano `DEFAULT_SCAN_MIN = SCAN_MIN = 20`.
- Le regole di gruppo «per tipo» (senza sorgente) non si applicano ai problemi di gravità **critica** (`triage.apply`): evita che «tutte le scansioni di porte → falso positivo», scritta su scansioni piccole, nasconda anche quella da 60.000 porte. Le regole con sorgente e le valutazioni manuali valgono sempre. Test: `test_type_rule_does_not_hide_critical`.
- **Gravità a più dimensioni (aggiornamento):** `findings.scan_severity(porte, host, tentativi)` prende la più alta delle tre scale — porte: ≥500 media, ≥1000 alta, ≥10000 critica; host: ≥50 media, ≥100 alta, ≥1000 critica; tentativi falliti: ≥1000 media, ≥10000 alta, ≥50000 critica (quindi 101 host su una sola porta = alta, e tanti tentativi su pochi host = alta/critica). `flood_severity(sorgenti, pacchetti, floor)` per `syn_only` e `syn_flood`: sorgenti ≥5 media, ≥12 alta, ≥50 critica; pacchetti ≥200 media, ≥1000 alta, ≥10000 critica; `syn_flood` ha minimo «alta» (`floor=2`). Helper `tier(valore, soglie)`. Le soglie sono nel codice (non configurabili) tranne `SCAN_MIN`.
- Titolo delle scansioni di porte: «Scansione di porte: N porte provate su H host» (H = host toccati dalla sorgente); le altre forme restano «… P porte su H host» e «Scansione di rete sulla porta X: N host».
- `findings.uids_of(db, tabella)`: se il log Zeek non ha la colonna `uid` (weird/notice senza connessione, tipico delle catture Wi-Fi) si usa un elenco vuoto invece di far fallire la regola («Binder Error: uid not found»). Test: `test_weird_and_notice_without_uid_column` (31 totali).

### 40. Dossier per MAC / BSSID (oltre agli IP)
- `valid_host` accetta IP **o MAC** (`aa:bb:cc:dd:ee:ff`, anche con `-`). `host_dossier` se l'identificatore è un MAC chiama `dossier.build_mac(db, mac, items, stored, index_pronto, payload)`.
- Il dossier MAC (`kind: "mac"`) contiene: `l2` (pacchetti, byte, inviati/ricevuti, IP visti con quel MAC, MAC vicini, protocolli, da `pk.packets`), `wifi` (frame, deauth, EAPOL, probe, reti annunciate dal BSSID, client in contatto, SSID cercati, da `pk.wifi`), `chronology` = problemi con `packet_filter.mac/mac_peer` uguale al MAC, prove salvate che citano il MAC, payload opzionale.
- `dossier.as_text` gestisce entrambi i tipi (`as_text_mac`). Endpoint invariati: `GET /api/jobs/{id}/dossier/{ip_o_mac}` e `POST .../ai`.
- Chat IA: lo strumento `dossier_host` accetta IP o MAC (argomento `ip`, alias `mac`/`host`); un identificatore non valido restituisce un messaggio invece di un errore (`chat_dossier`).
- UI: campo «IP o MAC di cui aprire il dossier» nel Fascicolo, `macDossierView`, `macLink`, pulsanti «Dossier <MAC>» nel dialogo del pacchetto.
- Payload dei problemi solo-MAC (Wi-Fi/livello 2): `app.l2_payload(job, mac, peer)` legge 3 frame campione (primo, centrale, ultimo) con la dissezione tshark ridotta (`ai.packet_digest`, a partire da Radiotap/802.11/Ethernet). `read_payload` lo usa quando il problema non ha uid ma ha `packet_filter.mac`; vale per il dossier, «Leggi il payload» e la chat.

### 41. Protocolli industriali e timeline interattiva
- `ics.py`: tabella dei protocolli ICS/OT (nome, parti del nome servizio Zeek, porte). `service_label_sql(cols)` dà l'etichetta del servizio per i grafici: servizio di Zeek, altrimenti «<Nome> (da porta)» per le porte industriali, altrimenti «(non riconosciuto)».
- `GET /api/jobs/{id}/charts` ora ha anche `industrial`: per protocollo connessioni, byte, client, server, primo/ultimo, `detected` (riconosciute da Zeek) e `inferred` (dedotte dalla porta), `port`, `key` (per il log `zeek_<key>`). UI: scheda «Protocolli industriali» nel Riepilogo; i donut dei servizi mostrano valori assoluti e «<0.1%» e hanno l'interruttore «nascondi non riconosciuto».
- `GET /api/jobs/{id}/timeline?start&end&buckets&metric&split&host`: serie temporali. `metric`: `conns`, `bytes` (da `zeek_conn`), `packets`, `pkt_bytes` (da `packets`); `split`: `none|service|proto|state` (max 6 serie + «altri»; per i pacchetti si divide per trasporto). Restituisce intervallo, passo, `series`, `total`, `full_start/full_end`, `has_packets`; `available:false` se non ci sono dati (la UI passa ai pacchetti, utile per il solo Wi-Fi).
- `GET /logs/{table}` accetta `start`/`end` (colonna `ts`); `/packets` aveva già `start`/`end`.
- UI (`static/app.js`): `timelinePanel(items)` in SVG, senza librerie: trascinamento = zoom, doppio clic = tutto il periodo, − + ◀ ▶, tooltip con cursore, serie a strati con legenda cliccabile, scala log, filtro per host, fascia dei problemi per gravità (clic → `state.only`, mostra solo quel problema), pulsanti «Problemi/Log/Pacchetti di questo intervallo» (`state.range`, `state.log.start/end`, `state.pk.start/end`). Stato in `TL` (azzerato al cambio analisi).

### 42. Cronologia di navigazione («Indietro»)
- `static/app.js`: `nav` (pila di istantanee, max 60), `navTrack()` chiamato all'inizio di `draw()`: se la «firma» della schermata (`navSig`: scheda, dossier aperto, filtri di Problemi/Log/Pacchetti/Host/Rete, `only`, `range`) cambia, l'istantanea precedente (`NAV_KEYS` + scroll) va nella pila e si fa `history.pushState`. `navBack()` ripristina lo stato e lo scroll senza aggiungere voci. La pila si azzera cambiando analisi.
- Comandi: pulsante «← Indietro» (`#back`, nascosto se la pila è vuota), Alt+←, tasto indietro del mouse/browser (`popstate`). Cambiare solo pagina di una tabella o riordinare non crea voci.
- CSS: `[hidden]{display:none!important}` (altrimenti `.btn` mostrava anche gli elementi nascosti).
- (41b) Rumore dei «non riconosciuti»: `ics.service_label_sql(cols, size)` ora distingue «(nessun dato: tentativi/scansioni)» (connessioni senza byte o con stato S0/REJ/…), «(non riconosciuto)» (dati scambiati ma protocollo ignoto) e «<ICS> (da porta)» (solo se la connessione ha scambiato dati). `charts.industrial` ha `detected`, `inferred` (con dati) e `attempts` (solo tentativi): una scansione sulla porta 102/502 non conta più come protocollo in uso.
- (41c) `diagnose.py` + `GET /api/jobs/{id}/unknown`: rapporto sul traffico senza servizio Zeek (totali, con/senza dati, stati, porte con dati per byte, porte colpite senza dati, sorgenti principali, log di protocollo creati da Zeek). Nomi di porta indicativi in `diagnose.COMMON`. UI: scheda «Traffico non riconosciuto» nel Riepilogo con «Esegui la diagnostica» e «Copia il rapporto» (`unknownCard`).
- (41d) Correzioni dopo un rapporto reale (pcap 4SICS, 943k connessioni): (1) `ics.has_data_sql` ora usa anche lo stato: Zeek conta i byte IP, quindi S0/REJ hanno «byte» senza dati (prima il 98% risultava «con dati»); (2) `ics.conn_rel(db, cols)` completa `service` mancante usando i log di protocollo (`SERVICE_LOGS`, join su `uid`): Zeek può scrivere modbus.log/dnp3.log lasciando vuoto `service` in conn.log; usata da charts (servizi, industriale), timeline (split servizio) e diagnose.
- (41e) Bug corretto: in `findings.py` una seconda `SEVERITIES` (ordine crescente) sovrascriveva la prima e l'elenco dei problemi partiva dai meno gravi. Ora l'ordine crescente si chiama `ASCENDING` (solo per `scan_severity`/`flood_severity`); `SEVERITIES` resta critica→bassa. Test `test_severity_orders_are_not_mixed`. Il Riepilogo «Da guardare per primi» esclude falsi positivi e host fidati.

### 43. «Cosa è questa porta?» (elenco, IANA, ricerca, IA)
- `ports.py`: `BUILTIN` (porte frequenti e ICS con descrizione), registro IANA opzionale in `data/iana_ports.csv` (variabile `PORTS_DATA`), `lookup(port, proto)` → nome, descrizione, fonte, link di ricerca (DuckDuckGo, SpeedGuide, IANA: aperti dal browser, nessuna richiesta dal server), `update_iana()` (unico accesso a internet, solo su richiesta, verifica intestazione e dimensione, scrittura atomica).
- Endpoint: `GET /api/ports/{proto}/{port}`, `POST /api/ports/update` (header `x-pcap-analyzer`), `POST /api/jobs/{id}/port-explain` {proto, port, model} → `ai.explain_port` con `diagnose.port_stats` (connessioni, con/senza dati, stati, sorgenti: nessun payload né IP verso l'IA, solo i principali IP sorgente). Scelta voluta: niente scraping di siti; registro ufficiale + link + IA locale.
- UI: `portPanel`/`portButton` («Cosa è?» nelle righe della scheda industriale e nella tabella «Porte con dati senza servizio» della diagnostica).
- (43b) Scheda industriale: colonna «Azioni» (Cosa è?, Connessioni, Log) subito dopo il protocollo, pulsanti impilati; intestazioni accorciate.

### 44. Modalità leggera dell'IA (PC senza GPU)
- `ai.LIGHT` (file `ai_mode.json` accanto all'app, oppure env `AI_LIGHT=1`; `ai.set_light()`), endpoint `GET/PUT /api/ai/mode` (PUT con header `x-pcap-analyzer`). UI: casella «Modalità leggera» nella scheda Assistente IA.
- Effetti: timeout delle chiamate 1800 s invece di 300 (`call`), `max_tokens` ≤ 450 (`complete`), regola di sistema «massimo 120 parole» (`system()`), limiti di testo ridotti con `lite()` (`compact`, `packet_digest`, dossier, report con ~4 problemi invece di 12), chat con `scale` iniziale 0.4, al massimo 2 giri e 1 strumento per giro.
- Per usare l'IA di un altro PC in rete: variabile `AI_ENDPOINT=http://IP:1234`.
- (41f) Scheda «Protocolli industriali»: la tabella elenca solo i protocolli con connessioni riconosciute da Zeek o dedotte con dati; quelli con soli tentativi compaiono in una riga di nota («probabili scansioni»). Se non c'è nulla, messaggio esplicito.

### 45. Scansioni in uscita dal perimetro
- `settings.json` ha anche `scan_out` (`normal|lower|ignore`, predefinito `lower`); `findings.SCAN_OUT` (impostato da `use_settings`). In `findings.scans`: se la sorgente è un IP «mio» (`internal()`, perimetro o reti private) e **tutti** i bersagli sono esterni (`external()`), la scansione è «in uscita»: `ignore` la salta, `lower` scende di un livello (`ASCENDING`) e il significato aggiunge una nota. Le scansioni verso l'interno o dall'esterno non cambiano. Per escludere del tutto un IP restano gli «Host fidati».
- «Salva e rianalizza» in Perimetro invalida cache e memo (`settings.version`): problemi e mappe si ricalcolano sui dati già caricati, Zeek non viene rifatto. UI: selettore «Scansioni in uscita dai miei IP». Test `test_outbound_scans_from_my_hosts_are_softened`.

## 46. Perimetro in quattro elenchi (UX chiara)
- `settings.json` ora ha: `perimeter` (i miei IP/reti), `exposed` (server raggiungibili da fuori: `{net, ports:"80,443,8000-8100", note}`, porte facoltative), `outbound` (host che escono: `{net, note}`), `trusted` (scanner autorizzati / host fidati), più `scan_min`, `scan_out`.
- `settings.py`: `parse_ports`, `clean_exposed`, `State.exposed/outbound`, `State.is_exposed(ip, port)`; `save(..., exposed, outbound)`.
- `findings.py`: `STATE` globale; `scans()` salta le scansioni di host in `outbound` verso soli esterni; nuova regola `unlisted_inbound` (categoria «Esposizione»): solo se `exposed` è non vuoto, segnala sessioni stabilite esterno→interno verso IP/porta non elencati (alta se porta sensibile, altrimenti media). Richiede `st.install(db)` (tabella TEMP `ipclass`).
- `GET /api/jobs/{id}/perimeter-suggestions`: candidati (server più contattati da fuori con porta, host che escono, probabili scanner esterni) con flag `listed`.
- UI `perimeter()` (static/app.js): schema, 4 schede numerate con spiegazione, chip «clic per aggiungere», soglia scansione e policy `scan_out`; riga server: `IP  porte  nome`.
- Test: `test_exposed_servers_and_outbound_list` (39 test totali).

## 47. Attacchi web (XSS, SQLi, traversal, injection...)
- `webattacks.py`: firme (`SIGNATURES`: xss, sqli, traversal, cmdi, log4shell, shellshock, ssrf, webshell, ssti, xxe, tool) applicate ai payload TCP **diretti verso porte web** (`WEB_PORTS`, senza 443/8443) o che iniziano con un metodo HTTP. Le risposte (`HTTP/`) e i payload binari/TLS sono ignorati. Testo decodificato (%xx fino a 2 volte) e in minuscolo; segreti oscurati negli estratti.
- Prefiltri per le prestazioni (`candidate`, `GATES`): sovrapprezzo misurato ~+1 s ogni 60k pacchetti di testo su porte web.
- `reader.write_index(..., web_tsv)` scrive i riscontri; `engine.build_index` crea sempre la tabella `webhits` in packets.duckdb (vuota se nessun riscontro; assente = indice vecchio → nota in `skipped`, serve ricaricare il PCAP).
- `findings.web_attacks` (prima in `PACKET_RULES`, categoria «Attacchi web»): un problema per (src, dst, porta, tipo); gravità base per tipo (+1 se ≥20 richieste, tetto «alta»). Indica il tentativo, non l'esito.
- Limiti: firme spezzate fra segmenti TCP non viste; niente HTTPS cifrato; falsi positivi possibili su editor di codice/JS legittimi in POST (gravità media).
- Test: `test_web_attacks` (40 test totali).
- 47b. Analisi create prima del rilevatore: `get_findings` chiama `engine.ensure_web_hits(capture.pcap, packets.duckdb)` che rilegge il PCAP (`reader.write_web`) e crea `webhits` senza rifare indice/Zeek; poi i problemi si ricalcolano. Test incluso in `test_web_attacks`.
- 47c. Chat IA, strumento `leggi_payload`: non richiede più un uid. Accetta `riferimento` (ID problema, uid Zeek, o parola del titolo come «xss» → problema non scartato più grave che combacia; vuoto = il più grave), oppure `ip`+`peer` (+`porta`, `protocollo`) → `app.read_payload` riceve un dict e usa `flow_payload`. Un uid Zeek è riconosciuto da `^[CF][A-Za-z0-9]{16,17}$`.
- 47d. `webattacks.exfil`: segnale «cookie nell'URL» (esfiltrazione dopo un XSS eseguito nel browser): parametro `cookie/cookies/...=valore(≥8)` sempre; `c/session/sid/token/auth=` solo se Origin/Referer ha un host diverso dall'header Host. Tipo `cookieexfil`, gravità alta; valori oscurati negli estratti (SECRET include cookie/sid/session).

## 48. Correlazione, report ricchi e chat che collega tutto
- `correlate.py` (nuovo, senza IA): `overview/overview_text` (fotografia della cattura), `group` (incidenti = problemi che condividono host; gli host «hub» non uniscono), `pair_facts` (connessioni/esito, HTTP, SSH/FTP, attacchi web fra due host), `host_facts` (DNS, user agent; solo se l'incidente è di tipo DNS/C2/esfiltrazione/web/file), `links` (pivot bersaglio→sorgente, molte sorgenti→un bersaglio, un attaccante→molti bersagli, vittima→server attaccante), `events` (cronologia unica: problemi + log applicativi + payload web + connessioni fra gli host dell'incidente), `build` (storia: `incidents`, `links`), `incident_text/story_text` (testo per IA/chat).
- Problemi con `reverse=True` (cookie esfiltrato): `src` è la vittima, `dst` il server dell'attaccante; `fascicolo.build` inverte i ruoli (attaccante/bersaglio). Categoria «Attacchi web» → fase Accesso, tra gli ATTACK.
- `app.story_data(job_id)` (+ `GET /api/jobs/{id}/story`): storia + `overview`. `report.build(..., narrative=story)`: sezioni «Panoramica», «Sintesi dell'IA» (se presente), «Incidenti ricostruiti» (host, ruoli, fasi, fatti, tabella cronologica, analisi IA, cosa fare) e «Collegamenti»: anche nel report tecnico senza IA.
- `ai.report(findings, evidence, progress, preferred, story, hosts)`: 3 livelli: (1) ogni incidente con cronologia, fatti e dossier degli host → ricostruzione in 5 punti; (2) problemi rappresentativi con `problemi_collegati` e fatti; (3) sintesi del responsabile dalla panoramica + incidenti già letti. Risultato: `incidents` oltre a `summary` e `details`. Modalità leggera: meno incidenti/eventi.
- Chat: `ai.chat(..., correlation=app.correlation_tools(job))` aggiunge nel prompt panoramica+incidenti e tre strumenti: `ricostruisci(numero incidente | IP)`, `cronologia(ip, da, a)` (secondi dall'inizio), `cerca_ovunque(testo)` (conteggio per tabella Zeek + esempi, problemi, attacchi web nei payload). `leggi_payload` non richiede più un uid.
- Test: `test_correlation_story_report_and_ai` (41 test totali).
- 48b. Sintesi IA: il contesto include «Ruoli assegnati dall'app» (da `incident.roles`) così il modello non li contraddice. Per `cookieexfil` l'app assume: src = browser che ha eseguito lo script (vittima), dst = server che raccoglie i cookie (attaccante); è un'inferenza, correggibile dall'analista nel Fascicolo.
- 48c. Ruoli spiegati: `fascicolo.build` aggiunge a ogni attore `why` (max 3 motivi in parole semplici, es. «il suo browser ha inviato dati (es. un cookie) a X: lo script iniettato è già girato» / «riceve i dati inviati da Y: probabile server di raccolta dell'attaccante» / «origina/subisce «tipo» verso/da host (Pn)»). Mostrato nella colonna «Perché» del Fascicolo, nella tabella del PDF, negli incidenti del report e nel testo per l'IA (`incident.why`).

## 49. «Cerca problemi non rilevati» (scoperta assistita)
- `discover.py`: `find(db, items, classify, limit)` → candidati = conversazioni NON già spiegate da un problema (`covered`, coppie in src/dst/packet_filter, manuali compresi). Segnali: upload sbilanciato verso l'esterno (>2 MB e >3× la risposta), sessioni >1 h, porte insolite ripetute, protocolli in chiaro verso l'esterno, sessioni dall'esterno su porte sensibili, HTTP (User-Agent da strumento/vuoto, PUT/DELETE/CONNECT, URI >300, 401/403 ripetuti), DNS lunghi/casuali (peer = resolver più usato), certificati TLS non validi; catture senza IP → coppie di MAC. Punteggio ≥2, max 8 (4 in modalità leggera), con `reasons` e `facts` (`correlate.pair_facts`).
- `app.run_discover` (thread, stato in `discover_state`, risultato in `discover.json`): per ogni candidato `make_draft` (estratto da `problem_draft`; con IA se richiesto, altrimenti bozza a regole; se l'IA non risponde passa alle regole). Le proposte hanno `draft` pronto per `POST /problems`, `normal` se l'IA dà gravità bassa.
- Endpoint: `POST /api/jobs/{id}/discover {ai, model, hint}`, `GET /api/jobs/{id}/discover`, `DELETE /api/jobs/{id}/discover/{n}` (scarta o dopo la conferma).
- UI (Problemi): scheda «Cerca problemi non rilevati» con «Cerca con l'IA / senza IA», avanzamento, e per ogni proposta Conferma / Modifica nel modulo / Leggi il payload / Scarta. Niente viene salvato senza conferma.
- Test: `test_discover_candidates` (42 test totali).
- 49b. «Modifica nel modulo» ora porta in vista il modulo (scroll) perché con molte proposte restava fuori schermo; le bozze a regole della ricerca automatica hanno titolo e spiegazione che riportano i motivi della scelta (non più «segnalata dall'analista»).

## 50. Motore IA «cloud» con anonimizzazione (opzionale, opt-in)
Alternativa a LM Studio per chi non riesce a far girare un modello locale: Gemini, Claude, GPT o servizi compatibili OpenAI (OpenRouter, Mistral, Groq...). **Eccezione voluta** alla regola «nessun accesso a internet»: parte solo se l'utente lo attiva con chiave API e consenso esplicito.
- `anonymizer.py`: motore estratto dal `prompt_anonymizer.py` dell'utente (righe 1-2475; tolti Tkinter, analisi pcap, ripristino office/pdf, cifratura sessioni, CLI). API: `Anonymizer().run(testo, opts)` → `Result(text, items)`; `.restore(testo)`. Stesso originale → stesso falso (`Faker`), IP privati restano nella stessa /24, MAC/email/host/password/nomi plausibili. Solo libreria standard.
- `cloud.py`: configurazione (`ai_cloud.json`, chmod 600, **escluso dallo zip e dal .gitignore**; chiave anche da env `AI_CLOUD_KEY`, mai restituita: `public()` dà solo `key_set` e ultime 4 cifre), provider (`gemini`, `anthropic`, `openai`; solo https), `FORENSIC` = opzioni di anonimizzazione per analisi di rete (date/numeri/uid/hash NON toccati di default perché servono a ragionare; nomi, host, email, IP, MAC, segreti, kv, SQL, URL con credenziali, blob base64 sì; domini pubblici noti in chiaro), `CHOICES` = opzioni modificabili da UI.
- Flusso `cloud.complete(messages, tools, max_tokens, temperature)` (chiamata da `ai.complete` quando `cloud.active()`): `anon_messages` (system, utente, assistente, argomenti delle chiamate, risultati degli strumenti; con memoria `_memo`) → chiamata al provider (`_call_openai/_anthropic/_gemini`, conversione di messaggi, strumenti e blocchi `tool_use`/`functionCall`, `thoughtSignature` di Gemini conservata in `call["signature"]`, retry su 429/5xx) → `restore` del testo e `restore_json` degli argomenti delle funzioni (le funzioni locali girano sempre sui valori veri) → formato OpenAI `{role, content, tool_calls}`. **Fail closed**: se l'anonimizzazione solleva un errore non si invia nulla. La corrispondenza vive in memoria (`reset()` la azzera).
- `ai.py`: `model()`/`models()` ritornano il modello cloud; `apply_backend()` mette `LIGHT=False` con il cloud (la preferenza salvata resta); `ai.AIError` incapsula `CloudError`. Tutte le funzioni IA (report, chat con strumenti, bozze, scoperta, spiegazioni, conclusioni host) passano da `complete`, quindi sono coperte senza altre modifiche.
- Endpoint (tutti i PUT/POST con `x-pcap-analyzer`): `GET/PUT /api/ai/cloud`, `POST /api/ai/cloud/models` (elenco modelli), `/test` (invia un IP finto e verifica il ripristino), `/preview` (anteprima di anonimizzazione senza inviare), `GET /api/ai/cloud/last` (ultimi 6 invii già anonimizzati, per controllo), `POST /api/ai/cloud/reset`. `GET /api/ai` aggiunge `cloud: true/false`.
- UI (Assistente IA): scheda «Motore IA» (servizio, modello, indirizzo per compatibili, chiave, opzioni, consenso, Salva e attiva / Torna al motore locale, Elenca modelli, Prova connessione, Anteprima, Ultimi invii, Azzera). Con il cloud attivo spariscono selettore modelli LM Studio e modalità leggera.
- Limiti noti: anonimizzazione a regole (euristiche per i nomi), porte/protocolli/quantità/orari e testo dei payload escono comunque; costi e quote del servizio; chiave in JSON in chiaro (permessi 600); non verificato con servizi reali nel sandbox (test con provider simulato e controllo dei formati richiesta/risposta).
- Test: `tests/test_cloud.py` (8: nulla esce in chiaro, risposta e argomenti ripristinati, risultati strumenti ri-anonimizzati, stesso valore → stesso falso, fail closed, configurazione sicura, instradamento da `ai.complete`, formati Anthropic/Gemini, endpoint). Totale 50 test.
- 50b. Parole personalizzate e verifica fughe. `ai_cloud.json` ha anche `custom` (anonimizza sempre; una per riga: `testo`, `word:`, `name:`, `regex:`: sintassi del motore, valgono anche nei payload) e `ignore` (mai toccare). Passate a `Anonymizer.run(text, opts, custom, ignore)`; cambiare le liste o le opzioni chiama `reset()`. [RIMOSSO nella 50f: `cloud.audit`, `audit_text`, `app.cloud_corpus` e l'endpoint `/ai/cloud/audit`] Il vecchio `cloud.audit(blocks, truth)` usava un motore NUOVO (non tocca la mappa in uso): sostituzioni per categoria, `Anonymizer.verify` (residui = valore sostituito che ricompare, sospetti = seconda scansione), «fughe» = valori della cattura (`truth`: IP, MAC, nomi host da log/pacchetti) o parole `custom` ancora presenti nel testo da inviare (un valore uguale a un falso generato non conta: il motore usa 198.51.100.x/203.0.113.x che possono coincidere con IP di prova); `audit_text` produce il rapporto .txt. `app.cloud_corpus(job)` costruisce il testo realistico (problemi + prove deep + payload, panoramica, 400 righe per log, dossier dei 15 host principali; tetto 4 MB). Endpoint `POST /api/jobs/{id}/ai/cloud/audit` (locale, non invia nulla). UI: due caselle di testo, pulsante «Verifica fughe su questa analisi», elenchi e download. Test: `Words` in `tests/test_cloud.py` (totale 52).
- 50c. **Assistente IA in tre schede** (`assistant()` in app.js: `AI_TABS`): «IA locale» (analisi, domande rapide, consigliate, chat), «IA cloud» (le stesse cose + pannello `anonPanel`: profili, tutti i filtri di `anonymizer.OPTIONS` raggruppati, opzioni numeri, parole sempre/mai, import CSV/TXT, sessioni, anteprima, ultimi invii, verifica fughe, azzera), «Impostazioni» (`aiSettings`: motore predefinito per il resto dell'app, LM Studio + modello + modalità leggera, collegamento al servizio cloud: servizio, modello, chiave, consenso, prova). Le chat sono separate (`state.chats[job:engine]`).
- **Motore per richiesta**: `ai.use("locale"|"cloud"|"")` imposta una `ContextVar`; `ai.use_cloud()` = cloud forzato (se `cloud.ready()`: chiave+consenso) / locale forzato / predefinito (`cloud.active()` = enabled+consenso+chiave). `ai.light()` (funzione, non più la variabile `LIGHT`) è sempre False con il cloud. I thread di lavoro devono richiamare `ai.use(engine)` (vedi `run_ai`). `app.need_engine(engine)`: la scheda cloud non ripiega mai in silenzio sul locale (400 se non configurato). Body di `/chat` e `POST /ai` accettano `engine`; `GET /api/ai?engine=`.
- **Sessioni di anonimizzazione** (`cloud.py`, cartella `cloud_sessions/` accanto a `ai_cloud.json`, esclusa da zip e .gitignore, file chmod 600): la mappatura originale↔falso (`Faker.export_state`) viene salvata in `session_dumps` (cifrata HMAC-CTR+PBKDF2 se c'è una password, che resta solo in memoria in `_passwords`) e ricaricata all'avvio dal motore (`_engine_get`), così i falsi sono gli stessi tra domande, schede e riavvii. `autosave()` dopo ogni anonimizzazione (se cambiata, se `session_auto`), `session_use/save_as/set_password/merge/delete/forget`, `session_for_job` (una sessione `analisi-<id>` per cattura se `per_job`, richiamata da `POST /api/jobs/{id}/ai/cloud/session` quando si apre la scheda). Sessione cifrata senza password in memoria = bloccata: `anon()` solleva errore e non parte nulla. Endpoint: `GET/POST /api/ai/cloud/session` (azioni use|save|password|merge|delete), `POST /api/ai/cloud/reset` (= `forget`), `POST /api/ai/cloud/import` (CSV/TXT → righe `word:`/`name:`/testo, `terms.merge_lines`).
- **Filtri**: `PRESETS` (forense / massima / minima), `GROUPS`, tutte le `OPTIONS` modificabili (`options` unite sopra `FORENSIC`), `num` (decimali, modalità, % di variazione) → `options()["num"]`. Le liste `custom` supportano anche `id:` (modelli matricola).
- Funzioni del progetto originale portate: motore (`Anonymizer`, `Faker`, `verify`), `session_*` (cifratura), `terms` (`parse_table`, `extract_terms`, `format_terms`, `merge_lines`, `id:`), `merge_state`, `duplicates`. Non portate (non servono qui): GUI, `pcap_*` (l'app ha già il suo lettore/Zeek), `batch`, `restore_docs`, `local_ai`, `session_store` su cartelle.
- Test: `Sessions` in `tests/test_cloud.py` (stessi falsi dopo riavvio, sessioni separate/unione/eliminazione, cifratura e blocco, azzera, profili/filtri/numeri/import, motore per richiesta). Totale 58 test.
- 50d. **Assistente IA v5: pannelli ancorabili con colonne reali (static/aiui.js, caricato dopo app.js)**. Barra pulsanti (💬 Chat sempre presente, 💡 Domande, 📊 Dati rapidi, 🧠 Analisi IA, 🛡 Anonimizzazione [solo cloud], ⤢ Ingrandisci, ▦ Disposizione). Modello `L = {rows:{main:[gruppo], bottom:[gruppo]}, bottomH, height, home}`; gruppo = `{tabs:[id], active, size}` = una colonna con le sue schede (`.group`, `.tabstrip`, `.dtab`, menu ⋮: nuova colonna a sinistra/destra, sposta in basso/alto, come scheda nella chat, chiudi). Funzioni: `findPanel`, `detach`, `place(L,id,row,mode,target)` (mode `tab`/`before`/`after`/`new`, max 6 colonne per riga), `togglePanel` (la prima apertura crea una colonna a destra della chat, poi i pannelli si aggiungono come schede), `presetLayout` (destra/sinistra/sotto/colonne/solo). Trascinando una scheda compaiono per ogni colonna tre aree (bordo sinistro = nuova colonna prima, centro = scheda, bordo destro = nuova colonna dopo) e una fascia «In basso»; separatori verticali tra colonne (pesi `fr` = pixel) e orizzontale per la riga in basso. Altezza: adattata alla finestra (`fit`, ridimensionamento finestra), maniglia `.grip` sotto il pannello per cambiarla (`L.height`, doppio clic = automatica), «Ingrandisci» = `.dockwrap.max` a schermo intero (Esc per uscire). Salvataggio: `ui_layout.json` (`GET/PUT /api/ui/layout`, `app.clean_layout` valida e migra il vecchio formato `zones`; escluso da zip/.gitignore) + copia in localStorage. I contenuti dei pannelli si costruiscono una volta per analisi+motore (`panelEl`, cache `state.aiEls`); la chat si ricostruisce a ogni aggiornamento; `analysisEl` si aggiorna da solo. Anonimizzazione = `wizardEl(anonPages())`. I «Dati rapidi» finiscono nella chat come messaggi `role:"info"` non inviati all'IA. Test: `Layout` in tests/test_cloud.py (totale 60).
- 50e. **Controllo prima dell'invio al cloud (cloud.py + aiui.js)**. Opzioni `confirm` (default true) e `log` (default true) in `ai_cloud.json`. `cloud.begin(label)` apre una «richiesta» (ContextVar `_scope`; chiamata in `chat_api` e `run_ai`); in `complete()` dopo l'anonimizzazione `_gate()` calcola `check_outgoing(testo nuovo)` (parole tue ancora in chiaro, valori già sostituiti ricomparsi, seconda scansione `Anonymizer.verify`, elenco sostituzioni vero→falso) e, se `confirm`, BLOCCA il thread (threading.Event, timeout 900 s → «scaduto», nulla inviato) finché l'utente decide. Il primo invio di una richiesta chiede sempre; i passi successivi della stessa conversazione (tool loop) o le chiamate successive di un'analisi partono da soli solo se il testo nuovo non ha avvisi, altrimenti richiedono di nuovo. `cloud.test()` salta la conferma (`skip`). Registro `_log` (60 voci, solo in memoria, contiene anche i valori veri sostituiti), `_pending`. API: `GET /api/ai/cloud/outbox[?light=true]`, `GET /api/ai/cloud/outbox/{id}`, `POST /api/ai/cloud/outbox/{id}` `{action:"approve"|"reject", hide:[parole]}` (hide aggiunge le parole a «da anonimizzare sempre» e annulla), `POST /api/ai/cloud/outbox/clear`; `preview` ora restituisce anche `avvisi/sostituzioni/esito`. UI: poller globale (`pollGate`, 1,5 s) che apre `sendDialog` con testo anonimizzato, avvisi, sostituzioni e pulsanti Invia/Annulla; pulsante «🛡 Controlla» nella chat cloud (anteprima della domanda senza inviare); pannello dock «🛰 Invii» (`outboxEl`, id `outbox` in `PANEL_IDS`) con interruttori e registro espandibile. La pagina «Verifica» dell'anonimizzazione ora ha gli interruttori e la verifica completa dell'analisi (anteprima e ultimi invii spostati nella chat e nel pannello). Test: classe `Gate` in tests/test_cloud.py (totale 66).
- 50f. Rimossa la «Verifica fughe su tutta l'analisi» (lenta su pcap grandi, superata dal controllo prima dell'invio): via `cloud.audit/audit_text`, `app.cloud_corpus`, l'endpoint e il test. La pagina dell'anonimizzazione si chiama ora «Controllo invii» (solo i due interruttori). Nei testi da controllare (`sendDialog`, registro «Invii») `markedEl(text, subs, warns)` evidenzia con `<mark>` colorato per categoria i valori falsi (tooltip = originale) e in rosso i valori ancora in chiaro; `legendEl` mostra la legenda. Correzione dello scorrimento: il registro si ridisegna solo se i dati cambiano (firma JSON) e `dockEl` ricorda `state.scrollPos[pannello]` tra un `draw()` e l'altro (prima ogni ridisegno ricreava `.zonebody` e riportava in cima). Test totali: 65.
- 50g. Intestazione compatta nell'Assistente IA: `draw()` mette la classe `ai-compact` su `body` quando la scheda è «Assistente IA» (titolo e dimensione file su una riga, padding ridotto, stato Zeek/Pacchetti piccolo); `assistant()` mette schede (IA locale/cloud/Impostazioni) e stato del motore sulla stessa riga (`.aihead`). L'area dei pannelli guadagna circa 145 px in altezza (si adatta da sola alla finestra).
- 50h. Ogni nuovo pannello va aggiunto sia a `PANELS` (aiui.js) sia a `PANEL_IDS` (app.py): altrimenti `clean_layout` lo scarta al salvataggio (era successo a `outbox`). Un test (`test_every_panel_of_the_ui_is_savable`) confronta le due liste. Test totali: 66.
- 50i. Due profili di disposizione: `ui_layout.json` = `{"locale": layout, "cloud": layout}`; `GET/PUT /api/ui/layout?engine=locale|cloud`; un vecchio file a profilo unico vale per entrambi (`layout_store`). Client: `state.layouts[engine]`, `loadLayout(engine)`, localStorage `ai-layout-<engine>`; «Ripristina predefinita» agisce solo sul profilo della scheda aperta. Test totali: 67.
- 50j. Riordino delle schede: ogni `.tabstrip` è un'area di rilascio (`moveTab(L,id,g,index)`): si trascina una scheda tra le altre (anche da un altro gruppo) con indicatore `.ins-before/.ins-after`, la rotella scorre la barra in orizzontale, il menu ⋮ ha «Sposta la scheda a sinistra/destra». Le aree di rilascio dell'overlay partono sotto la barra delle schede. Fix testo sovrapposto in «Domande»: la mia classe `.row` della riga di colonne confliggeva con i pulsanti `.row` della lista → rinominata `.drow`; i pulsanti hanno `flex:none`.
- 50k. Conferma per OGNI invio: opzione `confirm_each` (default true). Prima i passi successivi di una richiesta (tool loop: ricerche nei log, dossier host...) partivano da soli se senza avvisi; ora `_gate` chiede per ogni chiamata (`entry.passo` = numero del passo, la finestra mostra «passo N» e solo il testo NUOVO). Il pulsante «Invia anche i prossimi passi» (`decide(..., rest=True)`, `_entry_scope`) li lascia passare per il resto della richiesta, salvo avvisi. Con `confirm_each` spento vale il comportamento precedente. Interruttori in Controllo invii e nel pannello Invii («Ogni passo»). Test totali: 68.
- 50l. Motore IA delle altre sezioni, sempre visibile e impostabile: interruttore «💻 Locale / ☁ Cloud» nell'intestazione (`#engine`, `renderEngine`, `refreshEngine` in aiui.js; stato in `state.aiDefault/cloudReady`; scrive `enabled` con `PUT /api/ai/cloud`, stessa impostazione di Impostazioni → Motore predefinito). Tutti i pulsanti IA fuori dall'Assistente (Chiedi all'IA, Spiega, Cerca con l'IA, Bozza con IA, Conclusione dell'IA) usano `aiText()` e mostrano il motore nell'etichetta. Se il cloud è il motore, anche queste chiamate passano da anonimizzazione e conferma (richiesta senza etichetta = «Funzione dell'app»).
- 50m. Chat: TTL, esito delle connessioni e riferimenti cliccabili. Nuovi strumenti dell'IA (nel dizionario `correlation_tools`, mappati da `ai.TOOL_KEY`; ci sono anche senza log Zeek per il TTL): `analizza_ttl(ip?)` = `app.ttl_stats` legge a campione dal pcap (offset in `pk.packets`, `reader.ip_ttl`) il TTL dei pacchetti inviati da ogni host: valori più comuni, TTL iniziale stimato (32/64/128/255), salti, sistema probabile, anomalie (spoofing/NAT), un pacchetto d'esempio per TTL; stessa tabella nei «Dati rapidi» (`ttl_hosts`, gruppo Pacchetti). `connessioni_host(ip, peer?, esito riuscite|fallite|tutte, porta?)` = `app.connections_of` da zeek_conn: riuscita = handshake completato (SF, S1, S2, S3, RSTO, RSTR), riepilogo riuscite/fallite e righe con uid. Endpoint `GET /api/jobs/{id}/flow/{uid}` (riga di conn.log). Link nelle risposte: `richText()` in aiui.js trasforma `[[flusso:UID]]`, `[[pacchetto:N]]`, `[[payload:UID|P3]]`, `[[host:IP]]`, `[[problema:P3]]` e, in automatico, uid Zeek, «frame N», IPv4 e ID dei problemi noti in chip/link che aprono Pacchetti del flusso (`openFlow`), dettaglio pacchetto (`showPacket`), payload (`showPayload`), dossier host, problema. Solo `textContent`/handler, nessun HTML dal testo dell'IA. Il prompt della chat chiede di citare solo identificativi ricevuti dagli strumenti. Test: classe `Links` (totale 71).
- 50n. Le chat si salvano: `analisi/<id>/chat_locale.json` e `chat_cloud.json` (una per motore, valori veri: restano sul PC, esclusi dallo zip con `analisi/`; si cancellano con l'analisi). `GET/PUT /api/jobs/{id}/chat-history?engine=` (`app.clean_chat` tiene solo campi noti: user/assistant/info, max 200 messaggi). Client: `saveChat` (debounce 300 ms, dopo invio, risposta, dati rapidi, svuota) e `loadChat` (una volta per analisi+motore, in `aiPanel`). Test totali: 72.
- 50o. Correzioni: (1) conflitto CSS in `.step`: la classe dei numeri cerchiati del Perimetro è ora `.stepnum`, `.step` resta la voce spuntabile della roadmap del dossier (prima diventava un cerchio viola); (2) gli strumenti `analizza_ttl` e `connessioni_host` restituiscono testo compatto (`app.ttl_text`, `app.connections_text`) invece di JSON che il limite di caratteri tagliava a metà, cosa che aveva portato un modello a rispondere «]}]}»; (3) in `ai._chat` una risposta senza almeno 3 lettere consecutive è trattata come vuota e si fa l'ultima chiamata «rispondi ora senza strumenti».
- 50p. ARP e ricerca di percorsi web. Nuovo strumento IA `analizza_arp(ip?)` (`app.arp_text`, chiave `arp` in `correlation_tools`, anche senza Zeek): richieste/risposte, IP annunciati da più MAC, MAC che rispondono per più IP, ARP gratuiti, risposte senza richiesta nei 10 s precedenti, MAC dichiarato ≠ MAC Ethernet, con pacchetti d'esempio `[[pacchetto:N]]`; il prompt dice di non cercare «tabelle ARP» (il modello inventava `pk.packets`). Nuove regole: `findings.http_enumeration` (zeek_http: ≥10 URI diversi dallo stesso client sullo stesso server, ≥80% risposte 401/403/404 → «Ricerca di percorsi web nascosti», media; alta con ≥3 percorsi sensibili tipo .git/.ssh/.passwd/_vti_bin/backup o ≥100 URI) e `arp_multi_ip` (un MAC che risponde ARP per ≥4 IP, media). Test totali: 73.
- 50q. Analisi dei file con YARA (opzionale, spenta di default; modulo `yarascan.py`, cartella regole `yara_rules/*.yar|*.yara` anche in sottocartelle, config `yara_config.json` = {enabled, max_mb=64, total_mb=1024}). Tre livelli: (1) elenco file di `zeek_files` (`app.transferred_files`, colonne lette dinamicamente, rischio eseguibile/script/documento/archivio, `GET /api/jobs/{id}/files[?ip=]`), gratis e senza estrarre nulla; (2) `POST /api/jobs/{id}/files/scan/{uid}`: mini pcap del flusso dall'indice (`reader.write_subset`) → `tshark --export-objects` per http, smb, imf, ftp-data, tftp → `yarascan.scan_data` → cartella temporanea SEMPRE cancellata, restano solo nome, dimensione, sha256, tipo (magic), riscontri; (3) `POST/GET/DELETE /api/jobs/{id}/files/scan`: scansione di tutti i flussi con file, in thread con avanzamento. Risultati in `analisi/<id>/yara.json`. Limiti: massimo per file 64 MB (oltre si scansionano comunque i primi 64 MB, `partial=true`, hash del file intero: nessun file saltato in silenzio) e tetto totale 1 GB per scansione (poi i flussi restanti sono segnalati). I riscontri diventano problemi `Y1, Y2…` (categoria «File», gravità dal meta `severity` della regola, default media) uniti in `get_findings` solo se YARA è attivo, con riferimenti cliccabili (`[PMY]\d+` riconosciuto in chat). Regole compilate file per file (`yarascan.compile_rules`, cache per mtime): una regola rotta è segnalata per nome e non blocca le altre; esterne `filename, filepath, extension, filetype, owner`. Strumenti IA `file_trasferiti(ip?)` e `scansiona_file(uid)` (chiavi `file`/`yara` in `correlation_tools`, `ai.TOOL_KEY`): all'IA (anche cloud) vanno solo metadati, mai contenuti dei file; la conferma d'invio resta. API `GET/PUT /api/yara` (stato, regole caricate, errori; PUT richiede `x-pcap-analyzer`). UI: scheda «File» (menu Traffico) con interruttore, limiti, tabella file, «Scansiona» per riga e «Scansiona tutti i file». Dipendenza opzionale: `pip install yara-python`. Test: `tests/test_yara.py` (config, limiti, file parziali, regola rotta, estrazione con tshark, endpoint end-to-end).
