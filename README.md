# Pcap_Analyzer_AI

Analizzatore forense di traffico di rete **locale**: carichi un file `.pcap`/`.pcapng`, l'app lo analizza in un
solo passaggio e ti mostra **problemi classificati per gravità**, flussi, log e pacchetti, con un'**IA locale
opzionale** (LM Studio) per approfondire e due tipi di **report PDF**. Niente viene inviato a servizi esterni.

> Per sviluppatori e altre AI: la descrizione tecnica completa è in `CONTEXT.md`.

## Cosa fa
- **Un click:** parsing -> problemi -> analisi. Appena Zeek ha finito puoi già consultare i risultati, mentre
  l'indice dei pacchetti si completa.
- **Zeek completo** su tutto il file (nessun filtro e nessun limite di righe) e **indice leggero dei pacchetti**
  (senza payload) per aprire in un attimo una singola sessione.
- **Problemi** critici/alti/medi/bassi, ciascuno con spiegazione, azione consigliata ed evidenze.
- **Grafici e mappe** senza librerie esterne: timeline con byte e problemi, host per traffico, servizi, istogrammi, mappa degli host, matrice tra sottoreti e mappa dei MAC.
- **Rilevamenti sui pacchetti** per ciò che Zeek non segnala (smurf, ARP spoofing, SYN flood...).
- **Analisi dei payload mirata** alle sessioni sospette, con indicatori e oscuramento di password e cookie.
- **Assistente IA** con chat che può cercare nei log e leggere i payload.
- **Report PDF**: tecnico (senza IA) e con IA.

## Requisiti
| Cosa | Perché |
|---|---|
| Python 3.11 o superiore (provato fino alla 3.13; 3.14 e 3.15 beta funzionano nei test) | l'app |
| Docker Desktop **avviato** + immagine `zeek/zeek:latest` | esegue Zeek |
| Wireshark (include `tshark`) | dettaglio dei pacchetti e payload |
| LM Studio con server attivo (opzionale) | analisi e chat con IA |

## Installazione
```powershell
docker pull zeek/zeek:latest
pip install -r requirements.txt
python app.py
```
Poi apri **http://127.0.0.1:8000** (porta fissa, ascolta solo sul tuo computer).
Da riga di comando, senza interfaccia: `python engine.py cattura.pcap` (`--no-zeek` per il solo indice pacchetti).

## Come si usa
1. **+ Nuova analisi** (o trascina il file): parte subito. In alto vedi lo stato di Zeek e dei pacchetti.
2. **Riepilogo:** numero di problemi per gravità, i cinque da guardare per primi, connessioni nel tempo, host e porte più attivi.
2b. **Grafici del Riepilogo:** traffico nel tempo (connessioni o byte, con sotto i periodi in cui ci sono problemi), host con più byte inviati/ricevuti, servizi e protocolli, durata e dimensione delle connessioni.
3. **Problemi:** filtra per gravità. Per ogni voce: **Vedi le evidenze**, **Analizza payload**, **Chiedi all'IA**.
3b. **Rete:** mappa degli host (più grande il nodo, più traffico; colore = gravità del problema, blu = rete locale, grigio = esterno). Rotella per ingrandire, trascina per spostarti, clic su un nodo per flussi, pacchetti o "solo i vicini". Sotto, la matrice tra sottoreti /24.
3c. **Livello 2:** mappa dei dispositivi per MAC, con i probabili router (MAC con molti IP) e l'elenco degli IP privati visti con più MAC (può essere normale o ARP spoofing).
4. **Flussi / Log Zeek:** tabelle con ricerca (tutte le parole devono comparire) e ordinamento. Un clic su un flusso apre i suoi pacchetti.
5. **Pacchetti:** filtra per IP e porta; un clic su un pacchetto mostra il dettaglio e l'esadecimale.
6. **Assistente IA:** "Analizza con IA" produce sintesi e approfondimenti; sotto c'è la chat.
7. **Report:** scarica il PDF tecnico, oppure quello con IA dopo aver eseguito l'analisi IA.

Le analisi restano salvate nella barra a sinistra; la ✕ elimina l'analisi e la copia del PCAP.

## Gravità e regole
La gravità **non** la assegna Zeek: la decidono le regole in `findings.py`. Sono euristiche, quindi ogni voce va confermata.
Le soglie sono stime e si modificano nel codice.

| Gravità | Esempi |
|---|---|
| Critica | servizio industriale raggiunto da IP pubblico; comandi DNP3 di riavvio/arresto |
| Alta | scansioni di porte e di rete, forza bruta SSH/FTP, credenziali in chiaro, scritture Modbus, eseguibili trasferiti, **smurf**, **ARP spoofing**, **SYN flood**, fraggle |
| Media | Telnet, upload voluminosi, connessioni periodiche (beaconing), DNS sospetto, ICMP flood, tunneling ICMP, scansione ARP, flag TCP anomali |
| Bassa | anomalie `weird.log`, molte risoluzioni DNS inesistenti, avvisi minori |

Le regole sui pacchetti usano l'indice, quindi i PCAP analizzati con versioni precedenti vanno **ricaricati**
(l'app lo segnala tra gli avvisi). Lo smurf si riconosce dallo schema delle risposte: se nella cattura mancano, non compare.

## IA locale (opzionale)
- Avvia in LM Studio il server su `http://127.0.0.1:1234` con un modello caricato.
- Variabili d'ambiente: `AI_ENDPOINT` (altro indirizzo), `AI_MODEL` (modello da usare).
- L'analisi approfondisce **i primi 8 problemi** per gravità, uno per volta, e poi scrive una sintesi.
- La chat può cercare nei log e leggere i payload se il modello supporta il tool calling; altrimenti risponde sui
  problemi noti. Scrivere "payload di P3" allega comunque l'estratto.
- Il testo dell'IA è un aiuto da verificare sulle evidenze, mai una prova.
- Senza IA tutto il resto funziona.

## Zeek in parallelo (velocità, opzionale)

**Predefinito: un solo Zeek, risultati esatti.** Il parallelo è opzionale (`ZEEK_PARTS=4` o `--zeek-parts 4`):
sul 4SICS ha dato tempi molto variabili (da 1,9x a 1,2x più veloce) e restano differenze minime e non
spiegate rispetto a Zeek singolo (1 flusso in più, 1 weird in più, 3 righe dhcp in più). Per un'analisi
forense la fedeltà vale più dei secondi guadagnati; usalo solo se ti serve velocità e accetti l'approssimazione.

Su file grandi Zeek parte in più processi nello stesso container (di norma 4): ognuno legge il pcap e
tiene solo una parte delle coppie di IP (filtro BPF simmetrico, i due versi di un flusso restano insieme).
I log vengono poi uniti. Sotto i 50 MB resta un solo Zeek.

| Cosa | Come |
|---|---|
| Attivare il parallelo | variabile `ZEEK_PARTS` (`1` predefinito, `auto`, `2`, `4`, `8`) oppure `python engine.py file.pcap --zeek-parts 4` |
| **Tornare a Zeek singolo** | non impostare nulla, oppure `ZEEK_PARTS=1`; in alternativa ripristina lo zip `Pcap_Analyzer_AI_prima_del_parallelo.zip` |
| Controllare che i risultati siano identici | `python engine.py file.pcap --zeek-parts 4 --verify` (va usato col parallelo acceso: rilancia Zeek singolo, confronta i conteggi e, se ci sono flussi diversi, mostra i loro pacchetti con tshark) |
| Fallback automatico | se il parallelo fallisce o trova coppie di IP duplicate tra le parti, usa Zeek singolo e crea `analisi/.zeek_parallel_off` (cancellalo per riprovare) |

Accorgimenti per non frammentare né duplicare: il traffico DHCP va tutto nella parte 0 (altrimenti la
transazione client/server verrebbe spezzata) e i certificati x509 duplicati tra le parti vengono eliminati.
Anche il traffico con tag VLAN segue la stessa parte di quello senza tag (un flusso visto con e senza tag
si spezzava: era la causa probabile di "conn +1" e "weird +1"). Se `--verify` trova ancora differenze,
elenca i flussi diversi: mandameli. Il marker `.zeek_parallel_off` si crea solo per incoerenze dei dati
(coppie di IP in più parti), non per un errore qualsiasi.

Lo stato mostra "N parti" accanto al tempo di Zeek. Nota: le parti usano più CPU e RAM; in Docker Desktop
controlla le risorse assegnate (Settings > Resources). Non verificato con Zeek reale nel mio ambiente:
esegui `--verify` sul tuo pcap (attesi sul 4SICS: conn 942,954, dns 32,817).

### Risultato del bench sul 4SICS (209 MB) e correzione

| Variante | Tempo totale | Esito |
|---|---|---|
| singolo (riferimento) | 108 s | esatto |
| singolo con RAM (`ZEEK_TMPFS=1`) | 101 s | identico (guadagno ~7 s) |
| parallelo 2 | 60 s | 1 flusso, 1 weird e 1 dhcp in più |
| parallelo 4 | 47 s | idem, dhcp 10 invece di 7 |

Il flusso doppio c'era anche con 2 parti e il dhcp cambiava col numero di parti: significa che alcuni pacchetti
non arrivavano nella parte giusta. Causa probabile: incapsulamenti (doppia VLAN, MPLS, PPPoE, tunnel) che il vecchio
filtro non riconosceva. Ora il filtro legge gli IP con offset assoluti per ogni incapsulamento (senza tag, VLAN,
QinQ, PPPoE, MPLS) e manda nella parte 0 DHCP e tunnel (GRE, IP-in-IP, 6in4, VXLAN, Teredo, GTP). Verificato con
tcpdump su pacchetti sintetici; da riverificare sul tuo pcap con `--bench`, che ora, se trova differenze, stampa
anche lo stack dei protocolli (`frame.protocols`) dei pacchetti coinvolti.

### Seconda ipotesi: i timer di Zeek (`ZEEK_TIMERS=1`)

Dopo il secondo bench il flusso doppio c'era ancora (con 2 e con 4 parti) e i weird salivano con le parti: quindi
non erano pacchetti instradati male. Ipotesi attuale: Zeek, per predefinito, fa scadere al massimo 300 timer per
pacchetto (`max_timer_expires`). Con ~940.000 connessioni si crea un arretrato: una connessione vecchia resta "viva"
più del dovuto e una nuova SYN con la stessa quaterna (porta riusata) viene fusa con quella. Il conteggio dipende
quindi dal carico del processo, e anche lo Zeek singolo non è un riferimento assoluto. `ZEEK_TIMERS=1` toglie il
limite (`max_timer_expires=1000000`), rendendo il comportamento deterministico anche nelle parti.
`--bench` ora prova: [0] singolo standard, [1] singolo con timer completi (confrontato con [0]: mostra quanto cambia
il riferimento), [2] e [3] parallelo 2 e 4 con timer completi (confrontati con [1]). Se [2]/[3] risultano IDENTICI
a [1], il parallelo diventa esatto rispetto a un riferimento ben definito. Se Zeek non accetta l'opzione, la
variante risulta FALLITA con il messaggio. Rimosse le porte UDP dei tunnel dal filtro (peggioravano i weird).

### Velocizzare Zeek senza perdere esattezza: `--bench`

I semafori non servono: i dati "sfalsati" non sono una gara tra processi, ma dipendono dal fatto che Zeek tiene
stato (DHCP, certificati, flussi tunnelizzati...) e dividere il pcap in parti lo spezza. Per decidere con numeri
sul tuo pcap: `python engine.py file.pcap --bench` esegue in sequenza Zeek singolo (riferimento), singolo con
lavoro in RAM (`ZEEK_TMPFS=1`), parallelo 2 e 4, e per ognuno stampa tempi e se il risultato è IDENTICO al
riferimento (altrimenti elenca i flussi diversi). Servono alcuni minuti. `ZEEK_TMPFS_SIZE` (predefinito 4g) regola
la RAM usata. Usa poi la variante che risulta più veloce *e* identica.

## Byte nei grafici

I volumi usano i byte IP realmente visti (`orig_ip_bytes`/`resp_ip_bytes` di Zeek), non `orig_bytes`/`resp_bytes`:
questi derivano dai numeri di sequenza TCP e con buchi o valori anomali possono gonfiarsi di GB (su un pcap
da 200 MB mostravano 145 GB). Lo stesso vale per la regola "invio voluminoso". L'istogramma delle durate
include la colonna "senza durata" (connessioni mai risposte).

## Cambiare modello in LM Studio

Nella sezione "Assistente IA" c'è un menu per scegliere il modello (la scelta resta nel browser); l'elenco
viene riletto da LM Studio a ogni apertura e dà la precedenza ai modelli caricati. Il nome del modello non
viene più tenuto in memoria dall'app: era la causa delle risposte "evento non trovato" dopo il cambio.
La chat ha anche lo strumento `cerca_problemi` (cerca per nome tra i problemi, es. "smurf") e la ricerca nei
log è tollerante (nome tabella con o senza `zeek_`, una sola parola basta). Variabile `AI_MODEL` per forzarlo.

## Nuove regole e analisi IA più completa

- **Attacco Land** (sorgente = destinazione, stesse porte) e **raffica di SYN senza handshake** (anche poche
  centinaia di SYN, non solo i flood da 1000+): regole sui pacchetti, quindi servono l'indice pronto. Il loopback
  127.0.0.1 è ignorato.
- **Varietà**: l'IA e il report non prendono più "i primi N" per gravità. Si sceglie un problema per ogni
  *tipo* (scansione di porte, credenziali in chiaro, smurf...), poi il secondo di ognuno, e così via
  (`AI_MAX_FINDINGS`, predefinito 12). La sintesi riceve anche il riepilogo di tutti i tipi con i conteggi e il
  PDF ha una tabella "Tipi di problema"; oltre 200 problemi l'elenco è variato allo stesso modo.
- **Approfondimento con i pacchetti (opzionale)**: nella sezione "Assistente IA" la casella "Approfondisci anche
  con i pacchetti" aggiunge a ogni problema i pacchetti reali (primi 12) e i payload anche per gravità media/bassa.
  È più lento. Nella chat l'IA ha lo strumento `cerca_pacchetti` (IP, peer, porta, protocollo).

## Domande rapide

Nella sezione "Assistente IA" ci sono pulsanti con risposte **esatte, calcolate con SQL e senza IA**:
host con più traffico, connessioni più pesanti/lunghe, porte e servizi più usati, destinazioni esterne, host con
più connessioni fallite, domini DNS e NXDOMAIN, pagine/user agent/errori HTTP, server TLS, SSH, funzioni Modbus,
anomalie weird, tipi di file, utenti FTP (mai le password). Compaiono solo quelle per cui il pcap ha i log
necessari. "Fai commentare all'IA" copia il risultato nella chat.
Anche la chat usa queste risposte (strumento `statistiche`) e riceve l'elenco reale di tabelle e colonne:
prima il modello inventava campi (`src_ip`, `dest_domain`, finestre temporali) e prometteva query che l'app non sa fare.

## Assistente IA: domande rapide e "Chiedi all'IA"

- **Domande rapide** (32, senza IA, raggruppate in Traffico / DNS e web / Sicurezza / Industriale / Pacchetti): ora
  includono 14 domande sull'indice pacchetti (protocolli, flag TCP, chi invia più SYN, ICMP, ARP, MAC, broadcast,
  pacchetti più grandi, minuti più trafficati...), così funzionano anche quando Zeek ha pochi log.
- **Domande da fare all'IA**: pulsanti generati in base al pcap (problemi presenti, protocolli trovati, host più
  attivo). Un clic invia la domanda subito; quelle su un problema allegano le prove.
- **Chiedi all'IA** nella scheda di un problema ora invia subito la domanda e allega automaticamente log, riepilogo e
  campione dei pacchetti e payload di quel problema (prima compilava solo la bozza e l'IA vedeva solo i log:
  la casella "Approfondisci con i pacchetti" valeva solo per l'analisi globale, che resta opzionale).
- Mentre l'IA risponde i pulsanti sono disattivati e compare "Sto analizzando log e pacchetti…".

## Payload
"Analizza payload" estrae **solo** le sessioni collegate (fino a 3 per problema, 3000 pacchetti, 64 KB per direzione) e
mostra testo leggibile, indicatori (comandi shell, SQL injection, eseguibili, base64, entropia alta...) e, per
Modbus/DNP3, funzione e registri. Password, cookie e intestazioni `Authorization` vengono oscurati, ma l'oscuramento
**non è garantito**. Il traffico TLS/SSH non è leggibile. Un payload può contenere testo scritto per ingannare l'IA:
l'app lo tratta come dato non fidato.

## Report PDF
- **Tecnico:** problemi per gravità, evidenze, statistiche e limiti. Non usa l'IA.
- **Con IA:** aggiunge sintesi e approfondimenti del modello, marcati come generati.

## Dove stanno i dati
`analisi/<id>/` accanto all'app: copia del PCAP, stato, database DuckDB e log Zeek grezzi. Eliminare l'analisi dalla
✕ cancella tutto. Zeek gira in un container senza rete.

## Sicurezza
L'app ascolta solo su `127.0.0.1`, non ha autenticazione e rifiuta richieste con host diversi. Le azioni che modificano
dati richiedono un header interno, per impedire che altri siti aprano richieste verso localhost. Non esporla in rete.
I PCAP contengono dati sensibili: la cartella `analisi/` non va condivisa né messa in un repository.

## Problemi comuni

| Sintomo | Causa e rimedio |
|---|---|
| "Internal Server Error" al primo clic su una domanda all'IA, poi funziona | Era una gara: più richieste insieme (domande rapide, suggerimenti, chat) collegavano l'indice pacchetti due volte ("database with name pk already exists"). Corretto: accesso serializzato e collegamento sempre staccato dopo l'uso |
| Errore generico dall'app | Ora l'interfaccia mostra tipo e messaggio dell'errore e il terminale stampa la traccia completa: se capita, mandami quelle righe |
| Sintomo | Cosa controllare |
|---|---|
| "Zeek: errore" | Docker Desktop avviato? `docker pull zeek/zeek:latest` eseguito? Leggi l'avviso mostrato in alto |
| "tshark non trovato" | installa Wireshark o imposta `TSHARK_PATH` |
| IA "non collegata" | server LM Studio attivo su `:1234` con un modello caricato; riapri la sezione |
| Nessun problema su ICMP/ARP, o "Livello 2" dà errore | ricarica il PCAP (indice creato da una versione precedente, senza ICMP/ARP/MAC) |
| Errore su pcapng | blocchi obsoleti/senza orario non supportati: converti con `editcap -F pcapng` |
| `file_digest`/errori di sintassi | serve Python 3.11 o superiore |
| Pagina vecchia dopo un aggiornamento | Ctrl+F5 |

## Limiti
I MAC compaiono solo nelle catture Ethernet; il produttore del MAC non è indicato. Le mappe mostrano al massimo 400 collegamenti. Nessun riassemblaggio completo dei flussi TCP; i frammenti IP successivi al primo non hanno porte; il dettaglio di un
pacchetto è dissezionato isolato; Zeek è single-thread (103 s sul file di prova da 2,2 milioni di pacchetti); le regole non hanno
firme di malware; IPv6 solo in parte sfruttato nelle regole.

## Test
```powershell
pip install scapy httpx
python -m unittest discover tests
```
Richiedono tshark; Zeek e LM Studio vengono simulati.

## Struttura
```
app.py        web app e API          engine.py    Zeek + indice -> DuckDB
reader.py     lettore pcap/pcapng    findings.py  regole e gravità
payloads.py   payload di sessione    ai.py        LM Studio, chat
report.py     PDF                    static/      interfaccia
tests/        test automatici        CONTEXT.md   contesto tecnico completo
```
## Licenza

Questo progetto è distribuito sotto la licenza Apache License 2.0. Consulta il file [LICENSE](https://github.com/Eduardo98c/
Pcap_Analyzer_AI/blob/main/LICENSE) per i dettagli completi.

