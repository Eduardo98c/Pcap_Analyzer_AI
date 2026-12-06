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
- **Rilevamenti sui pacchetti** per ciò che Zeek non segnala (smurf, ARP spoofing, SYN flood...).
- **Analisi dei payload mirata** alle sessioni sospette, con indicatori e oscuramento di password e cookie.
- **Assistente IA** con chat che può cercare nei log e leggere i payload.
- **Report PDF**: tecnico (senza IA) e con IA.

## Requisiti
| Cosa | Perché |
|---|---|
| Python 3.10 o superiore | l'app |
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
3. **Problemi:** filtra per gravità. Per ogni voce: **Vedi le evidenze**, **Analizza payload**, **Chiedi all'IA**.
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
| Sintomo | Cosa controllare |
|---|---|
| "Zeek: errore" | Docker Desktop avviato? `docker pull zeek/zeek:latest` eseguito? Leggi l'avviso mostrato in alto |
| "tshark non trovato" | installa Wireshark o imposta `TSHARK_PATH` |
| IA "non collegata" | server LM Studio attivo su `:1234` con un modello caricato; riapri la sezione |
| Nessun problema su ICMP/ARP | ricarica il PCAP (indice creato da una versione precedente) |
| Errore su pcapng | blocchi obsoleti/senza orario non supportati: converti con `editcap -F pcapng` |
| `hashlib`/sintassi | serve Python 3.10 o superiore |
| Pagina vecchia dopo un aggiornamento | Ctrl+F5 |

## Limiti
Nessun riassemblaggio completo dei flussi TCP; i frammenti IP successivi al primo non hanno porte; il dettaglio di un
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
