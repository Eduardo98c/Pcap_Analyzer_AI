# Pcap_Analyzer_AI

**Analizzatore forense di traffico di rete, 100% locale.** Carichi un file `.pcap` / `.pcapng` e in un solo
passaggio ottieni **problemi classificati per gravità**, flussi, log Zeek, pacchetti, mappe di rete e report PDF,
con un'**IA locale opzionale** (LM Studio) per approfondire e fare domande. Nessun dato lascia il tuo computer.

![Riepilogo](docs/img/01-riepilogo.png)

> Gli screenshot usano una cattura dimostrativa sintetica (scansione di porte, SYN flood, ARP spoofing,
> credenziali in chiaro, beaconing). Per sviluppatori e altre AI: descrizione tecnica completa in [`CONTEXT.md`](CONTEXT.md).

## Indice
- [Cosa fa](#cosa-fa)
- [Requisiti](#requisiti)
- [Installazione](#installazione)
- [Come si usa](#come-si-usa)
- [Gravità e regole](#gravità-e-regole)
- [IA locale (opzionale)](#ia-locale-opzionale)
- [Velocità di Zeek](#velocità-di-zeek)
- [Configurazione](#configurazione)
- [Sicurezza e privacy](#sicurezza-e-privacy)
- [Problemi comuni](#problemi-comuni)
- [Limiti](#limiti)
- [Test e struttura](#test-e-struttura)
- [Licenza](#licenza)

## Cosa fa
- **Un click:** parsing → problemi → analisi. Appena Zeek ha finito consulti i risultati, mentre l'indice dei pacchetti si completa.
- **Zeek completo** sull'intero file (nessun filtro o limite di righe) e **indice leggero dei pacchetti** (senza payload).
- **Problemi** critici / alti / medi / bassi con spiegazione, azione consigliata ed evidenze.
- **Rilevamenti sui pacchetti** per ciò che Zeek non segnala: smurf, fraggle, ARP spoofing, SYN flood, attacco Land, SYN senza handshake.
- **Grafici e mappe** senza librerie esterne: timeline, host per traffico, servizi, mappa di rete, matrice tra sottoreti, mappa dei MAC (livello 2).
- **Domande rapide** con risposte esatte calcolate in SQL (senza IA) e **assistente IA** con chat che cerca nei log e nei pacchetti.
- **Analisi dei payload** mirata alle sessioni sospette, con password e cookie oscurati.
- **Report PDF:** tecnico (senza IA) e con IA.

## Requisiti
| Cosa | Perché |
|---|---|
| Python **3.11+** (provato fino alla 3.13) | l'app |
| **Docker Desktop** avviato + immagine `zeek/zeek:latest` | esegue Zeek in un container senza rete |
| **Wireshark** (include `tshark`) | dettaglio dei pacchetti e payload |
| **LM Studio** con server attivo *(opzionale)* | analisi e chat con IA |

Funziona su Windows, macOS e Linux; i comandi sotto sono per PowerShell/terminale.

## Installazione
```powershell
# 1. scarica il progetto
git clone https://github.com/Eduardo98c/Pcap_Analyzer_AI.git
cd Pcap_Analyzer_AI

# 2. (consigliato) ambiente virtuale
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate

# 3. dipendenze Python
pip install -r requirements.txt

# 4. immagine di Zeek (Docker Desktop deve essere avviato)
docker pull zeek/zeek:latest

# 5. avvio
python app.py
```
Apri **http://127.0.0.1:8000**. L'app ascolta solo sul tuo computer.

Installa Wireshark da [wireshark.org](https://www.wireshark.org/) (se `tshark` non è nel PATH imposta `TSHARK_PATH`).
Per l'IA installa [LM Studio](https://lmstudio.ai/), carica un modello e avvia il server locale (porta 1234).

**Solo da riga di comando** (senza interfaccia): `python engine.py cattura.pcap` (`--no-zeek` per il solo indice pacchetti).

## Come si usa
1. **+ Nuova analisi** (o trascina il file): parte subito. In alto vedi lo stato di Zeek e dei pacchetti.
2. **Riepilogo:** problemi per gravità, i cinque da guardare per primi, traffico nel tempo, host e porte più attivi.
3. **Problemi:** filtra per gravità; per ogni voce **Vedi le evidenze**, **Analizza payload**, **Chiedi all'IA**.

   ![Problemi](docs/img/02-problemi.png)

4. **Rete:** mappa degli host (nodo più grande = più traffico; colore = gravità; blu = locale, grigio = esterno). Rotella per ingrandire, clic su un nodo per flussi e pacchetti. Sotto, la matrice tra sottoreti /24.

   ![Rete](docs/img/03-rete.png)

5. **Livello 2:** dispositivi per MAC, probabili router e IP privati visti con più MAC (normale oppure ARP spoofing).

   ![Livello 2](docs/img/04-livello2.png)

6. **Flussi / Log Zeek:** tabelle con ricerca e ordinamento; un clic su un flusso apre i suoi pacchetti.

   ![Flussi](docs/img/05-flussi.png)

7. **Pacchetti:** filtro per IP e porta, dettaglio ed esadecimale.

   ![Pacchetti](docs/img/06-pacchetti.png)

8. **Assistente IA:** 32 domande rapide con risposte esatte (senza IA), pulsanti di domande da fare all'IA generati dal tuo pcap, "Analizza con IA" e chat.

   ![Assistente IA](docs/img/07-assistente-ia.png)

9. **Report:** PDF tecnico, oppure con IA dopo l'analisi IA.

Le analisi restano salvate nella barra a sinistra; la ✕ elimina l'analisi e la copia del PCAP.

## Gravità e regole
La gravità **non** la assegna Zeek: la decidono le regole in `findings.py`. Sono euristiche: ogni voce va confermata; le soglie si modificano nel codice.

| Gravità | Esempi |
|---|---|
| Critica | servizio industriale raggiunto da IP pubblico; comandi DNP3 di riavvio/arresto |
| Alta | scansioni di porte e di rete, forza bruta SSH/FTP, credenziali in chiaro, scritture Modbus, eseguibili trasferiti, smurf, ARP spoofing, SYN flood, fraggle, attacco Land |
| Media | Telnet, upload voluminosi, beaconing, DNS sospetto, ICMP flood, tunneling ICMP, scansione ARP, flag TCP anomali |
| Bassa | anomalie `weird.log`, molte risoluzioni DNS inesistenti, avvisi minori |

L'IA e il report non prendono "i primi N" problemi: scelgono uno per *tipo* (scansione, credenziali, smurf…) a rotazione, così non si perdono eventi diversi (`AI_MAX_FINDINGS`, predefinito 12).

## IA locale (opzionale)
- Avvia in LM Studio il server su `http://127.0.0.1:1234` con un modello caricato; il modello si sceglie dal menu nella sezione "Assistente IA".
- Approfondimento opzionale con i **pacchetti reali** (casella "Approfondisci anche con i pacchetti", più lento). "Chiedi all'IA" su un problema allega già log, pacchetti e payload.
- La chat può cercare nei log, nei problemi e nei pacchetti e leggere i payload (serve un modello con tool calling).
- Il testo dell'IA è un aiuto da verificare sulle evidenze, mai una prova. **Senza IA tutto il resto funziona.**
- **Payload:** vengono estratte solo le sessioni collegate al problema; password, cookie e `Authorization` sono oscurati (non garantito); TLS/SSH non sono leggibili; il payload è trattato come dato non fidato.

## Velocità di Zeek
Predefinito: **un solo Zeek, risultati esatti** (~100 s su un pcap da 200 MB). Opzioni:

| Cosa | Come |
|---|---|
| Lavoro in RAM (~7 s più veloce, risultato identico) | `ZEEK_TMPFS=1` (`ZEEK_TMPFS_SIZE`, predefinito 4g) |
| Zeek in parallelo (~2x più veloce) | `ZEEK_PARTS=auto|2|4|8` oppure `--zeek-parts 4` |
| Misurare sul proprio pcap | `python engine.py file.pcap --bench --fast` |
| Verificare l'identità col singolo | `python engine.py file.pcap --zeek-parts 4 --verify` |

Il parallelo può differire di pochissimi record (~1 connessione, qualche weird/DHCP) per i timer interni di Zeek: per un'analisi forense la fedeltà vale più dei secondi, quindi è opzionale. Dettagli e storia delle prove in `CONTEXT.md`.

## Configurazione
| Variabile | Effetto |
|---|---|
| `AI_ENDPOINT` | indirizzo del server LM Studio (default `http://127.0.0.1:1234`) |
| `AI_MODEL` | forza un modello |
| `AI_MAX_FINDINGS` | problemi approfonditi dall'IA/report (default 12) |
| `ZEEK_PARTS`, `ZEEK_TMPFS`, `ZEEK_TMPFS_SIZE` | velocità di Zeek (sopra) |
| `TSHARK_PATH` | percorso di `tshark` se non nel PATH |

## Sicurezza e privacy
- L'app ascolta solo su `127.0.0.1`, non ha autenticazione e rifiuta richieste con host diversi; le azioni che modificano dati richiedono un header interno. **Non esporla in rete.**
- Zeek gira in un container **senza rete**; l'IA è locale. Niente va a servizi esterni.
- I dati stanno in `analisi/<id>/` (copia del PCAP, database, log): contiene dati sensibili, **non condividerla né metterla in un repository**.

## Problemi comuni
| Sintomo | Cosa controllare |
|---|---|
| "Zeek: errore" | Docker Desktop avviato? `docker pull zeek/zeek:latest` eseguito? Leggi l'avviso in alto |
| "tshark non trovato" | installa Wireshark o imposta `TSHARK_PATH` |
| IA "non collegata" | server LM Studio attivo su `:1234` con un modello caricato; riapri la sezione |
| Nessun problema su ICMP/ARP o "Livello 2" in errore | ricarica il PCAP (indice creato da una versione precedente) |
| Errore su pcapng | converti con `editcap -F pcapng` |
| Errori di sintassi / `file_digest` | serve Python 3.11+ |
| Pagina vecchia dopo un aggiornamento | Ctrl+F5 |
| Errore generico | l'interfaccia mostra tipo e messaggio; il terminale stampa la traccia completa |

## Limiti
MAC solo su catture Ethernet (produttore non indicato); le mappe mostrano al massimo 400 collegamenti; nessun riassemblaggio completo dei flussi TCP; i frammenti IP successivi al primo non hanno porte; il dettaglio di un pacchetto è dissezionato isolato; Zeek è single-thread; nessuna firma di malware; IPv6 solo in parte sfruttato nelle regole.

## Test e struttura
```powershell
pip install scapy httpx
python -m unittest discover tests      # oppure: python -m pytest tests
```
Servono `tshark` (e `tcpdump` per i test del filtro parallelo); Zeek e LM Studio vengono simulati.

```
app.py        web app e API          engine.py    Zeek + indice -> DuckDB
reader.py     lettore pcap/pcapng    findings.py  regole e gravità
quick.py      domande rapide         payloads.py  payload di sessione
ai.py         LM Studio, chat        report.py    PDF
static/       interfaccia            tests/       test automatici
docs/img/     screenshot             CONTEXT.md   contesto tecnico completo
```

## Licenza

Questo progetto è distribuito sotto la licenza Apache License 2.0.  Consulta il file [LICENSE](https://github.com/Eduardo98c/Pcap_Analyzer_AI/blob/main/LICENSE) per i dettagli completi.
