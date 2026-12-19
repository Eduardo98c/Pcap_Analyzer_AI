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
- [Autotest completo](#autotest-completo-selftestpy)
- [Modalità a livelli](#modalità-a-livelli-alternativa-a-completa)
- [Velocità di Zeek](#velocità-di-zeek)
- [Configurazione](#configurazione)
- [Sicurezza e privacy](#sicurezza-e-privacy)
- [Problemi comuni](#problemi-comuni)
- [File e YARA](#file-e-yara-opzionale)
- [Limiti](#limiti)
- [Test e struttura](#test-e-struttura)
- [Licenza](#licenza)

## Cosa fa
- **Un click:** parsing → problemi → analisi. Appena Zeek ha finito consulti i risultati, mentre l'indice dei pacchetti si completa.
- **Zeek completo** sull'intero file (nessun filtro o limite di righe) e **indice leggero dei pacchetti** (senza payload).
- **Problemi** critici / alti / medi / bassi con spiegazione, azione consigliata ed evidenze.
- **Valutazione dei problemi:** segna ogni problema come *confermato*, *falso positivo* o *da verificare* e aggiungi una nota. I falsi positivi escono dai conteggi, dall'IA e dalle mappe; stato e note finiscono nel PDF.
- **Perimetro e host fidati (liste globali):** dichiari quali IP/reti sono tuoi. Ogni connessione è classificata *inbound* (parte da fuori verso di te), *outbound* (parte da un tuo IP), *interna* o *esterna*; le regole (servizio industriale esposto, invio voluminoso, beaconing) usano il tuo perimetro, e i problemi di un host fidato (es. il tuo scanner) sono messi da parte. Salvando, tutto si ricalcola subito senza rifare Zeek.
- **Cronologia di un host:** tutto ciò che un IP ha fatto in ordine di tempo (connessioni, DNS, HTTP, TLS, SSH, FTP, anomalie, problemi), con riepilogo di byte, porte e pacchetti.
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

   **Valutazione:** in ogni problema, in fondo, scegli *Confermato / Falso positivo / Da verificare* e scrivi una nota, poi *Salva valutazione*. Con i filtri sopra la lista passi da *Attivi* a *Da valutare*, *Confermati*, *Da verificare* o *Falsi positivi*. La valutazione resta legata al problema anche se rianalizzi lo stesso file, ed è salvata in `analisi/<id>/triage.json`.

   Con **Applica a tutti i simili** la stessa valutazione vale per tutti i problemi dello stesso tipo (di default, solo della stessa sorgente).

   ![Valutazione dei problemi](docs/img/02b-falsi-positivi.png)

4. **Rete:** mappa degli host (nodo più grande = più traffico; colore = gravità; blu = locale, grigio = esterno). Rotella per ingrandire, clic su un nodo per flussi e pacchetti. Sotto, la matrice tra sottoreti /24.

   ![Rete](docs/img/03-rete.png)

5. **Host:** scrivi un IP, oppure clicca un indirizzo in Problemi ("Host 192.168.1.12"), nella mappa di Rete ("Cronologia host") o in una tabella di Flussi/Log. Vedi il riepilogo (connessioni in uscita/entrata, byte, porte contattate e offerte, pacchetti, MAC, problemi collegati) e sotto la cronologia unita in ordine di tempo, con filtri per tipo, ordine inverso e paginazione. Clic su un evento per aprire i suoi pacchetti, su "Altro host" per spostarti su quell'IP.

   ![Cronologia di un host](docs/img/09b-host-timeline.png)

6. **Livello 2:** dispositivi per MAC, probabili router e IP privati visti con più MAC (normale oppure ARP spoofing).

   ![Livello 2](docs/img/04-livello2.png)

7. **Log Zeek:** (i flussi sono il log «conn (flussi)», quello mostrato di default; gli altri log si scelgono dal menu a tendina) tabelle con ricerca e ordinamento; un clic su un flusso apre i suoi pacchetti, un clic su un IP la cronologia di quell'host. Nei Flussi puoi filtrare per direzione (inbound, outbound, interne, esterne, incerta) e vedi la colonna `direzione`.

   ![Flussi](docs/img/05-flussi.png)

8. **Pacchetti:** filtro per IP e porta, dettaglio ed esadecimale.

   ![Pacchetti](docs/img/06-pacchetti.png)

9. **Assistente IA:** 32 domande rapide con risposte esatte (senza IA), pulsanti di domande da fare all'IA generati dal tuo pcap, "Analizza con IA" e chat.

   ![Assistente IA](docs/img/07-assistente-ia.png)

10. **Perimetro:** due liste, una riga per voce: `192.168.1.0/24  uffici` (IP o rete CIDR, nome facoltativo). *I miei IP e reti* definiscono "mio"; *Host fidati* sono IP i cui problemi (come sorgente) non devono contare. **Salva e rianalizza** applica subito le liste; sotto vedi quante connessioni risultano inbound/outbound/interne/esterne.

    ![Perimetro](docs/img/10-perimetro.png)

    Regole: perimetro vuoto = reti private standard come "mie". Perimetro impostato = "mio" è solo ciò che è in lista e "esterno" tutto il resto (esclusi loopback, link-local, multicast, broadcast): una rete privata non elencata conta come esterna. Il verso è quello del primo pacchetto visto; le connessioni TCP che non iniziano con un SYN (cattura partita a metà) sono marcate *incerte* (`?`) perché il verso potrebbe essere invertito. Le liste sono globali (`settings.json` accanto all'app, escluso dal repository) e il PDF riporta il perimetro usato.

11. **Fascicolo e dossier host:** una mappa dell'indagine costruita dai problemi attivi, senza IA. Elenca gli *attori* con un ruolo calcolato (attaccante probabile, sospetto, bersaglio, coinvolto; lo puoi correggere), le *fasi* in cui compaiono (ricognizione → accesso → controllo e dati → impatto), i gruppi di host con lo stesso comportamento e una *roadmap* di passi da verificare da spuntare. Un clic su un IP apre il **dossier**: chi è, cosa ha fatto in ordine di tempo, chi ha contattato e chi lo ha contattato (riuscite/fallite), payload dei casi più gravi, prove salvate, prossimi passi e, con l'IA, una conclusione scritta a partire da questi dati. Con **Aggiungi al fascicolo** salvi risposte dell'IA, analisi dei payload e note: la chat le conosce, ricorda le ultime domande e può chiedere da sola il dossier di un host.

    ![Fascicolo](docs/img/11-fascicolo.png)

    **Problemi non rilevati.** Se le regole non segnalano nulla (per esempio un tunnel ICMP), nella scheda **Problemi** trovi in cima il riquadro *Segnala un problema non rilevato*: indichi i due host (e facoltativamente protocollo e porta), premi *Bozza automatica* (conteggi di pacchetti e byte, senza IA) o *Bozza con IA* (legge anche il payload), correggi il testo e salvi. Il problema compare come `M1`, `M2`… tra i Problemi, si valuta come gli altri ed entra nel fascicolo e nel report. Il payload si legge anche per le conversazioni **ICMP** (frammenti ricomposti) da *Leggi il payload*, o dai Pacchetti con *Payload della conversazione*.

    Puoi segnalare anche traffico **senza indirizzi IP**: basta indicare uno o due **MAC** (interfacce di rete); la bozza usa i conteggi dei pacchetti, e dai Pacchetti puoi filtrare per MAC A/MAC B.

    ![Segnala un problema](docs/img/13-segnala-problema.png)

12. **Wi-Fi (802.11):** le catture Wi-Fi (anche con radiotap) hanno una scheda **Wi-Fi** con le reti viste (SSID, BSSID, canale, sicurezza, cifrari, PMF, WPS) e nei Problemi, categoria Wi-Fi: reti aperte o WEP, cifratura **TKIP**, WPS attivo, access point che rispondono a molti SSID (Karma), SSID duplicati con sicurezza diversa (evil twin), raffiche di **deautenticazione** e **handshake WPA** catturati. I MAC sono usabili ovunque (filtri Pacchetti, problemi manuali). Zeek non analizza 802.11: queste regole usano l'indice dei pacchetti.

    ![Wi-Fi](docs/img/14-wifi.png)

13. **Comodità:** ciò che scrivi (modulo del problema, note, note di valutazione) resta anche se cambi scheda o ricarichi la pagina; tema chiaro/scuro automatico.
    ![Dossier host](docs/img/12-dossier-host.png)

    **Regole di valutazione di gruppo:** in un problema, «Salva come regola» applica stato e nota a tutti i problemi dello stesso tipo (o solo a una sorgente, o alla sua rete /24), anche nelle analisi future. Si gestiscono in *Perimetro*; la valutazione manuale su un singolo problema prevale. Il fascicolo (`caso.json`) è per analisi; le regole (`valutazioni.json`) sono globali e restano fuori dal repository.

14. **Report:** PDF tecnico, oppure con IA dopo l'analisi IA. Include la tabella delle valutazioni, note dell'analista, il fascicolo (attori, ruoli, prove salvate) e l'elenco dei falsi positivi scartati.

Le analisi restano salvate nella barra a sinistra; la ✕ elimina l'analisi e la copia del PCAP.

## Gravità e regole
La gravità **non** la assegna Zeek: la decidono le regole in `findings.py`. Sono euristiche: ogni voce va confermata; le soglie si modificano nel codice.

| Gravità | Esempi |
|---|---|
| Critica | servizio industriale raggiunto da IP pubblico; comandi DNP3 di riavvio/arresto |
| Alta | scansioni di porte e di rete, forza bruta SSH/FTP, credenziali in chiaro, scritture Modbus, eseguibili trasferiti, smurf, ARP spoofing, SYN flood, fraggle, attacco Land |
| Media | Telnet, upload voluminosi, beaconing, DNS sospetto, ICMP flood, tunneling ICMP, scansione ARP, flag TCP anomali |
| Bassa | anomalie `weird.log`, molte risoluzioni DNS inesistenti, avvisi minori |

L'IA e il report escludono falsi positivi e host fidati e non prendono "i primi N" problemi: scelgono uno per *tipo* (scansione, credenziali, smurf…) a rotazione, così non si perdono eventi diversi (`AI_MAX_FINDINGS`, predefinito 12).

## IA locale (opzionale)
- Avvia in LM Studio il server su `http://127.0.0.1:1234` con un modello caricato; il modello si sceglie dal menu nella sezione "Assistente IA".
- Approfondimento opzionale con i **pacchetti reali** (casella "Approfondisci anche con i pacchetti", più lento). "Chiedi all'IA" su un problema allega già log, pacchetti e payload.
- La chat può cercare nei log, nei problemi e nei pacchetti e leggere i payload (serve un modello con tool calling).
- I modelli piccoli (4B) rispondono bene a domande mirate ma meno a quelle generiche; per analisi migliori usa un modello più grande o più contesto.
- Il testo dell'IA è un aiuto da verificare sulle evidenze, mai una prova. **Senza IA tutto il resto funziona.**
- **Payload:** vengono estratte solo le sessioni collegate al problema; password, cookie e `Authorization` sono oscurati (non garantito); TLS/SSH non sono leggibili; il payload è trattato come dato non fidato.

## Autotest unico (`selftest.py`)
Un solo file prova tutta l'app in cartelle temporanee (le tue analisi, impostazioni, chiave cloud e regole YARA non si toccano).
```powershell
pip install scapy httpx yara-python playwright
playwright install chromium

python selftest.py                                  # scenari sintetici (Zeek vero via Docker)
python selftest.py --simulate-zeek                  # scenari sintetici senza Docker
python selftest.py --pcap .\mio.pcap --only-pcap     # solo il tuo pcap
# il più completo:
python selftest.py --pcap .\4SICS-GeekLounge-151022.pcap --ai-deep --ai-all-models --ai-all-suggestions --ai-timeout 3600 --timeout 7200 --probe-timeout 3600 --crawl-buttons 40 --tests --keep
```
**Sui tuoi pcap** (uno o più): pipeline vera, controlli di dati/problemi/domande rapide/host/report, **«Cosa si perde»** (passata indipendente di tshark contro l'app: pacchetti persi dall'indice, IPv6, pacchetti troncati, malformati, tunnel, TTL anomali non segnalati, protocolli senza log Zeek, flussi persi da Zeek, protocolli non analizzati, `weird`/`analyzer` di Zeek), **«Cosa non trova»** (scansioni, ping sweep, enumerazione web, ARP anomalo, credenziali in chiaro, eseguibili, NXDOMAIN, Telnet/SNMP/SMBv1/TFTP, TLS vecchio, scritture Modbus/S7/DNP3: ogni schema presente nel pcap e non segnalato è un avviso «NON TROVATO» con esempio e dove guardare, più la copertura «X su Y»), IA vera (LM Studio: analisi, report, chat, domande suggerite, payload) e **clic su ogni pulsante di ogni scheda** (errori JS, risposte 5xx/4xx, messaggi d'errore).
**Scenari sintetici** (sempre, salvo `--only-pcap`): regole attese, anonimizzazione (nessun dato vero verso il cloud), conferma d'invio, instradamento IA locale/cloud, YARA, sicurezza, prestazioni (100.000 host), interfaccia.
Opzioni: `--no-ai --real-ai --ai-deep --ai-all-models --ai-all-suggestions --ai-timeout --no-ui --no-base --no-loss --no-blindspots --no-crawl --tests --probe-timeout --crawl-buttons --timeout --keep --out` (`--help` per l'elenco).
Risultato: `selftest_report/report.md` (+ `report.json`, `ai_risposte.md`, `screens/`). **Invia `report.md` a Claude.**

## Modalità a livelli (alternativa a «completa»)
Alla creazione dell'analisi, il selettore sotto «Nuova analisi» offre **due modalità**: *completa* (come sempre: Zeek + indice, tutto automatico) e *a livelli*. Il selettore vale per i **nuovi** file; per un file già caricato usa il pulsante **«Passa a …»** accanto ai chip di stato in alto (il pcap non va reinviato; indice, Zeek e livelli calcolati si rifanno, valutazioni e fascicolo restano). Nella modalità a livelli **non si carica nulla** finché non lo chiedi tu.

- **Livelli** (scheda «Livelli»): L2 (MAC, tipo frame, VLAN, ARP, Wi-Fi), L3 (IP, protocollo, TTL, ICMP), L4 (porte, flag TCP, flussi), L7 (lunghezza payload, primi 64 byte, hash, entropia, attacchi web; il payload intero si legge a richiesta). Ogni livello legge **tutti i pacchetti** (nessun campionamento) con il lettore interno, senza strumenti esterni. Si caricano da soli, in qualsiasi ordine, con stima di tempo e dimensione prima; si scaricano quando vuoi.
- **Memoria:** il misuratore mostra RAM usata dall'app, tetto (di default 60% della RAM del PC; `LAYERS_MEM_LIMIT_MB` per cambiarlo) e dati su disco. Se un caricamento supera il tetto l'app avvisa e chiede conferma. «Persistente» per livello/strumento: i dati non persistenti vengono scartati al prossimo avvio. *Nota onesta:* i dati sono file DuckDB nella cartella dell'analisi, scartati al riavvio se non persistenti (la RAM pura richiederebbe un RAM disk). «Esporta in Parquet» per usarli con Grafana, Superset, Python.
- **Strumenti opzionali** sopra i livelli, su tutto o su un sottoinsieme (host, intervallo di tempo): **Zeek** (preset «completo» o «flussi», più leggero), **tshark** (tabella `tshark_pkts`), **Suricata** (Docker, `suricata_alerts`). Quelli non adatti o non disponibili sono disattivati con il motivo.
- **Regole non eseguite:** una regola che richiede dati non caricati è elencata in «Problemi» come *non eseguita*; mai un falso «nessun problema».
- **Grafici:** sezione con sottoschede L2, L3, L4, L7; in L2 c'è anche la mappa dei dispositivi (MAC), in L3 la mappa degli host (IP) e la tabella del TTL per host (stessi grafici della modalità completa dove i dati ci sono, altrimenti un messaggio su cosa caricare).
- **Payload:** si leggono a gradini (primi 1.500 caratteri, poi 8.000, 40.000, 200.000, fino a «tutto»): «Carica altri dati» e «Carica tutto» valgono ovunque si apra un payload (problemi, pacchetti, conversazioni, fascicolo). I blocchi base64 trovati si decodificano con «Decodifica base64» (testo o binario con anteprima esadecimale); credenziali e intestazioni di autenticazione restano oscurate.
- **Pattern (comportamenti nel tempo, in entrambe le modalità):** linea del tempo di tutto il traffico con una riga complessiva e una corsia per host; ogni tratto colorato è un *episodio* (es. «molti SYN e poi RST», raffica ICMP, scansione di porte/host, smurf, flag anomali, ARP scan…). Lo stesso comportamento ripetuto nel tempo o da host diversi dà più tratti dello stesso colore; clic sul tratto = dettagli e pacchetti dell'episodio. 16 regole incluse, soglie e finestre modificabili con «Usa come modello», regole tue senza SQL. Una regola gira solo se i livelli che richiede sono caricati. In modalità a livelli restano anche le «Ripetizioni a cadenza»: regole di comportamento ripetuto (beaconing, scansioni ripetute, DNS/SNI periodici, URI/User-Agent/payload su più host…), grafico a sovrapposizione e mappa host × pattern; puoi creare regole tue (dichiarative: sorgente, chiave, modalità, soglia; niente SQL libero).
- **IA:** vede solo i dati caricati. Strumenti in più: `catalogo_dati`, `cerca_nei_livelli` (IP, MAC, porta, flag, protocollo o testo in tutti i livelli caricati, senza SQL), `riassunto_livello`, `interroga_dati` (solo SELECT), `leggi_pacchetto`, `cerca_nei_payload`. Anonimizzazione e conferma d'invio del cloud invariate.
- **Non verificato dagli autori:** Zeek con preset «flussi», Suricata e prestazioni su pcap da centinaia di MB (provati solo su pcap sintetici e senza Docker). Il test qui sotto serve anche a questo.

### Autotest della modalità a livelli (`selftest_livelli.py`)
```powershell
python selftest_livelli.py                      # pcap sintetico (Zeek simulato se manca Docker)
python selftest_livelli.py --pcap .\4SICS-GeekLounge-151022.pcap --tests --keep
python selftest_livelli.py --pcap .\mio.pcap --suricata --crawl-buttons 40 --probe-timeout 3600
```
Gruppi: Modalità, Livelli (righe = pacchetti di tshark, TTL identici), Memoria (tetto, scarico), Catalogo, Regole non eseguite, Strumenti (tshark per host, Zeek, Suricata con `--suricata`), IA (solo dati caricati, query sicure, payload, anonimizzazione cloud), **Equivalenza** (tabella `packets` e problemi identici tra modalità completa e a livelli), Grafici, Pattern, Persistenza (Parquet, riavvio), Sicurezza, Prestazioni, Interfaccia (Playwright + clic su ogni pulsante), «Cosa si perde» / «Cosa non trova» sul tuo pcap. Opzioni: `--no-ui --no-crawl --no-ai --no-loss --no-blindspots --no-equivalence --real-ai --only-pcap --timeout --out`. Risultato in `selftest_livelli_report/report.md`: **invia `report.md` a Claude.**

### Caricamento del file
Quando scegli un pcap compare una barra con percentuale, MB/s e tempo residuo. L'invio è una copia dal browser all'app (su disco locale dipende dalla velocità del disco); per cartelle di rete o chiavette conviene copiare prima il file in locale.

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
| IA: «poco contesto» / errore 400 | in LM Studio aumenta la *Context Length* del modello (almeno 8192, meglio 16384+); l'app riprova da sola con meno dati |
| IA "non collegata" | server LM Studio attivo su `:1234` con un modello caricato; riapri la sezione |
| Nessun problema su ICMP/ARP o "Livello 2" in errore | ricarica il PCAP (indice creato da una versione precedente) |
| Errore su pcapng | converti con `editcap -F pcapng` |
| Errori di sintassi / `file_digest` | serve Python 3.11+ |
| Pagina vecchia dopo un aggiornamento | Ctrl+F5 |
| Errore generico | l'interfaccia mostra tipo e messaggio; il terminale stampa la traccia completa |

## Assistente IA: locale, cloud e impostazioni
La pagina **Assistente IA** ha tre schede:
- **IA locale**: analisi, domande rapide, domande consigliate e chat con LM Studio.
- **IA cloud**: le stesse funzioni con **Gemini, Claude, GPT** (o servizi compatibili OpenAI) e la tua chiave API, più tutta la gestione dell'anonimizzazione.
- **Impostazioni**: motore predefinito per il resto dell'app, modello e modalità leggera di LM Studio, collegamento al servizio cloud (servizio, modello, chiave, consenso, prova).

Con l'IA cloud ogni richiesta viene prima anonimizzata: IP, MAC, email, nomi, host, password e token diventano valori falsi ma coerenti, e la risposta torna ai valori veri (anche negli strumenti che l'IA chiede di eseguire: le ricerche nei log girano sempre in locale). È spenta di default, si attiva con chiave e consenso esplicito, e se l'anonimizzazione fallisce non viene inviato nulla. La chiave sta solo in `ai_cloud.json` (non nello zip).

In alto, in ogni sezione, l'interruttore **💻 Locale / ☁ Cloud** sceglie il motore delle funzioni fuori dall'Assistente («Chiedi all'IA», «Spiega», bozze, conclusioni sugli host): i pulsanti riportano il motore in uso nell'etichetta, e con il cloud i dati escono anonimizzati con la conferma prima dell'invio. Nell'Assistente IA l'intestazione si riduce a una riga per lasciare più spazio ai pannelli. I pannelli si dispongono come in un editor di codice: la barra in alto apre **Chat, Domande, Dati rapidi, Analisi IA** e (nel cloud) **Anonimizzazione** accanto alla chat, senza finestre da aprire e chiudere. Trascina la scheda di un pannello sul bordo sinistro o destro di una colonna per creare una **nuova colonna** accanto, al centro di una colonna per unirla come scheda, in fondo per metterla in una fascia in basso; Per cambiare l'ordine delle schede trascinale a destra o a sinistra tra le altre (o usa «Sposta la scheda a sinistra/destra» nel menu ⋮); il menu fa anche il resto senza trascinare. I separatori si trascinano per ridimensionare le colonne; l'altezza si adatta alla finestra, si cambia con la maniglia sotto i pannelli (doppio clic = automatica) e «⤢ Ingrandisci» porta tutto a schermo intero (Esc per uscire). «Disposizione» offre schemi pronti (pannelli a destra, a sinistra, sotto la chat, ogni pannello in una colonna, solo chat). La disposizione si salva da sola (`ui_layout.json`) ed è separata per «IA locale» e «IA cloud» e vale anche dopo un riavvio. Nelle risposte della chat, flussi, pacchetti, payload, host e problemi citati diventano **link cliccabili** (uid del flusso → pacchetti del flusso, «frame N» → dettaglio del pacchetto, 📄 payload, IP → dossier, P3 → problema). L'IA ha anche strumenti per l'**ARP** (risposte anomale, spoofing, MAC con più IP), per il **TTL** (sistema probabile, salti, IP falsificati; anche tra i Dati rapidi) e per l'elenco delle **connessioni riuscite o fallite** di un host. Le chat (IA locale e IA cloud, una per analisi) si salvano sul PC nella cartella dell'analisi e ci sono ancora alla riapertura; «Svuota chat» le cancella. I «Dati rapidi» compaiono nella chat come tabelle (non vanno all'IA finché non premi «Fai commentare all'IA»). **Controllo prima dell'invio (IA cloud).** Ogni richiesta al cloud si ferma e mostra una finestra con il testo già anonimizzato, gli avvisi su eventuali dati rimasti in chiaro (parole tue, valori ricomparsi, dati riconoscibili) e l'elenco delle sostituzioni: parte solo se premi «Invia» (per ogni avviso puoi scegliere «Nascondi sempre e annulla»). Una domanda può generare più invii (l'IA cerca nei log, negli host…): la conferma si ripete per ogni passo, con il solo testo nuovo; «Invia anche i prossimi passi» li lascia passare per il resto della richiesta (si ferma comunque se trova avvisi). Chi preferisce può chiedere conferma solo per il primo passo spegnendo «Ogni passo». Il pulsante «🛡 Controlla» accanto a «Invia» mostra in anticipo la domanda anonimizzata senza inviare nulla; il pannello «🛰 Invii» tiene il registro degli invii (solo in memoria). Conferma e registro si disattivano dal pannello o da Anonimizzazione → Verifica. L'anonimizzazione ha cinque pagine: Stato, Cosa nascondere, Parole tue, Sessione, Verifica. Nella scheda IA cloud trovi:
- **Filtri**: profili pronti (Forense, Massima privacy, Minima), tutti i filtri a spunta (persone, rete, segreti, identificativi, date e numeri, segnaposto al posto dei falsi) e le opzioni dei numeri.
- **Parole sempre anonimizzate / mai toccate** (anche da CSV/TXT), con `word:`, `name:`, `id:` (matricole) e `regex:`.
- **Sessione**: la mappatura dato vero ↔ falso viene salvata, quindi domande fatte in momenti diversi, anche dopo un riavvio, vedono gli stessi falsi e l'IA ha un contesto unico (la chat inoltre rimanda ogni volta la cronologia recente). Puoi avere una sessione per ogni analisi, salvarla con nome, proteggerla con password, unirne due o eliminarla. I file stanno in `cloud_sessions/` (esclusa dallo zip) e contengono i dati veri: proteggila se il PC è condiviso.
- **Controlli**: conferma prima di ogni invio, «🛡 Controlla» nella chat e registro «🛰 Invii» (vedi sotto).

Escono comunque porte, protocolli, quantità, orari e il testo dei payload: l'anonimizzazione è a regole e non è perfetta. Usala solo su catture che puoi condividere con il servizio scelto. Il servizio può costare e ha limiti di richieste.

### Parole da anonimizzare sempre
Nella scheda «Motore IA» puoi elencare (una per riga) nomi di aziende, persone, progetti, host interni o codici da anonimizzare **sempre**, anche dentro i payload (`word:` = solo parola intera, `name:` = sostituita con un nome di persona, `regex:` = espressione regolare), e le parole da **non toccare mai**. Le liste e le opzioni si salvano.

Per controllare cosa non viene coperto, usa la finestra di conferma che compare prima di ogni invio: i valori censurati sono evidenziati con un colore per categoria (passando il mouse vedi l'originale) e i dati rimasti in chiaro in rosso. Con «Nascondi sempre e annulla» li aggiungi alle parole sempre anonimizzate.

## File e YARA (opzionale)
La scheda **Traffico → File** elenca i file trasferiti (da `files.log` di Zeek) con tipo, dimensione e hash, mettendo in testa eseguibili, script, documenti e archivi. L'analisi con YARA è **spenta di default**: attivala nella stessa scheda (serve `pip install yara-python`).
- Quando la chiedi, l'app estrae i file di un flusso dal pcap (HTTP, SMB, email, FTP, TFTP) con `tshark`, li scansiona con le regole in `yara_rules/` e **cancella subito i file estratti**: restano solo nome, dimensione, hash e regole scattate.
- **Limiti**: 64 MB per file (i malware tipici pesano meno di 5 MB; oltre il limite si scansionano comunque i primi 64 MB e il file è segnato «parziale», con hash del file intero) e 1 GB totale per scansione. Modificabili nella scheda.
- Aggiungi le tue regole come file `.yar`/`.yara` in `yara_rules/` (anche in sottocartelle); una regola con errori viene segnalata e non blocca le altre. Nel blocco `meta` puoi mettere `description` e `severity` (critica|alta|media|bassa|info).
- **Selezione delle regole**: nella card «Regole YARA» (scheda File) vedi tutte le regole della cartella, raggruppate per file; con il filtro (nome, descrizione, gravità) e i pulsanti «Seleziona/Deseleziona visibili», «Tutte», «Nessuna» scegli quali usare, poi «Salva selezione»: la scelta resta salvata. Puoi anche caricare nuovi file `.yar` (si salvano solo se compilano) ed eliminarli. Disattivare una regola toglie anche i problemi `Y…` già generati.
- I riscontri compaiono tra i **Problemi** (id `Y1`, `Y2`…) e nel fascicolo. L'IA può chiedere i file con `file_trasferiti` e scansionare un flusso con `scansiona_file`; all'IA cloud non vanno mai i contenuti dei file.
- **Windows Defender**: se l'antivirus blocca la lettura di un file estratto (tipico del file di prova EICAR o di un malware vero), l'app non va in errore: segnala il file come «Bloccato_dal_sistema» (gravità alta, nessun hash). Il nome del file, se Zeek non lo scrive in `files.log`, si ricava dall'indirizzo richiesto in `http.log`.

## Catture molto grandi di host
Pcap con centinaia di migliaia di indirizzi diversi (ping a IP casuali, scansioni massive) si caricano senza bloccare l'app. La regola «Ping verso N indirizzi diversi» segnala le ricognizioni ICMP e i flood con sorgenti falsificate.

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
selftest.py   autotest unico (sintetico + tuoi pcap)
selftest_livelli.py  autotest della modalità a livelli
layers.py  livelli, strumenti, memoria  layers_api.py  API dei livelli
charts_layers.py  grafici per livello   patterns.py  pattern comportamentali
quick.py      domande rapide     triage.py    valutazione problemi
settings.py   perimetro, host fidati  groups.py    regole di gruppo
fascicolo.py  attori, ruoli, prove   dossier.py   dossier host
timeline.py   cronologia host           payloads.py  payload di sessione
ai.py         IA (LM Studio o cloud), chat
yarascan.py   file trasferiti e YARA   yara_rules/  regole .yar
cloud.py      IA cloud anonimizzata  anonymizer.py  motore di anonimizzazione        report.py    PDF
static/       interfaccia            tests/       test automatici
docs/img/     screenshot             CONTEXT.md   contesto tecnico completo
```

## Licenza

Questo progetto è distribuito sotto la licenza Apache License 2.0.  Consulta il file [LICENSE](https://github.com/Eduardo98c/Pcap_Analyzer_AI/blob/main/LICENSE) per i dettagli completi.

## Dossier per MAC e Wi-Fi
Oltre agli IP, il dossier si apre anche per un indirizzo MAC o BSSID (dal Fascicolo, dai pacchetti o dall'assistente IA): traffico di livello 2, IP visti con quel MAC, MAC vicini, reti Wi-Fi annunciate, client, deautenticazioni/EAPOL e problemi collegati.

## Altre novità recenti
Liste e soglie del Perimetro salvate nel browser mentre si scrive; soglia minima delle scansioni configurabile con severità che tiene conto di porte, host e tentativi; analisi IA e aggiunta al fascicolo dal dettaglio del pacchetto; pulsante «Chiudi» sempre visibile e chiusura con clic esterno; file statici sempre ricaricati (niente cache vecchia).

## Protocolli industriali e timeline interattiva
- Il Riepilogo ha una scheda **Protocolli industriali** (Modbus, S7, EtherNet/IP, DNP3, BACnet, OPC UA, IEC 104 e altri): connessioni, byte, client/server e quante connessioni sono state riconosciute da Zeek o solo dedotte dalla porta. I grafici dei servizi mostrano numeri assoluti anche per le fette minuscole.
- La **timeline** è interattiva: trascina per ingrandire, doppio clic per tornare, passa il mouse per i valori, dividi per servizio/protocollo/stato, scala logaritmica, filtro per host, e vedi i problemi sull'asse del tempo. Dall'intervallo scelto puoi aprire problemi, log Zeek e pacchetti dello stesso periodo.

## Navigazione
In alto compare il pulsante **← Indietro** (anche Alt+← o il tasto indietro del mouse/browser): torna alla schermata precedente con filtri, dossier aperto e posizione di scorrimento, senza dover riselezionare la sezione.

## Diagnostica del traffico non riconosciuto
Nel Riepilogo, «Traffico non riconosciuto → Esegui la diagnostica» mostra quanto del traffico senza servizio Zeek è solo scansione/tentativi e quanto ha dati veri, con porte, sorgenti e log di protocollo prodotti da Zeek. Il rapporto si copia con un clic.

## Cosa è questa porta?
Nella scheda dei protocolli industriali e nella diagnostica del traffico non riconosciuto il pulsante **Cosa è?** mostra nome e descrizione della porta (elenco integrato, o registro IANA se lo scarichi con un clic), link di ricerca da aprire nel browser e una spiegazione dell'IA locale basata sui numeri della cattura. L'app non fa ricerche su internet da sola.

## Modalità leggera dell'IA
Su un PC senza scheda video: Assistente IA → «Modalità leggera». Prompt più corti, risposte brevi, meno passaggi e attesa fino a 30 minuti per risposta. Consigliati modelli piccoli (granite-4.0-h-tiny, 1-3B). In alternativa, usa l'IA di un altro PC con `AI_ENDPOINT=http://IP-DEL-PC:1234`.

## Scansioni in uscita
In Perimetro puoi scegliere come trattare le «scansioni» che partono da un tuo IP verso soli bersagli esterni (spesso servizi bloccati, non scanner): come le altre, gravità ridotta di un livello (predefinito) oppure non segnalarle. Gli «Host fidati» escludono del tutto un IP.

## Perimetro: come impostarlo
La pagina **Perimetro** ha quattro elenchi (uno per riga, `IP o rete  nome`, `#` per commenti):
1. **I miei IP e reti** – ciò che è tuo.
2. **Server raggiungibili da fuori** – `IP  80,443  nome` (porte facoltative). Se l'elenco non è vuoto, le sessioni dall'esterno verso IP/porte non elencati diventano problemi «Esposizione».
3. **Host che escono verso internet** – non vengono mai segnalati come scanner se provano solo bersagli esterni.
4. **Scanner autorizzati e host fidati** – i loro problemi vengono messi da parte.

Sotto ogni elenco compaiono suggerimenti ricavati dall'analisi (clic per aggiungere). «Salva e rianalizza» ricalcola subito i problemi senza rifare Zeek.

## Rilevamento attacchi web
Dai payload delle richieste (URI, intestazioni, corpo POST) l'app segnala tentativi di **XSS, SQL injection, path traversal, command injection, Log4Shell/JNDI, Shellshock, SSRF, webshell/codice PHP, template injection, XXE** , la **esfiltrazione di cookie nell'URL** (segno di un XSS già eseguito) e user-agent di strumenti offensivi (sqlmap, nikto…), nella categoria «Attacchi web». Il rilevamento dice che c'è un tentativo, non che sia riuscito: controlla la risposta del server. Vale solo per HTTP in chiaro; le analisi già salvate vengono aggiornate da sole alla prima apertura dei Problemi.

## Report e analisi IA con correlazione
- **Incidenti**: i problemi che coinvolgono gli stessi host sono raggruppati in un incidente con cronologia unica (problemi, log Zeek, richieste con attacchi web, connessioni fra gli host), ruoli, fasi, fatti calcolati dai log e azioni consigliate. Compare nel report **anche senza IA**, insieme a panoramica della cattura e collegamenti (pivot, più sorgenti verso un bersaglio, ecc.).
- **Analisi IA**: ricostruisce ogni incidente con questi dati, poi spiega i problemi principali con i problemi collegati e infine scrive la sintesi per il responsabile.
- **Chat**: può correlare tutto con `ricostruisci`, `cronologia` e `cerca_ovunque` (log, problemi, payload web).

## Cerca problemi non rilevati
In **Problemi** la scheda «Cerca problemi non rilevati» fa cercare all'app (e, se vuoi, all'IA) le conversazioni che le regole non hanno segnalato: molti dati verso l'esterno, porte insolite, User-Agent da strumento, DNS casuali, certificati non validi, sessioni lunghissime. Per ciascuna prepara una bozza di problema (gravità, categoria, spiegazione, cosa fare) e il motivo per cui è stata scelta. Tu confermi, modifichi o scarti: nulla viene salvato senza il tuo consenso. Le conferme diventano problemi M1, M2… come quelli inseriti a mano.

### Nota sulla taratura dei problemi
I rilevamenti ripetitivi sono raggruppati (un problema per sorgente e tipo di attacco web, un riepilogo unico per le anomalie Zeek, ICMP e TTL raggruppati per sorgente) e quelli poco significativi hanno importanza bassa. La scansione YARA dei file funziona anche in modalità a livelli con il solo livello 3 (i pacchetti del flusso sono cercati per indirizzi IP).

### Zeek e livelli
In modalità a livelli Zeek lavora solo su ciò che hai caricato: senza il livello 7 produce soltanto i log di connessione («solo flussi»); con L7 caricato è disponibile la preimpostazione «completo».

### Pattern «singolari»
Oltre alla cadenza regolare, i pattern cercano comportamenti strani condivisi da più IP o ripetuti: stessa porta di origine fissa, stessa porta insolita contattata da molti host, flussi con la stessa «forma», ICMP insoliti o periodici, stessa stringa d'attacco web da più sorgenti, stesse anomalie Zeek, URI HTTP periodici, stesso inizio di payload. Si possono aggiungere regole proprie con le stesse fonti.

### Sequenze di comportamenti
Nella pagina Pattern, ogni comportamento (raffica di SYN, scansione di porte, ping sweep, attacco web…) ha una lettera. Quando un host (o più host) compie la stessa successione di comportamenti più volte, compare una **sequenza** con codice (`Q-XXXX`), formula (`S → P → D`) e nome modificabile. Nel grafico «Durata del traffico» ogni occorrenza è una parentesi sotto la riga dell'host con il codice; un clic le evidenzia tutte. L'assistente IA può leggerle con lo strumento `sequenze_comportamenti`.

### Problemi raggruppati
In Problemi i problemi dello stesso tipo (da 3 in su) sono in una tendina con l'elenco completo sotto, ordinato per gravità.

### Sequenze insolite e ricorrenti
Le sequenze sono divise in **insolite** (contengono un passaggio raro rispetto al resto della cattura, o eventi rari come un host che compare tardi o una porta quasi mai usata) e **ricorrenti** (schemi che si ripetono, con cicli e frammenti riuniti). Ogni sequenza ha una frase in italiano, la sigla (P1… / I1…) e, se insolita, il motivo. Due grafici: «Dove si ripetono le sequenze» (una riga per sequenza) e «Comportamenti per host», che si apre sulla finestra con attività; la barra «Tutto il periodo» si trascina per cambiare finestra.

### Grafici comportamentali
Passando il mouse su un tratto o una riga, la barra in alto mostra subito di cosa si tratta (clic per fissarlo). Gli host sono paginati (10–500 per pagina). Puoi escludere host (campo IP o ✕), sequenze (✕) e pattern (legenda) per dare risalto al resto; i chip permettono di ripristinarli. Le descrizioni delle sequenze sono in una tendina chiusa in fondo alla pagina.

### Payload e protocolli senza Zeek (modalità a livelli)
Con il livello 7 caricato il payload di una conversazione TCP/UDP si ricostruisce direttamente dai pacchetti, anche se Zeek non è stato applicato. Nella pagina Pacchetti il filtro «servizio» offre anche i protocolli riconosciuti dal contenuto (http, ssh, ftp, smtp, smb…) usando solo L7. Riconoscono solo ciò che è leggibile all'inizio del pacchetto: il traffico cifrato o binario resta distinguibile solo per porta o con Zeek.

### Pacchetti: protocolli
La pagina Pacchetti ha due elenchi separati: i protocolli trovati con la scansione normale (porte e contenuto del livello 7) e, solo se Zeek è presente, quelli classificati da Zeek. La colonna «Protocollo L7» mostra il protocollo letto dal contenuto; con «?» è dedotto solo dalla porta.
