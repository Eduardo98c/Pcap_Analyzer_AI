# Pcap_Analyzer_AI

Richiede Python 3.10+, Wireshark (tshark) e Docker Desktop avviato.

    docker pull zeek/zeek:latest
    pip install -r requirements.txt
    python app.py            # poi apri http://127.0.0.1:8000

Da riga di comando: `python engine.py cattura.pcap` (`--no-zeek` per il solo indice).

Ogni analisi sta in `analisi/<id>/`, compresa una copia del PCAP: eliminala dal pulsante ✕.
L'app ascolta solo su 127.0.0.1 e non ha autenticazione.

Limiti: pcapng con blocchi senza orario non supportati; i frammenti IP successivi al primo
non hanno porte nell'indice; il dettaglio di un pacchetto è dissezionato isolato (niente
riassemblaggio).

Test: `pip install scapy httpx` poi `python -m unittest discover tests` (richiede tshark).

## Problemi, IA e report

- **Problemi:** regole in `findings.py` sui log Zeek (la gravità la assegnano loro, non Zeek). Soglie modificabili lì.
- **IA (opzionale):** server di LM Studio su `http://127.0.0.1:1234` (variabile `AI_ENDPOINT` per cambiarlo,
  `AI_MODEL` per scegliere il modello). L'analisi approfondisce i primi 8 problemi per gravità. La chat può
  cercare nei log se il modello supporta il tool calling. Password e cookie non vengono inviati nelle righe di log.
- **Report PDF:** tecnico (senza IA) e con IA.
