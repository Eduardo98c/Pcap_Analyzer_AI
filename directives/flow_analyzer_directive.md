# Direttiva: Flow Analyzer (Zeek & Suricata Engine)

## Obiettivo
Eseguire un'analisi approfondita a livello di flusso di rete (Network Traffic Analysis - NTA) e Network Intrusion Detection (NIDS) su file PCAP/PCAPNG, orchestrando strumenti containerizzati Docker di livello enterprise (**Zeek** e **Suricata**). Identificare pattern di connessione, anomalie di protocollo, scansioni, tentativi di intrusione e correlare i risultati per la visualizzazione interattiva e la sintesi avanzata tramite IA locale.

## Architettura a 3 Livelli

- **Livello 1 (Direttiva)**: Questa SOP (`directives/flow_analyzer_directive.md`).
- **Livello 2 (Orchestrazione)**: Backend FastAPI (`backend/main.py`) che gestisce endpoint REST:
  - `/analyze` (con `level: "flow"` o `"smart"`)
  - `/analyze/{file_id}/flows`, `/analyze/{file_id}/flow_anomalies`
  - `/analyze/{file_id}/download_slice` (estrazione e download binario file PCAP ritagliato)
  - `/analyze/{file_id}/alert_ai_context` (estrazione pacchetti grezzi e prompt forense arricchito per la chat IA)
- **Livello 3 (Esecuzione)**:
  - `execution/fast_pipeline.py`: Motore ad altissime prestazioni Zeek con buffer in RAM e filtro SF.
  - `execution/pcap_slicer.py`: Slicer PCAP deterministico tramite Tshark, estrazione pacchetti mirati e builder prompt forense.
  - `execution/flow_analyzer.py`: Motore legacy Suricata + Zeek.

## Strumenti e Container Docker

| Strumento | Immagine Docker | Ruolo | Log Estratti |
|-----------|-----------------|-------|--------------|
| **Zeek** | `zeek/zeek:latest` | Network Security Monitoring (NSM), ispezione di protocollo, stati di connessione, anomalie comportamentali | `conn.log`, `weird.log`, `notice.log`, `dns.log`, `http.log`, `ssl.log`, `pe.log`, `files.log` |
| **Suricata** | `jasonish/suricata:latest` | Signature & Heuristic NIDS/IPS, anomaly detection su flussi e layer applicativo | `eve.json` (event_type: alert, anomaly, flow, fileinfo) |

## Input
- **File PCAP/PCAPNG**: Percorso assoluto o relativo in `.tmp/uploads/{file_id}.{ext}`
- **Opzioni**:
  - `file_id`: Identificativo univoco del file
  - `max_flows`: Massimo numero di flussi da restituire in prima istanza (default: 1000)

## Esecuzione Dettagliata

1. **Verifica Ambiente Docker**:
   - `docker info` per accertare che il daemon Docker sia attivo.
   - Presenza o pull automatico di `zeek/zeek:latest` e `jasonish/suricata:latest`.
2. **Isolamento Workspace Temporaneo**:
   - Creazione directory dedicata: `.tmp/flow_analysis/{file_id}/`
   - Montaggio volume docker con binding di percorso Windows compatibile.
3. **Esecuzione Zeek**:
   - Esecuzione `zeek -r <pcap> LogAscii::use_json=T`
   - Generazione file log JSON strutturati.
4. **Esecuzione Suricata**:
   - Esecuzione `suricata -r <pcap> -l <output_dir>`
   - Generazione `eve.json` strutturato.
5. **Normalizzazione & Correlazione Dati**:
   - Estrazione flussi TCP/UDP/ICMP con calcolo stati:
     - `SF`: Connessione completata con successo (SYN + FIN)
     - `S0`: Tentativo di connessione senza risposta (possibile scanning / host unreachable)
     - `REJ`: Connessione rifiutata (RST ricevuto da destinazione)
     - `RSTO` / `RSTR`: Reset di connessione (interruzione anomala)
   - Estrazione anomalie:
     - Eventi `weird` di Zeek (violazioni di specifica RFC, sequenze TCP errate)
     - Eventi `notice` di Zeek (scansioni, certificati non validi)
     - Eventi `alert` e `anomaly` di Suricata (firme IDS, anomalie di decodifica)
     - File estratti / PE executables rilevati nei flussi
   - Calcolo indicatori sintetici (Threat Index, Totale Flussi, Ratio Anomalo).
6. **Integrazione IA**:
   - Formattazione `ai_flow_summary` contenente la panoramica esecutiva e i dettagli forensi.
   - Iniezione nel prompt di `/ai/analyze` per consentire alla chat di rispondere con consapevolezza degli eventi Zeek e Suricata.

## Output JSON

```json
{
  "file_id": "...",
  "total_flows": 142,
  "flow_states": { "SF": 98, "S0": 34, "REJ": 10 },
  "anomalies_count": 8,
  "top_talkers": [ ... ],
  "services": { "dns": 45, "http": 20, "ssl": 15 },
  "anomalies": [
    {
      "id": "anom-1",
      "source": "zeek_weird",
      "severity": "medium",
      "title": "bad_TCP_checksum",
      "src_ip": "10.0.0.1",
      "dst_ip": "10.0.0.2",
      "details": "..."
    }
  ],
  "flows": [ ... ],
  "ai_flow_summary": "..."
}
```

## Casi Limite & Resilienza
- **Docker non avviato**: Ritorno di un errore esplicito e informativo con istruzioni chiare per l'utente, senza crash del backend.
- **File PCAP senza flussi o pacchetti**: Generazione di un report vuoto pulito ("Nessun flusso rilevato").
- **PCAP di grandi dimensioni**: Parsing streaming riga per riga di `conn.log` ed `eve.json` per mantenere il consumo di memoria costante.
