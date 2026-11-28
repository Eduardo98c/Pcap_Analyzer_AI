# Direttiva: Pcap Analyzer

## Obiettivo
Analizzare file PCAP estraendo informazioni forensi a livelli L2/L4/L7, identificare host attivi,
correlare sessioni TCP e generare report assistiti da IA.

## Architettura Dati
- **Indicizzazione**: Creazione automatica di indici invertiti (IP, Porte, Protocolli) per lookup O(1).
- **AI Query Engine**: Motore di query preimpostate per analisi mirate senza saturare il contesto.

## Pipeline Unificata ad Alta Performance (execution/fast_pipeline.py)

### Obiettivo Temporale
- File 200MB: analisi completa < 60 secondi
- File 20GB: statistiche globali < 5s, campione < 30s, Zeek (se non in cache) < 90s

### Fasi Parallele
| Fase | Strumento | Tempo Atteso | Output |
|------|-----------|-------------|--------|
| 1 | capinfos + tshark -qz | < 5s | Statistiche globali, conteggio pacchetti |
| 2a | tshark (smart filter) | < 30s | Campione 5000 pacchetti |
| 2b | Zeek Docker | < 90s | Flussi, anomalie, conn_state |
| 3 | Python | < 2s | AI context unificato |

### Streaming SSE
Endpoint: GET /analyze/stream/{file_id}
Emette eventi progressivi:
- progress - aggiornamenti stato
- stats - statistiche globali (Fase 1, < 5s anche per 20GB)
- packets - campione pacchetti (Fase 2a)
- zeek - flussi e anomalie Zeek (Fase 2b)
- ai_context - contesto AI pronto per la chat
- done - completato con riepilogo tempi

### Cache Zeek su Disco
- Risultato salvato in .tmp/flow_analysis/{file_id}/flow_analysis_result.json
- Rianalisi dello stesso file: Zeek caricato da cache (istantaneo, 0s)
- force_refresh=true per forzare riesecuzione

### Zeek-Only (Suricata rimosso)
- Solo zeek/zeek:latest via Docker
- Log analizzati: conn.log, weird.log, notice.log, pe.log
- Nessun riferimento a Suricata
- **flow_analyzer.py è LEGACY**: tutti gli endpoint (flow, flow_anomalies, smart) ora usano `fast_pipeline.py`
- Il livello `flow` è un alias di `smart` → reindirizzato a `FastZeekIndexer`

### Cache Zeek su Disco (CRITICO)
- Risultato salvato in `.tmp/flow_analysis/{file_id}/flow_analysis_result.json`
- `fast_pipeline.py` controlla automaticamente la cache prima di lanciare Docker
- Rianalisi dello stesso file: caricato da cache (istantaneo, 0s, `zeek_cached: true`)
- `force_refresh=true` per forzare riesecuzione
- La cache è condivisa tra livello `smart` e `flow`

### Default Analysis Level
- Il default è `smart` (non più `standard`)
- `smart` = Zeek Fast + Tshark mirato → 25-50s per file grandi
- `standard` = Tshark full parse → disponibile ma più lento, usare solo se serve analisi pacchetto-per-pacchetto

## Input
- **File PCAP/PCAPNG**: Upload singolo tramite frontend
- **Livello analisi**: pipeline unificata (raccomandato) o legacy (basic/standard/full)
- **Filtri opzionali**: IP, MAC, protocollo

## Esecuzione

### 1. Fast Pipeline (RACCOMANDATO)
Script: execution/fast_pipeline.py
Endpoint: GET /analyze/stream/{file_id} (SSE)

### 2. Parsing PCAP Legacy (Tshark)
Script: execution/pcap_analyzer.py

### 3. Livelli di Estrazione (Legacy)
| Livello | Dati Estratti |
|---------|--------------|
| basic | MAC src/dst, IP src/dst, protocollo L3 |
| standard | + porte TCP/UDP, flags, session ID |
| full | + payload HEX/ASCII, deep inspection |

### 4. Analisi IA (modulo opzionale)
Script: execution/ai_integration.py
- Endpoint: http://127.0.0.1:1234
- Contesto AI costruito dalla pipeline unificata (include Zeek summary)
- Se contesto saturo - analisi modulare per protocollo
- Query Preimpostate: /ai/analyze con query_id per filtrare via indice.

### 5. Analisi Flussi (Zeek Docker)
Script: execution/fast_pipeline.py (nuovo) o flow_analyzer.py (legacy)
- Zeek via Docker: zeek/zeek:latest
- Correla scanner (alto tasso S0), eseguibili PE, violazioni protocollo

### 6. Arricchimento (modulo opzionale)
Script: execution/enrichment.py
- VirusTotal API: reputazione IP
- AbuseIPDB API: blacklist check

## Output
- **SSE Stream**: Risultati progressivi via /analyze/stream/{file_id}
- **Stats**: Statistiche host attivi
- **Zeek**: Flussi, anomalie, conn_state distribution
- **Report IA**: Analisi anomalie (se richiesto)

## Casi Limite
- **File > 50MB**: capinfos + smart filter (NO analisi completa)
- **File 20GB**: Solo Fase 1 (stats) + smart sample; Zeek timeout a 90s ma salva comunque
- **Tshark non trovato**: Errore esplicito con istruzioni
- **IA non raggiungibile**: Fallback a output senza analisi IA
- **Zeek cache hit**: Non riesegue Docker (istantaneo)
- **Rate limit API enrichment**: Retry con backoff esponenziale

## Critical Implementation Notes

### Smart Filter (fast_pipeline.py)
Il filtro smart cattura:
- Tutti i pacchetti SYN (connessioni iniziate)
- DNS, ICMP, HTTP, ARP
- Primi 2000 pacchetti del file
- 1 ogni 200 pacchetti (campione statistico)
Molto piu' veloce dell'analisi completa mantenendo rappresentativita'.

### Chart Generation - DO NOT OVER-COMPLICATE

**Protocol Distribution (Pie Chart)**:
- KEEP IT SIMPLE: Use protocol.split(':')[-1] to get the last protocol in the chain
- DO NOT try to detect application-layer protocols separately
- Example: "eth:ip:tcp:http" -> "http"

**Handshake Analysis (Bar Charts)**:
- KEEP IT SIMPLE: Just count SYN packets directly
- For each SYN (flag 0x02 without 0x10): syn_sent_success++ for src, syn_received_answered++ for dst
- DO NOT try to match SYN with SYN-ACK packets

## Testing & Regression Check
1. Verifica che SSE stream emetta stats entro 5s su file 200MB
2. Verifica che Zeek cache venga usata alla seconda analisi (zeek_cached: true)
3. Controllare che tcp_flags sia estratto e parsabile
4. Verificare che host_stats contenga valori > 0 per syn_sent, packets_sent
