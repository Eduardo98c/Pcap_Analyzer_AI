#!/usr/bin/env python3
"""
AI Integration Module - Integrazione con IA locale

Obiettivo:
    Comunicare con l'IA locale per analisi intelligente del traffico PCAP.
    Gestisce analisi modulare in caso di saturazione del contesto.

Endpoint IA:
    http://127.0.0.1:1234 (compatibile OpenAI API)
"""

import httpx
import json
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
import asyncio
import re
from enrichment import EnrichmentOrchestrator


# ==============================================================================
# CONFIGURATION
# ==============================================================================

DEFAULT_AI_ENDPOINT = "http://127.0.0.1:1234"
DEFAULT_MODEL = ""  # LM Studio usa il modello attualmente caricato
MAX_CONTEXT_TOKENS = 8000  # Limite conservativo per evitare saturazione
CHUNK_SIZE = 50  # Pacchetti per chunk in analisi modulare


# ==============================================================================
# DATA CLASSES
# ==============================================================================

@dataclass
class AIAnalysisRequest:
    """Richiesta di analisi IA."""
    packets: List[Dict[str, Any]]
    analysis_type: str = "full"  # full | segmented | summary | full_report
    protocol_filter: Optional[str] = None  # es. "http", "dns", "arp"
    context: str = ""  # Contesto aggiuntivo
    sessions: Optional[List[Dict[str, Any]]] = None # Sessioni pre-calcolate opzionali
    use_enrichment: bool = True


@dataclass
class AIAnalysisResult:
    """Risultato analisi IA."""
    success: bool
    analysis_type: str
    findings: List[str]
    anomalies: List[Dict[str, Any]]
    recommendations: List[str]
    raw_response: str = ""
    error: str = ""


@dataclass
class ModularReport:
    """Report aggregato da analisi modulare."""
    segments_analyzed: List[str]
    individual_findings: Dict[str, List[str]]
    aggregated_anomalies: List[Dict[str, Any]]
    final_summary: str
    confidence_level: str  # high | medium | low


# ==============================================================================
# PRESET QUERY ENGINE
# ==============================================================================

class PresetQueryEngine:
    """
    Motore per query preimpostate basate su indici.
    Permette di tradurre domande ad alto livello in filtri rapidi O(1).
    """
    
    PRESET_QUESTIONS = {
        "dns_tunneling": {
            "label": "🔍 Analizza possibile DNS Tunneling",
            "filter_key": "protocol",
            "filter_value": "dns",
            "prompt_suffix": "Concentrati sulla lunghezza delle query e sull'entropia dei nomi a dominio per rilevare tunneling o esfiltrazione dati."
        },
        "port_scanning": {
            "label": "⚠️ Verifica attività di Port Scanning",
            "filter_key": "tcp_flags", # Special handling in logic
            "filter_value": "syn_only",
            "prompt_suffix": "Analizza i pattern di scansione porte (SYN senza ACK, sequenzialità porte) e identifica gli IP sorgente."
        },
        "http_anomalies": {
            "label": "💀 Cerca payload HTTP sospetti",
            "filter_key": "protocol",
            "filter_value": "http",
            "prompt_suffix": "Analizza i metodi, gli URI e i payload per individuare injection, shellcode o user-agent anomali."
        },
        "clear_text_creds": {
            "label": "incrocia dati per credenziali in chiaro",
            "filter_key": "protocol_group",
            "filter_value": ["ftp", "telnet", "http", "pop3", "imap"],
            "prompt_suffix": "Cerca pattern che indicano trasmissione di credenziali in chiaro (USER, PASS, Authorization headers)."
        },
        "ttl_analysis": {
            "label": "📊 Analisi coerenza TTL (OS Detection)",
            "filter_key": "protocol",
            "filter_value": "ip",
            "prompt_suffix": "Analizza i valori TTL per rilevare discrepanze che potrebbero indicare spoofing o OS diversi dietro lo stesso IP."
        },
        "flow_anomalies": {
            "label": "🌐 Analisi Flussi & Alert (Zeek + Suricata)",
            "filter_key": "all",
            "filter_value": "*",
            "prompt_suffix": "Esamina nel dettaglio i flussi di rete, gli alert IDS di Suricata e le anomalie di Zeek (connessioni S0/REJ, eventi weird, notice di sicurezza)."
        },
        "flow_scanners": {
            "label": "🎯 Rilevamento Scanner & Host Sospetti nei Flussi",
            "filter_key": "tcp_flags",
            "filter_value": "syn_only",
            "prompt_suffix": "Analizza gli host che mostrano pattern di scansione porte o ricognizione (connessioni S0 senza risposta, sequenze di tentativi su porte multiple)."
        },
        "flow_payloads": {
            "label": "🦠 Analisi File e Payload Eseguibili (.exe/PE)",
            "filter_key": "protocol",
            "filter_value": "http",
            "prompt_suffix": "Ispeziona i file e i payload estratti dai flussi (eseguibili PE Windows, download HTTP via PowerShell o script, user-agent anomali)."
        }
    }

    @staticmethod
    def get_packets_by_query(
        query_id: str, 
        indexes: Dict[str, Dict[str, List[int]]], 
        all_packets: List[Dict[str, Any]]
    ) -> tuple[List[Dict[str, Any]], str]:
        """
        Ritorna i pacchetti filtrati e il prompt specifico per la query.
        Usa gli indici per lookup O(1) quando possibile.
        """
        query_def = PresetQueryEngine.PRESET_QUESTIONS.get(query_id)
        if not query_def:
            return [], ""
            
        target_frames = set()
        filter_key = query_def["filter_key"]
        filter_val = query_def["filter_value"]
        
        # Logica di filtering basata su indici
        if filter_key == "protocol":
            # Lookup diretto O(1)
            frames = indexes.get("protocol", {}).get(filter_val, [])
            target_frames.update(frames)
            
        elif filter_key == "protocol_group":
            # Unione di più protocolli
            for proto in filter_val:
                frames = indexes.get("protocol", {}).get(proto, [])
                target_frames.update(frames)
                
        elif filter_key == "tcp_flags" and filter_val == "syn_only":
            # Fallback a scansione lineare se l'indice non supporta flag complessi, 
            # MA possiamo ottimizzare prendendo solo TCP dal protocol index
            tcp_frames = indexes.get("protocol", {}).get("tcp", [])
            # Converti in set per lookup veloce
            tcp_frames_set = set(tcp_frames)
            
            # Filtra solo i pacchetti TCP rilevanti
            # Nota: qui dobbiamo accedere ai pacchetti reali per controllare i flag
            # Ottimizzazione: Iteriamo solo su pacchetti TCP se possibile
            for pkt in all_packets:
                if int(pkt.get("frame_number", 0)) in tcp_frames_set:
                     # Check SYN=1 ACK=0 (0x002)
                     try:
                         flags = int(str(pkt.get("tcp_flags", "0")), 0)
                         if (flags & 0x02) and not (flags & 0x10):
                             target_frames.add(int(pkt["frame_number"]))
                     except: pass
        
        # Recupera oggetti pacchetto
        filtered_packets = [
            p for p in all_packets 
            if int(p.get("frame_number", 0)) in target_frames
        ]
        
        # Se filter_key è 'ip' (ttl_analysis), prendiamo tutto IP
        if query_id == "ttl_analysis":
             # Fallback semplice: prendi tutto ciò che ha IP
             return [p for p in all_packets if "ip_src" in p], query_def["prompt_suffix"]

        if filter_key == "all":
             return all_packets[:100] if all_packets else [], query_def["prompt_suffix"]

        return filtered_packets, query_def["prompt_suffix"]


# ==============================================================================
# AI CLIENT
# ==============================================================================

class AIClient:
    """
    Client per comunicazione con IA locale.
    Supporta API compatibili OpenAI (LM Studio, Ollama, etc.)
    """
    
    PROMPT_GLOBAL_REPORT = """[ROLE] Senior Security Analyst.
[TASK] Analizza i flussi di rete e gli indicatori di sicurezza forniti.

STRUTTURA OBBLIGATORIA (RISPONDI SOLO IN ITALIANO):

# ABSTRACT
[Sintesi tecnica di 2-3 righe. Identifica subito se il traffico è malevolo, sospetto o legittimo.]

# STATISTICHE CHIAVE
- [Riepilogo volumi, protocolli dominanti e host più attivi.]
- [Identifica eventuali sbilanciamenti nei flussi (es: molti SYN senza ACK).]

# ANALISI TECNICA DETTAGLIATA
[Analizza gli eventi correlando IP, Porte, Protocolli e Payload.]
[IMPORTANTE: Fornisci PROVE TECNICHE per ogni affermazione. Non dire "è sospetto", dì "è sospetto perché presenta il pattern X nel payload" o "effettua query DNS non standard".]

# VERDETTO
[Giudizio finale basato sui dati. Se non ci sono prove certe di malformazioni o attacchi, classificalo come 'Da Indagare' o 'Legittimo'.]

# RACCOMANDAZIONI OPERATIVE
1. [Azioni specifiche basate sui dati, non generiche.]
2. [Esempio tecnici: "Monitorare porta X su host Y", "Analizzare processo su IP Z".]"""

    PROMPT_CHAT_TERMINAL = """You are a L3 SOC Terminal. 
Rules:
1. Respond ONLY in Italian.
2. NEVER use conversational filler.
3. Use technical data (MAC, IP, Ports, TTL, TCP Stream ID, Payload snippets) to link events.
4. Provide EVIDENCE: if you claim an IP is malicious, explain WHY (e.g., "specific payload pattern", "uncommon TTL for this OS/subnet", "uncommon destination port for this protocol").
5. If HTTP/DNS is detected, analyze the payload for anomalies.
6. Tone: Robotic, blunt, extremely concise.
7. Output format: Markdown lists or tables. No prose paragraphs."""

    DEFAULT_SYSTEM_PROMPT = PROMPT_CHAT_TERMINAL  # Default per chat

    def __init__(
        self, 
        endpoint: str = DEFAULT_AI_ENDPOINT,
        model: str = DEFAULT_MODEL,
        timeout: float = 220.0
    ):
        """
        Inizializza il client IA.
        
        Args:
            endpoint: URL dell'IA locale
            model: Nome del modello
            timeout: Timeout richieste in secondi
        """
        self.endpoint = endpoint.rstrip('/')
        self.model = model
        self.timeout = timeout
        self._client: Optional[httpx.AsyncClient] = None
    
    async def __aenter__(self):
        self._client = httpx.AsyncClient(timeout=self.timeout)
        return self
    
    async def __aexit__(self, *args):
        if self._client:
            await self._client.aclose()
    
    async def is_available(self) -> bool:
        """Verifica se l'IA locale è raggiungibile."""
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                # Determina URL models partendo dall'endpoint configurato
                url = self.endpoint
                if "/chat/completions" in url:
                    # Se è un URL chat completo, prova a derivare la base
                    base = url.split("/chat/completions")[0]
                    # base potrebbe finire con /v1
                    if base.endswith("/v1"):
                         url = f"{base}/models"
                    else:
                         url = f"{base}/v1/models"
                else:
                    url = f"{self.endpoint}/v1/models"
                
                response = await client.get(url)
                return response.status_code == 200
        except Exception:
            return False
    
    async def chat(
        self, 
        messages: List[Dict[str, str]],
        temperature: float = 0.0,
        max_tokens: int = 2000
    ) -> str:
        """
        Invia messaggio all'IA.
        
        Args:
            messages: Lista messaggi formato OpenAI
            temperature: Creatività (0-1)
            max_tokens: Lunghezza massima risposta
            
        Returns:
            Risposta dell'IA
        """
        if not self._client:
            self._client = httpx.AsyncClient(timeout=self.timeout)
        
        # Trasforma i messaggi per modelli con requisiti di ruolo rigidi (es. LM Studio / prompt templates senza 'system')
        # Alcuni modelli locali accettano solo 'user' e 'assistant'.
        processed_messages = []
        for msg in messages:
            role = msg.get("role")
            content = msg.get("content", "")
            if role not in ["user", "assistant"]:
                # Converti system (o altri) in user con un'intestazione
                processed_messages.append({
                    "role": "user", 
                    "content": f"[ISTRUZIONE DI SISTEMA]\n{content}"
                })
            else:
                processed_messages.append({"role": role, "content": content})
        
        # Unisci messaggi consecutivi dello stesso ruolo (comune dopo la conversione di system ad user)
        # Questo evita errori in alcuni parser che si aspettano alternanza user/assistant
        final_messages = []
        for msg in processed_messages:
            if final_messages and final_messages[-1]["role"] == msg["role"]:
                final_messages[-1]["content"] += f"\n\n{msg['content']}"
            else:
                final_messages.append(msg)

        # LM Studio accetta payload senza model o con model vuoto
        payload = {
            "messages": final_messages,
            "temperature": temperature,
            "max_tokens": max_tokens
        }
        # Aggiungi model solo se specificato
        if self.model:
            payload["model"] = self.model
        
        try:
            # Gestione URL endpoint intelligente per evitare duplicazioni
            url = self.endpoint
            if "/chat/completions" not in url:
                url = f"{self.endpoint}/v1/chat/completions"

            response = await self._client.post(
                url,
                json=payload
            )
            response.raise_for_status()
            data = response.json()
            return data["choices"][0]["message"]["content"]
        except httpx.TimeoutException:
            raise RuntimeError("Timeout nella comunicazione con l'IA")
        except httpx.HTTPStatusError as e:
            # Analisi errore per context overflow
            error_msg = f"Errore HTTP dall'IA: {e.response.status_code}"
            error_body = ""
            try:
                error_body = e.response.text
                if error_body:
                    error_msg += f" - Dettagli: {error_body}"
            except:
                pass
                
            # Rileva specifico errore di contesto (LM Studio e altri)
            if e.response.status_code == 400 and ("context" in error_msg.lower() or "token" in error_msg.lower()):
                raise ValueError("CONTEXT_OVERFLOW")
                
            raise RuntimeError(error_msg)
        except Exception as e:
            raise RuntimeError(f"Errore comunicazione IA: {e}")


# ==============================================================================
# ANALYZER
# ==============================================================================

class AIAnalyzer:
    """
    Analizzatore intelligente del traffico PCAP.
    Gestisce analisi complete e modulari.
    """
    
    # Protocolli per analisi segmentata
    PROTOCOL_SEGMENTS = [
        ("arp", "Traffico ARP - Risoluzione MAC/IP"),
        ("dns", "Query DNS - Risoluzione nomi"),
        ("http", "Traffico HTTP - Web non cifrato"),
        ("https", "Traffico HTTPS/TLS - Web cifrato"),
        ("tcp", "Sessioni TCP - Connessioni generiche"),
        ("udp", "Traffico UDP - Datagrammi"),
        ("icmp", "Traffico ICMP - Ping e diagnostica"),
    ]
    
    def __init__(self, client: AIClient):
        self.client = client
        self.enricher = EnrichmentOrchestrator()

    def _smart_sample_sessions(
        self, 
        sessions: List[Dict[str, Any]], 
        max_samples: int = 50,
        scanner_ips: List[str] = None,
        prioritize_scanners: bool = False
    ) -> List[Dict[str, Any]]:
        """
        Campiona le sessioni con logica adattiva:
        - Garantisce diversità protocolli
        - Prioritizza sessioni con scanner IPs se richiesto
        - Bilancia round-robin tra protocolli
        """
        if len(sessions) <= max_samples:
            return sessions
        
        scanner_ips_set = set(scanner_ips or [])
        
        # Separa sessioni scanner da normali
        scanner_sessions = []
        normal_sessions = []
        
        for s in sessions:
            src_ip = s.get('src_ip', '')
            dst_ip = s.get('dst_ip', '')
            if prioritize_scanners and (src_ip in scanner_ips_set or dst_ip in scanner_ips_set):
                scanner_sessions.append(s)
            else:
                normal_sessions.append(s)
        
        # Raggruppa per protocollo per diversità
        def group_by_protocol(session_list):
            clusters = {}
            for s in session_list:
                proto = s.get('protocol', 'unknown')
                if proto not in clusters:
                    clusters[proto] = []
                clusters[proto].append(s)
            return clusters
        
        scanner_clusters = group_by_protocol(scanner_sessions)
        normal_clusters = group_by_protocol(normal_sessions)
        
        samples = []
        
        # Se prioritizziamo scanner, prendiamo prima quelli (50% quota)
        if prioritize_scanners and scanner_sessions:
            scanner_quota = min(max_samples // 2, len(scanner_sessions))
            # Round robin tra protocolli scanner
            cluster_keys = list(scanner_clusters.keys())
            while len(samples) < scanner_quota and cluster_keys:
                for k in list(cluster_keys):
                    if not scanner_clusters[k]:
                        cluster_keys.remove(k)
                        continue
                    samples.append(scanner_clusters[k].pop(0))
                    if len(samples) >= scanner_quota:
                        break
        
        # Riempi il resto con sessioni normali (diversità protocolli)
        cluster_keys = list(normal_clusters.keys())
        while len(samples) < max_samples and cluster_keys:
            for k in list(cluster_keys):
                if not normal_clusters[k]:
                    cluster_keys.remove(k)
                if len(samples) >= max_samples:
                    break
        
        return samples
    
    async def _enrich_suspicious_ips(self, security_hits: List[Dict[str, Any]], tech_anomalies: List[Dict[str, Any]]) -> str:
        """
        Arricchisce gli IP sospetti identificati con dati di reputazione esterna.
        Filtra IP privati (RFC1918).
        """
        ips_to_check = set()
        
        # Estrai IP da security hits
        for hit in security_hits:
            src = hit.get("src")
            dst = hit.get("dst")
            if src: ips_to_check.add(src)
            if dst: ips_to_check.add(dst)
            
        # Estrai IP da anomalie tecniche
        for anom in tech_anomalies:
            src = anom.get("src")
            dst = anom.get("dst")
            if src: ips_to_check.add(src)
            if dst: ips_to_check.add(dst)
            
        # Filtra IP privati e localhost
        def is_public(ip):
            if not ip or not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
                return False
            # RFC1918
            if ip.startswith("10.") or ip.startswith("192.168."):
                return False
            if ip.startswith("172."):
                parts = ip.split(".")
                try:
                    if 16 <= int(parts[1]) <= 31:
                        return False
                except: return False
            if ip.startswith("127."):
                return False
            return True
            
        public_ips = [ip for ip in ips_to_check if is_public(ip)]
        
        if not public_ips:
            return ""
            
        print(f"DEBUG AI: Arricchimento VT per {len(public_ips)} IP pubblici sospetti...")
        reputations = await self.enricher.enrich_batch(public_ips[:5]) # Max 5 per non saturare
        
        enrichment_lines = ["[EXTERNAL IP REPUTATION (VirusTotal/AbuseIPDB)]"]
        for ip, rep in reputations.items():
            malicious_str = "⚠️ MALICIOUS" if rep.is_malicious else "CLEAN/UNKNOWN"
            score = f"Score: {rep.threat_score}/100"
            sources = f"Sources: {', '.join(rep.sources)}"
            country = f"Country: {rep.country}" if rep.country else ""
            enrichment_lines.append(f"- {ip}: {malicious_str} | {score} | {country} | {sources}")
            if rep.categories:
                enrichment_lines.append(f"  Categories: {', '.join(rep.categories[:3])}")
                
        return "\n".join(enrichment_lines) + "\n"

    async def analyze(
        self, 
        request: AIAnalysisRequest
    ) -> AIAnalysisResult:
        """
        Esegue analisi IA sui pacchetti.
        
        Args:
            request: Richiesta di analisi
            
        Returns:
            Risultato analisi
        """
        packets = request.packets
        
        # Filtra per protocollo se specificato
        if request.protocol_filter:
            packets = [
                p for p in packets 
                if request.protocol_filter.lower() in p.get("protocol", "").lower()
            ]
        
        if not packets:
            return AIAnalysisResult(
                success=True,
                analysis_type=request.analysis_type,
                findings=["Nessun pacchetto da analizzare con i filtri specificati"],
                anomalies=[],
                recommendations=[]
            )
           # Deduplica intelligente dei flussi
        # LOGICA SELEZIONE DATI (Sessioni vs Pacchetti)
        if request.sessions and request.analysis_type == "full_report":
             # Se abbiamo sessioni pre-calcolate e vogliamo un report globale, 
             # costruiamo un contesto concentrato sulle sessioni
             flow_summary = "Analisi basata su Sessioni TCP/UDP Pre-Correlate."
             
             # Converti sessioni in formato stringa densa
             session_lines = []
             
             # Smart Sampling: Seleziona 50 sessioni rappresentative invece di troncare
             sampled_sessions = self._smart_sample_sessions(request.sessions, max_samples=50)
             
             for s in sampled_sessions:
                 status = "COMPLETE" if s.get("has_syn_ack") else "REQ_ONLY"
                 line = f"{s.get('src_ip')}:{s.get('src_port')} -> {s.get('dst_ip')}:{s.get('dst_port')} | Pkts:{s.get('packet_count')} Bytes:{s.get('bytes_total')} | {status}"
                 session_lines.append(line)
             
             deduplicated_samples = session_lines
             data_json = "\n".join(session_lines)
             
        else:
            # Fallback a deduplica pacchetti
            flow_summary, samples_obj = self._deduplicate_flows(packets)
            deduplicated_samples = samples_obj
            data_json = json.dumps(deduplicated_samples, indent=2, default=str)
        
        # ESTRAZIONE INDICATORI DI SICUREZZA (Mimics user script)
        security_keywords = ["select", "union", "script", "alert", "etc/passwd", "cmd.exe", "/bin/bash", "eval", "sh -i", "<script"]
        anomaly_keywords = ["retransmission", "reset", "spurious", "out-of-order", "dup ack"]
        
        security_hits = []
        tech_anomalies = []
        
        for p in packets:
            # Info e payloads
            text_context = f"{p.get('info', '')} {p.get('payload_ascii', '')}".lower()
            
            # Cerca hit di sicurezza
            if any(kw in text_context for kw in security_keywords):
                security_hits.append({
                    "frame": p.get("frame_number"),
                    "src": p.get("ip_src"),
                    "dst": p.get("ip_dst"),
                    "info": p.get("info"),
                    "match": [kw for kw in security_keywords if kw in text_context]
                })
                
            # Cerca anomalie tecniche
            if any(kw in text_context for kw in anomaly_keywords):
                tech_anomalies.append({
                    "frame": p.get("frame_number"),
                    "info": p.get("info"),
                    "src": p.get("ip_src"),
                    "dst": p.get("ip_dst")
                })

        # Limita campioni per non saturare il contesto
        security_hits_str = json.dumps(security_hits[:15], indent=2) if security_hits else "Nessun hit sospetto immediato."
        tech_anomalies_str = json.dumps(tech_anomalies[:10], indent=2) if tech_anomalies else "Nessuna anomalia TCP/IP grave rilevata."

        # ARRICCHIMENTO ESTERNO (VirusTotal)
        enrichment_context = ""
        if request.use_enrichment and self.enricher.get_available_sources():
             enrichment_context = await self._enrich_suspicious_ips(security_hits, tech_anomalies)

        # Seleziona prompt in base al tipo analisi
        if request.analysis_type == "full_report":
            system_prompt = AIClient.PROMPT_GLOBAL_REPORT
            
            # Aggiungi sezione scanner se forniti nel context
            scanner_section = ""
            if "SCANNERS:" in request.context:
                # Estrai scanner dal contesto
                scanner_section = "\n[POTENTIAL PORT SCANNERS DETECTED]\n" + request.context.split("SCANNERS:")[1].split("\n\n")[0]
            
            user_message = f"""[NETWORK FLOWS SUMMARY]
{flow_summary}
{scanner_section}

{enrichment_context}

[SECURITY INDICATORS / HITS]
{security_hits_str}

[TECHNICAL ANOMALIES]
{tech_anomalies_str}

[NETWORK DATA DEBUG (SAMPLES)]
{data_json}

[USER CONTEXT]
{request.context or 'Nessun contesto aggiuntivo.'}"""
        else:
            # Default chat/quick analysis
            system_prompt = AIClient.PROMPT_CHAT_TERMINAL
            # Mantieni logica campionamento per chat rapida se non report
            if len(packets) > CHUNK_SIZE and not request.sessions:
                current_chunk_size = CHUNK_SIZE
                deduplicated_samples = self._sample_packets(packets, current_chunk_size)
                data_json = json.dumps(deduplicated_samples, indent=2, default=str)
            
            # Aggiungi istruzione specifica se l'utente chiede TTL
            extra_instructions = ""
            if request.context and "ttl" in request.context.lower():
                extra_instructions = "\n[TASK PRIORITARIO: Analizza i valori TTL per identificare possibili anomalie di routing o OS Fingerprinting.]\n"

            user_message = f"""{enrichment_context}
{extra_instructions}
Analizza i seguenti dati:

{data_json}

Contesto: {request.context or 'Nessuno'}"""

        # Loop di retry per gestire context overflow
        from copy import deepcopy
        max_retries = 3
        
        # Estrai scanner IPs dal contesto per prioritizzazione
        scanner_ips = []
        if request.context and "SCANNERS:" in request.context:
            try:
                import re
                scanner_section = request.context.split("SCANNERS:")[1].split("\n\n")[0]
                scanner_ips = re.findall(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", scanner_section)
            except:
                pass

        for attempt in range(max_retries + 1):
            # Costruisci prompt con i dati correnti
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message}
            ]
            
            try:
                response = await self.client.chat(messages)
                
                # Parsing risposta
                findings, anomalies, recommendations = self._parse_response(response)
                
                return AIAnalysisResult(
                    success=True,
                    analysis_type=request.analysis_type,
                    findings=findings,
                    anomalies=anomalies,
                    recommendations=recommendations,
                    raw_response=response
                )
                
            except ValueError as e:
                # Gestione Context Overflow con logica a cascata
                if str(e) == "CONTEXT_OVERFLOW" and attempt < max_retries:
                    print(f"DEBUG AI: Context overflow (Tentativo {attempt+1}/{max_retries+1}). Riduzione dati...")
                    
                    if attempt == 0:
                        # LEVEL 2: Riduzione Smart (30 sessioni, priorità scanner)
                        if request.sessions and request.analysis_type == "full_report":
                             reduced_sessions = self._smart_sample_sessions(
                                 request.sessions, 
                                 max_samples=30,
                                 scanner_ips=scanner_ips,
                                 prioritize_scanners=True
                             )
                             # Ricostruisci linee sessioni
                             new_lines = []
                             for s in reduced_sessions:
                                 status = "COMPLETE" if s.get("has_syn_ack") else "REQ_ONLY"
                                 line = f"{s.get('src_ip')}:{s.get('src_port')} -> {s.get('dst_ip')}:{s.get('dst_port')} | Pkts:{s.get('packet_count')} | {status}"
                                 new_lines.append(line)
                             
                             deduplicated_samples = new_lines
                             data_json = "\n".join(new_lines)
                        else:
                             # Per pacchetti raw
                             current_chunk_size = max(1, int(CHUNK_SIZE * 0.6))
                             deduplicated_samples = self._sample_packets(packets, current_chunk_size)
                             data_json = json.dumps(deduplicated_samples, indent=2, default=str)

                    elif attempt == 1:
                        # LEVEL 3: Minimale (10 sessioni critiche, no payload)
                        if request.sessions and request.analysis_type == "full_report":
                             reduced_sessions = self._smart_sample_sessions(
                                 request.sessions, 
                                 max_samples=10,
                                 scanner_ips=scanner_ips,
                                 prioritize_scanners=True
                             )
                             new_lines = []
                             for s in reduced_sessions:
                                 # Formato ridotto
                                 line = f"{s.get('src_ip')}->{s.get('dst_ip')}:{s.get('dst_port')} ({s.get('protocol')})"
                                 new_lines.append(line)
                             
                             deduplicated_samples = new_lines
                             data_json = "\n".join(new_lines)
                        else:
                             # Per pacchetti: Rimuovi payload e riduci numero
                             current_chunk_size = 10
                             reduced_pkts = self._sample_packets(packets, current_chunk_size)
                             for p in reduced_pkts:
                                 p.pop("payload_hex", None)
                                 p.pop("payload_ascii", None)
                                 p.pop("layers", None)
                             deduplicated_samples = reduced_pkts
                             data_json = json.dumps(deduplicated_samples, indent=2, default=str)

                    elif attempt == 2:
                        # LEVEL 4: Summary Only (Text Stats Only)
                        data_json = "RAW DATA OMITTED DUE TO MODEL LIMITS. REFER TO SUMMARY AND INDICATORS ABOVE."

                    # Aggiorna user_message per il prossimo tentativo
                    if request.analysis_type == "full_report":
                        user_message = f"""[NETWORK FLOWS SUMMARY]
{flow_summary}

[SECURITY INDICATORS]
{security_hits_str}

[ANOMALIES]
{tech_anomalies_str}

[SAMPLES (REDUCED LEVEL {attempt+1})]
{data_json}

[USER CONTEXT]
{request.context or 'Nessun contesto aggiuntivo.'}"""
                    else:
                        user_message = f"Analizza (ridotto lvl {attempt+1}): {data_json}"
                    
                    continue 

                return AIAnalysisResult(
                    success=False,
                    analysis_type=request.analysis_type,
                    findings=[],
                    anomalies=[],
                    recommendations=[],
                    error=f"Impossibile analizzare: Contesto troppo grande anche dopo riduzioni. {str(e)}"
                )
            except Exception as e:
                 return AIAnalysisResult(
                    success=False,
                    analysis_type=request.analysis_type,
                    findings=[],
                    anomalies=[],
                    recommendations=[],
                    error=str(e)
                )
    
    async def modular_analysis(
        self, 
        packets: List[Dict[str, Any]],
        context: str = ""
    ) -> ModularReport:
        """
        Esegue analisi modulare per protocollo.
        Utile quando il dataset è troppo grande per un singolo contesto.
        
        Args:
            packets: Lista completa pacchetti
            context: Contesto aggiuntivo
            
        Returns:
            Report aggregato
        """
        segments_analyzed = []
        individual_findings: Dict[str, List[str]] = {}
        all_anomalies: List[Dict[str, Any]] = []
        
        for proto, description in self.PROTOCOL_SEGMENTS:
            # Filtra pacchetti per protocollo
            filtered = [
                p for p in packets
                if proto in p.get("protocol", "").lower()
            ]
            
            if not filtered:
                continue
            
            segments_analyzed.append(f"{proto} ({len(filtered)} pacchetti)")
            
            # Analizza segmento
            request = AIAnalysisRequest(
                packets=filtered,
                analysis_type="segmented",
                protocol_filter=proto,
                context=f"{context}\n{description}"
            )
            
            result = await self.analyze(request)
            
            if result.success:
                individual_findings[proto] = result.findings
                all_anomalies.extend(result.anomalies)
        
        # Genera sommario finale aggregato
        final_summary = await self._generate_aggregated_summary(
            individual_findings, 
            all_anomalies,
            len(packets)
        )
        
        # Determina livello di confidenza
        confidence = self._calculate_confidence(
            len(segments_analyzed),
            len(all_anomalies)
        )
        
        return ModularReport(
            segments_analyzed=segments_analyzed,
            individual_findings=individual_findings,
            aggregated_anomalies=all_anomalies,
            final_summary=final_summary,
            confidence_level=confidence
        )
    
    def _sample_packets(
        self, 
        packets: List[Dict[str, Any]], 
        size: int
    ) -> List[Dict[str, Any]]:
        """Campiona pacchetti con casualità e priorità ai payload."""
        if len(packets) <= size:
            return packets
        
        import random
        # Priorità a pacchetti con payload (ma non tutti, per non saturare)
        with_payload = [p for p in packets if p.get('payload_hex') or p.get('payload_ascii')]
        others = [p for p in packets if not (p.get('payload_hex') or p.get('payload_ascii'))]
        
        # Seleziona mix: 60% payload, 40% altri (strutturali)
        sample_size_payload = int(size * 0.6)
        sample_size_others = size - sample_size_payload
        
        # Campionamento casuale per evitare di vedere sempre gli stessi pacchetti
        selected_payload = random.sample(with_payload, min(len(with_payload), sample_size_payload))
        selected_others = random.sample(others, min(len(others), sample_size_others))
        
        result = selected_payload + selected_others
        # Ordina per frame_number per mantenere coerenza temporale
        return sorted(result, key=lambda x: int(x.get('frame_number', 0)))
    
    def _parse_response(
        self, 
        response: str
    ) -> tuple[List[str], List[Dict[str, Any]], List[str]]:
        """Parsing strutturato della risposta IA."""
        findings = []
        anomalies = []
        recommendations = []
        
        current_section = None
        
        for line in response.split('\n'):
            line = line.strip()
            if not line:
                continue
            
            line_lower = line.lower()
            
            if 'evidenz' in line_lower or 'osservazion' in line_lower:
                current_section = 'findings'
            elif 'anomali' in line_lower or 'sospett' in line_lower:
                current_section = 'anomalies'
            elif 'raccomandazion' in line_lower or 'suggerim' in line_lower:
                current_section = 'recommendations'
            elif line.startswith(('-', '*', '•', '1', '2', '3', '4', '5', '6', '7', '8', '9')):
                # Rimuovi bullet point
                clean_line = line.lstrip('-*•0123456789.) ')
                
                if current_section == 'findings':
                    findings.append(clean_line)
                elif current_section == 'anomalies':
                    anomalies.append({
                        "description": clean_line,
                        "severity": self._estimate_severity(clean_line),
                        "type": "detected"
                    })
                elif current_section == 'recommendations':
                    recommendations.append(clean_line)
        
        return findings, anomalies, recommendations
    
    def _estimate_severity(self, text: str) -> str:
        """Stima severità basata su keyword."""
        text_lower = text.lower()
        
        high_keywords = ['critico', 'grave', 'attacco', 'compromess', 'malware', 'exploit']
        medium_keywords = ['sospetto', 'anomalo', 'insolito', 'potenziale']
        
        for kw in high_keywords:
            if kw in text_lower:
                return 'high'
        
        for kw in medium_keywords:
            if kw in text_lower:
                return 'medium'
        
        return 'low'
    
    async def _generate_aggregated_summary(
        self,
        findings: Dict[str, List[str]],
        anomalies: List[Dict[str, Any]],
        total_packets: int
    ) -> str:
        """Genera sommario aggregato finale."""
        summary_parts = [
            f"Analisi completata su {total_packets} pacchetti.",
            f"Segmenti analizzati: {len(findings)}",
            f"Anomalie rilevate: {len(anomalies)}"
        ]
        
        if anomalies:
            high = sum(1 for a in anomalies if a.get('severity') == 'high')
            medium = sum(1 for a in anomalies if a.get('severity') == 'medium')
            low = len(anomalies) - high - medium
            
            summary_parts.append(
                f"Severità: {high} alta, {medium} media, {low} bassa"
            )
        
        return " | ".join(summary_parts)
    
    def _deduplicate_flows(
        self, 
        packets: List[Dict[str, Any]]
    ) -> tuple[str, List[Dict[str, Any]]]:
        """
        Raggruppa pacchetti in flussi e seleziona campioni rappresentativi casuali.
        Ritorna (summary_text, representative_samples)
        """
        import random
        flows = {}
        
        for pkt in packets:
            try:
                src = f"{pkt.get('ip_src', 'Unk')}:{pkt.get('src_port', '')}"
                dst = f"{pkt.get('ip_dst', 'Unk')}:{pkt.get('dst_port', '')}"
                proto = pkt.get('protocol', 'Unk')
                key = f"{proto}|{src}->{dst}"
                
                if key not in flows:
                    flows[key] = {
                        "count": 0,
                        "bytes": 0,
                        "first_pkt": pkt,
                        "payload_samples": [],
                        "all_pkts": []
                    }
                
                flows[key]["count"] += 1
                flows[key]["bytes"] += int(pkt.get('length', 0))
                
                if pkt.get('payload_hex') or pkt.get('payload_ascii'):
                    flows[key]["payload_samples"].append(pkt)
                else:
                    flows[key].get("all_pkts").append(pkt)
            except Exception: continue

        # Selezione campioni diversificata
        samples = []
        # Prendi flussi più pesanti ma pescando campioni casuali
        top_flows = sorted(flows.values(), key=lambda x: x['count'], reverse=True)
        
        for flow in top_flows:
            # Per ogni flusso importante, prendi 1-2 campioni con payload se esistono, altrimenti il primo
            if flow["payload_samples"]:
                samples.extend(random.sample(flow["payload_samples"], min(2, len(flow["payload_samples"]))))
            else:
                samples.append(flow["first_pkt"])
        
        # Genera sommario
        summary_lines = ["Riepilogo Flussi Aggregati:"]
        for f in top_flows[:15]: # Top 15 nel summary
            src = f["first_pkt"].get('ip_src')
            dst = f["first_pkt"].get('ip_dst')
            proto = f["first_pkt"].get('protocol')
            summary_lines.append(f"- {proto.upper()} {src} -> {dst}: {f['count']} pkts")
            
        # Mescola i campioni finali e limitane il numero
        random.shuffle(samples)
        return "\n".join(summary_lines), samples[:50]


    def _calculate_confidence(self, segments: int, anomalies: int) -> str:
        if segments >= 5 and anomalies > 0:
            return 'high'
        elif segments >= 3:
            return 'medium'
        return 'low'

class DeepForensicAnalyzer:
    """
    Orchestra analisi multiple e aggregate per aggirare limiti context
    e fornire report forensi dettagliati.
    """
    def __init__(self, client: AIClient):
        self.client = client
        self.analyzer = AIAnalyzer(client)

    async def _micro_analyze(self, packets: List[Dict[str, Any]], focus: str) -> str:
        """Esegue una micro-analisi su un piccolo set di pacchetti."""
        if not packets:
            return ""
        try:
            # Serializza solo i campi essenziali per risparmiare token e focus
            minimized_packets = []
            for p in packets[:5]:
                minimized = {
                    "ip_src": p.get("ip_src"), "ip_dst": p.get("ip_dst"),
                    "protocol": p.get("protocol"), "info": p.get("info"),
                    "payload_ascii": p.get("payload_ascii", "")[:200] if p.get("payload_ascii") else "",
                    "http_uri": p.get("http_uri", ""),
                    "tcp_flags": p.get("tcp_flags", "") if "tcp_flags" in p else "",
                    "ttl": p.get("ttl", 0)
                }
                minimized_packets.append(minimized)

            req = AIAnalysisRequest(
                packets=minimized_packets,
                analysis_type="chat", 
                context=f"TASK: Estrai EVIDENZE TECNICHE specifiche (payload esatti, URI completi, flag TCP). {focus}. NON dare consigli, SOLO dati grezzi."
            )
            res = await self.analyzer.analyze(req)
            if res.findings:
                return f"{focus.split(':')[0]}: {'; '.join(res.findings)}"
        except Exception:
            pass # Ignora errori nelle micro-analisi per non bloccare tutto
        return ""

    async def run_deep_scan(self, packets: List[Dict[str, Any]], context: str = "", use_enrichment: bool = True) -> Dict[str, Any]:
        """
        Esegue scansione profonda tramite micro-task indipendenti.
        """
        print(f"DEBUG: Starting Deep Scan with {len(packets)} packets")
        results = {
            "phases": [],
            "executive_summary": "",
            "technical_findings": [],
            "recommendations": []
        }
        
        try:
            micro_findings = []

            # 1. Payload Analysis (Top 5 suspicious)
            payload_pkts = [p for p in packets if p.get('payload_ascii') and len(p.get('payload_ascii')) > 5]
            print(f"DEBUG: Found {len(payload_pkts)} payload packets")
            suspicious = [p for p in payload_pkts if any(k in p.get('payload_ascii', '').lower() for k in ['cmd', 'sh', 'select', 'union', 'eval'])]
            target = suspicious if suspicious else payload_pkts
            res = await self._micro_analyze(target, "FOCUS: Estrai ESATTE stringhe di comando (es. 'uid=0', 'SELECT *')")
            if res: micro_findings.append(res)

            # 2. HTTP Analysis
            http_pkts = [p for p in packets if 'http' in p.get('protocol', '').lower()]
            res = await self._micro_analyze(http_pkts, "FOCUS: Estrai User-Agent anomali e Path sospetti (es. '/shell.php')")
            if res: micro_findings.append(res)
            
            # 3. DNS Analysis
            dns_pkts = [p for p in packets if 'dns' in p.get('protocol', '').lower()]
            res = await self._micro_analyze(dns_pkts, "FOCUS: Estrai Query TXT sospette o domini lunghi (DGA)")
            if res: micro_findings.append(res)
            
            # 4. TCP Flags Analysis
            flag_pkts = [p for p in packets if p.get('tcp_flags') and p.get('tcp_flags') not in ['SYN', 'ACK', 'SYN-ACK', 'FIN-ACK']]
            res = await self._micro_analyze(flag_pkts, "FOCUS: Estrai combinazioni flag (es. 'SYN,FIN', 'NULL')")
            if res: micro_findings.append(res)
            
            # 5. TTL & Routing Analysis (identifica Hop Count anormali)
            ttl_pkts = [p for p in packets if p.get('ttl', 0) > 0]
            # Campiona pacchetti con TTL particolari (non i soliti 64, 128, 255)
            odd_ttls = [p for p in ttl_pkts if p.get('ttl') not in [64, 128, 255]]
            target_ttl = odd_ttls if odd_ttls else ttl_pkts
            res = await self._micro_analyze(target_ttl, "FOCUS: Estrai valori TTL e identifica variazioni di Hop Count sospette")
            if res: micro_findings.append(res)

            # Costruisce Prompt Finale Aggregato
            aggregated_context = "\n".join(micro_findings)
            scanner_section = ""
            if "SCANNERS:" in context:
                scanner_section = "SCANNERS DETECTED:\n" + context.split("SCANNERS:")[1].split("\n\n")[0]

            # Arricchimento opzionale (manuale per Deep Scan qui)
            enrich_data = ""
            if use_enrichment and self.analyzer.enricher.get_available_sources():
                ips = set(re.findall(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", aggregated_context))
                if ips:
                    results_enrich = await self.analyzer.enricher.enrich_batch(list(ips)[:10])
                    enrich_lines = ["\n[VIRUSTOTAL REPUTATION]"]
                    for ip, rep in results_enrich.items():
                        mal = "⚠️ MALEVOLO" if rep.is_malicious else "PULITO"
                        enrich_lines.append(f"- {ip}: {mal} (Score: {rep.threat_score}/100)")
                    enrich_data = "\n".join(enrich_lines)

            summary_prompt = f"""[ROLE] Senior Forensic Investigator
[TASK] Crea un report tecnico dettagliato basato sulle EVIDENZE raccolte.
[CONSTRAINT] Rispondi SOLO ed ESCLUSIVAMENTE con un oggetto JSON valido. 
[IMPORTANT] Se devi inserire virgolette " nei valori, usa le singole ' (es. "description": "Comando 'ls' rilevato").
[IMPORTANT] NON includere blocchi di testo prima o dopo il JSON.

[DETECTED EVIDENCE]
{aggregated_context}

{enrich_data}

[SCANNERS]
{scanner_section}

[OUTPUT FORMAT]
{{
  "executive_summary": "Sintesi minacce con citazione diretta delle prove.",
  "technical_findings": [
     {{"type": "Name", "description": "Description"}}
  ],
  "recommendations": ["Action"]
}}"""

            # Chiamata diretta per sintesi
            messages = [{"role": "user", "content": summary_prompt}]
            try:
                final_res = await self.client.chat(messages)
                
                # Pulizia aggressiva del JSON
                json_text = final_res
                # Rimuovi eventuali blocchi markdown ```json ... ```
                if "```" in json_text:
                    json_blocks = re.findall(r'```(?:json)?\s*(\{.*?\})\s*```', json_text, re.DOTALL)
                    if json_blocks:
                        json_text = json_blocks[0]
                
                # Cerca il primo { e l'ultimo }
                start = json_text.find('{')
                end = json_text.rfind('}')
                if start != -1 and end != -1:
                    json_text = json_text[start:end+1]
                
                try:
                    # Riprova il parsing differenziando i tentativi
                    parsed = None
                    try:
                        parsed = json.loads(json_text)
                    except json.JSONDecodeError:
                        try:
                            # Semplice rimozione di newline reali (testo su una riga)
                            sanitized = json_text.replace('\n', ' ').replace('\r', ' ')
                            parsed = json.loads(sanitized)
                        except:
                            parsed = None

                    if isinstance(parsed, dict):
                        results.update(parsed)
                    elif isinstance(parsed, list) and len(parsed) > 0 and isinstance(parsed[0], dict):
                        results['technical_findings'] = parsed
                    else:
                        # Fallback: mostra tutto il testo se non è un JSON valido
                        results['executive_summary'] = final_res
                except Exception as ex:
                    print(f"DEBUG: Error in JSON processing: {ex}")
                    results['executive_summary'] = final_res
            except Exception as e:
                print(f"DEBUG: Error in Deep Scan Synthesis: {e}")
                results['executive_summary'] = f"Errore sintesi: {str(e)}"
                # Fallback estremo: se abbiamo almeno i micro-findings, mostrali
                if not results.get('technical_findings') and aggregated_context:
                    results['executive_summary'] += f"\n\nEvidenze grezze:\n{aggregated_context}"
                
            return results
        
        except Exception as e:
            print(f"CRITICAL DEBUG: Deep Scan Failed: {e}")
            import traceback
            traceback.print_exc()
            results['executive_summary'] = f"Fatal Error in Deep Scan: {str(e)}"
            return results




# ==============================================================================
# UTILITY FUNCTIONS
# ==============================================================================

async def quick_analyze(
    packets: List[Dict[str, Any]],
    endpoint: str = DEFAULT_AI_ENDPOINT,
    protocol_filter: Optional[str] = None
) -> AIAnalysisResult:
    """
    Funzione helper per analisi rapida.
    
    Args:
        packets: Lista pacchetti da analizzare
        endpoint: URL IA locale
        protocol_filter: Filtro protocollo opzionale
        
    Returns:
        Risultato analisi
    """
    client = AIClient(endpoint=endpoint)
    
    # Verifica disponibilità
    if not await client.is_available():
        return AIAnalysisResult(
            success=False,
            analysis_type="quick",
            findings=[],
            anomalies=[],
            recommendations=[],
            error=f"IA non raggiungibile su {endpoint}"
        )
    
    async with client:
        analyzer = AIAnalyzer(client)
        request = AIAnalysisRequest(
            packets=packets,
            analysis_type="quick",
            protocol_filter=protocol_filter
        )
        return await analyzer.analyze(request)


# ==============================================================================
# MAIN (per test)
# ==============================================================================

async def main():
    """Test del modulo."""
    import sys
    
    endpoint = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_AI_ENDPOINT
    
    client = AIClient(endpoint=endpoint)
    available = await client.is_available()
    
    print(f"IA Endpoint: {endpoint}")
    print(f"Disponibile: {'✓' if available else '✗'}")
    
    if available:
        # Test con dati fittizi
        test_packets = [
            {
                "frame_number": 1,
                "ip_src": "192.168.1.100",
                "ip_dst": "8.8.8.8",
                "protocol": "eth:ethertype:ip:udp:dns",
                "src_port": 53412,
                "dst_port": 53
            }
        ]
        
        result = await quick_analyze(test_packets, endpoint)
        print(f"\nTest analisi: {'✓' if result.success else '✗'}")
        if result.error:
            print(f"Errore: {result.error}")


if __name__ == "__main__":
    asyncio.run(main())
