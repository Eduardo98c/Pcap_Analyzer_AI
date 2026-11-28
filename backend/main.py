#!/usr/bin/env python3
"""
Pcap Analyzer API - Backend FastAPI

Endpoint REST per l'analisi forense PCAP.
Serve il frontend e integra i moduli di analisi.
"""

import os
import sys
import json
import asyncio
from pathlib import Path
from typing import Optional, List, Literal, Dict, Any
from dataclasses import asdict
from collections import Counter

from fastapi import FastAPI, UploadFile, File, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel, Field
import aiofiles

# Aggiungi execution/ al path per import moduli
sys.path.insert(0, str(Path(__file__).parent.parent / "execution"))

from pcap_analyzer import TsharkParser, SessionCorrelator, AnalysisResult
from flow_analyzer import FlowAnalyzer
from fast_pipeline import fast_indexer
from pcap_slicer import pcap_slicer
from ai_integration import AIClient, AIAnalyzer, AIAnalysisRequest, quick_analyze, DeepForensicAnalyzer, PresetQueryEngine
from report_generator import ForensicReportGenerator
from starlette.responses import Response
from enrichment import EnrichmentOrchestrator, IPReputation


# ==============================================================================
# APP CONFIG
# ==============================================================================

app = FastAPI(
    title="Pcap Analyzer API",
    description="API per analisi forense di file PCAP",
    version="1.0.0"
)

# CORS per frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Directory per file caricati
UPLOAD_DIR = Path(__file__).parent.parent / ".tmp" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# Cache risultati analisi
analysis_cache: dict = {}

def get_cache_key(file_id: str, level: str, display_filter: Optional[str], max_packets: Optional[int]) -> str:
    """Genera una chiave di cache coerente."""
    # Normalizza display_filter (None -> "")
    d_filter = display_filter if display_filter is not None else ""
    return f"{file_id}:{level}:{d_filter}:{max_packets}"


# ==============================================================================
# PYDANTIC MODELS
# ==============================================================================

class AnalyzeRequest(BaseModel):
    """Richiesta analisi."""
    file_id: str
    level: Literal["basic", "standard", "full", "smart", "flow"] = "smart"
    display_filter: str = ""
    max_packets: Optional[int] = None


class AIAnalyzeRequest(BaseModel):
    """Richiesta analisi IA."""
    file_id: str
    protocol_filter: Optional[str] = None
    context: str = ""
    modular: bool = False
    analysis_type: Literal["chat", "full_report"] = "chat"
    force_refresh: bool = False
    use_enrichment: bool = True
    query_id: Optional[str] = None  # New: ID query preimpostata


class EnrichRequest(BaseModel):
    """Richiesta arricchimento."""
    ips: List[str]
    sources: Optional[List[str]] = None


class PacketFilter(BaseModel):
    """Filtri per lista pacchetti."""
    ip_src: Optional[str] = None
    ip_dst: Optional[str] = None
    mac_src: Optional[str] = None
    mac_dst: Optional[str] = None
    protocol: Optional[str] = None
    port: Optional[int] = None
    session_id: Optional[str] = None


class SlicePcapRequest(BaseModel):
    """Richiesta estrazione PCAP ritagliato per alert o IP."""
    file_id: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    proto: Optional[str] = None
    scope: Literal["session", "host_src", "host_dst", "both_ips", "custom"] = "session"
    custom_filter: Optional[str] = None
    max_packets: int = 2000


class AlertAIContextRequest(BaseModel):
    """Richiesta contesto investigativo per l'AI basato su singolo alert."""
    file_id: str
    alert: Dict[str, Any]
    scope: Literal["session", "host_src", "host_dst", "both_ips", "custom"] = "session"
    max_packets: int = 30


# ==============================================================================
# ENDPOINTS
# ==============================================================================

@app.get("/")
async def root():
    """Health check."""
    return {"status": "ok", "service": "Pcap Analyzer API"}


@app.get("/health")
async def health():
    """Health check dettagliato."""
    try:
        parser = TsharkParser()
        tshark_version = parser.check_tshark()
        tshark_ok = True
    except Exception as e:
        tshark_version = str(e)
        tshark_ok = False
    
    # Verifica IA
    ai_client = AIClient()
    ai_ok = await ai_client.is_available()
    
    # Verifica enrichment
    enrichment = EnrichmentOrchestrator()
    enrichment_sources = enrichment.get_available_sources()
    
    # Verifica Docker (per analisi flussi Zeek/Suricata)
    try:
        flow_analyzer = FlowAnalyzer()
        docker_info = flow_analyzer.check_docker()
    except Exception as e:
        docker_info = {"available": False, "error": str(e)}
    
    return {
        "status": "ok" if tshark_ok else "degraded",
        "tshark": {
            "available": tshark_ok,
            "version": tshark_version
        },
        "docker": docker_info,
        "ai": {
            "available": ai_ok,
            "endpoint": "http://127.0.0.1:1234"
        },
        "enrichment": {
            "sources": enrichment_sources
        }
    }


# ---- UPLOAD ----

@app.post("/upload")
async def upload_pcap(file: UploadFile = File(...)):
    """
    Carica un file PCAP.
    
    Returns:
        file_id: ID per riferimento nelle analisi successive
    """
    # Valida estensione
    if not file.filename:
        raise HTTPException(400, "Nome file mancante")
    
    ext = Path(file.filename).suffix.lower()
    if ext not in ('.pcap', '.pcapng', '.cap'):
        raise HTTPException(400, f"Formato non supportato: {ext}. Usa .pcap o .pcapng")
    
    # Genera ID univoco
    import uuid
    file_id = str(uuid.uuid4())
    
    print(f"DEBUG: Ricezione file {file.filename} (ID: {file_id})")
    # Salva file
    file_path = UPLOAD_DIR / f"{file_id}{ext}"
    
    try:
        async with aiofiles.open(file_path, 'wb') as f:
            print(f"DEBUG: Inizio scrittura streaming file su {file_path}")
            while chunk := await file.read(1024 * 1024): # 1MB chunk
                await f.write(chunk)
            print(f"DEBUG: Scrittura completata.")
    except Exception as e:
        print(f"DEBUG ERROR: {e}")
        raise HTTPException(500, f"Errore salvataggio file: {e}")
    
    return {
        "file_id": file_id,
        "filename": file.filename,
        "size": os.path.getsize(file_path),
        "path": str(file_path)
    }


# ---- ANALYZE ----

@app.post("/analyze")
async def analyze_pcap(request: AnalyzeRequest):
    """
    Analizza un file PCAP caricato.
    
    Args:
        request: Parametri analisi
        
    Returns:
        Risultato completo analisi
    """
    # Trova file
    file_path = _find_pcap_file(request.file_id)
    
    if not file_path:
        raise HTTPException(404, f"File non trovato: {request.file_id}")
    
    # Cache key
    cache_key = get_cache_key(request.file_id, request.level, request.display_filter, request.max_packets)
    
    # Check cache (DISABLED)
    # if cache_key in analysis_cache:
    #     return analysis_cache[cache_key]
    
    try:
        # GESTIONE ANALISI FLUSSI → Reindirizzata a FastZeekIndexer (no Suricata, 5-10x più veloce)
        if request.level == "flow":
            print(f"DEBUG: Avvio FastZeekIndexer (redirect da flow) per {file_path}")
            fast_result = fast_indexer.analyze(str(file_path), file_id=request.file_id)
            
            # Salva in cache per flow E smart (condividono i dati Zeek)
            analysis_cache[cache_key] = fast_result
            smart_cache_key = get_cache_key(request.file_id, "smart", "", None)
            analysis_cache[smart_cache_key] = fast_result
            
            # Risposta leggera
            response_dict = fast_result.copy()
            response_dict["analysis_level"] = "flow"
            response_dict["packets"] = []
            return response_dict

        # GESTIONE ANALISI RAPIDA (ZEEK ALERT-DRIVEN INDEXING)
        if request.level == "smart":
            print(f"DEBUG: Avvio FastZeekIndexer (Zeek Alert Indexing) per {file_path}")
            fast_result = fast_indexer.analyze(str(file_path), file_id=request.file_id)
            
            # Salva in cache per smart
            analysis_cache[cache_key] = fast_result
            
            # Popola anche la cache per i flussi Zeek per FlowDashboard e AI Chat
            flow_cache_key = f"{request.file_id}:flow::{None}"
            analysis_cache[flow_cache_key] = fast_result
            
            # Risposta leggera con pacchetti vuoti nella preview iniziale (caricati via paginazione /packets)
            response_dict = fast_result.copy()
            response_dict["packets"] = []
            return response_dict

        print(f"DEBUG: Avvio TsharkParser per {file_path} (Level: {request.level})")
        parser = TsharkParser()
        result = parser.parse(
            pcap_path=str(file_path),
            level=request.level,
            display_filter=request.display_filter,
            max_packets=request.max_packets
        )
        print(f"DEBUG: Parsing completato. Pacchetti estratti: {len(result.packets)}")
        
        # Aggiungi correlazione sessioni
        if request.level in ("standard", "full"):
            print("DEBUG: Avvio correlazione sessioni...")
            correlator = SessionCorrelator(result.packets)
            sessions = correlator.correlate()
            result_dict = asdict(result)
            result_dict["sessions"] = list(sessions.values())
            result_dict["complete_sessions"] = len(correlator.get_complete_sessions())
            result_dict["failed_sessions"] = len(correlator.get_failed_sessions())
            
            # Calcolo statistiche avanzate Handshake (Successi/Fallimenti)
            # Mappa host_stats per IP per accesso rapido
            stats_by_ip = {h["ip"]: h for h in result_dict["host_stats"]}
            
            for sess in sessions.values():
                src = sess.get("src_ip")
                dst = sess.get("dst_ip")
                
                # Aggiorna contatori se gli host sono tracciati
                if src in stats_by_ip and sess.get("has_syn"):
                    if sess.get("has_syn_ack"):
                         stats_by_ip[src]["syn_sent_success"] = stats_by_ip[src].get("syn_sent_success", 0) + 1
                    else:
                         stats_by_ip[src]["syn_sent_failure"] = stats_by_ip[src].get("syn_sent_failure", 0) + 1
                
                if dst in stats_by_ip and sess.get("has_syn"):
                    if sess.get("has_syn_ack"):
                         stats_by_ip[dst]["syn_received_answered"] = stats_by_ip[dst].get("syn_received_answered", 0) + 1
                    else:
                         stats_by_ip[dst]["syn_received_ignored"] = stats_by_ip[dst].get("syn_received_ignored", 0) + 1
                         
            # Aggiorna lista piatta
            result_dict["host_stats"] = list(stats_by_ip.values())
            
        else:
            result_dict = asdict(result)
        # Salva in cache (tutto il risultato completo)
        analysis_cache[cache_key] = result_dict
        
        # RISPOSTA LEGGERA: Rimuovi packets dalla risposta iniziale
        # Clona per non modificare la cache
        response_dict = result_dict.copy()
        
        # Calcolo Top Ports
        src_ports = Counter()
        dst_ports = Counter()
        for pkt in response_dict.get("packets", []):
            sp = pkt.get("src_port")
            dp = pkt.get("dst_port")
            flags = str(pkt.get("tcp_flags", ""))
            protocol = str(pkt.get("protocol", "")).upper()
            
            is_request = False
            if "TCP" in protocol or "HTTP" in protocol or flags:
                # E' un SYN e non ACK (0x02, 2, 0x0002) - Questo indica l'inizio di una connessione
                if ("0x0002" in flags or "0x02" in flags or flags == "2") and "0x0012" not in flags and "0x12" not in flags:
                    is_request = True
            else:
                # Per UDP e altri protocolli (DNS, ecc.)
                if sp and dp:
                    if sp > 1024 and dp <= 1024:
                        is_request = True
                    elif sp > dp:
                        is_request = True
                        
            if is_request:
                if sp: src_ports[sp] += 1
                if dp: dst_ports[dp] += 1
                
        response_dict["top_src_ports"] = [{"port": str(k), "count": v} for k, v in src_ports.most_common(10)]
        response_dict["top_dst_ports"] = [{"port": str(k), "count": v} for k, v in dst_ports.most_common(10)]
        
        response_dict["packets"] = [] # Frontend caricherà via paginazione
        
        return response_dict
        
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))
    except RuntimeError as e:
        raise HTTPException(500, str(e))


@app.get("/analyze/{file_id}/packets")
async def get_packets(
    file_id: str,
    level: Literal["basic", "standard", "full", "smart"] = "standard",
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    ip_src: Optional[str] = None,
    ip_dst: Optional[str] = None,
    eth_src: Optional[str] = None,
    eth_dst: Optional[str] = None,
    protocol: Optional[str] = None,
    port: Optional[int] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    ttl: Optional[int] = None,
    length: Optional[int] = None,
    session_id: Optional[str] = None,
    stream_index: Optional[int] = None,
    display_filter: Optional[str] = None,
    sort_by: Optional[str] = None,
    sort_desc: bool = False
):
    """
    Lista pacchetti con filtri, paginazione e ordinamento.
    """
    # Ottieni analisi completa
    cache_key = get_cache_key(file_id, level, display_filter, None)
    
    if cache_key not in analysis_cache:
        print(f"DEBUG: Cache MISS for {cache_key}. Re-running analysis...")
        # Fallback se la cache è stata pulita (riesegue analisi base)
        file_path = _find_pcap_file(file_id)
        if not file_path:
            raise HTTPException(404, f"File non trovato: {file_id}")
            
        if level == "smart":
            result = fast_indexer.analyze(str(file_path), file_id=file_id)
            analysis_cache[cache_key] = result
        else:
            parser = TsharkParser()
            result = parser.parse(str(file_path), level=level, display_filter=display_filter)
            analysis_cache[cache_key] = asdict(result)
    else:
        print(f"DEBUG: Cache HIT for {cache_key}")

    packets = analysis_cache[cache_key].get("packets", [])
    print(f"DEBUG: Recuperati {len(packets)} pacchetti dalla cache.")
    
    # Applica filtri
    
    # Applica filtri
    filtered = packets
    
    if ip_src:
        filtered = [p for p in filtered if ip_src in p.get("ip_src", "")]
    if ip_dst:
        filtered = [p for p in filtered if ip_dst in p.get("ip_dst", "")]
    if eth_src:
        filtered = [p for p in filtered if eth_src.lower() in p.get("eth_src", "").lower()]
    if eth_dst:
        filtered = [p for p in filtered if eth_dst.lower() in p.get("eth_dst", "").lower()]
    if protocol:
        filtered = [p for p in filtered if protocol.lower() in p.get("protocol", "").lower()]
    if port:
        filtered = [
            p for p in filtered 
            if (p.get("src_port") == port) or (p.get("dst_port") == port)
        ]
    if src_port:
        filtered = [p for p in filtered if p.get("src_port") == src_port]
    if dst_port:
        filtered = [p for p in filtered if p.get("dst_port") == dst_port]
    if ttl:
         filtered = [p for p in filtered if p.get("ttl") == ttl]
    if length:
         filtered = [p for p in filtered if p.get("length") == length]
    if session_id:
        filtered = [p for p in filtered if p.get("session_id") == session_id]
    if stream_index is not None:
        filtered = [p for p in filtered if p.get("stream_index") == stream_index]
        
    # Applica ordinamento
    if sort_by:
        try:
            reverse = sort_desc
            # Gestione campi numerici vs stringhe
            if sort_by in ["frame_number", "length", "src_port", "dst_port", "ttl", "stream_index"]:
                filtered = sorted(filtered, key=lambda x: float(x.get(sort_by, 0) or 0), reverse=reverse)
            else:
                filtered = sorted(filtered, key=lambda x: str(x.get(sort_by, "") or "").lower(), reverse=reverse)
        except Exception:
            pass # Ignora errori ordinamento

    # Paginazione
    total = len(filtered)
    paginated = filtered[offset : offset + limit]
    
    return {
        "total": total,
        "packets": paginated,
        "offset": offset,
        "limit": limit
    }


# ---- FLOW ENDPOINTS (ZEEK & SURICATA) ----

@app.get("/analyze/{file_id}/flows")
async def get_flows(
    file_id: str,
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    proto: Optional[str] = None,
    service: Optional[str] = None,
    conn_state: Optional[str] = None,
    has_anomaly: Optional[bool] = None,
    search: Optional[str] = None
):
    """
    Ritorna i flussi di rete analizzati con Zeek/Suricata, supportando filtri e paginazione.
    """
    cache_key = f"{file_id}:flow::{None}"
    cache_key_smart = f"{file_id}:smart::{None}"
    flow_data = None
    if cache_key in analysis_cache:
        flow_data = analysis_cache[cache_key]
    elif cache_key_smart in analysis_cache:
        flow_data = analysis_cache[cache_key_smart]
    else:
        disk_path = Path(__file__).parent.parent / ".tmp" / "flow_analysis" / file_id / "flow_analysis_result.json"
        if disk_path.exists():
            with open(disk_path, "r", encoding="utf-8") as f:
                flow_data = json.load(f)
                analysis_cache[cache_key] = flow_data
        else:
            pcap_file = _find_pcap_file(file_id)
            if not pcap_file:
                raise HTTPException(404, f"File {file_id} non trovato")
            # Usa FastZeekIndexer (veloce, solo Zeek) invece di FlowAnalyzer (lento, Zeek + Suricata)
            flow_data = fast_indexer.analyze(str(pcap_file), file_id=file_id)
            analysis_cache[cache_key] = flow_data

    flows = flow_data.get("flows", [])
    filtered = flows

    if src_ip:
        filtered = [f for f in filtered if src_ip.lower() in f.get("src_ip", "").lower()]
    if dst_ip:
        filtered = [f for f in filtered if dst_ip.lower() in f.get("dst_ip", "").lower()]
    if proto:
        filtered = [f for f in filtered if proto.upper() in f.get("proto", "").upper()]
    if service:
        filtered = [f for f in filtered if service.upper() in f.get("service", "").upper()]
    if conn_state:
        filtered = [f for f in filtered if f.get("conn_state") == conn_state]
    if has_anomaly is not None:
        filtered = [f for f in filtered if f.get("has_anomaly") == has_anomaly]
    if search:
        s = search.lower()
        filtered = [
            f for f in filtered
            if s in f.get("src_ip", "").lower()
            or s in f.get("dst_ip", "").lower()
            or s in str(f.get("src_port", ""))
            or s in str(f.get("dst_port", ""))
            or s in f.get("service", "").lower()
            or s in f.get("conn_state", "").lower()
            or any(s in a.lower() for a in f.get("anomalies", []))
        ]

    total = len(filtered)
    paginated = filtered[offset : offset + limit]

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "flows": paginated,
        "flow_states": flow_data.get("flow_states", {}),
        "total_anomalies": flow_data.get("total_anomalies", 0),
        "tools_used": flow_data.get("tools_used", [])
    }


@app.get("/analyze/{file_id}/flow_anomalies")
async def get_flow_anomalies(
    file_id: str,
    severity: Optional[str] = None,
    source: Optional[str] = None
):
    """
    Ritorna le anomalie e gli alert IDS rilevati da Zeek e Suricata.
    """
    cache_key = f"{file_id}:flow::{None}"
    cache_key_smart = f"{file_id}:smart::{None}"
    flow_data = None
    if cache_key in analysis_cache:
        flow_data = analysis_cache[cache_key]
    elif cache_key_smart in analysis_cache:
        flow_data = analysis_cache[cache_key_smart]
    else:
        disk_path = Path(__file__).parent.parent / ".tmp" / "flow_analysis" / file_id / "flow_analysis_result.json"
        if disk_path.exists():
            with open(disk_path, "r", encoding="utf-8") as f:
                flow_data = json.load(f)
                analysis_cache[cache_key] = flow_data
        else:
            pcap_file = _find_pcap_file(file_id)
            if not pcap_file:
                raise HTTPException(404, f"File {file_id} non trovato")
            # Usa FastZeekIndexer (veloce, solo Zeek) invece di FlowAnalyzer (lento, Zeek + Suricata)
            flow_data = fast_indexer.analyze(str(pcap_file), file_id=file_id)
            analysis_cache[cache_key] = flow_data

    anomalies = flow_data.get("anomalies", [])
    if severity:
        anomalies = [a for a in anomalies if a.get("severity", "").lower() == severity.lower()]
    if source:
        anomalies = [a for a in anomalies if source.lower() in a.get("source", "").lower()]

    return {
        "total": len(anomalies),
        "anomalies": anomalies,
        "scanner_suspects": flow_data.get("scanner_suspects", []),
        "files_extracted": flow_data.get("files_extracted", [])
    }


# ---- PCAP SLICING & ALERT FORENSIC EXTRACTION ----

@app.get("/analyze/{file_id}/download_slice")
async def download_alert_slice(
    file_id: str,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    proto: Optional[str] = None,
    scope: Literal["session", "host_src", "host_dst", "both_ips", "custom"] = "session",
    custom_filter: Optional[str] = None,
    max_packets: int = Query(2000, ge=1, le=50000)
):
    """
    Estrae al volo un PCAP ritagliato (slice) basato su un alert IDS (Suricata/Zeek) o 5-tuple
    e ne avvia immediatamente il download binario nel browser.
    """
    pcap_path = _find_pcap_file(file_id)
    if not pcap_path:
        raise HTTPException(404, f"File PCAP {file_id} non trovato")

    filter_expr = pcap_slicer.build_filter(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        proto=proto,
        scope=scope,
        custom_filter=custom_filter
    )

    slices_dir = Path(__file__).parent.parent / ".tmp" / "slices"
    slices_dir.mkdir(parents=True, exist_ok=True)

    # Nome file descrittivo
    endpoint_label = f"{src_ip or 'any'}_{src_port or ''}_to_{dst_ip or 'any'}_{dst_port or ''}".replace(":", "_").strip("_")
    out_name = f"slice_{scope}_{endpoint_label}.pcap"
    out_file = slices_dir / f"{file_id}_{out_name}"

    res = pcap_slicer.slice_pcap(
        input_pcap=pcap_path,
        output_pcap=out_file,
        filter_expr=filter_expr,
        max_packets=max_packets
    )

    if not res.get("success"):
        raise HTTPException(400, f"Estrazione PCAP non riuscita: {res.get('error')}")

    return FileResponse(
        path=str(out_file),
        media_type="application/vnd.tcpdump.pcap",
        filename=out_name,
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'}
    )


@app.post("/analyze/{file_id}/slice_pcap")
async def slice_pcap_info(req: SlicePcapRequest):
    """
    Crea uno slice PCAP e restituisce i metadati (dimensione, filtro, percorso).
    """
    pcap_path = _find_pcap_file(req.file_id)
    if not pcap_path:
        raise HTTPException(404, f"File PCAP {req.file_id} non trovato")

    filter_expr = pcap_slicer.build_filter(
        src_ip=req.src_ip,
        dst_ip=req.dst_ip,
        src_port=req.src_port,
        dst_port=req.dst_port,
        proto=req.proto,
        scope=req.scope,
        custom_filter=req.custom_filter
    )

    slices_dir = Path(__file__).parent.parent / ".tmp" / "slices"
    slices_dir.mkdir(parents=True, exist_ok=True)
    out_name = f"slice_{req.file_id}_{req.scope}.pcap"
    out_file = slices_dir / out_name

    res = pcap_slicer.slice_pcap(
        input_pcap=pcap_path,
        output_pcap=out_file,
        filter_expr=filter_expr,
        max_packets=req.max_packets
    )

    return res


@app.post("/analyze/{file_id}/alert_ai_context")
async def extract_alert_ai_context(req: AlertAIContextRequest):
    """
    Estrae i pacchetti reali corrispondenti a un alert specifico e prepara
    un prompt investigativo formattato per la chat AI.
    """
    pcap_path = _find_pcap_file(req.file_id)
    if not pcap_path:
        raise HTTPException(404, f"File PCAP {req.file_id} non trovato")

    alert = req.alert
    filter_expr = pcap_slicer.build_filter(
        src_ip=alert.get("src_ip"),
        dst_ip=alert.get("dst_ip"),
        src_port=alert.get("src_port"),
        dst_port=alert.get("dst_port"),
        proto=alert.get("proto"),
        scope=req.scope
    )

    packets = pcap_slicer.extract_context_packets(
        input_pcap=pcap_path,
        filter_expr=filter_expr,
        max_packets=req.max_packets
    )

    prompt = pcap_slicer.build_ai_alert_prompt(
        alert_data=alert,
        packets=packets
    )

    return {
        "success": True,
        "filter": filter_expr,
        "packet_count": len(packets),
        "packets": packets,
        "prompt": prompt
    }


@app.get("/analyze/{file_id}/stats")
async def get_stats(file_id: str, level: str = "standard"):
    """
    Statistiche host e protocolli.
    """
    cache_key = f"{file_id}:{level}::{None}"
    
    if cache_key not in analysis_cache:
        file_path = _find_pcap_file(file_id)
        if not file_path:
            raise HTTPException(404, f"File non trovato: {file_id}")
        
        if level == "smart":
            result = fast_indexer.analyze(str(file_path), file_id=file_id)
            analysis_cache[cache_key] = result
        else:
            parser = TsharkParser()
            result = parser.parse(str(file_path), level=level)
            analysis_cache[cache_key] = asdict(result)
    
    data = analysis_cache[cache_key]
    
    # Ordina host per attività
    host_stats = sorted(
        data.get("host_stats", []),
        key=lambda h: h.get("packets_sent", 0) + h.get("packets_received", 0),
        reverse=True
    )
    
    # Calculate top ports
    src_ports = Counter()
    dst_ports = Counter()
    for pkt in data.get("packets", []):
        sp = pkt.get("src_port")
        dp = pkt.get("dst_port")
        if sp:
            src_ports[sp] += 1
        if dp:
            dst_ports[dp] += 1
            
    top_src_ports = [{"port": str(k), "count": v} for k, v in src_ports.most_common(10)]
    top_dst_ports = [{"port": str(k), "count": v} for k, v in dst_ports.most_common(10)]
    
    return {
        "total_packets": data.get("total_packets", 0),
        "protocol_distribution": data.get("protocol_distribution", {}),
        "host_stats": host_stats[:20],  # Top 20
        "top_talkers": host_stats[:10],
        "top_src_ports": top_src_ports,
        "top_dst_ports": top_dst_ports,
        "syn_analysis": {
            "total_syn_sent": sum(h.get("syn_sent", 0) for h in host_stats),
            "total_syn_ack_sent": sum(h.get("syn_ack_sent", 0) for h in host_stats),
            "potential_scanners": [
                h for h in host_stats 
                if h.get("syn_sent", 0) > 10 and h.get("syn_ack_sent", 0) == 0
            ][:5],
            "servers": [
                h for h in host_stats
                if h.get("syn_ack_sent", 0) > 5
            ][:5]
        }
    }

# ---- PRESET QUERIES ----

@app.get("/ai/preset_queries")
async def get_preset_queries():
    """Ritorna la lista delle query preimpostate."""
    return PresetQueryEngine.PRESET_QUESTIONS


# ---- AI ANALYSIS ----

@app.post("/ai/analyze")
async def ai_analyze(request: AIAnalyzeRequest):
    """
    Analisi IA del traffico.
    """
    # Verifica disponibilità IA
    print(f"DEBUG AI: Avvio richiesta per {request.file_id} (Refresh: {request.force_refresh})")
    
    # Se richiesto refresh, puliamo la cache per questo file
    if request.force_refresh:
        keys_to_del = [k for k in analysis_cache.keys() if k.startswith(f"{request.file_id}:")]
        for k in keys_to_del: 
            print(f"DEBUG AI: Pulizia cache per {k}")
            del analysis_cache[k]

    client = AIClient()
    print("DEBUG AI: Verifica disponibilità client...")
    if not await client.is_available():
        print("DEBUG AI: Client NON disponibile")
        raise HTTPException(
            503, 
            "IA locale non disponibile su http://127.0.0.1:1234. "
            "Avvia LM Studio o altro server compatibile OpenAI."
        )
    print("DEBUG AI: Client OK")
    
    # Ottieni pacchetti (Usa 'smart' se non in cache per velocità)
    cache_key_std = f"{request.file_id}:standard::{None}"
    cache_key_smart = f"{request.file_id}:smart::{None}"
    
    if cache_key_std in analysis_cache:
        print("DEBUG AI: Trovati dati 'standard' in cache")
        packets = analysis_cache[cache_key_std].get("packets", [])
        sessions_data = analysis_cache[cache_key_std].get("sessions")
    elif cache_key_smart in analysis_cache:
        print("DEBUG AI: Trovati dati 'smart' in cache")
        packets = analysis_cache[cache_key_smart].get("packets", [])
        sessions_data = analysis_cache[cache_key_smart].get("sessions")
    else:
        # Esegui analisi 'smart' per avere dati veloci per l'IA
        file_path = _find_pcap_file(request.file_id)
        if not file_path:
            print(f"DEBUG AI: File {request.file_id} non trovato!")
            raise HTTPException(404, f"File non trovato: {request.file_id}")
        
        print(f"DEBUG AI: Esecuzione analisi SMART (Zeek Fast Indexer) per report IA (File ID: {request.file_id})")
        result_dict = fast_indexer.analyze(str(file_path), file_id=request.file_id, force_refresh=request.force_refresh)
        analysis_cache[cache_key_smart] = result_dict
        packets = result_dict.get("packets", [])
        sessions_data = result_dict.get("sessions")
    
    print(f"DEBUG AI: Trovati {len(packets)} pacchetti per l'IA")
    if not packets:
        raise HTTPException(400, "Nessun pacchetto da analizzare")
    
    # GESTIONE QUERY INDEXED (New)
    prompt_suffix = ""
    indexes = {}
    
    if request.query_id:
        print(f"DEBUG AI: Esecuzione Query Preimpostata: {request.query_id}")
        # Recupera indici dalla cache corretta
        if cache_key_std in analysis_cache:
            indexes = analysis_cache[cache_key_std].get("indexes", {})
        elif cache_key_smart in analysis_cache:
            indexes = analysis_cache[cache_key_smart].get("indexes", {})
            
        if not indexes:
            print("WARNING AI: Indici non trovati in cache, impossibile usare query ottimizzata.")
            pass
        else:
            # Filtra pacchetti usando l'indice O(1)
            filtered_pkts, suffix = PresetQueryEngine.get_packets_by_query(
                request.query_id, 
                indexes, 
                packets # Passa tutti i pacchetti per fallback o deep inspection
            )
            
            if filtered_pkts:
                print(f"DEBUG AI: Query {request.query_id} -> {len(filtered_pkts)} pacchetti filtrati.")
                packets = filtered_pkts
                prompt_suffix = f"\n\n[FOCUS QUERY: {request.query_id}]\n{suffix}"
            else:
                 print(f"DEBUG AI: Query {request.query_id} -> 0 pacchetti trovati.")
                 return {
                     "success": True,
                     "analysis_type": request.analysis_type,
                     "findings": [f"Nessun pacchetto trovato per la query '{request.query_id}'."],
                     "anomalies": [],
                     "recommendations": []
                 }

    async with client:
        analyzer = AIAnalyzer(client)
        
        if request.modular:
            # Analisi modulare per dataset grandi
            report = await analyzer.modular_analysis(
                packets=packets,
                context=request.context
            )
            return asdict(report)
        else:
            # Analisi singola
            # Estrai scanner IPs e Statistiche Globali dalla cache se disponibile
            scanner_context = ""
            dashboard_summary = ""
            
            if cache_key_std in analysis_cache:
                cache_data = analysis_cache[cache_key_std]
                
                # 1. Scanners
                host_stats = cache_data.get("host_stats", [])
                potential_scanners = [
                    h for h in host_stats 
                    if h.get("syn_sent", 0) > 10 and h.get("syn_ack_sent", 0) == 0
                ]
                if potential_scanners:
                    scanner_ips = [f"{h['ip']} ({h['syn_sent']} SYN)" for h in potential_scanners[:15]]
                    scanner_context = f"\n\nSCANNERS:\n{', '.join(scanner_ips)}\n\n"
                    
                # 2. Statistiche Globali per Contesto IA
                creds = cache_data.get("credentials", [])
                cred_summary = f"- Credenziali: {len(creds)} trovate"
                if creds:
                    cred_summary += f" (es. {', '.join([c.get('protocol', '') for c in creds[:3]])})"
                    
                top_hosts = sorted(host_stats, key=lambda x: x.get('packets_sent', 0) + x.get('packets_recv', 0), reverse=True)[:3]
                hosts_summary = "- Top Hosts: " + ", ".join([f"{h.get('ip')} ({h.get('packets_sent', 0)} pkts sent)" for h in top_hosts])
                
                l7 = cache_data.get("l7_stats", {})
                http = l7.get("http_methods", {})
                dns = l7.get("dns_queries", {})
                l7_summary = f"- HTTP Methods: {dict(http)} | Top DNS: {list(dict(dns).keys())[:3]}"
                
                dashboard_summary = f"\n\n[STATISTICHE GLOBALI PCAP]\n{cred_summary}\n{hosts_summary}\n{l7_summary}\n"

            # 3. Flussi & IDS (Zeek + Suricata)
            flow_summary_context = ""
            cache_key_flow = f"{request.file_id}:flow::{None}"
            if cache_key_flow in analysis_cache:
                flow_data = analysis_cache[cache_key_flow]
                if flow_data.get("ai_flow_summary"):
                    flow_summary_context = f"\n\n{flow_data['ai_flow_summary']}\n\n"
            else:
                disk_path = Path(__file__).parent.parent / ".tmp" / "flow_analysis" / request.file_id / "flow_analysis_result.json"
                if disk_path.exists():
                    try:
                        with open(disk_path, "r", encoding="utf-8") as f:
                            disk_flow = json.load(f)
                            if disk_flow.get("ai_flow_summary"):
                                flow_summary_context = f"\n\n{disk_flow['ai_flow_summary']}\n\n"
                    except Exception:
                        pass

            # Costruisci il contesto finale per l'IA
            extra_context = scanner_context + dashboard_summary + flow_summary_context + prompt_suffix
            full_context = request.context + extra_context if extra_context else request.context
            
            ai_request = AIAnalysisRequest(
                packets=packets,
                analysis_type=request.analysis_type,
                protocol_filter=request.protocol_filter,
                context=full_context,
                sessions=sessions_data if request.analysis_type == "full_report" else None,
                use_enrichment=request.use_enrichment
            )
            result = await analyzer.analyze(ai_request)
            return asdict(result)


@app.post("/ai/deep_scan")
async def ai_deep_scan(request: AIAnalyzeRequest):
    """
    Esegue scansione forense profonda (multi-stage).
    """
    client = AIClient()
    if not await client.is_available():
        raise HTTPException(503, "IA non disponibile")

    # Recupera pacchetti (logica semplificata, usa cache standard)
    # Recupera pacchetti (logica semplificata, usa cache standard)
    cache_key = f"{request.file_id}:standard::{None}"
    packets = []
    
    if cache_key in analysis_cache:
        packets = analysis_cache[cache_key].get("packets", [])
    else:
        # Fallback: Tenta di ricaricare il file se la cache è vuota (es. dopo riavvio)
        print(f"DEBUG: Cache miss per {request.file_id}. Tentativo reload da disco...")
        try:
            # Cerca file
            file_path = None
            for ext in ['.pcap', '.pcapng', '.cap']:
                p = UPLOAD_DIR / f"{request.file_id}{ext}"
                if p.exists():
                    file_path = p
                    break
            
            if not file_path:
                raise HTTPException(404, "File PCAP non trovato. Carica nuovamente il file.")
                
            # Parsing "al volo"
            parser = TsharkParser()
            res = parser.parse(str(file_path), level="standard")
            packets = res.packets
            
            # Opzionale: ripopola cache minima
            analysis_cache[cache_key] = asdict(res)
            print(f"DEBUG: Reload completato. {len(packets)} pacchetti caricati.")
            
        except HTTPException:
            raise
        except Exception as e:
            print(f"DEBUG ERROR RELOAD: {e}")
            raise HTTPException(500, f"Errore durante il reload del file: {str(e)}")
            
    if not packets:
        raise HTTPException(404, "Nessun pacchetto trovato nel file.")
    
    # Init Deep Analyzer
    deep_analyzer = DeepForensicAnalyzer(client)
    
    # Esegui scansione
    results = await deep_analyzer.run_deep_scan(
        packets, 
        context=request.context,
        use_enrichment=request.use_enrichment
    )
    
    # Aggiungi info scanner se presenti
    host_stats = analysis_cache[cache_key].get("host_stats", [])
    scanners = [h for h in host_stats if h.get("syn_sent", 0) > 10 and h.get("syn_ack_sent", 0) == 0]
    if scanners:
        results['scanners'] = scanners[:20]

    return results


class ChatSynthesisRequest(BaseModel):
    chat_history: List[Dict[str, str]]

@app.post("/ai/synthesize_chat")
async def synthesize_chat(req: ChatSynthesisRequest):
    """Genera un report basato sulla cronologia della chat."""
    client = AIClient()
    if not await client.is_available():
        raise HTTPException(503, "IA non disponibile")
        
    # Costruisci contesto dalla chat
    conversation_text = ""
    for msg in req.chat_history:
        role = msg.get("role", "unknown")
        content = msg.get("content", "")
        # Salta messaggi di sistema/errori se necessario, o includili per contesto
        conversation_text += f"\n[{role.upper()}]: {content}\n"
        
    prompt = f"""[ROLE] Forensic Report Writer
[TASK] Analizza il seguente log di investigazione (Chat) e genera un Report Forense Conclusivo.
Usa TUTTE le informazioni emerse durante la conversazione.

[INVESTIGATION LOG]
{conversation_text}

[OUTPUT FORMAT]
Genera un report in Markdown (senza preamboli) con:
# 🛡️ Report Investigativo Sintetico
## 1. Riepilogo Esecutivo
## 2. Dettagli Emersi (Evidence)
## 3. Conclusioni e Raccomandazioni
"""

    try:
        response = await client.chat([{"role": "user", "content": prompt}])
        return {"report": response}
    except Exception as e:
        raise HTTPException(500, f"Errore sintesi chat: {e}")


# ---- FORENSICS ----
import sys
from pathlib import Path
# Aggiungi la cartella execution al path per importare i moduli
sys.path.append(str(Path(__file__).parent.parent / "execution"))

from forensics import ForensicEnricher

@app.get("/analyze/forensics/{file_id}")
async def get_forensics(file_id: str):
    """Ottieni artefatti forensi avanzati per dashboard."""
    cache_key = f"{file_id}:standard::{None}"
    
    # Auto-reload logic (reuse similar logic from Deep Scan if needed, or rely on cache)
    if cache_key not in analysis_cache:
         # Try reload
         file_path = None
         for ext in ['.pcap', '.pcapng', '.cap']:
             p = UPLOAD_DIR / f"{file_id}{ext}"
             if p.exists():
                 file_path = p
                 break
         
         if file_path:
             try:
                 parser = TsharkParser()
                 res = parser.parse(str(file_path), level="standard")
                 analysis_cache[cache_key] = asdict(res)
             except Exception:
                 raise HTTPException(404, "Analisi non trovata e reload fallito.")
         else:
             raise HTTPException(404, "Analisi non trovata. Esegui prima l'analisi.")

    packets = analysis_cache[cache_key].get("packets", [])
    if not packets:
        raise HTTPException(404, "Nessun pacchetto disponibile.")

    enricher = ForensicEnricher(packets)
    
    return {
        "credentials": enricher.extract_credentials(),
        "network_graph": enricher.build_network_graph(),
        "arp_graph": enricher.build_arp_graph(),
        "dns_graph": enricher.build_dns_graph(),
        "port_3d_graph": enricher.build_port_3d_graph(),
        "arp_table": enricher.analyze_arp(),
        "timeline": enricher.analyze_timeline(),
        "l7_stats": enricher.get_l7_stats()
    }


class ReportRequest(BaseModel):
    analysis_data: Dict[str, Any]
    chat_history: Optional[List[Dict[str, str]]] = None

@app.post("/ai/generate_report")
async def generate_report(req: ReportRequest):
    """
    Genera report PDF forense.
    """
    generator = ForensicReportGenerator()
    pdf_bytes = generator.generate(req.analysis_data, req.chat_history)
    
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=forensic_report.pdf"}
    )


class ExportMessageRequest(BaseModel):
    content: str
    role: str = "ai"

@app.post("/ai/export_message")
async def export_message(req: ExportMessageRequest):
    """
    Esporta un singolo messaggio in PDF.
    """
    generator = ForensicReportGenerator()
    pdf_bytes = generator.generate_single_message(req.content, req.role)
    
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=ai_response.pdf"}
    )



@app.get("/ai/status")
async def ai_status():
    """Verifica stato IA locale."""
    client = AIClient()
    available = await client.is_available()
    
    return {
        "available": available,
        "endpoint": "http://127.0.0.1:1234",
        "message": "IA pronta" if available else "IA non raggiungibile"
    }


# ---- ENRICHMENT ----

@app.post("/enrich")
async def enrich_ips(request: EnrichRequest):
    """
    Arricchisce IP con informazioni di reputazione.
    """
    orchestrator = EnrichmentOrchestrator()
    sources = orchestrator.get_available_sources()
    
    if not sources:
        raise HTTPException(
            503,
            "Nessuna fonte di arricchimento configurata. "
            "Aggiungi VIRUSTOTAL_API_KEY e/o ABUSEIPDB_API_KEY in .env"
        )
    
    results = await orchestrator.enrich_batch(
        ips=request.ips,
        sources=request.sources
    )
    
    return {
        "sources_used": sources,
        "results": {ip: asdict(rep) for ip, rep in results.items()}
    }


@app.get("/enrich/{ip}")
async def enrich_single_ip(ip: str):
    """Arricchisce singolo IP."""
    orchestrator = EnrichmentOrchestrator()
    
    if not orchestrator.get_available_sources():
        raise HTTPException(503, "Nessuna fonte di arricchimento configurata")
    
    result = await orchestrator.enrich_ip(ip)
    return asdict(result)


@app.get("/enrich/status")
async def enrich_status():
    """Stato servizi di arricchimento."""
    orchestrator = EnrichmentOrchestrator()
    return {
        "available_sources": orchestrator.get_available_sources()
    }


# ==============================================================================
# HELPERS
# ==============================================================================

def _find_pcap_file(file_id: str) -> Optional[Path]:
    """Trova file PCAP per ID."""
    for ext in ('.pcap', '.pcapng', '.cap'):
        path = UPLOAD_DIR / f"{file_id}{ext}"
        if path.exists():
            return path
    return None


# ==============================================================================
# MAIN
# ==============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
