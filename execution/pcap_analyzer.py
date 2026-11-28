#!/usr/bin/env python3
"""
Pcap Analyzer - Core Engine

Obiettivo:
    Estrae e organizza dati forensi da file PCAP usando Tshark.
    Supporta analisi a livelli (basic/standard/full) e correlazione host.

Dipendenze:
    - tshark (Wireshark CLI)
    - Python 3.10+
"""

import subprocess
import json
import os
import re
import binascii
from dataclasses import dataclass, field, asdict
import pandas as pd
from typing import Optional, List, Dict, Any, Literal
from collections import defaultdict
from pathlib import Path
import io
import shutil
import tempfile
from concurrent.futures import ProcessPoolExecutor, as_completed



# ==============================================================================
# DATA CLASSES
# ==============================================================================

@dataclass
class PacketBasic:
    """Livello base: L2/L3"""
    frame_number: int
    timestamp: str
    eth_src: str = ""
    eth_dst: str = ""
    ip_src: str = ""
    ip_dst: str = ""
    protocol: str = ""
    length: int = 0
    ttl: int = 0


@dataclass
class PacketStandard(PacketBasic):
    """Livello standard: + L4 + Payloads + Core App Metadata"""
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: str = ""
    session_id: str = ""
    stream_index: Optional[int] = None
    payload_hex: str = ""
    payload_ascii: str = ""
    dns_query: str = ""
    dns_response: str = ""


@dataclass
class PacketFull(PacketStandard):
    """Livello full: + L7 metadata (HTTP etc)"""
    http_host: str = ""
    http_uri: str = ""


@dataclass 
class HostStats:
    """Statistiche per singolo host"""
    ip: str
    mac: str = ""
    syn_sent: int = 0
    syn_ack_sent: int = 0
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    protocols: List[str] = field(default_factory=list)
    connected_hosts: List[str] = field(default_factory=list)
    # Metriche avanzate handshake
    syn_sent_success: int = 0
    syn_sent_failure: int = 0
    syn_received_answered: int = 0
    syn_received_ignored: int = 0


@dataclass
class AnalysisResult:
    """Risultato completo dell'analisi"""
    file_name: str
    file_size: int
    total_packets: int
    analysis_level: str
    packets: List[Dict[str, Any]] = field(default_factory=list)
    host_stats: List[Dict[str, Any]] = field(default_factory=list)
    protocol_distribution: Dict[str, int] = field(default_factory=dict)
    # INDEXES (New)
    indexes: Dict[str, Dict[str, List[int]]] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


# ==============================================================================
# INDEXER
# ==============================================================================

class AttributeIndexer:
    """
    Crea indici invertiti per ricerca rapida O(1).
    Supporta: IP -> Frame List, Port -> Frame List, Protocol -> Frame List
    """
    
    @staticmethod
    def build_index(packets: List[Dict[str, Any]]) -> Dict[str, Dict[str, List[int]]]:
        """
        Costruisce indici per IP, Porte e Protocolli.
        
        Returns:
            Dict con chiavi 'ip', 'port', 'protocol' mappati a {valore: [frame_numbers]}
        """
        ip_index = defaultdict(list)
        port_index = defaultdict(list)
        protocol_index = defaultdict(list)
        
        for pkt in packets:
            fn = int(pkt.get('frame_number', 0))
            if fn == 0: continue
            
            # IP Index
            if src := pkt.get('ip_src'): ip_index[src].append(fn)
            if dst := pkt.get('ip_dst'): ip_index[dst].append(fn)
            
            # Port Index
            if sp := pkt.get('src_port'): port_index[str(sp)].append(fn)
            if dp := pkt.get('dst_port'): port_index[str(dp)].append(fn)
            
            # Protocol Index
            if proto := pkt.get('protocol'): 
                # Indicizza sia protocollo completo che base
                protocol_index[proto].append(fn)
                if ':' in proto:
                    protocol_index[proto.split(':')[-1]].append(fn)
                    
        return {
            "ip": dict(ip_index),
            "port": dict(port_index),
            "protocol": dict(protocol_index)
        }


# ==============================================================================
# TSHARK PARSER
# ==============================================================================

class TsharkParser:
    """
    Parser PCAP basato su Tshark.
    Estrae dati a diversi livelli di profondità.
    """
    
    # Campi Tshark per ogni livello
    FIELDS_BASIC = [
        "frame.number", "frame.time_epoch", "frame.len",
        "eth.src", "eth.dst",
        "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
        "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
        "frame.protocols", "ip.ttl"
    ]
    
    FIELDS_STANDARD = FIELDS_BASIC + [
        "tcp.srcport", "tcp.dstport", "tcp.flags", "tcp.stream",
        "udp.srcport", "udp.dstport", "udp.stream",
        "data.data", "tcp.payload", "udp.payload",
        "dns.qry.name", "dns.a", "dns.aaaa"
    ]
    
    FIELDS_FULL = FIELDS_STANDARD + [
        "http.host", "http.request.uri", "http.response.code"
    ]
    
    # Filtro Smart: SYN (connessioni), DNS, ICMP, HTTP + Campionamento statistico
    SMART_FILTER = (
        "(tcp.flags.syn==1 and tcp.flags.ack==0) or "
        "dns or icmp or http or "
        "(frame.number % 50 == 0)"
    )
    
    def __init__(self, tshark_path: str = r'C:\Program Files\Wireshark\tshark.exe'):
        """
        Inizializza il parser.
        
        Args:
            tshark_path: Percorso eseguibile tshark (default: cerca in PATH)
        """
        self.tshark_path = tshark_path
        self.editcap_path = str(Path(tshark_path).parent / "editcap.exe")
        self._verify_tshark()
    
    def _verify_tshark(self) -> None:
        """Verifica che tshark sia disponibile."""
        try:
            result = subprocess.run(
                [self.tshark_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode != 0:
                raise RuntimeError("Tshark non funziona correttamente")
        except FileNotFoundError:
            raise RuntimeError(
                "Tshark non trovato. Installa Wireshark e assicurati che tshark sia nel PATH.\n"
                "Windows: https://www.wireshark.org/download.html"
            )
    
    def check_tshark(self) -> str:
        """Ritorna la versione di tshark."""
        result = subprocess.run(
            [self.tshark_path, "--version"],
            capture_output=True,
            text=True
        )
        first_line = result.stdout.split('\n')[0]
        return first_line
    
    def parse(
        self, 
        pcap_path: str, 
        level: Literal["basic", "standard", "full", "smart"] = "standard",
        display_filter: str = "",
        max_packets: Optional[int] = None
    ) -> AnalysisResult:
        """
        Analizza un file PCAP.
        
        Args:
            pcap_path: Percorso al file PCAP
            level: Livello di analisi (basic/standard/full)
            display_filter: Filtro Wireshark opzionale (es. "ip.addr == 192.168.1.1")
            max_packets: Numero massimo di pacchetti da processare
            
        Returns:
            AnalysisResult con tutti i dati estratti
        """
        pcap_path = Path(pcap_path)
        if not pcap_path.exists():
            raise FileNotFoundError(f"File PCAP non trovato: {pcap_path}")
        
        # Seleziona campi in base al livello
        if level == "basic":
            fields = self.FIELDS_BASIC
        elif level == "smart":
            fields = self.FIELDS_STANDARD # Smart usa campi standard ma con filtro aggressivo
        elif level == "standard":
            fields = self.FIELDS_STANDARD
        else:
            fields = self.FIELDS_FULL
        
        # Costruisci comando tshark
        cmd = [
            self.tshark_path,
            "-r", str(pcap_path),
            "-n", "-2",
            "-T", "fields",
        ]
        
        # Aggiungi campi
        for f in fields:
            cmd.extend(["-e", f])
            
        if display_filter:
            cmd.extend(["-Y", display_filter])
        elif level == "smart":
            cmd.extend(["-Y", self.SMART_FILTER])
            
        if max_packets:
            cmd.extend(["-c", str(max_packets)])
        
        # Aggiungi separatori e configurazioni per output campi
        cmd.extend(["-E", "separator=/t", "-E", "quote=n", "-E", "header=n"])
        
        # Mappatura colonne basata sui campi richiesti
        cols = [f.replace('.', '_') for f in fields]

        # Gestione file grandi (> 50MB)
        file_size_mb = pcap_path.stat().st_size / (1024 * 1024)
        if file_size_mb > 50 and not max_packets:
            print(f"INFO: File grande ({file_size_mb:.1f} MB), attivo elaborazione parallela...")
            return self._parse_parallel(pcap_path, level, display_filter, fields)

        # Esegui tshark (Standard loop per file piccoli)
        return self._parse_sequential(pcap_path, level, display_filter, fields, cmd, cols)

    def _parse_sequential(
        self, 
        pcap_path: Path, 
        level: str, 
        display_filter: str, 
        fields: List[str],
        cmd: List[str],
        cols: List[str]
    ) -> AnalysisResult:
        """Analisi sequenziale standard per file piccoli o fallback."""
        packets = []
        errors = []
        
        try:
            print(f"DEBUG: Esecuzione comando: {' '.join(cmd)}")
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding='utf-8',
                errors='replace'
            )
            
            # Leggi stream con pandas
            try:
                stdout_data, stderr_data = process.communicate()
                
                print(f"DEBUG: Tshark stdout length: {len(stdout_data)}")
                if stderr_data.strip():
                     print(f"DEBUG TSHARK STDERR: {stderr_data.strip()[:200]}...")

                if process.returncode != 0:
                    print(f"DEBUG: Tshark ha restituito errore {process.returncode}")
                    if not stdout_data:
                        raise RuntimeError(f"Tshark error: {stderr_data}")

                if not stdout_data.strip():
                    df = pd.DataFrame(columns=cols)
                else:
                    df = pd.read_csv(
                        io.StringIO(stdout_data), 
                        sep='\t', 
                        header=None, 
                        names=cols, 
                        keep_default_na=False,
                        dtype=str,
                        low_memory=False
                    )
                    print(f"DEBUG: DF creato con {len(df)} righe")
            except Exception as e:
                print(f"DEBUG: Errore durante pd.read_csv: {str(e)}")
                df = pd.DataFrame(columns=cols)

            if not df.empty:
                df_processed = self._post_process_df(df, fields)
                packets = df_processed.to_dict(orient='records')

            process.kill()
            
        except Exception as e:
            if 'process' in locals() and process.poll() is None:
                process.kill()
            raise RuntimeError(f"Errore durante l'esecuzione di tshark: {str(e)}")
        
        host_stats = self._calculate_host_stats(packets)
        protocol_dist = self._calculate_protocol_distribution(packets)
        
        return AnalysisResult(
            file_name=pcap_path.name,
            file_size=pcap_path.stat().st_size,
            total_packets=len(packets),
            analysis_level=level,
            packets=packets,
            host_stats=[asdict(h) for h in host_stats.values()],
            protocol_distribution=protocol_dist,
            indexes=AttributeIndexer.build_index(packets),
            errors=errors
        )
    
    def _parse_packet(
        self, 
        layers: Dict[str, Any], 
        level: str
    ) -> Optional[PacketBasic]:
        """Converte i layer tshark in dataclass."""
        
        # DEBUG: Log keys structure with source-relative path AND STDOUT
        if not hasattr(self, "_debug_keys_logged"):
            try:
                msg = f"DEBUG START PARSING (PID: {os.getpid()})\n"
                msg += f"DEBUG LAYER KEYS: {list(layers.keys())}\n"
                msg += f"DEBUG NESTED TCP: {layers.get('tcp', 'N/A')}\n"
                print(msg) # Print to stdout
                
                log_path = Path(__file__).parent / "debug_pcap.log"
                with open(log_path, "a") as f:
                    f.write(msg)
            except Exception as e:
                print(f"DEBUG LOG ERROR: {e}")
            self._debug_keys_logged = True
        
        def get_val(key: str, default: Any = "") -> Any:
            """Estrae valore gestendo liste, nesting e punteggiatura (punti/underscore)."""
            
            # 1. Prova accesso diretto (esatto come passato, es. 'frame.number' o 'frame_number')
            val = layers.get(key)
            
            # 2. Prova con traduzione punti <-> underscore
            if val is None:
                alt_key = key.replace('.', '_') if '.' in key else key.replace('_', '.')
                val = layers.get(alt_key)
            
            # 3. Prova nesting (Tshark EK nesting standard)
            if val is None:
                for sub in ['tcp', 'udp', 'ip', 'ipv6', 'eth', 'frame', 'http', 'dns', 'arp']:
                    if sub in layers and isinstance(layers[sub], dict):
                        val = layers[sub].get(key)
                        if val is None:
                            alt_key = key.replace('.', '_') if '.' in key else key.replace('_', '.')
                            val = layers[sub].get(alt_key)
                        if val is not None: break
            
            val = val if val is not None else default
            
            if isinstance(val, list):
                return val[0] if val else default
            return val
        
        # Campi base
        try:
            frame_number = int(get_val("frame_number", 0))
        except (ValueError, TypeError):
            frame_number = 0
            
        timestamp = get_val("frame_time_epoch", "")
        eth_src = get_val("eth_src", "")
        eth_dst = get_val("eth_dst", "")
        
        # IP Extraction Logic Enhanced for ARP
        ip_src = get_val("ip_src") or get_val("ipv6_src") or get_val("arp_src_proto_ipv4", "")
        ip_dst = get_val("ip_dst") or get_val("ipv6_dst") or get_val("arp_dst_proto_ipv4", "")
        
        protocol = get_val("frame_protocols", "")
        
        try:
            length = int(get_val("frame_len", 0))
        except (ValueError, TypeError):
            length = 0

        try:
            ttl = int(get_val("ip_ttl", 0))
        except (ValueError, TypeError):
            ttl = 0
        
        if level == "basic":
            return PacketBasic(
                frame_number=frame_number,
                timestamp=timestamp,
                eth_src=eth_src,
                eth_dst=eth_dst,
                ip_src=ip_src,
                ip_dst=ip_dst,
                protocol=protocol,
                length=length,
                ttl=ttl
            )
        
        # Campi standard (L4)
        src_port = None
        dst_port = None
        tcp_flags = ""
        stream_index = None
        
        if get_val("tcp_srcport"):
            try:
                src_port = int(get_val("tcp_srcport"))
                dst_port = int(get_val("tcp_dstport"))
                tcp_flags = get_val("tcp_flags", "")
                stream_index = int(get_val("tcp_stream", 0))
            except (ValueError, TypeError):
                pass
        # Prioritize UDP info if present, even if other layers exist (fixing DNS port issue)
        if src_port is None and get_val("udp_srcport"):
            try:
                src_port = int(get_val("udp_srcport"))
                dst_port = int(get_val("udp_dstport"))
                stream_index = int(get_val("udp_stream", 0))
            except (ValueError, TypeError):
                pass
        
        # Session ID: combinazione IP:port per identificare la sessione
        session_id = ""
        if ip_src and ip_dst and src_port and dst_port:
            # Ordina per avere ID consistente in entrambe le direzioni
            endpoints = sorted([(ip_src, src_port), (ip_dst, dst_port)])
            session_id = f"{endpoints[0][0]}:{endpoints[0][1]}-{endpoints[1][0]}:{endpoints[1][1]}"
        
        # Campi L7 (Payload/App) - Estratti per tutti i pacchetti se disponibili
        payload_hex = get_val("data.data") or get_val("tcp.payload") or get_val("udp.payload", "")
        
        # Log payload debug
        if payload_hex:
            try:
                with open(".tmp/debug_parser.log", "a") as f:
                    f.write(f"DEBUG: Payload for pkt {frame_number}: {payload_hex[:20]}...\n")
            except: pass
        dns_query = get_val("dns.qry.name", "")
        dns_response = get_val("dns.a") or get_val("dns.aaaa", "")
        
        if level == "standard":
            return PacketStandard(
                frame_number=frame_number,
                timestamp=timestamp,
                eth_src=eth_src,
                eth_dst=eth_dst,
                ip_src=ip_src,
                ip_dst=ip_dst,
                protocol=protocol,
                length=length,
                ttl=ttl,
                src_port=src_port,
                dst_port=dst_port,
                tcp_flags=tcp_flags,
                session_id=session_id,
                stream_index=stream_index,
                payload_hex=payload_hex,
                payload_ascii=payload_ascii,
                dns_query=dns_query,
                dns_response=dns_response
            )
        
        return PacketFull(
            frame_number=frame_number,
            timestamp=timestamp,
            eth_src=eth_src,
            eth_dst=eth_dst,
            ip_src=ip_src,
            ip_dst=ip_dst,
            protocol=protocol,
            length=length,
            ttl=ttl,
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            session_id=session_id,
            stream_index=stream_index,
            payload_hex=payload_hex,
            payload_ascii=payload_ascii,
            http_host=http_host,
            http_uri=http_uri,
            dns_query=dns_query,
            dns_response=dns_response
        )
    
    def _post_process_df(self, df: pd.DataFrame, fields: List[str]) -> pd.DataFrame:
        """Post-processing ad alte prestazioni (Vettorizzato)."""
        # 0. Rimuovi eventuali colonne duplicate per errore (Safe Guard iniziale)
        if any(df.columns.duplicated()):
            df = df.loc[:, ~df.columns.duplicated()].copy()
            
        # 1. Ridenominazione iniziale per avere nomi puliti
        rename_map = {
            'frame_number': 'frame_number',
            'frame_time_epoch': 'timestamp',
            'ip_src': 'ip_src',
            'ip_dst': 'ip_dst',
            'eth_src': 'eth_src',
            'eth_dst': 'eth_dst',
            'eth_dst': 'eth_dst',
            'frame_len': 'length',
            'eth_dst': 'eth_dst',
            'frame_len': 'length',
            'ip_ttl': 'ttl'
        }
        df = df.rename(columns=rename_map)
        
        # 1.b Robusta rimozione duplicati post-rinomina (CRITICO!)
        if any(df.columns.duplicated()):
            df = df.loc[:, ~df.columns.duplicated()].copy()
        
        # 2. Pulizia stringhe
        for col in df.select_dtypes(include=['object']).columns:
            df[col] = df[col].astype(str).str.strip()

        # 3. Feature Engineering Vettorizzato
        if 'frame_protocols' in df.columns:
            df['protocol'] = df['frame_protocols'].str.split(':').str[-1].str.upper()
        else:
            df['protocol'] = 'UNKNOWN'
            
        # Porte: Coalesce TCP and UDP 
        # (Se tcp esiste usa quello, altrimenti udp, altrimenti 0)
        # N.B. I campi sono stringhe in origine
        
        # Src Port
        if 'tcp_srcport' in df.columns and 'udp_srcport' in df.columns:
            df['src_port'] = df['tcp_srcport'].replace('', None).fillna(df['udp_srcport']).fillna(0)
        elif 'tcp_srcport' in df.columns:
            df['src_port'] = df['tcp_srcport']
        elif 'udp_srcport' in df.columns:
            df['src_port'] = df['udp_srcport']
        else:
            df['src_port'] = 0
            
        df['src_port'] = pd.to_numeric(df['src_port'], errors='coerce').fillna(0).astype(int)

        # Dst Port
        if 'tcp_dstport' in df.columns and 'udp_dstport' in df.columns:
            df['dst_port'] = df['tcp_dstport'].replace('', None).fillna(df['udp_dstport']).fillna(0)
        elif 'tcp_dstport' in df.columns:
            df['dst_port'] = df['tcp_dstport']
        elif 'udp_dstport' in df.columns:
            df['dst_port'] = df['udp_dstport']
        else:
            df['dst_port'] = 0
            
        df['dst_port'] = pd.to_numeric(df['dst_port'], errors='coerce').fillna(0).astype(int)
        
        # Stream Index: Coalesce TCP and UDP stream
        if 'tcp_stream' in df.columns and 'udp_stream' in df.columns:
             df['stream_index'] = df['tcp_stream'].replace('', None).fillna(df['udp_stream']).fillna(-1)
        elif 'tcp_stream' in df.columns:
             df['stream_index'] = df['tcp_stream']
        elif 'udp_stream' in df.columns:
             df['stream_index'] = df['udp_stream']
        else:
             df['stream_index'] = -1
             
        df['stream_index'] = pd.to_numeric(df['stream_index'], errors='coerce').fillna(-1).astype(int)

        # Payload
        payload_cols = [c for c in ['data_data', 'tcp_payload', 'udp_payload'] if c in df.columns]
        if payload_cols:
            df['payload_hex'] = df[payload_cols[0]]
            for c in payload_cols[1:]:
                df['payload_hex'] = df['payload_hex'].replace('', None).fillna(df[c])
            df['payload_hex'] = df['payload_hex'].fillna('')
        else:
            df['payload_hex'] = ''
            
        if 'http_host' in df.columns: df['http_host'] = df['http_host'].replace('', '-')
        if 'dns_qry_name' in df.columns: df['dns_query'] = df['dns_qry_name'].replace('', '-')

        # IPv6 + ARP fallback
        if 'ip_src' in df.columns:
            # Fallback 1: IPv6
            if 'ipv6_src' in df.columns:
                df['ip_src'] = df['ip_src'].replace('', None).fillna(df['ipv6_src'])
            # Fallback 2: ARP
            if 'arp_src_proto_ipv4' in df.columns:
                 df['ip_src'] = df['ip_src'].replace('', None).fillna(df['arp_src_proto_ipv4'])
            df['ip_src'] = df['ip_src'].fillna('-')

        if 'ip_dst' in df.columns:
            # Fallback 1: IPv6
            if 'ipv6_dst' in df.columns:
                df['ip_dst'] = df['ip_dst'].replace('', None).fillna(df['ipv6_dst'])
            # Fallback 2: ARP
            if 'arp_dst_proto_ipv4' in df.columns:
                 df['ip_dst'] = df['ip_dst'].replace('', None).fillna(df['arp_dst_proto_ipv4'])
            df['ip_dst'] = df['ip_dst'].fillna('-')

        # Conversione e Calcoli finali
        df['payload_ascii'] = df['payload_hex'].apply(lambda x: self._hex_to_ascii(x) if x else "")
        if 'length' in df.columns:
            df['length'] = pd.to_numeric(df['length'], errors='coerce').fillna(0).astype(int)
        else:
            df['length'] = 0

        if 'ttl' in df.columns:
            df['ttl'] = pd.to_numeric(df['ttl'], errors='coerce').fillna(0).astype(int)
        else:
            df['ttl'] = 0

        # [FIX CRITICO] Assicura che tcp_flags sia stringa per evitare errori nelle stats
        if 'tcp_flags' in df.columns:
            df['tcp_flags'] = df['tcp_flags'].astype(str).replace(['nan', 'None', ''], '0')

        return df
    
    def _hex_to_ascii(self, hex_str: str) -> str:
        """Converte stringa HEX in ASCII leggibile (Versione ottimizzata)."""
        if not hex_str:
            return ""
        try:
            # Rimuovi eventuali separatori (punti o due punti)
            if ":" in hex_str or "." in hex_str:
                hex_str = re.sub(r'[:\.]', '', hex_str)
            
            # Conversione veloce via binascii
            raw_bytes = binascii.unhexlify(hex_str)
            
            # Sostituzione efficiente dei caratteri non stampabili
            # Crea una tabella di traduzione che mappa tutto fuori da 32-126 a '.' (0x2e)
            if not hasattr(self, "_ascii_table"):
                self._ascii_table = bytes([b if 32 <= b < 127 else 0x2e for b in range(256)])
            
            return raw_bytes.translate(self._ascii_table).decode('ascii', errors='replace')
        except Exception:
            return ""
    
    def _calculate_host_stats(
        self, 
        packets: List[Dict[str, Any]]
    ) -> Dict[str, HostStats]:
        """Calcola statistiche per ogni host."""
        stats: Dict[str, HostStats] = defaultdict(lambda: HostStats(ip=""))
        
        for pkt in packets:
            ip_src = pkt.get("ip_src", "")
            ip_dst = pkt.get("ip_dst", "")
            eth_src = pkt.get("eth_src", "")
            eth_dst = pkt.get("eth_dst", "")
            length = pkt.get("length", 0)
            tcp_flags = pkt.get("tcp_flags", "")
            protocol = pkt.get("protocol", "")
            
            if ip_src:
                if stats[ip_src].ip == "":
                    stats[ip_src].ip = ip_src
                stats[ip_src].mac = eth_src or stats[ip_src].mac
                stats[ip_src].packets_sent += 1
                stats[ip_src].bytes_sent += length
                
                # Analisi flag TCP
                # Analisi flag TCP (Bitwise robusto)
                try:
                    raw_val = str(tcp_flags).strip()
                    if raw_val.startswith("0x"):
                        val = int(raw_val, 16)
                    elif raw_val.isdigit():
                         val = int(raw_val)
                    else:
                         val = 0
                         
                    if val & 0x02:  # SYN bit set
                        stats[ip_src].syn_sent += 1
                    if (val & 0x02) and (val & 0x10):  # SYN and ACK set
                        stats[ip_src].syn_ack_sent += 1
                except (ValueError, TypeError):
                    pass
                
                # Protocolli
                if protocol and protocol not in stats[ip_src].protocols:
                    stats[ip_src].protocols.append(protocol)
                
                # Host connessi
                if ip_dst and ip_dst not in stats[ip_src].connected_hosts:
                    stats[ip_src].connected_hosts.append(ip_dst)
            
            if ip_dst:
                if stats[ip_dst].ip == "":
                    stats[ip_dst].ip = ip_dst
                stats[ip_dst].mac = eth_dst or stats[ip_dst].mac
                stats[ip_dst].packets_received += 1
                stats[ip_dst].bytes_received += length
        
        # SECONDO PASSAGGIO: Conta solo i SYN per le metriche
        for pkt in packets:
            tcp_flags = pkt.get("tcp_flags", "")
            ip_src = pkt.get("ip_src", "")
            ip_dst = pkt.get("ip_dst", "")
            
            if not ip_src or not ip_dst or not tcp_flags:
                continue
                
            try:
                raw = str(tcp_flags).strip()
                if raw.startswith('0x'):
                    val = int(raw, 16)
                elif raw.isdigit():
                    val = int(raw)
                else:
                    continue
                    
                # SYN (senza ACK)
                if (val & 0x02) and not (val & 0x10):
                    if ip_src in stats:
                        stats[ip_src].syn_sent_success += 1  # Semplifico: tutti i SYN = successo
                    if ip_dst in stats:
                        stats[ip_dst].syn_received_answered += 1
                        
            except:
                continue
        
        return stats
    
    def _calculate_protocol_distribution(
        self, 
        packets: List[Dict[str, Any]]
    ) -> Dict[str, int]:
        """Conta pacchetti per protocollo."""
        dist: Dict[str, int] = defaultdict(int)
        
        for pkt in packets:
            protocol = pkt.get("protocol", "unknown")
            # Estrai l'ultimo protocollo dalla catena
            main_proto = protocol.split(":")[-1] if protocol else "unknown"
            dist[main_proto] += 1
        
        return dict(dist)

    def _parse_parallel(
        self,
        pcap_path: Path,
        level: str,
        display_filter: str,
        fields: List[str]
    ) -> AnalysisResult:
        """Spezza il PCAP e processa in parallelo."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            chunk_prefix = tmp_path / "chunk.pcap"
            
            # 1. Splitting con editcap (200k pacchetti per chunk)
            split_cmd = [
                self.editcap_path,
                "-c", "200000",
                str(pcap_path),
                str(chunk_prefix)
            ]
            
            if not Path(self.editcap_path).exists():
                print(f"WARNING: editcap non trovato in {self.editcap_path}. Ripiego su analisi sequenziale.")
                # Forza analisi sequenziale bypassando _parse_parallel se richiamato
                return self._parse_sequential(pcap_path, level, display_filter, fields)

            print(f"DEBUG: Splitting file con editcap...")
            subprocess.run(split_cmd, check=True)
            
            chunks = list(tmp_path.glob("chunk*"))
            print(f"DEBUG: Trovati {len(chunks)} chunk da elaborare.")

            all_packets = []
            all_errors = []
            merged_protocol_dist = defaultdict(int)
            merged_host_stats: Dict[str, HostStats] = {}
            
            # 2. Parallel Processing
            with ProcessPoolExecutor() as executor:
                futures = {
                    executor.submit(
                        self._process_single_chunk, 
                        chunk, 
                        level, 
                        display_filter, 
                        fields
                    ): chunk for chunk in chunks
                }
                
                for future in as_completed(futures):
                    try:
                        chunk_result = future.result()
                        # Solo il campione di pacchetti viene inviato (IPC ridotto drasticamente)
                        all_packets.extend(chunk_result["packets"])
                        
                        # Aggrega statistiche (molto più leggero di inviare 2M pacchetti)
                        for proto, count in chunk_result["protocol_dist"].items():
                            merged_protocol_dist[proto] += count
                        
                        self._merge_host_stats(merged_host_stats, chunk_result["host_stats"])
                        
                    except Exception as e:
                        all_errors.append(f"Errore su chunk {futures[future].name}: {str(e)}")

            # Riordina il campione per visualizzazione
            all_packets.sort(key=lambda x: x.get('frame_number', 0))

            # --- OTTIMIZZAZIONE UI: Limita a Top 500 host per volume ---
            raw_stats = [asdict(h) for h in merged_host_stats.values()]
            raw_stats.sort(key=lambda x: x['bytes_sent'] + x['bytes_received'], reverse=True)
            
            # Garantisci che gli host sospetti siano inclusi anche se con basso volume
            top_by_volume = raw_stats[:500]
            # Sospetti: molti fallimenti in invio o ricezione
            suspicious = [h for h in raw_stats[500:] if h['syn_sent_failure'] > 5 or h['syn_received_ignored'] > 5]
            final_host_stats = top_by_volume + suspicious[:50]

            return AnalysisResult(
                file_name=pcap_path.name,
                file_size=pcap_path.stat().st_size,
                total_packets=sum(merged_protocol_dist.values()), # Totale reale da stats
                analysis_level=level,
                packets=all_packets, # Campione per UI
                host_stats=final_host_stats,
                protocol_distribution=dict(merged_protocol_dist),
                errors=all_errors
            )

    def _merge_host_stats(self, target: Dict[str, HostStats], source: List[Dict[str, Any]]) -> None:
        """Unifica le statistiche host provenienti dai vari chunk."""
        for s_dict in source:
            ip = s_dict["ip"]
            if not ip: continue
            
            if ip not in target:
                target[ip] = HostStats(**s_dict)
                continue
                
            t = target[ip]
            t.packets_sent += s_dict["packets_sent"]
            t.packets_received += s_dict["packets_received"]
            t.bytes_sent += s_dict["bytes_sent"]
            t.bytes_received += s_dict["bytes_received"]
            t.syn_sent += s_dict["syn_sent"]
            t.syn_ack_sent += s_dict["syn_ack_sent"]
            t.syn_sent_success += s_dict["syn_sent_success"]
            t.syn_sent_failure += s_dict["syn_sent_failure"]
            t.syn_received_answered += s_dict["syn_received_answered"]
            t.syn_received_ignored += s_dict["syn_received_ignored"]
            
            # Unifica liste senza duplicati
            for proto in s_dict["protocols"]:
                if proto not in t.protocols: t.protocols.append(proto)
            for host in s_dict["connected_hosts"]:
                if host not in t.connected_hosts: t.connected_hosts.append(host)

    def _process_single_chunk(
        self,
        chunk_path: Path,
        level: str,
        display_filter: str,
        fields: List[str]
    ) -> Dict[str, Any]:
        """Funzione worker: processa chunk, AGGREGA e ritorna solo un CAMPIONE."""
        cmd = [
            self.tshark_path, "-r", str(chunk_path), "-n", "-2", "-T", "fields",
        ]
        for f in fields:
            cmd.extend(["-e", f])
            
        if display_filter:
            cmd.extend(["-Y", display_filter])
        
        cmd.extend(["-E", "separator=/t", "-E", "quote=n", "-E", "header=n"])
        
        cols = [f.replace('.', '_') for f in fields]
        
        # Esecuzione Tshark
        try:
            stdout_data = subprocess.check_output(cmd, text=True, encoding='utf-8', errors='replace', stderr=subprocess.STDOUT)
        except Exception as e:
            with open(".tmp/worker_error.log", "a") as f:
                f.write(f"ERROR on chunk {chunk_path}: {str(e)}\n")
            return {"packets": [], "host_stats": [], "protocol_dist": {}}
        
        if not stdout_data.strip():
            with open(".tmp/worker_error.log", "a") as f:
                f.write(f"WARNING: Tshark returned no data for {chunk_path}\n")
            return {"packets": [], "host_stats": [], "protocol_dist": {}}
        try:
            # Caricamento ottimizzato: dtypes espliciti e low_memory=False per velocità
            df = pd.read_csv(
                io.StringIO(stdout_data), 
                sep='\t', 
                header=None, 
                names=cols, 
                keep_default_na=False,
                dtype=str,  # Tratta tutto come stringa inizialmente per evitare inferenza lenta
                low_memory=False
            )
            
            if df.empty:
                return {"packets": [], "host_stats": [], "protocol_dist": {}}
                
            # Post-processing vettorizzato
            packets_all_df = self._post_process_df(df, fields)
            
            # Aggregazione LOCALE VETTORIZZATA (Versione ultra-fast v2)
            host_stats_df = self._calculate_host_stats_fast(packets_all_df)
            protocol_dist = packets_all_df['protocol'].value_counts().to_dict()
            
            # CAMPIONAMENTO
            packets_sample = packets_all_df.head(5000).to_dict(orient='records')
            
            return {
                "packets": packets_sample,
                "host_stats": host_stats_df.to_dict(orient='records'),
                "protocol_dist": protocol_dist
            }
        except Exception as e:
            with open(".tmp/worker_error.log", "a") as f:
                f.write(f"ERROR processing chunk {chunk_path.name}: {str(e)}\n")
                import traceback
                f.write(traceback.format_exc())
            return {"packets": [], "host_stats": [], "protocol_dist": {}}

    def _calculate_host_stats_fast(self, df: pd.DataFrame) -> pd.DataFrame:
        """Calcola statistiche per host in modo ultra-veloce e robusto."""
        try:
            # 1. Identifica tutti gli IP coinvolti
            # Assicura di avere Series, non DataFrame (in caso di duplicati residui)
            def get_series(name):
                s = df[name]
                return s.iloc[:, 0] if hasattr(s, 'columns') else s

            ip_src = get_series('ip_src')
            ip_dst = get_series('ip_dst')
            length = pd.to_numeric(get_series('length'), errors='coerce').fillna(0)
            frame_num = get_series('frame_number')

            all_ips = pd.unique(pd.concat([ip_src, ip_dst]))
            all_ips = [ip for ip in all_ips if ip and ip != '-']
            
            stats = pd.DataFrame(index=all_ips)
            stats.index.name = 'ip'
            
            # 2. Aggregazione manuale ultra-robusta
            # Usiamo una Series temporanea per il mapping
            stats['bytes_sent'] = df.groupby(ip_src)[length.name].sum()
            stats['packets_sent'] = df.groupby(ip_src)[frame_num.name].count()
            
            stats['bytes_received'] = df.groupby(ip_dst)[length.name].sum()
            stats['packets_received'] = df.groupby(ip_dst)[frame_num.name].count()
            
            # Squeeze in caso groupby abbia ritornato DataFrame per errore
            for col in ['bytes_sent', 'packets_sent', 'bytes_received', 'packets_received']:
                if hasattr(stats[col], 'columns'):
                    stats[col] = stats[col].iloc[:, 0]

            stats = stats.fillna(0)
            
            # 3. Analisi Handshake TCP (Vettorizzata)
            if 'tcp_flags' in df.columns:
                f_hex = get_series('tcp_flags')
                s_idx = get_series('stream_index') if 'stream_index' in df.columns else None
                
                # Conversione sicura a int
                f_int = f_hex.apply(lambda x: int(x, 16) if isinstance(x, str) and x.startswith('0x') else 0)
                
                is_syn = (f_int & 0x02 > 0) & (f_int & 0x10 == 0)
                is_syn_ack = (f_int & 0x12 == 0x12)
                
                stats['syn_sent'] = df[is_syn].groupby(ip_src).size()
                stats['syn_ack_sent'] = df[is_syn_ack].groupby(ip_src).size()

                # Se abbiamo gli stream, calcoliamo successi/fallimenti precisi
                if s_idx is not None:
                    # Stream che hanno avuto almeno un SYN-ACK (connessioni accettate)
                    successful_streams = set(s_idx[is_syn_ack])
                    
                    # Initiator (Chi invia il SYN)
                    syn_df = pd.DataFrame({'ip': ip_src[is_syn], 'stream': s_idx[is_syn]})
                    if not syn_df.empty:
                        syn_df['ok'] = syn_df['stream'].isin(successful_streams)
                        stats['syn_sent_success'] = syn_df[syn_df['ok']].groupby('ip').size()
                        stats['syn_sent_failure'] = syn_df[~syn_df['ok']].groupby('ip').size()
                    
                    # Responder (Chi riceve il SYN)
                    syn_rx_df = pd.DataFrame({'ip': ip_dst[is_syn], 'stream': s_idx[is_syn]})
                    if not syn_rx_df.empty:
                        syn_rx_df['ok'] = syn_rx_df['stream'].isin(successful_streams)
                        stats['syn_received_answered'] = syn_rx_df[syn_rx_df['ok']].groupby('ip').size()
                        stats['syn_received_ignored'] = syn_rx_df[~syn_rx_df['ok']].groupby('ip').size()
            
            # 4. Finalizzazione
            stats = stats.fillna(0).reset_index()
            
            # Assicura colonne dataclass
            cols_required = [
                'syn_sent', 'syn_ack_sent', 'syn_sent_success', 'syn_sent_failure', 
                'syn_received_answered', 'syn_received_ignored'
            ]
            for col in cols_required:
                if col not in stats.columns: stats[col] = 0
                    
            stats['protocols'] = [[] for _ in range(len(stats))]
            stats['connected_hosts'] = [[] for _ in range(len(stats))]
            stats['mac'] = ""
            
            return stats
            
        except Exception as e:
            with open(".tmp/worker_error.log", "a") as f:
                f.write(f"ERROR in _calculate_host_stats_fast: {str(e)}\n")
            return pd.DataFrame(columns=['ip', 'bytes_sent', 'packets_sent', 'bytes_received', 'packets_received', 'protocols', 'connected_hosts', 'mac'])


# ==============================================================================
# SESSION CORRELATOR
# ==============================================================================

class SessionCorrelator:
    """
    Correla sessioni TCP identificando handshake e flussi.
    """
    
    def __init__(self, packets: List[Dict[str, Any]]):
        self.packets = packets
        self.sessions: Dict[str, Dict[str, Any]] = {}
    
    def correlate(self) -> Dict[str, Dict[str, Any]]:
        """
        Identifica e correla sessioni TCP.
        
        Returns:
            Dizionario session_id -> info sessione
        """
        for pkt in self.packets:
            session_id = pkt.get("session_id", "")
            if not session_id:
                continue
            
            if session_id not in self.sessions:
                self.sessions[session_id] = {
                    "session_id": session_id,
                    "src_ip": pkt.get("ip_src", ""),
                    "dst_ip": pkt.get("ip_dst", ""),
                    "src_port": pkt.get("src_port"),
                    "dst_port": pkt.get("dst_port"),
                    "packet_count": 0,
                    "bytes_total": 0,
                    "has_syn": False,
                    "has_syn_ack": False,
                    "has_fin": False,
                    "has_rst": False,
                    "start_time": pkt.get("timestamp", ""),
                    "end_time": pkt.get("timestamp", "")
                }
            
            sess = self.sessions[session_id]
            sess["packet_count"] += 1
            sess["bytes_total"] += pkt.get("length", 0)
            sess["end_time"] = pkt.get("timestamp", "")
            
            # Analizza flag TCP
            flags_str = pkt.get("tcp_flags")
            if not flags_str:
                continue

            try:
                f = int(flags_str, 16) if isinstance(flags_str, str) and flags_str.startswith("0x") else int(flags_str)
                
                # SYN (0x02)
                if f & 0x02:
                    sess["has_syn"] = True
                
                # SYN-ACK (SYN 0x02 + ACK 0x10 = 0x12)
                if (f & 0x02) and (f & 0x10):
                    sess["has_syn_ack"] = True
                    
                # FIN (0x01)
                if f & 0x01:
                    sess["has_fin"] = True
                    
                # RST (0x04)
                if f & 0x04:
                    sess["has_rst"] = True
            except (ValueError, TypeError):
                pass
        
        return self.sessions
    
    def get_complete_sessions(self) -> List[Dict[str, Any]]:
        """Ritorna solo sessioni con handshake completo."""
        return [
            s for s in self.sessions.values()
            if s["has_syn"] and s["has_syn_ack"]
        ]
    
    def get_failed_sessions(self) -> List[Dict[str, Any]]:
        """Ritorna sessioni fallite (RST o no SYN-ACK)."""
        return [
            s for s in self.sessions.values()
            if s["has_rst"] or (s["has_syn"] and not s["has_syn_ack"])
        ]
    
    def calculate_advanced_stats(self, base_stats: Dict[str, HostStats]) -> Dict[str, HostStats]:
        """
        Arricchisce le statistiche host con metriche di sessione (Successi/Fallimenti).
        """
        for sess in self.sessions.values():
            src = sess["src_ip"]
            dst = sess["dst_ip"]
            
            if not src or not dst:
                continue
                
            # Assicurati che gli host esistano nelle stats
            if src not in base_stats: base_stats[src] = HostStats(ip=src)
            if dst not in base_stats: base_stats[dst] = HostStats(ip=dst)
            
            # Analisi Handshake
            if sess["has_syn"]:
                if sess["has_syn_ack"]:
                    # Connessione riuscita
                    base_stats[src].syn_sent_success += 1
                    base_stats[dst].syn_received_answered += 1
                else:
                    # Connessione fallita (nessuna risposta o reset immediato senza ack)
                    base_stats[src].syn_sent_failure += 1
                    base_stats[dst].syn_received_ignored += 1
                    
        return base_stats


# ==============================================================================
# MAIN (per test CLI)
# ==============================================================================

def main():
    """Entry point per test da riga di comando."""
    import argparse
    
    parser = argparse.ArgumentParser(description="Pcap Analyzer - Analisi forense PCAP")
    parser.add_argument("pcap_file", help="Percorso al file PCAP da analizzare")
    parser.add_argument(
        "-l", "--level", 
        choices=["basic", "standard", "full"],
        default="standard",
        help="Livello di analisi (default: standard)"
    )
    parser.add_argument(
        "-f", "--filter",
        default="",
        help="Filtro Wireshark (es. 'ip.addr == 192.168.1.1')"
    )
    parser.add_argument(
        "-n", "--max-packets",
        type=int,
        default=None,
        help="Numero massimo di pacchetti"
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="File JSON output (default: stdout)"
    )
    
    args = parser.parse_args()
    
    try:
        analyzer = TsharkParser()
        print(f"Usando: {analyzer.check_tshark()}")
        
        result = analyzer.parse(
            pcap_path=args.pcap_file,
            level=args.level,
            display_filter=args.filter,
            max_packets=args.max_packets
        )
        
        output = json.dumps(asdict(result), indent=2, default=str)
        
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
            print(f"Output salvato in: {args.output}")
        else:
            print(output)
            
    except Exception as e:
        print(f"Errore: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())
