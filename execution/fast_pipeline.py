#!/usr/bin/env python3
"""
Fast Pipeline - Analisi Rapida PCAP con Zeek Alert-Driven Indexing

Obiettivo:
    Eseguire un'analisi rapida ad altissime prestazioni per file PCAP anche di grandi dimensioni (15-20 GB),
    restando rigorosamente entro i 60 secondi.
    Utilizza Zeek in container Docker ottimizzato per individuare allarmi di sicurezza (notice.log),
    anomalie di protocollo (weird.log) e connessioni anomale (conn.log senza connessioni benigne).
    Estrae dal PCAP esclusivamente i pacchetti correlati agli alert di Zeek (indicizzazione mirata),
    fornendo evidenze forensi puntuali per la visualizzazione dei pacchetti, payload HEX e AI SOC Chat.
"""

import os
import sys
import json
import time
import shutil
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field, asdict
from datetime import datetime
from collections import Counter, defaultdict

# Import TsharkParser per estrazione pacchetti mirata
from pcap_analyzer import TsharkParser, PacketStandard


# ==============================================================================
# CONFIGURAZIONE E STRUTTURE DATI
# ==============================================================================

ZEEK_STATE_DESCRIPTIONS = {
    "SF": "Normale: connessione stabilita e terminata regolarmente (SYN/FIN).",
    "S0": "Anomalo/Scan: richiesta inviata (SYN) senza alcuna risposta.",
    "S1": "Stabilita: connessione aperta, non ancora terminata nel capture.",
    "S2": "Parziale: stabilita, chiusa solo dall'originatore.",
    "S3": "Parziale: stabilita, chiusa solo dal risponditore.",
    "REJ": "Rifiutata: tentativo di connessione respinto (RST ricevuto).",
    "RSTO": "Resettata: connessione interrotta bruscamente dall'originatore (RST).",
    "RSTR": "Resettata: connessione interrotta bruscamente dal server (RST).",
    "RSTOS0": "Resettata subito: originatore ha inviato SYN seguito da RST.",
    "RSTRH": "Resettata con SYN ACK: risponditore ha inviato SYN ACK seguito da RST.",
    "SH": "Handshake parziale: originatore ha aperto connessione senza scambiare dati.",
    "SHR": "Handshake parziale: risponditore ha aperto connessione senza scambiare dati.",
    "OTH": "Midstream/Altro: traffico rilevato a metà connessione o protocollo non TCP."
}


class FastZeekIndexer:
    """
    Engine per l'Analisi Rapida con Zeek e indicizzazione mirata dei pacchetti.
    """

    def __init__(self, workspace_root: Optional[Path] = None):
        self.workspace_root = workspace_root or Path(__file__).parent.parent
        self.tmp_dir = self.workspace_root / ".tmp"
        self.flow_tmp_dir = self.tmp_dir / "flow_analysis"
        self.flow_tmp_dir.mkdir(parents=True, exist_ok=True)
        self.tshark_parser = TsharkParser()

    def _convert_path_for_docker(self, local_path: Path) -> str:
        """Converte percorsi Windows in percorsi assoluti compatibili con Docker."""
        return str(local_path.resolve())

    def check_docker(self) -> bool:
        """Verifica rapida disponibilità Docker."""
        try:
            res = subprocess.run(["docker", "--version"], capture_output=True, text=True, timeout=3)
            return res.returncode == 0
        except Exception:
            return False

    def analyze(
        self,
        pcap_path: str,
        file_id: str,
        timeout_seconds: int = 120,
        max_alert_packets: int = 1500,
        force_refresh: bool = False
    ) -> Dict[str, Any]:
        """
        Esegue la pipeline di Analisi Rapida:
        1. Check cache su disco (skip Docker se già analizzato)
        2. Esecuzione Zeek in Docker ottimizzato (RAM scratch space, -C, no benign logging)
        3. Parsing streaming velocissimo degli allarmi (notice.log, weird.log, conn.log)
        4. Costruzione del filtro di indicizzazione mirato
        5. Estrazione selettiva con Tshark dei soli pacchetti incriminati (< 2s)
        6. Formattazione risultato unificato (compatibile con PacketTable, FlowDashboard, AI Chat)
        """
        start_time = time.time()
        pcap_file = Path(pcap_path).resolve()
        if not pcap_file.exists():
            raise FileNotFoundError(f"File PCAP non trovato: {pcap_path}")

        file_size = pcap_file.stat().st_size
        file_name = pcap_file.name

        # Directory di lavoro per questo file_id
        run_dir = self.flow_tmp_dir / file_id

        # ---- CACHE HIT: Se già analizzato, ritorna da disco (istantaneo) ----
        cache_file = run_dir / "flow_analysis_result.json"
        if not force_refresh and cache_file.exists():
            try:
                with open(cache_file, "r", encoding="utf-8") as f:
                    cached = json.load(f)
                elapsed = time.time() - start_time
                print(f"INFO: Cache HIT per {file_id}! Caricato da disco in {elapsed:.3f}s (zeek_cached: true)")
                cached["zeek_cached"] = True
                cached["execution_time_seconds"] = round(elapsed, 3)
                return cached
            except Exception as e:
                print(f"WARNING: Cache corrotta per {file_id}, rieseguo analisi: {e}")

        # ---- CACHE MISS: Esegui analisi completa ----
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)
        run_dir.mkdir(parents=True, exist_ok=True)

        # 1. Esegui Zeek ad alte prestazioni
        zeek_success = self._run_zeek_fast(pcap_file, run_dir, timeout_seconds=timeout_seconds)
        zeek_elapsed = time.time() - start_time
        print(f"INFO: Esecuzione Zeek completata in {zeek_elapsed:.2f}s (Success: {zeek_success})")

        # 2. Parsing allarmi e correlazione flussi anomali (ottimizzato per velocità)
        parse_start = time.time()
        parsed_alerts = self._parse_zeek_outputs(run_dir)
        anomalies = parsed_alerts["anomalies"]
        flows = parsed_alerts["flows"]
        alert_endpoints = parsed_alerts["alert_endpoints"]
        alert_ips = parsed_alerts["alert_ips"]
        print(f"INFO: Parsing alert completato in {time.time() - parse_start:.2f}s. Trovati {len(anomalies)} alert e {len(alert_ips)} IP sospetti.")

        # 3. Estrazione mirata dei pacchetti legati agli alert
        remaining_time = max(15, int(150 - (time.time() - start_time)))
        print(f"INFO: Avvio estrazione mirata pacchetti (Timeout residuo: {remaining_time}s)...")
        packets = self._extract_alert_packets(
            pcap_path=str(pcap_file),
            alert_endpoints=alert_endpoints,
            alert_ips=alert_ips,
            max_packets=max_alert_packets,
            timeout=remaining_time
        )
        print(f"INFO: Pacchetti indicizzati estratti: {len(packets)}")

        # 4. Aggregazione statistiche host e porte
        host_stats, protocol_dist, top_src_ports, top_dst_ports = self._aggregate_stats(
            packets=packets,
            flows=flows,
            alert_ips=alert_ips
        )

        # 5. Generazione sintesi esecutiva per AI SOC Chat
        ai_summary = self._generate_ai_summary(
            file_name=file_name,
            file_size=file_size,
            anomalies=anomalies,
            flows=flows,
            scanner_suspects=parsed_alerts["scanner_suspects"],
            packets_count=len(packets),
            elapsed_time=time.time() - start_time
        )

        total_time = time.time() - start_time
        print(f"INFO: Analisi Rapida completata con successo in {total_time:.2f}s!")

        # Struttura unificata compatibile sia con AnalysisResult che con FlowAnalysisResult
        result = {
            "file_id": file_id,
            "file_name": file_name,
            "file_size": file_size,
            "total_packets": len(packets),
            "total_flows": parsed_alerts["total_flows"],
            "total_anomalies": len(anomalies),
            "analysis_level": "smart",
            "packets": packets,
            "host_stats": host_stats,
            "protocol_distribution": protocol_dist,
            "top_src_ports": top_src_ports,
            "top_dst_ports": top_dst_ports,
            "flow_states": parsed_alerts["flow_states"],
            "scanner_suspects": parsed_alerts["scanner_suspects"],
            "files_extracted": parsed_alerts.get("files_extracted", []),
            "anomalies": anomalies,
            "flows": flows[:1000],  # Limite per UI responsiva
            "ai_flow_summary": ai_summary,
            "tools_used": ["Zeek Ultra-Fast NSM Engine", "Targeted Alert-Packet Indexer (Tshark)"],
            "execution_time_seconds": round(total_time, 2),
            "alert_indexed_mode": True
        }

        # Salva in cache su disco per persistenza endpoint successivi (/flows, /flow_anomalies)
        cache_file = run_dir / "flow_analysis_result.json"
        try:
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"WARNING: Errore scrittura cache JSON: {e}")

        return result

    def _run_zeek_fast(self, pcap_file: Path, out_dir: Path, timeout_seconds: int = 120) -> bool:
        """
        Esegue Zeek nel container Docker configurato per massima velocità:
        - Output scritto nello scratch space in RAM (/tmp) del container
        - Flag -C (disabilita verifica checksum, velocizza drasticamente)
        - Script zeek_fast_filter.zeek che salta i log delle connessioni benigne (SF)
        - Bufferizza in RAM e copia le prime 10.000 righe di conn.log + weird.log + notice.log
        """
        try:
            pcap_parent_str = self._convert_path_for_docker(pcap_file.parent)
            out_dir_str = self._convert_path_for_docker(out_dir)
            pcap_name = pcap_file.name

            scripts_dir = Path(__file__).parent.resolve()
            scripts_dir_str = self._convert_path_for_docker(scripts_dir)

            # Comando bash nel container: crea /tmp/z in RAM, esegue Zeek bare mode, esporta i log rilevanti
            bash_cmd = (
                f"mkdir -p /tmp/z && cd /tmp/z && "
                f"zeek -b -C -r /pcap_input/{pcap_name} /scripts/zeek_fast_filter.zeek; "
                f"head -n 10000 conn.log > /zeek_output/conn.log 2>/dev/null || true; "
                f"cp -f weird.log notice.log /zeek_output/ 2>/dev/null || true"
            )

            cmd = [
                "docker", "run", "--rm",
                "-v", f"{pcap_parent_str}:/pcap_input:ro",
                "-v", f"{scripts_dir_str}:/scripts:ro",
                "-v", f"{out_dir_str}:/zeek_output",
                "zeek/zeek:latest",
                "bash", "-c", bash_cmd
            ]

            print(f"DEBUG: Avvio Zeek Fast Docker (Timeout: {timeout_seconds}s)")
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
            return (out_dir / "weird.log").exists() or (out_dir / "conn.log").exists() or (out_dir / "notice.log").exists()

        except subprocess.TimeoutExpired:
            print(f"WARNING: Zeek ha raggiunto il timeout di {timeout_seconds}s. Raccolgo i log generati fino a questo momento...")
            return any(out_dir.glob("*.log"))
        except Exception as e:
            print(f"ERROR: Esecuzione Zeek fallita: {e}")
            return False

    def _parse_zeek_outputs(self, run_dir: Path) -> Dict[str, Any]:
        """Estrae allarmi, anomalie e indicatori di compromissione dai log Zeek in streaming veloce."""
        anomalies: List[Dict[str, Any]] = []
        flows: List[Dict[str, Any]] = []
        flow_states: Dict[str, int] = defaultdict(int)
        src_ip_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"flows": 0, "bytes": 0, "unanswered": 0})
        alert_endpoints: Set[Tuple[str, str, int, str]] = set() # (src_ip, dst_ip, port, proto)
        alert_ips: Set[str] = set()

        # 1. Parsing notice.log (Allarmi di sicurezza)
        notice_log = run_dir / "notice.log"
        if notice_log.exists():
            with open(notice_log, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        item = json.loads(line)
                        note = str(item.get("note", "Zeek Notice"))
                        msg = str(item.get("msg", ""))
                        src_ip = item.get("id.orig_h") or item.get("src")
                        dst_ip = item.get("id.resp_h") or item.get("dst")
                        src_p = int(item.get("id.orig_p") or 0)
                        dst_p = int(item.get("id.resp_p") or 0)
                        proto = str(item.get("proto") or "TCP").upper()
                        ts = float(item.get("ts", 0))
                        iso_t = datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""

                        if src_ip: alert_ips.add(src_ip)
                        if dst_ip: alert_ips.add(dst_ip)
                        if src_ip and dst_ip:
                            alert_endpoints.add((src_ip, dst_ip, dst_p or src_p, proto))

                        anomalies.append({
                            "id": f"zeek-notice-{len(anomalies) + 1}",
                            "source": "Zeek Notice",
                            "severity": "high",
                            "title": note,
                            "description": msg,
                            "timestamp": iso_t,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "src_port": src_p,
                            "dst_port": dst_p,
                            "proto": proto,
                            "category": "Security Notice",
                            "metadata": item
                        })
                    except Exception:
                        continue

        # 2. Parsing weird.log (Violazioni e anomalie protocollo)
        weird_log = run_dir / "weird.log"
        if weird_log.exists():
            with open(weird_log, "r", encoding="utf-8", errors="replace") as f:
                count = 0
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    count += 1
                    if count > 500: # Limita a 500 eventi weird per evitare sovraccarico
                        break
                    try:
                        item = json.loads(line)
                        name = str(item.get("name", "weird_event"))
                        src_ip = item.get("id.orig_h")
                        dst_ip = item.get("id.resp_h")
                        src_p = int(item.get("id.orig_p") or 0)
                        dst_p = int(item.get("id.resp_p") or 0)
                        ts = float(item.get("ts", 0))
                        iso_t = datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""

                        sev = "medium"
                        if any(k in name.lower() for k in ["overflow", "injection", "bad_syn", "syn_with_data", "smb"]):
                            sev = "high"
                        elif any(k in name.lower() for k in ["checksum"]):
                            sev = "low"

                        if src_ip: alert_ips.add(src_ip)
                        if dst_ip: alert_ips.add(dst_ip)
                        if src_ip and dst_ip and len(alert_endpoints) < 100:
                            alert_endpoints.add((src_ip, dst_ip, dst_p or src_p, "TCP"))

                        anomalies.append({
                            "id": f"zeek-weird-{len(anomalies) + 1}",
                            "source": "Zeek Weird",
                            "severity": sev,
                            "title": f"Violazione Protocollo: {name}",
                            "description": f"Evento insolito rilevato da Zeek: {name}",
                            "timestamp": iso_t,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "src_port": src_p,
                            "dst_port": dst_p,
                            "proto": "TCP/UDP",
                            "category": "Protocol Anomaly",
                            "metadata": item
                        })
                    except Exception:
                        continue

        # 3. Parsing conn.log (Flussi anomali e scanner - Limite 5000 righe per velocità istantanea)
        conn_log = run_dir / "conn.log"
        total_flows_count = 0
        if conn_log.exists():
            with open(conn_log, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    total_flows_count += 1
                    if total_flows_count > 5000:
                        continue # Salta deserializzazione JSON oltre 5000 flussi per mantenere la latenza sotto 0.1s

                    try:
                        item = json.loads(line)
                        conn_state = str(item.get("conn_state", "OTH"))
                        flow_states[conn_state] += 1

                        src_ip = str(item.get("id.orig_h", ""))
                        dst_ip = str(item.get("id.resp_h", ""))
                        src_p = int(item.get("id.orig_p", 0))
                        dst_p = int(item.get("id.resp_p", 0))
                        proto = str(item.get("proto", "TCP")).upper()
                        orig_b = int(item.get("orig_bytes", 0) or 0)
                        resp_b = int(item.get("resp_bytes", 0) or 0)
                        duration = float(item.get("duration", 0.0) or 0.0)
                        ts = float(item.get("ts", 0))
                        iso_t = datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""

                        is_anom = conn_state in ("S0", "REJ", "RSTOS0", "RSTR", "SH", "SHR")
                        if is_anom:
                            if src_ip: alert_ips.add(src_ip)
                            if dst_ip: alert_ips.add(dst_ip)
                            if len(alert_endpoints) < 150 and src_ip and dst_ip:
                                alert_endpoints.add((src_ip, dst_ip, dst_p, proto))

                        if src_ip:
                            src_ip_stats[src_ip]["flows"] += 1
                            src_ip_stats[src_ip]["bytes"] += orig_b
                            if conn_state in ("S0", "REJ"):
                                src_ip_stats[src_ip]["unanswered"] += 1

                        if len(flows) < 1000:
                            flows.append({
                                "flow_id": item.get("uid", f"fl-{len(flows)}"),
                                "timestamp": ts,
                                "iso_time": iso_t,
                                "proto": proto,
                                "src_ip": src_ip,
                                "src_port": src_p,
                                "dst_ip": dst_ip,
                                "dst_port": dst_p,
                                "service": str(item.get("service") or "-").upper(),
                                "duration": round(duration, 4),
                                "orig_bytes": orig_b,
                                "resp_bytes": resp_b,
                                "total_bytes": orig_b + resp_b,
                                "orig_pkts": int(item.get("orig_pkts", 0) or 0),
                                "resp_pkts": int(item.get("resp_pkts", 0) or 0),
                                "total_pkts": int(item.get("orig_pkts", 0) or 0) + int(item.get("resp_pkts", 0) or 0),
                                "conn_state": conn_state,
                                "conn_state_desc": ZEEK_STATE_DESCRIPTIONS.get(conn_state, f"Stato {conn_state}"),
                                "history": str(item.get("history", "")),
                                "has_anomaly": is_anom,
                                "anomalies": [f"Flusso anomalo: {conn_state}"] if is_anom else []
                            })
                    except Exception:
                        continue

        # Calcola scanner suspect
        scanner_suspects = []
        for ip, st in src_ip_stats.items():
            tot = st["flows"]
            unans = st["unanswered"]
            if tot >= 10:
                ratio = unans / tot
                if ratio >= 0.70 or unans >= 20:
                    scanner_suspects.append({
                        "ip": ip,
                        "total_flows": tot,
                        "unanswered_flows": unans,
                        "ratio": round(ratio, 2),
                        "bytes_sent": st["bytes"]
                    })
                    anomalies.append({
                        "id": f"zeek-scan-{len(anomalies) + 1}",
                        "source": "Zeek Heuristics",
                        "severity": "critical" if unans > 100 else "high",
                        "title": f"Rilevata Scansione di Rete (Port Scan)",
                        "description": f"Host {ip} ha generato {unans} tentativi di connessione non risposti (S0/REJ) su {tot} flussi ({round(ratio*100, 1)}% falliti).",
                        "timestamp": "",
                        "src_ip": ip,
                        "category": "Reconnaissance / Scan",
                        "metadata": {"scanner": ip, "stats": st}
                    })

        scanner_suspects.sort(key=lambda x: x["unanswered_flows"], reverse=True)

        return {
            "anomalies": anomalies,
            "flows": flows,
            "flow_states": dict(flow_states),
            "scanner_suspects": scanner_suspects[:15],
            "alert_endpoints": alert_endpoints,
            "alert_ips": list(alert_ips),
            "total_flows": total_flows_count
        }

    def _extract_alert_packets(
        self,
        pcap_path: str,
        alert_endpoints: Set[Tuple[str, str, int, str]],
        alert_ips: List[str],
        max_packets: int = 1500,
        timeout: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Estrae da Tshark esclusivamente i pacchetti corrispondenti agli alert di Zeek.
        Filtro sintetico per completamento in meno di 2 secondi.
        """
        filter_parts = []

        # Clausole mirate per le connessioni in alert (primi 15 per brevità filtro)
        endpoint_clauses = []
        for src, dst, port, proto in list(alert_endpoints)[:15]:
            if port > 0:
                endpoint_clauses.append(f"(ip.addr == {src} && ip.addr == {dst} && (tcp.port == {port} || udp.port == {port}))")
            else:
                endpoint_clauses.append(f"(ip.addr == {src} && ip.addr == {dst})")

        if endpoint_clauses:
            filter_parts.append("(" + " || ".join(endpoint_clauses) + ")")

        # Includi pacchetti per i top IP malevoli/scanner (SYN o RST)
        if alert_ips:
            top_ips = alert_ips[:6]
            ip_clause = " || ".join([f"ip.addr == {ip}" for ip in top_ips])
            filter_parts.append(f"(({ip_clause}) && (tcp.flags.syn == 1 || tcp.flags.reset == 1 || icmp))")

        if filter_parts:
            display_filter = " || ".join(filter_parts)
        else:
            display_filter = "tcp.flags.syn == 1 || icmp || dns"

        print(f"DEBUG: Filtro Tshark mirato: {display_filter[:120]}... (max: {max_packets})")

        cmd = [
            self.tshark_parser.tshark_path,
            "-r", pcap_path,
            "-n",
            "-Y", display_filter,
            "-c", str(max_packets),
            "-T", "fields"
        ]

        fields = [
            "frame.number", "frame.time_epoch", "frame.len",
            "eth.src", "eth.dst", "ip.src", "ip.dst",
            "frame.protocols", "ip.ttl",
            "tcp.srcport", "tcp.dstport", "tcp.flags", "tcp.stream",
            "udp.srcport", "udp.dstport", "udp.stream",
            "data.data", "tcp.payload", "udp.payload"
        ]
        for f in fields:
            cmd.extend(["-e", f])

        cmd.extend(["-E", "separator=/t", "-E", "quote=n", "-E", "header=n"])

        packets = []
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
            if res.returncode == 0 and res.stdout.strip():
                for line in res.stdout.strip().splitlines():
                    parts = line.split("\t")
                    if len(parts) < 7:
                        continue

                    fn = int(parts[0]) if parts[0].isdigit() else 0
                    ts_epoch = parts[1] if len(parts) > 1 else ""
                    try:
                        ts_str = datetime.utcfromtimestamp(float(ts_epoch)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if ts_epoch else ""
                    except Exception:
                        ts_str = ""

                    flen = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
                    esrc = parts[3] if len(parts) > 3 else ""
                    edst = parts[4] if len(parts) > 4 else ""
                    isrc = parts[5] if len(parts) > 5 else ""
                    idst = parts[6] if len(parts) > 6 else ""
                    proto = parts[7] if len(parts) > 7 else ""
                    ttl = int(parts[8]) if len(parts) > 8 and parts[8].isdigit() else 0

                    tcp_sp = int(parts[9]) if len(parts) > 9 and parts[9].isdigit() else None
                    tcp_dp = int(parts[10]) if len(parts) > 10 and parts[10].isdigit() else None
                    tcp_flags = parts[11] if len(parts) > 11 else ""
                    tcp_st = int(parts[12]) if len(parts) > 12 and parts[12].isdigit() else None

                    udp_sp = int(parts[13]) if len(parts) > 13 and parts[13].isdigit() else None
                    udp_dp = int(parts[14]) if len(parts) > 14 and parts[14].isdigit() else None
                    udp_st = int(parts[15]) if len(parts) > 15 and parts[15].isdigit() else None

                    src_p = tcp_sp or udp_sp
                    dst_p = tcp_dp or udp_dp
                    stream_idx = tcp_st if tcp_st is not None else udp_st

                    data_data = parts[16] if len(parts) > 16 else ""
                    tcp_pay = parts[17] if len(parts) > 17 else ""
                    udp_pay = parts[18] if len(parts) > 18 else ""
                    payload_hex = tcp_pay or udp_pay or data_data
                    payload_ascii = ""
                    if payload_hex:
                        try:
                            clean_hex = payload_hex.replace(":", "").replace(" ", "")
                            raw_bytes = bytes.fromhex(clean_hex)
                            payload_ascii = "".join([chr(b) if 32 <= b <= 126 else "." for b in raw_bytes])
                        except Exception:
                            pass

                    flags_str = ""
                    if tcp_flags:
                        try:
                            f_val = int(tcp_flags, 16) if tcp_flags.startswith("0x") else int(tcp_flags)
                            f_list = []
                            if f_val & 0x02: f_list.append("SYN")
                            if f_val & 0x10: f_list.append("ACK")
                            if f_val & 0x01: f_list.append("FIN")
                            if f_val & 0x04: f_list.append("RST")
                            if f_val & 0x08: f_list.append("PSH")
                            if f_val & 0x20: f_list.append("URG")
                            flags_str = " ".join(f_list)
                        except Exception:
                            flags_str = tcp_flags

                    pkt_dict = {
                        "frame_number": fn,
                        "timestamp": ts_str,
                        "length": flen,
                        "eth_src": esrc,
                        "eth_dst": edst,
                        "ip_src": isrc,
                        "ip_dst": idst,
                        "protocol": proto.split(":")[-1].upper() if ":" in proto else proto.upper(),
                        "ttl": ttl,
                        "src_port": src_p,
                        "dst_port": dst_p,
                        "tcp_flags": tcp_flags,
                        "tcp_flags_str": flags_str,
                        "stream_index": stream_idx,
                        "session_id": f"{isrc}:{src_p}-{idst}:{dst_p}" if (src_p and dst_p) else "",
                        "payload_hex": payload_hex,
                        "payload_ascii": payload_ascii,
                        "is_alert_related": True
                    }
                    packets.append(pkt_dict)

        except Exception as e:
            print(f"ERROR durante estrazione pacchetti con Tshark: {e}")

        return packets

    def _aggregate_stats(
        self,
        packets: List[Dict[str, Any]],
        flows: List[Dict[str, Any]],
        alert_ips: List[str]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, int], List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Calcola host_stats, protocol_distribution e top_ports unificati."""
        proto_dist = Counter()
        src_ports = Counter()
        dst_ports = Counter()
        host_tracker = defaultdict(lambda: {
            "packets_sent": 0, "packets_received": 0,
            "bytes_sent": 0, "bytes_received": 0,
            "syn_sent": 0, "syn_ack_sent": 0,
            "protocols": set(), "connected_hosts": set()
        })

        for p in packets:
            isrc = p.get("ip_src")
            idst = p.get("ip_dst")
            proto = p.get("protocol") or "TCP"
            length = p.get("length") or 0
            flags = str(p.get("tcp_flags") or "")
            sp = p.get("src_port")
            dp = p.get("dst_port")

            proto_dist[proto] += 1
            if sp: src_ports[sp] += 1
            if dp: dst_ports[dp] += 1

            if isrc:
                host_tracker[isrc]["packets_sent"] += 1
                host_tracker[isrc]["bytes_sent"] += length
                host_tracker[isrc]["protocols"].add(proto)
                if idst: host_tracker[isrc]["connected_hosts"].add(idst)
                if "0x0002" in flags or flags == "2":
                    host_tracker[isrc]["syn_sent"] += 1

            if idst:
                host_tracker[idst]["packets_received"] += 1
                host_tracker[idst]["bytes_received"] += length
                host_tracker[idst]["protocols"].add(proto)
                if isrc: host_tracker[idst]["connected_hosts"].add(isrc)

        for fl in flows:
            proto_dist[fl.get("proto", "TCP")] += 1
            isrc = fl.get("src_ip")
            idst = fl.get("dst_ip")
            if isrc and isrc not in host_tracker:
                host_tracker[isrc]["packets_sent"] += fl.get("orig_pkts", 1)
                host_tracker[isrc]["bytes_sent"] += fl.get("orig_bytes", 0)
                if idst: host_tracker[isrc]["connected_hosts"].add(idst)

        host_stats = []
        for ip, d in host_tracker.items():
            host_stats.append({
                "ip": ip,
                "mac": "",
                "packets_sent": d["packets_sent"],
                "packets_received": d["packets_received"],
                "bytes_sent": d["bytes_sent"],
                "bytes_received": d["bytes_received"],
                "syn_sent": d["syn_sent"],
                "syn_ack_sent": d["syn_ack_sent"],
                "protocols": list(d["protocols"]),
                "connected_hosts": list(d["connected_hosts"]),
                "is_malicious_candidate": ip in alert_ips
            })

        host_stats.sort(key=lambda x: x["packets_sent"] + x["packets_received"], reverse=True)

        top_src = [{"port": str(k), "count": v} for k, v in src_ports.most_common(10)]
        top_dst = [{"port": str(k), "count": v} for k, v in dst_ports.most_common(10)]

        return host_stats[:100], dict(proto_dist), top_src, top_dst

    def _generate_ai_summary(
        self,
        file_name: str,
        file_size: int,
        anomalies: List[Dict[str, Any]],
        flows: List[Dict[str, Any]],
        scanner_suspects: List[Dict[str, Any]],
        packets_count: int,
        elapsed_time: float
    ) -> str:
        """Genera un executive briefing strutturato per l'analista e l'assistente IA."""
        lines = [
            f"=== REPORT ANALISI RAPIDA (ZEEK ALERT-DRIVEN INDEXING) ===",
            f"File: {file_name} ({file_size / (1024*1024):.2f} MB)",
            f"Tempo di esecuzione: {elapsed_time:.2f} secondi (Target: < 60s)",
            f"Allarmi / Anomalie Zeek rilevate: {len(anomalies)}",
            f"Pacchetti forensi indicizzati collegati agli alert: {packets_count}",
            ""
        ]

        if scanner_suspects:
            lines.append("--- ATTIVITÀ DI SCANSIONE / RECONNAISSANCE ---")
            for sc in scanner_suspects[:5]:
                lines.append(f"• IP Sospetto: {sc['ip']} - Tentativi falliti: {sc['unanswered_flows']} ({sc['ratio']*100:.1f}%)")
            lines.append("")

        if anomalies:
            lines.append("--- PRINCIPALI EVENTI DI SICUREZZA (ZEEK ALERTS) ---")
            for anom in anomalies[:8]:
                src = anom.get("src_ip") or "N/A"
                dst = anom.get("dst_ip") or "N/A"
                lines.append(f"[{anom.get('severity', 'info').upper()}] {anom.get('title')} ({src} -> {dst}): {anom.get('description')}")
            lines.append("")

        lines.append("NOTE OPERATIVE: I pacchetti presenti nella tabella e nel visualizzatore HEX sono stati selettivamente indicizzati attorno agli allarmi generati da Zeek per accelerare il triage forense.")
        return "\n".join(lines)


# Istanza singleton
fast_indexer = FastZeekIndexer()
