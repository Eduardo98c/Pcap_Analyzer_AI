#!/usr/bin/env python3
"""
Flow Analyzer Module - Analisi dei Flussi con Zeek e Suricata via Docker

Obiettivo:
    Eseguire analisi di rete avanzata a livello di flusso (NTA) e intrusion detection (NIDS)
    utilizzando gli strumenti standard industriali Zeek e Suricata in container Docker.
    Normalizza i flussi, rileva anomalie e prepara il contesto per l'AI Chat.
"""

import os
import sys
import json
import shutil
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict, field
from datetime import datetime


# ==============================================================================
# DATA MODELS
# ==============================================================================

@dataclass
class FlowRecord:
    """Rappresentazione unificata di un flusso di rete."""
    flow_id: str
    timestamp: float
    iso_time: str
    proto: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    service: str
    duration: float
    orig_bytes: int
    resp_bytes: int
    total_bytes: int
    orig_pkts: int
    resp_pkts: int
    total_pkts: int
    conn_state: str
    conn_state_desc: str
    history: str
    has_anomaly: bool = False
    anomalies: List[str] = field(default_factory=list)


@dataclass
class AnomalyEvent:
    """Evento anomalo o alert IDS rilevato da Zeek o Suricata."""
    id: str
    source: str           # "zeek_weird" | "zeek_notice" | "suricata_alert" | "suricata_anomaly"
    severity: str         # "critical" | "high" | "medium" | "low" | "info"
    title: str
    description: str
    timestamp: str
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    proto: Optional[str] = None
    category: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FlowAnalysisResult:
    """Risultato completo dell'analisi dei flussi."""
    file_id: str
    file_name: str
    file_size: int
    total_flows: int
    total_anomalies: int
    flow_states: Dict[str, int]
    protocol_distribution: Dict[str, int]
    service_distribution: Dict[str, int]
    top_source_ips: List[Dict[str, Any]]
    top_dest_ips: List[Dict[str, Any]]
    scanner_suspects: List[Dict[str, Any]]
    files_extracted: List[Dict[str, Any]]
    anomalies: List[Dict[str, Any]]
    flows: List[Dict[str, Any]]
    ai_flow_summary: str
    tools_used: List[str]


# ==============================================================================
# STATO CONNESSIONI ZEEK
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


# ==============================================================================
# FLOW ANALYZER ENGINE
# ==============================================================================

class FlowAnalyzer:
    """Orchestratore dell'analisi dei flussi tramite container Docker."""

    def __init__(self, workspace_root: Optional[Path] = None):
        self.workspace_root = workspace_root or Path(__file__).parent.parent
        self.tmp_dir = self.workspace_root / ".tmp"
        self.flow_tmp_dir = self.tmp_dir / "flow_analysis"
        self.flow_tmp_dir.mkdir(parents=True, exist_ok=True)

    def check_docker(self) -> Dict[str, Any]:
        """Verifica lo stato di Docker e delle immagini richieste."""
        try:
            ver_res = subprocess.run(["docker", "--version"], capture_output=True, text=True, timeout=5)
            if ver_res.returncode != 0:
                return {"available": False, "error": "Docker CLI non disponibile"}
        except Exception as e:
            return {"available": False, "error": f"Docker non trovato: {str(e)}"}

        try:
            info_res = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=8)
            if info_res.returncode != 0:
                return {"available": False, "error": "Docker Daemon non in esecuzione"}
        except Exception as e:
            return {"available": False, "error": f"Impossibile contattare Docker Daemon: {str(e)}"}

        # Controlla immagini
        images_res = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                                    capture_output=True, text=True, timeout=8)
        available_images = [img.strip() for img in images_res.stdout.splitlines() if img.strip()]
        
        zeek_ready = any("zeek" in img for img in available_images)
        suricata_ready = any("suricata" in img for img in available_images)

        return {
            "available": True,
            "zeek_image": zeek_ready,
            "suricata_image": suricata_ready,
            "images": available_images
        }

    def _convert_path_for_docker(self, local_path: Path) -> str:
        """Converte percorsi Windows in stringhe compatibili con i volumi Docker."""
        resolved = local_path.resolve()
        return str(resolved)

    def analyze(self, pcap_path: str, file_id: str, max_flows: int = 1500) -> FlowAnalysisResult:
        """
        Esegue l'analisi completa dei flussi sul PCAP specificato.
        Esegue Zeek e Suricata in Docker, normalizza i risultati e genera sintesi per AI.
        """
        pcap_file = Path(pcap_path)
        if not pcap_file.exists():
            # Prova a risolvere rispetto al workspace root
            alt_path = (self.workspace_root / pcap_path).resolve()
            if alt_path.exists():
                pcap_file = alt_path
            else:
                pcap_file = pcap_file.resolve()
        else:
            pcap_file = pcap_file.resolve()

        if not pcap_file.exists():
            raise FileNotFoundError(f"File PCAP non trovato: {pcap_path}")

        file_size = pcap_file.stat().st_size
        file_name = pcap_file.name

        # Cartella isolata per questa esecuzione
        run_dir = self.flow_tmp_dir / file_id
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)
        run_dir.mkdir(parents=True, exist_ok=True)

        zeek_out_dir = run_dir / "zeek"
        suricata_out_dir = run_dir / "suricata"
        zeek_out_dir.mkdir(exist_ok=True)
        suricata_out_dir.mkdir(exist_ok=True)

        docker_status = self.check_docker()
        if not docker_status["available"]:
            raise RuntimeError(f"Docker non disponibile: {docker_status.get('error')}")

        tools_used = []

        # 1. Esegui Zeek
        zeek_success = self._run_zeek(pcap_file, zeek_out_dir)
        if zeek_success:
            tools_used.append("Zeek (NSM & Flow Deep Dissection)")

        # 2. Esegui Suricata
        suricata_success = self._run_suricata(pcap_file, suricata_out_dir)
        if suricata_success:
            tools_used.append("Suricata (NIDS & Flow Engine)")

        if not tools_used:
            raise RuntimeError("Nessuno strumento di flusso (Zeek o Suricata) ha completato l'analisi con successo.")

        # 3. Parsing & Normalizzazione
        parsed_data = self._parse_and_correlate(
            zeek_dir=zeek_out_dir if zeek_success else None,
            suricata_dir=suricata_out_dir if suricata_success else None,
            max_flows=max_flows
        )

        # 4. Genera sintesi AI
        ai_summary = self._generate_ai_summary(
            file_name=file_name,
            file_size=file_size,
            parsed_data=parsed_data,
            tools_used=tools_used
        )

        result = FlowAnalysisResult(
            file_id=file_id,
            file_name=file_name,
            file_size=file_size,
            total_flows=parsed_data["total_flows"],
            total_anomalies=len(parsed_data["anomalies"]),
            flow_states=parsed_data["flow_states"],
            protocol_distribution=parsed_data["protocol_distribution"],
            service_distribution=parsed_data["service_distribution"],
            top_source_ips=parsed_data["top_source_ips"],
            top_dest_ips=parsed_data["top_dest_ips"],
            scanner_suspects=parsed_data["scanner_suspects"],
            files_extracted=parsed_data["files_extracted"],
            anomalies=parsed_data["anomalies"],
            flows=parsed_data["flows"],
            ai_flow_summary=ai_summary,
            tools_used=tools_used
        )

        # Salva risultato aggregato in cache su disco
        cache_file = run_dir / "flow_analysis_result.json"
        with open(cache_file, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2, ensure_ascii=False)

        return result

    def _run_zeek(self, pcap_file: Path, out_dir: Path) -> bool:
        """Esegue Zeek in container Docker con output JSON."""
        try:
            pcap_parent_str = self._convert_path_for_docker(pcap_file.parent)
            out_dir_str = self._convert_path_for_docker(out_dir)
            pcap_name = pcap_file.name

            cmd = [
                "docker", "run", "--rm",
                "-v", f"{pcap_parent_str}:/pcap_input:ro",
                "-v", f"{out_dir_str}:/zeek_output",
                "-w", "/zeek_output",
                "zeek/zeek:latest",
                "zeek", "-r", f"/pcap_input/{pcap_name}",
                "LogAscii::use_json=T"
            ]

            print(f"DEBUG: Avvio Zeek Docker: {' '.join(cmd)}")
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode == 0:
                print("DEBUG: Zeek ha completato l'analisi con successo.")
                return True
            else:
                print(f"WARNING: Zeek ha restituito codice {res.returncode}: {res.stderr}")
                # Verifica se i log sono stati comunque prodotti
                return any(out_dir.glob("*.log"))
        except Exception as e:
            print(f"ERROR: Esecuzione Zeek fallita: {e}")
            return False

    def _run_suricata(self, pcap_file: Path, out_dir: Path) -> bool:
        """Esegue Suricata in container Docker generando eve.json."""
        try:
            pcap_parent_str = self._convert_path_for_docker(pcap_file.parent)
            out_dir_str = self._convert_path_for_docker(out_dir)
            pcap_name = pcap_file.name

            cmd = [
                "docker", "run", "--rm",
                "-v", f"{pcap_parent_str}:/pcap_input:ro",
                "-v", f"{out_dir_str}:/suricata_output",
                "jasonish/suricata:latest",
                "-r", f"/pcap_input/{pcap_name}",
                "-l", "/suricata_output"
            ]

            print(f"DEBUG: Avvio Suricata Docker: {' '.join(cmd)}")
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode == 0 or (out_dir / "eve.json").exists():
                print("DEBUG: Suricata ha generato i log con successo.")
                return True
            else:
                print(f"WARNING: Suricata ha restituito codice {res.returncode}: {res.stderr}")
                return False
        except Exception as e:
            print(f"ERROR: Esecuzione Suricata fallita: {e}")
            return False

    def _parse_and_correlate(
        self,
        zeek_dir: Optional[Path],
        suricata_dir: Optional[Path],
        max_flows: int = 1500
    ) -> Dict[str, Any]:
        """Analizza i log di Zeek ed EVE JSON di Suricata correlando flussi e anomalie."""
        flows: List[Dict[str, Any]] = []
        flow_by_tuple: Dict[str, Dict[str, Any]] = {}
        anomalies: List[Dict[str, Any]] = []
        files_extracted: List[Dict[str, Any]] = []

        flow_states: Dict[str, int] = {}
        protocol_distribution: Dict[str, int] = {}
        service_distribution: Dict[str, int] = {}
        src_ip_stats: Dict[str, Dict[str, int]] = {}
        dst_ip_stats: Dict[str, Dict[str, int]] = {}

        # ----------------------------------------------------------------------
        # 1. PARSING ZEEK LOGS
        # ----------------------------------------------------------------------
        if zeek_dir and zeek_dir.exists():
            # A. conn.log -> Flussi primari
            conn_log = zeek_dir / "conn.log"
            if conn_log.exists():
                with open(conn_log, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            item = json.loads(line)
                            uid = item.get("uid", "")
                            ts = float(item.get("ts", 0))
                            iso_t = datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
                            proto = str(item.get("proto", "")).upper()
                            src_ip = str(item.get("id.orig_h", ""))
                            src_port = int(item.get("id.orig_p", 0))
                            dst_ip = str(item.get("id.resp_h", ""))
                            dst_port = int(item.get("id.resp_p", 0))
                            service = str(item.get("service") or "-").upper()
                            duration = float(item.get("duration", 0.0) or 0.0)
                            orig_b = int(item.get("orig_bytes", 0) or 0)
                            resp_b = int(item.get("resp_bytes", 0) or 0)
                            tot_b = orig_b + resp_b
                            orig_pkts = int(item.get("orig_pkts", 0) or 0)
                            resp_pkts = int(item.get("resp_pkts", 0) or 0)
                            tot_pkts = orig_pkts + resp_pkts
                            conn_state = str(item.get("conn_state", "OTH"))
                            history = str(item.get("history", ""))

                            # Descrizione stato
                            state_desc = ZEEK_STATE_DESCRIPTIONS.get(conn_state, f"Stato {conn_state}")

                            # Tracciamento statistiche
                            flow_states[conn_state] = flow_states.get(conn_state, 0) + 1
                            protocol_distribution[proto] = protocol_distribution.get(proto, 0) + 1
                            if service != "-":
                                service_distribution[service] = service_distribution.get(service, 0) + 1

                            # Top talkers
                            if src_ip:
                                if src_ip not in src_ip_stats:
                                    src_ip_stats[src_ip] = {"flows": 0, "bytes": 0, "s0_count": 0}
                                src_ip_stats[src_ip]["flows"] += 1
                                src_ip_stats[src_ip]["bytes"] += orig_b
                                if conn_state == "S0":
                                    src_ip_stats[src_ip]["s0_count"] += 1

                            if dst_ip:
                                if dst_ip not in dst_ip_stats:
                                    dst_ip_stats[dst_ip] = {"flows": 0, "bytes": 0}
                                dst_ip_stats[dst_ip]["flows"] += 1
                                dst_ip_stats[dst_ip]["bytes"] += resp_b

                            flow_obj = {
                                "flow_id": uid,
                                "timestamp": ts,
                                "iso_time": iso_t,
                                "proto": proto,
                                "src_ip": src_ip,
                                "src_port": src_port,
                                "dst_ip": dst_ip,
                                "dst_port": dst_port,
                                "service": service,
                                "duration": round(duration, 4),
                                "orig_bytes": orig_b,
                                "resp_bytes": resp_b,
                                "total_bytes": tot_b,
                                "orig_pkts": orig_pkts,
                                "resp_pkts": resp_pkts,
                                "total_pkts": tot_pkts,
                                "conn_state": conn_state,
                                "conn_state_desc": state_desc,
                                "history": history,
                                "has_anomaly": conn_state in ("S0", "REJ", "RSTOS0"),
                                "anomalies": []
                            }

                            if conn_state == "S0":
                                flow_obj["anomalies"].append("S0: Connessione senza risposta (possibile scanning)")
                            elif conn_state == "REJ":
                                flow_obj["anomalies"].append("REJ: Connessione rifiutata dal target")

                            flows.append(flow_obj)
                            # Chiave 5-tuple per correlazione
                            tuple_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/{proto}"
                            flow_by_tuple[tuple_key] = flow_obj
                        except Exception:
                            continue

            # B. weird.log -> Anomalie comportamentali & RFC Zeek
            weird_log = zeek_dir / "weird.log"
            if weird_log.exists():
                with open(weird_log, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            item = json.loads(line)
                            name = str(item.get("name", "weird_event"))
                            src_ip = item.get("id.orig_h")
                            dst_ip = item.get("id.resp_h")
                            src_port = item.get("id.orig_p")
                            dst_port = item.get("id.resp_p")
                            addl = str(item.get("addl", ""))
                            ts = float(item.get("ts", 0))
                            iso_t = datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""

                            # Calcolo severità weird
                            sev = "medium"
                            if any(k in name.lower() for k in ["overflow", "injection", "bad_syn", "syn_with_data", "smb"]):
                                sev = "high"
                            elif any(k in name.lower() for k in ["checksum", "unsolicited"]):
                                sev = "low"

                            anom = {
                                "id": f"zeek-weird-{len(anomalies) + 1}",
                                "source": "Zeek Weird",
                                "severity": sev,
                                "title": f"Violazione Protocollo: {name}",
                                "description": f"Evento insolito rilevato da Zeek: {name}. Dettaglio: {addl or 'Non specificato'}",
                                "timestamp": iso_t,
                                "src_ip": src_ip,
                                "src_port": src_port,
                                "dst_ip": dst_ip,
                                "dst_port": dst_port,
                                "proto": "TCP/UDP",
                                "category": "Protocol Violation",
                                "metadata": item
                            }
                            anomalies.append(anom)
                        except Exception:
                            continue

            # C. notice.log -> Avvisi e allarmi di sicurezza Zeek
            notice_log = zeek_dir / "notice.log"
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
                            sub = str(item.get("sub", ""))
                            src_ip = item.get("id.orig_h") or item.get("src")
                            dst_ip = item.get("id.resp_h") or item.get("dst")
                            ts = float(item.get("ts", 0))
                            iso_t = datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""

                            anom = {
                                "id": f"zeek-notice-{len(anomalies) + 1}",
                                "source": "Zeek Notice",
                                "severity": "high",
                                "title": note,
                                "description": f"{msg} ({sub})" if sub else msg,
                                "timestamp": iso_t,
                                "src_ip": src_ip,
                                "dst_ip": dst_ip,
                                "category": "Security Notice",
                                "metadata": item
                            }
                            anomalies.append(anom)
                        except Exception:
                            continue

            # D. pe.log & files.log -> File eseguibili o artefatti
            pe_log = zeek_dir / "pe.log"
            if pe_log.exists():
                with open(pe_log, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            item = json.loads(line)
                            is_exe = item.get("is_exe", False)
                            os_type = item.get("os", "Unknown")
                            sections = item.get("section_names", [])
                            aslr = item.get("uses_aslr", False)
                            dep = item.get("uses_dep", False)
                            
                            file_info = {
                                "type": "PE Executable (Windows)",
                                "is_exe": is_exe,
                                "os": os_type,
                                "sections": sections,
                                "uses_aslr": aslr,
                                "uses_dep": dep,
                                "raw": item
                            }
                            files_extracted.append(file_info)

                            # Segnala come anomalia ad alta priorità se un eseguibile viaggia in rete
                            anomalies.append({
                                "id": f"zeek-pe-{len(anomalies) + 1}",
                                "source": "Zeek PE Analyzer",
                                "severity": "high",
                                "title": "Trasferimento File Eseguibile PE (.exe/.dll)",
                                "description": f"Rilevato eseguibile Windows (OS target: {os_type}, ASLR: {aslr}, DEP: {dep}, Sezioni: {', '.join(sections[:4])})",
                                "timestamp": "",
                                "category": "Malware / Binary Payload",
                                "metadata": item
                            })
                        except Exception:
                            continue

        # ----------------------------------------------------------------------
        # 2. PARSING SURICATA EVE.JSON
        # ----------------------------------------------------------------------
        if suricata_dir and suricata_dir.exists():
            eve_file = suricata_dir / "eve.json"
            if eve_file.exists():
                with open(eve_file, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            record = json.loads(line)
                            ev_type = record.get("event_type")
                            ts_str = record.get("timestamp", "")
                            src_ip = record.get("src_ip")
                            src_port = record.get("src_port")
                            dst_ip = record.get("dest_ip")
                            dst_port = record.get("dest_port")
                            proto = str(record.get("proto", "")).upper()

                            # Se Zeek non ha trovato flussi, popoliamo da Suricata 'flow'
                            if not flows and ev_type == "flow":
                                flow_data = record.get("flow", {})
                                fl_obj = {
                                    "flow_id": str(record.get("flow_id", len(flows) + 1)),
                                    "timestamp": 0.0,
                                    "iso_time": ts_str,
                                    "proto": proto,
                                    "src_ip": src_ip or "",
                                    "src_port": src_port or 0,
                                    "dst_ip": dst_ip or "",
                                    "dst_port": dst_port or 0,
                                    "service": str(record.get("app_proto", "-")).upper(),
                                    "duration": 0.0,
                                    "orig_bytes": flow_data.get("bytes_toserver", 0),
                                    "resp_bytes": flow_data.get("bytes_toclient", 0),
                                    "total_bytes": flow_data.get("bytes_toserver", 0) + flow_data.get("bytes_toclient", 0),
                                    "orig_pkts": flow_data.get("pkts_toserver", 0),
                                    "resp_pkts": flow_data.get("pkts_toclient", 0),
                                    "total_pkts": flow_data.get("pkts_toserver", 0) + flow_data.get("pkts_toclient", 0),
                                    "conn_state": flow_data.get("state", "OTH"),
                                    "conn_state_desc": f"Stato Suricata: {flow_data.get('state', 'Unknown')}",
                                    "history": "",
                                    "has_anomaly": False,
                                    "anomalies": []
                                }
                                flows.append(fl_obj)

                            # A. Suricata Alerts (IDS Signatures)
                            if ev_type == "alert":
                                alert = record.get("alert", {})
                                sig = alert.get("signature", "Suricata Alert")
                                cat = alert.get("category", "Potentially Bad Traffic")
                                sev_num = alert.get("severity", 3)
                                # Mappa severità (1=Critical, 2=High, 3=Medium, 4=Low/Info)
                                sev_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
                                sev = sev_map.get(sev_num, "medium")

                                anom = {
                                    "id": f"suricata-alert-{len(anomalies) + 1}",
                                    "source": "Suricata NIDS",
                                    "severity": sev,
                                    "title": sig,
                                    "description": f"Alert IDS Suricata [Cat: {cat}] su {src_ip}:{src_port} -> {dst_ip}:{dst_port}",
                                    "timestamp": ts_str,
                                    "src_ip": src_ip,
                                    "src_port": src_port,
                                    "dst_ip": dst_ip,
                                    "dst_port": dst_port,
                                    "proto": proto,
                                    "category": cat,
                                    "metadata": record
                                }
                                anomalies.append(anom)

                                # Correlazione con flusso esistente
                                tuple_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/{proto}"
                                if tuple_key in flow_by_tuple:
                                    flow_by_tuple[tuple_key]["has_anomaly"] = True
                                    flow_by_tuple[tuple_key]["anomalies"].append(f"Suricata: {sig}")

                            # B. Suricata Anomaly (Protocol & Decoder Anomalies)
                            elif ev_type == "anomaly":
                                anomaly_data = record.get("anomaly", {})
                                anom_event = anomaly_data.get("event", "Suricata Anomaly")
                                anom_type = anomaly_data.get("type", "decoder")

                                anom = {
                                    "id": f"suricata-anom-{len(anomalies) + 1}",
                                    "source": "Suricata Anomaly",
                                    "severity": "medium",
                                    "title": f"Anomalia Decodifica: {anom_event}",
                                    "description": f"Anomalia di protocollo/stream ({anom_type}): {anom_event}",
                                    "timestamp": ts_str,
                                    "src_ip": src_ip,
                                    "src_port": src_port,
                                    "dst_ip": dst_ip,
                                    "dst_port": dst_port,
                                    "proto": proto,
                                    "category": "Protocol Anomaly",
                                    "metadata": record
                                }
                                anomalies.append(anom)

                            # C. Suricata Fileinfo (Download file / eseguibili)
                            elif ev_type == "fileinfo":
                                finfo = record.get("fileinfo", {})
                                fname = finfo.get("filename", "unknown")
                                fsize = finfo.get("size", 0)
                                http_data = record.get("http", {})
                                url = http_data.get("url", "")
                                uagent = http_data.get("http_user_agent", "")

                                files_extracted.append({
                                    "type": "File Download",
                                    "filename": fname,
                                    "size": fsize,
                                    "url": url,
                                    "user_agent": uagent,
                                    "src_ip": src_ip,
                                    "dst_ip": dst_ip
                                })

                                # Se eseguibile o con user agent powershell
                                if fname.endswith(".exe") or "powershell" in uagent.lower():
                                    anomalies.append({
                                        "id": f"suricata-file-{len(anomalies) + 1}",
                                        "source": "Suricata File Inspection",
                                        "severity": "critical" if fname.endswith(".exe") else "high",
                                        "title": f"Download Eseguibile Sospetto ({fname})",
                                        "description": f"Download di {fname} ({fsize} bytes) via HTTP GET {url}. User-Agent: {uagent}",
                                        "timestamp": ts_str,
                                        "src_ip": src_ip,
                                        "dst_ip": dst_ip,
                                        "category": "Payload Delivery",
                                        "metadata": record
                                    })
                        except Exception:
                            continue

        # ----------------------------------------------------------------------
        # 3. STATISTICHE SCANNERS E TOP TALKERS
        # ----------------------------------------------------------------------
        scanner_suspects: List[Dict[str, Any]] = []
        for ip, stats in src_ip_stats.items():
            s0 = stats.get("s0_count", 0)
            fl = stats.get("flows", 0)
            if fl >= 5 and (s0 / fl) >= 0.5:
                scanner_suspects.append({
                    "ip": ip,
                    "total_flows": fl,
                    "unanswered_flows": s0,
                    "ratio": round(s0 / fl, 2),
                    "bytes_sent": stats.get("bytes", 0)
                })

        # Top IP Sorgenti
        top_src = sorted(
            [{"ip": ip, "flows": s["flows"], "bytes": s["bytes"]} for ip, s in src_ip_stats.items()],
            key=lambda x: x["flows"],
            reverse=True
        )[:10]

        # Top IP Destinazioni
        top_dst = sorted(
            [{"ip": ip, "flows": s["flows"], "bytes": s["bytes"]} for ip, s in dst_ip_stats.items()],
            key=lambda x: x["flows"],
            reverse=True
        )[:10]

        # Limita flussi restituiti se richiesto
        limited_flows = flows[:max_flows]

        return {
            "total_flows": len(flows),
            "flows": limited_flows,
            "anomalies": anomalies,
            "flow_states": flow_states,
            "protocol_distribution": protocol_distribution,
            "service_distribution": service_distribution,
            "top_source_ips": top_src,
            "top_dest_ips": top_dst,
            "scanner_suspects": scanner_suspects,
            "files_extracted": files_extracted
        }

    def _generate_ai_summary(
        self,
        file_name: str,
        file_size: int,
        parsed_data: Dict[str, Any],
        tools_used: List[str]
    ) -> str:
        """Genera un riepilogo testuale ricco e compatto per il prompt dell'AI."""
        total_fl = parsed_data["total_flows"]
        anomalies = parsed_data["anomalies"]
        states = parsed_data["flow_states"]
        scanners = parsed_data["scanner_suspects"]
        files = parsed_data["files_extracted"]

        crit_high = [a for a in anomalies if a.get("severity") in ("critical", "high")]

        summary_lines = [
            f"=== 🌐 PANORAMICA ANALISI FLUSSI & IDS (ZEEK + SURICATA) ===",
            f"File: {file_name} ({(file_size / 1024):.1f} KB)",
            f"Strumenti utilizzati: {', '.join(tools_used)}",
            f"Flussi totali analizzati: {total_fl}",
            f"Anomalie & Alert rilevati: {len(anomalies)} (Critiche/Alte: {len(crit_high)})",
            "",
            "📊 STATI DI CONNESSIONE TCP/UDP (ZEEK CONN_STATE):"
        ]

        for st, count in sorted(states.items(), key=lambda x: x[1], reverse=True)[:6]:
            desc = ZEEK_STATE_DESCRIPTIONS.get(st, "")
            summary_lines.append(f"  - {st}: {count} flussi ({desc})")

        if scanners:
            summary_lines.append("")
            summary_lines.append("⚠️ HOST SOSPETTI SCANNER / SWEEP (ALTO TASSO S0):")
            for sc in scanners[:5]:
                summary_lines.append(
                    f"  - IP: {sc['ip']} | {sc['unanswered_flows']}/{sc['total_flows']} flussi non risposti ({(sc['ratio']*100):.0f}%)"
                )

        if files:
            summary_lines.append("")
            summary_lines.append(f"📁 ARTEFATTI E FILE ESTRATTI DAI FLUSSI ({len(files)}):")
            for f in files[:5]:
                if f.get("type") == "PE Executable (Windows)":
                    summary_lines.append(f"  - Eseguibile Windows PE rilevato da Zeek (ASLR: {f.get('uses_aslr')}, DEP: {f.get('uses_dep')})")
                else:
                    summary_lines.append(f"  - File: {f.get('filename')} ({f.get('size')} B) da {f.get('src_ip')} -> {f.get('dst_ip')} [User-Agent: {f.get('user_agent')}]")

        if anomalies:
            summary_lines.append("")
            summary_lines.append("🚨 PRINCIPALI ANOMALIE & ALERT DI SICUREZZA:")
            for a in anomalies[:10]:
                summary_lines.append(
                    f"  [{a.get('severity', '').upper()}] {a.get('source')}: {a.get('title')} ({a.get('src_ip', '')} -> {a.get('dst_ip', '')})"
                )

        summary_lines.append("")
        summary_lines.append("🎯 OBIETTIVO PER L'AI:")
        summary_lines.append("Fornire all'investigatore un'analisi approfondita delle minacce emergenti dai flussi e dagli alert IDS.")
        summary_lines.append("Correlare scanner, payload scaricati, stati di connessione S0/REJ e violazioni Zeek Weird con il quadro MITRE ATT&CK.")

        return "\n".join(summary_lines)


# ==============================================================================
# CLI TEST ENTRYPOINT
# ==============================================================================

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python flow_analyzer.py <percorso_pcap>")
        sys.exit(1)

    pcap_arg = sys.argv[1]
    analyzer = FlowAnalyzer()
    print("Verifica Docker...")
    st = analyzer.check_docker()
    print(f"Stato Docker: {st}")
    
    if st["available"]:
        print(f"Avvio analisi flussi su: {pcap_arg}")
        test_file_id = "test_run_" + datetime.now().strftime("%Y%m%d_%H%M%S")
        res = analyzer.analyze(pcap_arg, file_id=test_file_id)
        print(f"\nAnalisi completata!")
        print(f"Flussi totali: {res.total_flows}")
        print(f"Anomalie totali: {res.total_anomalies}")
        print("\nSintesi AI:\n")
        try:
            print(res.ai_flow_summary)
        except UnicodeEncodeError:
            print(res.ai_flow_summary.encode("ascii", errors="replace").decode("ascii"))
