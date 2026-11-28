#!/usr/bin/env python3
"""
PCAP Slicer & Forensic Context Extractor

Consente di estrarre ritagli (slice) di file PCAP basati su singoli allarmi
(Suricata NIDS o Zeek) o filtri 5-tuple, sia come file PCAP scaricabile
che come contesto testuale formattato per l'assistente IA.
"""

import os
import subprocess
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime


class PcapSlicer:
    """Estrae porzioni mirate di PCAP e genera dump forensi per l'AI."""

    def __init__(self, tshark_path: str = r"C:\Program Files\Wireshark\tshark.exe"):
        self.tshark_path = tshark_path
        if not Path(self.tshark_path).exists():
            # Fallback ricerca nel PATH
            import shutil
            found = shutil.which("tshark")
            if found:
                self.tshark_path = found

    def build_filter(
        self,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
        proto: Optional[str] = None,
        scope: str = "session",
        custom_filter: Optional[str] = None
    ) -> str:
        """
        Costruisce un filtro Wireshark / Tshark ottimizzato.
        scope:
            - 'session': traffico bidirezionale tra i due endpoint e relative porte
            - 'host_src': tutto il traffico che coinvolge src_ip
            - 'host_dst': tutto il traffico che coinvolge dst_ip
            - 'both_ips': tutto il traffico scambiato tra src_ip e dst_ip (qualsiasi porta)
            - 'custom': usa direttamente custom_filter
        """
        if scope == "custom" and custom_filter:
            return custom_filter.strip()

        if scope == "host_src" and src_ip:
            return f"ip.addr == {src_ip}"

        if scope == "host_dst" and dst_ip:
            return f"ip.addr == {dst_ip}"

        if scope == "both_ips" and src_ip and dst_ip:
            return f"(ip.addr == {src_ip} && ip.addr == {dst_ip})"

        # Default: session
        clauses = []
        if src_ip and dst_ip:
            clauses.append(f"(ip.addr == {src_ip} && ip.addr == {dst_ip})")
        elif src_ip:
            clauses.append(f"ip.addr == {src_ip}")
        elif dst_ip:
            clauses.append(f"ip.addr == {dst_ip}")

        # Porte
        port_clauses = []
        if src_port and src_port > 0:
            port_clauses.append(f"tcp.port == {src_port} || udp.port == {src_port}")
        if dst_port and dst_port > 0 and dst_port != src_port:
            port_clauses.append(f"tcp.port == {dst_port} || udp.port == {dst_port}")

        if port_clauses:
            clauses.append(f"({' || '.join(port_clauses)})")

        if proto and proto.upper() in ("TCP", "UDP", "ICMP", "DNS", "HTTP", "ARP"):
            clauses.append(proto.lower())

        return " && ".join(clauses) if clauses else "ip"

    def slice_pcap(
        self,
        input_pcap: Path,
        output_pcap: Path,
        filter_expr: str,
        max_packets: int = 2000,
        timeout: int = 30
    ) -> Dict[str, Any]:
        """
        Estrae un file PCAP ritagliato contenente solo i pacchetti che matchano il filtro.
        """
        output_pcap.parent.mkdir(parents=True, exist_ok=True)
        if output_pcap.exists():
            output_pcap.unlink()

        cmd = [
            self.tshark_path,
            "-r", str(input_pcap),
            "-Y", filter_expr,
            "-w", str(output_pcap),
            "-c", str(max_packets)
        ]

        print(f"DEBUG: Slicing PCAP: {' '.join(cmd)}")
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if not output_pcap.exists() or output_pcap.stat().st_size == 0:
                # Prova fallback con tshark export se -w ha generato 0 byte
                return {
                    "success": False,
                    "error": f"Nessun pacchetto estratto con il filtro: {filter_expr}",
                    "filter": filter_expr,
                    "file_size": 0
                }

            return {
                "success": True,
                "output_path": str(output_pcap),
                "file_size": output_pcap.stat().st_size,
                "filter": filter_expr,
                "max_packets": max_packets
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": f"Timeout durante l'estrazione PCAP ({timeout}s)"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def extract_context_packets(
        self,
        input_pcap: Path,
        filter_expr: str,
        max_packets: int = 30,
        timeout: int = 15
    ) -> List[Dict[str, Any]]:
        """
        Estrae i pacchetti forensi formattati con payload HEX/ASCII per fornire contesto all'AI.
        """
        fields = [
            "frame.number", "frame.time_epoch", "frame.len",
            "ip.src", "ip.dst", "frame.protocols",
            "tcp.srcport", "tcp.dstport", "tcp.flags",
            "udp.srcport", "udp.dstport",
            "data.data", "tcp.payload", "udp.payload"
        ]

        cmd = [
            self.tshark_path,
            "-r", str(input_pcap),
            "-n",
            "-Y", filter_expr,
            "-c", str(max_packets),
            "-T", "fields"
        ]
        for f in fields:
            cmd.extend(["-e", f])
        cmd.extend(["-E", "separator=/t", "-E", "quote=n", "-E", "header=n"])

        packets: List[Dict[str, Any]] = []
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
            if res.returncode == 0 and res.stdout.strip():
                for line in res.stdout.strip().splitlines():
                    parts = line.split("\t")
                    if len(parts) < 6:
                        continue
                    fn = parts[0]
                    ts_epoch = parts[1]
                    try:
                        ts_str = datetime.utcfromtimestamp(float(ts_epoch)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if ts_epoch else ""
                    except Exception:
                        ts_str = ""

                    flen = parts[2]
                    isrc = parts[3]
                    idst = parts[4]
                    proto = parts[5].split(":")[-1].upper() if ":" in parts[5] else parts[5].upper()

                    tsp = parts[6] if len(parts) > 6 and parts[6] else None
                    tdp = parts[7] if len(parts) > 7 and parts[7] else None
                    tflags = parts[8] if len(parts) > 8 else ""

                    usp = parts[9] if len(parts) > 9 and parts[9] else None
                    udp = parts[10] if len(parts) > 10 and parts[10] else None

                    sp = tsp or usp or "-"
                    dp = tdp or udp or "-"

                    ddata = parts[11] if len(parts) > 11 else ""
                    tpay = parts[12] if len(parts) > 12 else ""
                    upay = parts[13] if len(parts) > 13 else ""
                    pay_hex = tpay or upay or ddata
                    pay_ascii = ""
                    if pay_hex:
                        try:
                            clean_hex = pay_hex.replace(":", "").replace(" ", "")
                            raw_b = bytes.fromhex(clean_hex)
                            pay_ascii = "".join([chr(b) if 32 <= b <= 126 else "." for b in raw_b])[:120]
                        except Exception:
                            pass

                    # Decodifica flags TCP
                    flags_str = ""
                    if tflags:
                        try:
                            fv = int(tflags, 16) if tflags.startswith("0x") else int(tflags)
                            flist = []
                            if fv & 0x02: flist.append("SYN")
                            if fv & 0x10: flist.append("ACK")
                            if fv & 0x01: flist.append("FIN")
                            if fv & 0x04: flist.append("RST")
                            if fv & 0x08: flist.append("PSH")
                            flags_str = " ".join(flist)
                        except Exception:
                            flags_str = tflags

                    packets.append({
                        "frame": fn,
                        "time": ts_str,
                        "len": flen,
                        "src": f"{isrc}:{sp}",
                        "dst": f"{idst}:{dp}",
                        "proto": proto,
                        "flags": flags_str,
                        "payload_ascii": pay_ascii
                    })
        except Exception as e:
            print(f"ERROR durante estrazione contesto pacchetti: {e}")

        return packets

    def build_ai_alert_prompt(
        self,
        alert_data: Dict[str, Any],
        packets: List[Dict[str, Any]]
    ) -> str:
        """
        Costruisce un prompt investigativo approfondito pronto per la chat AI.
        """
        title = alert_data.get("title", "Allarme di Sicurezza")
        source = alert_data.get("source", "IDS/NSM")
        sev = alert_data.get("severity", "medium").upper()
        desc = alert_data.get("description", "")
        src = alert_data.get("src_ip", "N/A")
        dst = alert_data.get("dst_ip", "N/A")
        sp = alert_data.get("src_port", "")
        dp = alert_data.get("dst_port", "")
        cat = alert_data.get("category", "General Security Event")

        lines = [
            f"🔍 [INDAGINE FORENSE SU ALERT SPECIFICO]",
            f"Titolo Allarme: {title}",
            f"Sorgente Rilevamento: {source} | Severità: {sev} | Categoria: {cat}",
            f"Descrizione Evento: {desc}",
            f"Endpoint Coinvolti: {src}:{sp} -> {dst}:{dp}",
            ""
        ]

        if packets:
            lines.append(f"📦 PACCHETTI ESTRATTI DALLA SESSIONE INCRIMINATA ({len(packets)} campioni forensi):")
            for p in packets[:20]:
                flag_info = f" Flags=[{p['flags']}]" if p.get("flags") else ""
                pay_info = f" Payload=\"{p['payload_ascii']}\"" if p.get("payload_ascii") else ""
                lines.append(f"• #{p['frame']} [{p['time']}] {p['src']} -> {p['dst']} ({p['proto']}, {p['len']} B){flag_info}{pay_info}")
            lines.append("")
        else:
            lines.append("Nota: Nessun pacchetto raw associato estratto o sessione parziale.")
            lines.append("")

        lines.append("🎯 DOMANDE DI INVESTIGAZIONE PER L'AI:")
        lines.append("1. Analizza l'evento e i pacchetti riportati sopra: si tratta di un tentativo di attacco reale o di un falso positivo/traffico anomalo lecito?")
        lines.append("2. Quali evidenze o vettori di minaccia (es. port scan, exploit, misconfigurazione) emergono dall'analisi dei flag e del payload?")
        lines.append("3. Quali contromisure immediate (es. blocco IP su firewall, riconfigurazione del servizio) raccomandi di adottare?")

        return "\n".join(lines)


# Singleton
pcap_slicer = PcapSlicer()
