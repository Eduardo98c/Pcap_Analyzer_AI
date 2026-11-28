import re
from typing import List, Dict, Any, Set, Tuple
from collections import defaultdict, Counter
from datetime import datetime

class ForensicEnricher:
    """
    Modulo per l'arricchimento forense dei dati PCAP.
    Estrae credenziali, genera grafi di rete, analizza ARP e statistiche temporali.
    """

    def __init__(self, packets: List[Dict[str, Any]]):
        self.packets = packets

    def extract_credentials(self) -> List[Dict[str, str]]:
        """Estrae credenziali in chiaro da HTTP, FTP, Telnet, POP3, IMAP."""
        credentials = []
        # Pattern regex comuni
        patterns = {
            "HTTP Basic": r"Authorization: Basic ([a-zA-Z0-9+/=]+)",
            "FTP User": r"USER (.+)\r\n",
            "FTP Pass": r"PASS (.+)\r\n",
            "Telnet User": r"login: (.+)", # Semplificato
            "Email": r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)"
        }

        for p in self.packets:
            payload = p.get("payload_ascii", "")
            if not payload:
                continue
            
            # HTTP Basic Auth decode
            if "Authorization: Basic" in payload:
                try:
                    import base64
                    match = re.search(patterns["HTTP Basic"], payload)
                    if match:
                        encoded = match.group(1)
                        decoded = base64.b64decode(encoded).decode("utf-8")
                        if ":" in decoded:
                            user, pwd = decoded.split(":", 1)
                            credentials.append({
                                "protocol": "HTTP",
                                "src": p.get("ip_src"),
                                "dst": p.get("ip_dst"),
                                "username": user,
                                "password": pwd,
                                "info": "Basic Auth"
                            })
                except:
                    pass

            # FTP
            if "USER " in payload:
                match = re.search(r"USER ([^\r\n]+)", payload)
                if match:
                    credentials.append({
                        "protocol": "FTP",
                        "src": p.get("ip_src", ""),
                        "dst": p.get("ip_dst", ""),
                        "username": match.group(1),
                        "password": "<pending>",
                        "info": "Username sent"
                    })
            if "PASS " in payload:
                match = re.search(r"PASS ([^\r\n]+)", payload)
                if match:
                    # Cerca l'ultimo user FTP dallo stesso IP src (euristica semplice)
                    # In uno scenario reale servirebbe state tracking per sessione
                    for c in reversed(credentials):
                        if c["protocol"] == "FTP" and c["src"] == p.get("ip_src") and c["password"] == "<pending>":
                            c["password"] = match.group(1)
                            break

        # Rimuovi duplicati
        unique_creds = []
        seen = set()
        for c in credentials:
            if c["password"] == "<pending>": continue # Salta incompleti
            key = f"{c['protocol']}:{c['src']}:{c['username']}:{c['password']}"
            if key not in seen:
                seen.add(key)
                unique_creds.append(c)
                
        return unique_creds

    def analyze_arp(self) -> List[Dict[str, str]]:
        """Estrae mappatura IP-MAC dai pacchetti ARP."""
        arp_table = {}
        for p in self.packets:
            if "arp" in p.get("protocol", "").lower():
                # Tshark info usually contains "Who has X? Tell Y" or "X is at MAC"
                # Ma per affidabilità usiamo i campi specifici se disponibili, o parsing di 'info'
                # Assumiamo che parser standard abbia mac_src/ip_src se disponibili
                mac = p.get("eth_src")
                ip = p.get("ip_src") # In ARP ip_src è spesso sender IP
                
                # Se TsharkParser non mappa 'arp.src.proto_ipv4' in 'ip_src', potremmo doverlo estrarre diversamente
                # Fallback euristico su info string o campi raw se non mappati
                pass 
                
        # Nota: La classe PacketStandard attuale mappa eth_src e ip_src. 
        # Tshark parser popola ip_src anche per ARP se c'è arp.src.proto_ipv4? 
        # Verifichiamo a runtime. Per ora implementiamo logica generica basata su ip_src/eth_src
        
        mapping = {}
        for p in self.packets:
            src_ip = p.get("ip_src")
            src_mac = p.get("eth_src")
            if src_ip and src_mac and src_ip != "0.0.0.0":
                 mapping[src_ip] = src_mac
                 
        return [{"ip": k, "mac": v, "vendor": self._resolve_vendor(v)} for k, v in mapping.items()]

    def _resolve_vendor(self, mac: str) -> str:
        # Placeholder per OUI lookup
        if not mac: return ""
        prefix = mac.replace(":", "")[:6].upper()
        # Dizionario minimo comuni
        vendors = {
            "005056": "VMware", "000C29": "VMware",
            "00155D": "Microsoft (Hyper-V)",
            "B827EB": "Raspberry Pi",
            "D83ADD": "Ubiquiti",
            "001B21": "Intel"
        }
        return vendors.get(prefix, "Unknown")

    def build_network_graph(self) -> Dict[str, Any]:
        """Genera nodi e link per visualizzazione grafo."""
        nodes = {}
        links = defaultdict(int)
        
        for p in self.packets:
            src = p.get("ip_src")
            dst = p.get("ip_dst")
            if not src or not dst: continue
            
            # Nodes
            nodes[src] = {"id": src, "group": "client" if "192.168" in src or "10." in src else "external"}
            nodes[dst] = {"id": dst, "group": "server" if "80" in str(p.get("dst_port", "")) else "external"}
            
            # Links (bidirezionali non duplicati)
            if src > dst:
                key = (dst, src)
            else:
                key = (src, dst)
            links[key] += p.get("length", 0)
            
        return {
            "nodes": list(nodes.values()),
            "links": [{"source": s, "target": t, "value": v} for (s, t), v in links.items()]
        }

    def analyze_timeline(self) -> List[Dict[str, Any]]:
        """Genera dati per grafico temporale (Bytes per Protocollo per bucket temporale)."""
        if not self.packets: return []
        
        # Robust parsing of timestamps
        timestamps = []
        for p in self.packets:
            try:
                ts_val = p.get("timestamp")
                if ts_val:
                    ts = float(ts_val)
                    if ts > 0: timestamps.append(ts)
            except (ValueError, TypeError):
                continue

        if not timestamps: return []
        
        start = min(timestamps)
        end = max(timestamps)
        duration = end - start
        
        # Se durata < 60s, bucket 1s. Se > 1h, bucket 60s.
        if duration < 60: bucket_size = 1
        elif duration < 3600: bucket_size = 2 # Più granulare per brevi periodi
        else: bucket_size = 30
        
        timeline = defaultdict(lambda: defaultdict(int))
        
        for p in self.packets:
            try:
                ts_val = p.get("timestamp")
                if not ts_val: continue
                ts = float(ts_val)
                if ts <= 0: continue
            except: continue

            bucket = int((ts - start) // bucket_size) * bucket_size + start
            
            # Robust protocol extraction (Prendi l'ultimo non-data se possibile)
            proto_raw = p.get("protocol", "OTHER").upper()
            proto_parts = proto_raw.split(":")
            # Se l'ultimo è DATA o GENERIC, prova a risalire
            main_proto = proto_parts[-1]
            if main_proto in ["DATA", "ETH", "TCP", "UDP"] and len(proto_parts) > 1:
                main_proto = proto_parts[-2]
            
            size = int(p.get("length", 0))
            timeline[bucket][main_proto] += size
            
        # Converti a lista ordinata
        result = []
        for ts, protos in sorted(timeline.items()):
            # Formato data compatibile con l'immagine dell'utente
            dt = datetime.fromtimestamp(ts)
            entry = {
                "timestamp": ts, 
                "date": dt.strftime('%Y-%m-%d %H:%M:%S'),
                "time": dt.strftime('%H:%M:%S')
            }
            entry.update(protos)
            result.append(entry)
            
        return result

    def build_arp_graph(self) -> Dict[str, Any]:
        """Genera grafo Ethernet/ARP (MAC <-> MAC Topology)."""
        nodes = {}
        links = defaultdict(int)
        
        # Limit nodes to avoid giant blobs in UI
        MAX_NODES = 200 
        
        for p in self.packets:
            src_mac = p.get("eth_src")
            dst_mac = p.get("eth_dst")
            
            if src_mac and dst_mac and src_mac != "00:00:00:00:00:00" and dst_mac != "00:00:00:00:00:00":
                if dst_mac == "ff:ff:ff:ff:ff:ff": continue

                if len(nodes) >= MAX_NODES and src_mac not in nodes and dst_mac not in nodes:
                    continue

                # Source Node
                if src_mac not in nodes:
                    nodes[src_mac] = {
                        "id": src_mac, 
                        "group": "mac", 
                        "label": f"{src_mac} ({self._resolve_vendor(src_mac)})"
                    }
                
                # Target Node
                if dst_mac not in nodes:
                    nodes[dst_mac] = {
                        "id": dst_mac, 
                        "group": "mac", 
                        "label": f"{dst_mac} ({self._resolve_vendor(dst_mac)})"
                    }
                
                # Link
                key = tuple(sorted((src_mac, dst_mac)))
                links[key] += 1
                
        return {
            "nodes": list(nodes.values()),
            "links": [{"source": s, "target": t, "value": v} for (s, t), v in links.items()]
        }

    def build_dns_graph(self) -> Dict[str, Any]:
        """Genera grafo DNS (Client IP -> Domain)."""
        nodes = {}
        links = defaultdict(int)
        MAX_NODES = 200
        
        for p in self.packets:
            query = p.get("dns_query")
            if query and query != "-":
                client = p.get("ip_src")
                if client:
                    if len(nodes) >= MAX_NODES and client not in nodes and query not in nodes:
                        continue
                        
                    if client not in nodes:
                        nodes[client] = {"id": client, "group": "client", "label": client}
                    if query not in nodes:
                        nodes[query] = {"id": query, "group": "domain", "label": query}
                    
                    links[(client, query)] += 1
                    
        return {
            "nodes": list(nodes.values()),
            "links": [{"source": s, "target": t, "value": v} for (s, t), v in links.items()]
        }

    def build_port_3d_graph(self, max_nodes: int = 500) -> Dict[str, Any]:
        """Genera grafo delle porte stratificato (DAG): IP_Client -> Src Port -> Dst Port -> IP_Server."""
        nodes = {}
        links = defaultdict(int)
        
        for p in self.packets:
            ip_src = p.get("ip_src")
            ip_dst = p.get("ip_dst")
            sp = p.get("src_port")
            dp = p.get("dst_port")
            flags = str(p.get("tcp_flags", ""))
            protocol = str(p.get("protocol", "")).upper()
            
            if not ip_src or not ip_dst or not sp or not dp:
                continue
                
            is_request = False
            if "TCP" in protocol or "HTTP" in protocol or flags:
                if ("0x0002" in flags or "0x02" in flags or flags == "2") and "0x0012" not in flags and "0x12" not in flags:
                    is_request = True
            else:
                if sp > 1024 and dp <= 1024:
                    is_request = True
                elif sp > dp:
                    is_request = True
                    
            if not is_request:
                continue
                
            # Creiamo ID univoci basati sul ruolo (per forzare un grafo DAG aciclico a 4 livelli)
            client_ip_id = f"CLIENT_{ip_src}"
            src_port_id = f"SP_{ip_src}:{sp}"
            dst_port_id = f"DP_{ip_dst}:{dp}"
            server_ip_id = f"SERVER_{ip_dst}"
            
            # Limite approssimativo
            if len(nodes) >= max_nodes and client_ip_id not in nodes and server_ip_id not in nodes:
                continue
                
            # Livello 1: Client IP
            if client_ip_id not in nodes:
                nodes[client_ip_id] = {"id": client_ip_id, "group": "ip_client", "label": ip_src, "layer": 1}
            # Livello 2: Source Port
            if src_port_id not in nodes:
                nodes[src_port_id] = {"id": src_port_id, "group": "port_src", "label": str(sp), "layer": 2}
            # Livello 3: Target Port
            if dst_port_id not in nodes:
                nodes[dst_port_id] = {"id": dst_port_id, "group": "port_dst", "label": str(dp), "layer": 3}
            # Livello 4: Server IP
            if server_ip_id not in nodes:
                nodes[server_ip_id] = {"id": server_ip_id, "group": "ip_server", "label": ip_dst, "layer": 4}
                
            # Links strettamente da sinistra verso destra (1 -> 2 -> 3 -> 4)
            links[(client_ip_id, src_port_id)] += 1
            links[(src_port_id, dst_port_id)] += 1
            links[(dst_port_id, server_ip_id)] += 1
            
        return {
            "nodes": list(nodes.values()),
            "links": [{"source": s, "target": t, "value": v} for (s, t), v in links.items()]
        }


    def get_l7_stats(self) -> Dict[str, Any]:
        """Statistiche dettagliate DNS e HTTP."""
        http_methods = Counter()
        dns_queries = Counter()
        
        for p in self.packets:
            # HTTP
            if "HTTP" in p.get("protocol", "").upper():
                info = p.get("info", "")
                if "GET " in info: http_methods["GET"] += 1
                elif "POST " in info: http_methods["POST"] += 1
                
            # DNS
            if "DNS" in p.get("protocol", "").upper():
                q = p.get("dns_query")
                if q: dns_queries[q] += 1
                
        return {
            "http_methods": dict(http_methods),
            "dns_top_queries": dict(dns_queries.most_common(10))
        }
