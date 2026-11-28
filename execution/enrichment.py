#!/usr/bin/env python3
"""
Enrichment Module - Arricchimento dati con API esterne

Obiettivo:
    Arricchire IP e hash con informazioni di reputazione da:
    - VirusTotal API
    - AbuseIPDB API

Note:
    Modulo opzionale. Richiede API key configurate in .env
"""

import os
import httpx
import asyncio
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from dotenv import load_dotenv

# Carica variabili ambiente
load_dotenv()


# ==============================================================================
# CONFIGURATION
# ==============================================================================

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

VIRUSTOTAL_BASE_URL = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2"

# Rate limiting (richieste al minuto)
VT_RATE_LIMIT = 4  # Free tier: 4 req/min
ABUSEIPDB_RATE_LIMIT = 60  # Free tier: 1000 req/day


# ==============================================================================
# DATA CLASSES
# ==============================================================================

@dataclass
class IPReputation:
    """Risultato reputazione IP."""
    ip: str
    is_malicious: bool = False
    threat_score: int = 0  # 0-100
    categories: List[str] = field(default_factory=list)
    country: str = ""
    isp: str = ""
    reports_count: int = 0
    last_reported: str = ""
    sources: List[str] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass
class HashReputation:
    """Risultato reputazione file hash."""
    hash_value: str
    hash_type: str  # md5 | sha1 | sha256
    is_malicious: bool = False
    detection_ratio: str = ""  # es. "15/70"
    threat_names: List[str] = field(default_factory=list)
    file_type: str = ""
    file_size: int = 0
    first_seen: str = ""
    last_seen: str = ""
    raw_data: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


# ==============================================================================
# VIRUSTOTAL CLIENT
# ==============================================================================

class VirusTotalClient:
    """Client per API VirusTotal v3."""
    
    def __init__(self, api_key: str = ""):
        self.api_key = api_key or VIRUSTOTAL_API_KEY
        self._last_request: Optional[datetime] = None
        self._request_interval = 60 / VT_RATE_LIMIT  # Secondi tra richieste
    
    def is_configured(self) -> bool:
        """Verifica se API key è configurata."""
        return bool(self.api_key)
    
    async def _rate_limit(self):
        """Applica rate limiting."""
        if self._last_request:
            elapsed = (datetime.now() - self._last_request).total_seconds()
            if elapsed < self._request_interval:
                await asyncio.sleep(self._request_interval - elapsed)
        self._last_request = datetime.now()
    
    async def check_ip(self, ip: str) -> IPReputation:
        """
        Verifica reputazione IP su VirusTotal.
        
        Args:
            ip: Indirizzo IP da verificare
            
        Returns:
            IPReputation con risultati
        """
        if not self.is_configured():
            return IPReputation(
                ip=ip,
                error="VirusTotal API key non configurata"
            )
        
        await self._rate_limit()
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"{VIRUSTOTAL_BASE_URL}/ip_addresses/{ip}",
                    headers={"x-apikey": self.api_key}
                )
                
                if response.status_code == 404:
                    return IPReputation(ip=ip, sources=["virustotal"])
                
                response.raise_for_status()
                data = response.json()
                
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                
                malicious_count = stats.get("malicious", 0) + stats.get("suspicious", 0)
                total_engines = sum(stats.values()) if stats else 1
                
                return IPReputation(
                    ip=ip,
                    is_malicious=malicious_count > 0,
                    threat_score=int((malicious_count / total_engines) * 100) if total_engines else 0,
                    country=attrs.get("country", ""),
                    isp=attrs.get("as_owner", ""),
                    sources=["virustotal"],
                    raw_data=data
                )
                
        except httpx.HTTPStatusError as e:
            return IPReputation(
                ip=ip,
                error=f"Errore HTTP VirusTotal: {e.response.status_code}"
            )
        except Exception as e:
            return IPReputation(ip=ip, error=str(e))
    
    async def check_hash(self, file_hash: str) -> HashReputation:
        """
        Verifica reputazione file hash su VirusTotal.
        
        Args:
            file_hash: Hash MD5/SHA1/SHA256
            
        Returns:
            HashReputation con risultati
        """
        if not self.is_configured():
            return HashReputation(
                hash_value=file_hash,
                hash_type=self._detect_hash_type(file_hash),
                error="VirusTotal API key non configurata"
            )
        
        await self._rate_limit()
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"{VIRUSTOTAL_BASE_URL}/files/{file_hash}",
                    headers={"x-apikey": self.api_key}
                )
                
                if response.status_code == 404:
                    return HashReputation(
                        hash_value=file_hash,
                        hash_type=self._detect_hash_type(file_hash)
                    )
                
                response.raise_for_status()
                data = response.json()
                
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total = sum(stats.values()) if stats else 0
                
                # Estrai nomi threat
                results = attrs.get("last_analysis_results", {})
                threat_names = list(set(
                    r.get("result", "") 
                    for r in results.values() 
                    if r.get("category") in ("malicious", "suspicious") and r.get("result")
                ))[:10]  # Max 10 nomi
                
                return HashReputation(
                    hash_value=file_hash,
                    hash_type=self._detect_hash_type(file_hash),
                    is_malicious=(malicious + suspicious) > 0,
                    detection_ratio=f"{malicious + suspicious}/{total}",
                    threat_names=threat_names,
                    file_type=attrs.get("type_description", ""),
                    file_size=attrs.get("size", 0),
                    first_seen=attrs.get("first_submission_date", ""),
                    last_seen=attrs.get("last_analysis_date", ""),
                    raw_data=data
                )
                
        except Exception as e:
            return HashReputation(
                hash_value=file_hash,
                hash_type=self._detect_hash_type(file_hash),
                error=str(e)
            )
    
    def _detect_hash_type(self, hash_value: str) -> str:
        """Rileva tipo hash dalla lunghezza."""
        length = len(hash_value)
        if length == 32:
            return "md5"
        elif length == 40:
            return "sha1"
        elif length == 64:
            return "sha256"
        return "unknown"


# ==============================================================================
# ABUSEIPDB CLIENT
# ==============================================================================

class AbuseIPDBClient:
    """Client per API AbuseIPDB."""
    
    def __init__(self, api_key: str = ""):
        self.api_key = api_key or ABUSEIPDB_API_KEY
        self._last_request: Optional[datetime] = None
    
    def is_configured(self) -> bool:
        """Verifica se API key è configurata."""
        return bool(self.api_key)
    
    async def check_ip(self, ip: str, max_age_days: int = 90) -> IPReputation:
        """
        Verifica reputazione IP su AbuseIPDB.
        
        Args:
            ip: Indirizzo IP da verificare
            max_age_days: Giorni massimi per report (default 90)
            
        Returns:
            IPReputation con risultati
        """
        if not self.is_configured():
            return IPReputation(
                ip=ip,
                error="AbuseIPDB API key non configurata"
            )
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"{ABUSEIPDB_BASE_URL}/check",
                    headers={
                        "Key": self.api_key,
                        "Accept": "application/json"
                    },
                    params={
                        "ipAddress": ip,
                        "maxAgeInDays": max_age_days
                    }
                )
                
                response.raise_for_status()
                data = response.json().get("data", {})
                
                abuse_score = data.get("abuseConfidenceScore", 0)
                
                # Mappa categorie numeriche a nomi
                category_map = {
                    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders",
                    4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death",
                    7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy",
                    10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
                    13: "VPN IP", 14: "Port Scan", 15: "Hacking",
                    16: "SQL Injection", 17: "Spoofing", 18: "Brute-Force",
                    19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack",
                    22: "SSH", 23: "IoT Targeted"
                }
                
                categories = []
                for report in data.get("reports", [])[:5]:
                    for cat_id in report.get("categories", []):
                        cat_name = category_map.get(cat_id, f"Category {cat_id}")
                        if cat_name not in categories:
                            categories.append(cat_name)
                
                return IPReputation(
                    ip=ip,
                    is_malicious=abuse_score > 25,  # Soglia conservativa
                    threat_score=abuse_score,
                    categories=categories,
                    country=data.get("countryCode", ""),
                    isp=data.get("isp", ""),
                    reports_count=data.get("totalReports", 0),
                    last_reported=data.get("lastReportedAt", ""),
                    sources=["abuseipdb"],
                    raw_data=data
                )
                
        except httpx.HTTPStatusError as e:
            return IPReputation(
                ip=ip,
                error=f"Errore HTTP AbuseIPDB: {e.response.status_code}"
            )
        except Exception as e:
            return IPReputation(ip=ip, error=str(e))


# ==============================================================================
# ENRICHMENT ORCHESTRATOR
# ==============================================================================

class EnrichmentOrchestrator:
    """
    Orchestratore per arricchimento dati da multiple fonti.
    Aggrega risultati e gestisce rate limiting.
    """
    
    def __init__(self):
        self.vt_client = VirusTotalClient()
        self.abuse_client = AbuseIPDBClient()
        self._cache: Dict[str, IPReputation] = {}
    
    def get_available_sources(self) -> List[str]:
        """Ritorna lista fonti disponibili (con API key configurata)."""
        sources = []
        if self.vt_client.is_configured():
            sources.append("virustotal")
        if self.abuse_client.is_configured():
            sources.append("abuseipdb")
        return sources
    
    async def enrich_ip(
        self, 
        ip: str,
        sources: Optional[List[str]] = None
    ) -> IPReputation:
        """
        Arricchisce IP da tutte le fonti disponibili.
        
        Args:
            ip: Indirizzo IP
            sources: Fonti specifiche (default: tutte)
            
        Returns:
            IPReputation aggregata
        """
        # Controlla cache
        if ip in self._cache:
            return self._cache[ip]
        
        if sources is None:
            sources = self.get_available_sources()
        
        if not sources:
            return IPReputation(
                ip=ip,
                error="Nessuna fonte di arricchimento configurata. Aggiungi API key in .env"
            )
        
        results: List[IPReputation] = []
        
        # Esegui query in parallelo
        tasks = []
        if "virustotal" in sources and self.vt_client.is_configured():
            tasks.append(self.vt_client.check_ip(ip))
        if "abuseipdb" in sources and self.abuse_client.is_configured():
            tasks.append(self.abuse_client.check_ip(ip))
        
        if tasks:
            results = await asyncio.gather(*tasks)
        
        # Aggrega risultati
        aggregated = self._aggregate_results(ip, results)
        
        # Salva in cache
        self._cache[ip] = aggregated
        
        return aggregated
    
    async def enrich_batch(
        self, 
        ips: List[str],
        sources: Optional[List[str]] = None
    ) -> Dict[str, IPReputation]:
        """
        Arricchisce una lista di IP.
        Gestisce rate limiting automaticamente.
        
        Args:
            ips: Lista IP
            sources: Fonti specifiche
            
        Returns:
            Dizionario IP -> IPReputation
        """
        results = {}
        
        for ip in ips:
            results[ip] = await self.enrich_ip(ip, sources)
            # Rate limiting tra richieste
            await asyncio.sleep(0.5)
        
        return results
    
    def _aggregate_results(
        self, 
        ip: str, 
        results: List[IPReputation]
    ) -> IPReputation:
        """Aggrega risultati da multiple fonti."""
        if not results:
            return IPReputation(ip=ip)
        
        if len(results) == 1:
            return results[0]
        
        # Aggrega
        all_categories = []
        all_sources = []
        max_score = 0
        is_malicious = False
        country = ""
        isp = ""
        total_reports = 0
        
        for r in results:
            if r.error:
                continue
            
            all_categories.extend(r.categories)
            all_sources.extend(r.sources)
            max_score = max(max_score, r.threat_score)
            is_malicious = is_malicious or r.is_malicious
            country = country or r.country
            isp = isp or r.isp
            total_reports += r.reports_count
        
        return IPReputation(
            ip=ip,
            is_malicious=is_malicious,
            threat_score=max_score,
            categories=list(set(all_categories)),
            country=country,
            isp=isp,
            reports_count=total_reports,
            sources=list(set(all_sources))
        )


# ==============================================================================
# MAIN (per test)
# ==============================================================================

async def main():
    """Test del modulo."""
    import sys
    
    orchestrator = EnrichmentOrchestrator()
    sources = orchestrator.get_available_sources()
    
    print("=== Enrichment Module Test ===")
    print(f"Fonti disponibili: {sources or 'Nessuna (configura API key in .env)'}")
    
    if sources:
        test_ip = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
        print(f"\nTest IP: {test_ip}")
        
        result = await orchestrator.enrich_ip(test_ip)
        
        print(f"Malicious: {result.is_malicious}")
        print(f"Threat Score: {result.threat_score}")
        print(f"Categories: {result.categories}")
        print(f"Country: {result.country}")
        print(f"ISP: {result.isp}")
        if result.error:
            print(f"Errore: {result.error}")


if __name__ == "__main__":
    asyncio.run(main())
