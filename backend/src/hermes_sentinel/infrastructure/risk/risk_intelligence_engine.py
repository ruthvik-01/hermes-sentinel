"""Risk Intelligence Engine - CVSS/EPSS integration and threat intelligence."""

from typing import Dict, Any, Optional, List
from dataclasses import dataclass
import aiohttp
import json
from datetime import datetime

from hermes_sentinel.domain.value_objects.risk.cvss_scoring import CVSSVector, EPSSScore


@dataclass
class ThreatIntelligence:
    """Threat intelligence data for a vulnerability."""
    cve_id: str
    first_seen: Optional[datetime] = None
    exploit_available: bool = False
    exploit_maturity: str = "unproven"  # unproven, poc, functional, high
    threat_actor_usage: Optional[List[str]] = None
    
    def __post_init__(self):
        if self.threat_actor_usage is None:
            object.__setattr__(self, 'threat_actor_usage', [])


class CVEDataSource:
    """Abstract base for CVE data sources."""
    
    async def get_cvss(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get CVSS data for CVE."""
        raise NotImplementedError
    
    async def get_epss(self, cve_id: str) -> Optional[EPSSScore]:
        """Get EPSS score for CVE."""
        raise NotImplementedError


class NVDDataSource(CVEDataSource):
    """National Vulnerability Database (NVD) integration."""
    
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    async def get_cvss(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Fetch CVSS data from NVD API."""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"{self.BASE_URL}",
                    params={"cveId": cve_id},
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        return self._parse_nvd_response(data)
        except Exception as e:
            print(f"NVD API error for {cve_id}: {e}")
        return None
    
    def _parse_nvd_response(self, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Parse NVD API response."""
        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            return None
        
        cve = vulnerabilities[0].get("cve", {})
        metrics = cve.get("metrics", {})
        
        # Prefer CVSS v3.1, fallback to v3.0, then v2.0
        cvss_data = None
        if "cvssMetricV31" in metrics:
            cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
        elif "cvssMetricV30" in metrics:
            cvss_data = metrics["cvssMetricV30"][0].get("cvssData", {})
        elif "cvssMetricV2" in metrics:
            cvss_data = metrics["cvssMetricV2"][0].get("cvssData", {})
        
        return {
            "cvss": cvss_data,
            "description": cve.get("descriptions", [{}])[0].get("value", ""),
            "published": cve.get("published"),
            "modified": cve.get("lastModified")
        }
    
    async def get_epss(self, cve_id: str) -> Optional[EPSSScore]:
        """NVD doesn't provide EPSS - return None."""
        return None


class EPSSDataSource(CVEDataSource):
    """FIRST EPSS (Exploit Prediction Scoring System) integration."""
    
    BASE_URL = "https://api.first.org/data/v1/epss"
    
    async def get_epss(self, cve_id: str) -> Optional[EPSSScore]:
        """Fetch EPSS score from FIRST."""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"{self.BASE_URL}",
                    params={"cve": cve_id},
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        return self._parse_epss_response(cve_id, data)
        except Exception as e:
            print(f"EPSS API error for {cve_id}: {e}")
        return None
    
    def _parse_epss_response(self, cve_id: str, data: Dict[str, Any]) -> Optional[EPSSScore]:
        """Parse EPSS API response."""
        epss_data = data.get("data", [])
        if not epss_data:
            return None
        
        entry = epss_data[0]
        return EPSSScore(
            cve_id=cve_id,
            epss_score=float(entry.get("epss", 0)),
            percentile=float(entry.get("percentile", 0)),
            date=entry.get("date", datetime.now().strftime("%Y-%m-%d"))
        )
    
    async def get_cvss(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """EPSS doesn't provide CVSS - return None."""
        return None


class ThreatFeedAggregator:
    """Aggregate threat intelligence from multiple sources."""
    
    def __init__(self):
        self.nvd = NVDDataSource()
        self.epss = EPSSDataSource()
    
    async def get_vulnerability_intel(self, cve_id: str) -> Dict[str, Any]:
        """
        Get comprehensive vulnerability intelligence.
        
        Fetches data from NVD and EPSS in parallel.
        """
        import asyncio
        
        # Parallel fetch
        cvss_task = self.nvd.get_cvss(cve_id)
        epss_task = self.epss.get_epss(cve_id)
        
        cvss_data, epss_data = await asyncio.gather(cvss_task, epss_task)
        
        return {
            "cve_id": cve_id,
            "cvss": cvss_data,
            "epss": epss_data,
            "cvss_vector": self._extract_cvss_vector(cvss_data) if cvss_data else None,
            "enriched": cvss_data is not None or epss_data is not None
        }
    
    def _extract_cvss_vector(self, cvss_data: Dict[str, Any]) -> Optional[CVSSVector]:
        """Extract CVSS vector from NVD data."""
        vector_string = cvss_data.get("cvss", {}).get("vectorString")
        if vector_string:
            try:
                return CVSSVector.from_string(vector_string)
            except ValueError:
                pass
        return None


class RiskIntelligenceEngine:
    """
    Main Risk Intelligence Engine.
    
    Provides:
    - CVSS/EPSS enrichment
    - Threat intelligence aggregation
    - Risk correlation and trending
    """
    
    def __init__(self):
        self.threat_feed = ThreatFeedAggregator()
        self._cache: Dict[str, Dict[str, Any]] = {}
    
    async def enrich_vulnerability(self, cve_id: str) -> Dict[str, Any]:
        """
        Enrich vulnerability with external intelligence.
        
        Returns enriched data with CVSS scores, EPSS probabilities,
        and threat context.
        """
        # Check cache
        if cve_id in self._cache:
            return self._cache[cve_id]
        
        intel = await self.threat_feed.get_vulnerability_intel(cve_id)
        self._cache[cve_id] = intel
        
        return intel
    
    async def enrich_vulnerability_batch(self, cve_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """
        Enrich multiple vulnerabilities in parallel.
        """
        import asyncio
        
        tasks = [self.enrich_vulnerability(cve) for cve in cve_ids]
        results = await asyncio.gather(*tasks)
        
        return {cve_id: data for cve_id, data in zip(cve_ids, results)}
    
    def calculate_exploit_likelihood(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate exploitation likelihood from available data.
        
        Uses CVSS + EPSS to determine probability of exploitation.
        """
        cvss_score = cve_data.get("cvss", {}).get("cvss", {}).get("baseScore", 0)
        epss_score = cve_data.get("epss")
        
        if isinstance(epss_score, EPSSScore):
            epss = epss_score.epss_score
        else:
            epss = 0.0
        
        # Combined likelihood calculation
        # CVSS indicates severity (0-10), EPSS indicates exploitation probability (0-1)
        cvss_weight = 0.6
        epss_weight = 0.4
        
        cvss_normalized = cvss_score / 10.0
        
        combined = (cvss_normalized * cvss_weight) + (epss * epss_weight)
        
        # Convert to descriptive level
        if combined >= 0.7:
            level = "very_likely"
        elif combined >= 0.4:
            level = "likely"
        elif combined >= 0.2:
            level = "possible"
        else:
            level = "unlikely"
        
        return {
            "score": round(combined * 100, 2),  # Percentage
            "level": level,
            "cvss_component": round(cvss_normalized * 100, 2),
            "epss_component": round(epss * 100, 2) if epss > 0 else None
        }
    
    def prioritize_by_threat_intel(self, vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Prioritize vulnerabilities using threat intelligence.
        
        Sorts by combined CVSS + EPSS score, with higher priority
        for vulnerabilities with active exploitation.
        """
        scored = []
        
        for vuln in vulnerabilities:
            cve_id = vuln.get("cve_id")
            epss = vuln.get("epss")
            cvss = vuln.get("cvss", {}).get("cvss", {}).get("baseScore", 0)
            
            # Priority score combining CVSS severity with exploitation probability
            if epss and hasattr(epss, 'epss_score'):
                priority = (cvss * 0.6) + (epss.epss_score * 10 * 0.4)
            else:
                priority = cvss
            
            vuln["priority_score"] = round(priority, 2)
            vuln["exploit_likelihood"] = self.calculate_exploit_likelihood(vuln)
            
            scored.append(vuln)
        
        # Sort by priority descending
        scored.sort(key=lambda x: x["priority_score"], reverse=True)
        
        return scored


class LocalCVEStore:
    """
    Local cache/store for CVE data.
    
    Provides offline fallback when APIs are unavailable.
    """
    
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path
        self._memory_store: Dict[str, Dict[str, Any]] = {}
    
    def load_common_cves(self) -> Dict[str, Dict[str, Any]]:
        """
        Load common/vwell-known CVEs into memory.
        
        This is a seed dataset for offline operation.
        """
        common_cves = {
            "CVE-2021-44228": {  # Log4Shell
                "cvss": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
                "severity": "critical",
                "exploited": True,
                "description": "Apache Log4j2 Remote Code Execution"
            },
            "CVE-2017-0144": {  # EternalBlue
                "cvss": {"baseScore": 8.1, "vectorString": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                "severity": "high",
                "exploited": True,
                "description": "MS17-010 Windows SMB Remote Code Execution"
            },
            "CVE-2019-5736": {  # runc
                "cvss": {"baseScore": 8.6, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"},
                "severity": "high",
                "exploited": True,
                "description": "Docker/runc container escape"
            },
            "CVE-2024-21626": {  # runc file descriptor leak
                "cvss": {"baseScore": 8.6, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"},
                "severity": "high",
                "exploited": False,
                "description": "runc working directory leak"
            },
            "CVE-2014-0160": {  # Heartbleed
                "cvss": {"baseScore": 7.5, "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
                "severity": "high",
                "exploited": True,
                "description": "OpenSSL Heartbleed"
            }
        }
        
        self._memory_store.update(common_cves)
        return common_cves
    
    def get_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get CVE from local store."""
        return self._memory_store.get(cve_id)
    
    def put_cve(self, cve_id: str, data: Dict[str, Any]) -> None:
        """Store CVE data locally."""
        self._memory_store[cve_id] = data