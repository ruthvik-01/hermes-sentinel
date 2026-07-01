"""
Mean Time To Remediation (MTTR) Calculator

Calculates average time taken to remediate security findings,
broken down by severity levels and asset types.
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Union
from dataclasses import dataclass
from enum import Enum
from collections import defaultdict
import logging
import statistics

logger = logging.getLogger(__name__)


class SeverityLevel(Enum):
    """Standard severity levels for findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class RemediationEvent:
    """Single remediation event record."""
    finding_id: str
    asset_id: str
    severity: SeverityLevel
    discovered_at: datetime
    remediated_at: Optional[datetime]
    finding_type: str
    
    @property
    def remediation_time(self) -> Optional[timedelta]:
        """Calculate remediation duration."""
        if self.remediated_at is None:
            return None
        return self.remediated_at - self.discovered_at


@dataclass
class MTTRResult:
    """MTTR calculation result."""
    period_start: datetime
    period_end: datetime
    mean_time: timedelta
    median_time: timedelta
    min_time: timedelta
    max_time: timedelta
    sample_count: int
    unit: str = "hours"


class MTRRCalculator:
    """
    Calculator for Mean Time To Remediation metrics.
    
    Tracks how quickly security findings are resolved,
    with breakdowns by severity and asset.
    """
    
    def __init__(self, default_unit: str = "hours"):
        """
        Initialize MTTR calculator.
        
        Args:
            default_unit: Default unit for time display (hours/days)
        """
        self.default_unit = default_unit
        self._events: List[RemediationEvent] = []
        logger.info(f"MTRRCalculator initialized (default_unit: {default_unit})")
    
    def add_event(self, finding_id: str, asset_id: str,
                  severity: Union[SeverityLevel, str],
                  discovered_at: datetime,
                  remediated_at: Optional[datetime] = None,
                  finding_type: str = "unknown") -> None:
        """
        Add a remediation event to tracking.
        
        Args:
            finding_id: Unique finding identifier
            asset_id: Asset where finding was discovered
            severity: Severity level of the finding
            discovered_at: When finding was first detected
            remediated_at: When finding was resolved (None if still open)
            finding_type: Category of finding (e.g., "vuln", "misconfig")
        """
        if isinstance(severity, str):
            severity = SeverityLevel(severity.lower())
        
        event = RemediationEvent(
            finding_id=finding_id,
            asset_id=asset_id,
            severity=severity,
            discovered_at=discovered_at,
            remediated_at=remediated_at,
            finding_type=finding_type
        )
        
        self._events.append(event)
        logger.debug(f"Added remediation event: {finding_id} ({severity.value})")
    
    def calculate_mean_time(self, start_date: Optional[datetime] = None,
                           end_date: Optional[datetime] = None,
                           include_open: bool = False) -> Optional[MTTRResult]:
        """
        Calculate MTTR across all severities.
        
        Args:
            start_date: Filter events from this date
            end_date: Filter events until this date
            include_open: Whether to include unresolved findings
            
        Returns:
            MTTRResult or None if no data
        """
        resolved = self._get_resolved_events(start_date, end_date, include_open)
        
        if not resolved:
            logger.warning("No resolved events found for MTTR calculation")
            return None
        
        times = [event.remediation_time for event in resolved if event.remediation_time]
        
        if not times:
            return None
        
        # Convert to hours for calculation
        hours_list = [t.total_seconds() / 3600 for t in times]
        
        mean_hours = statistics.mean(hours_list)
        median_hours = statistics.median(hours_list)
        min_hours = min(hours_list)
        max_hours = max(hours_list)
        
        return MTTRResult(
            period_start=start_date or min(e.discovered_at for e in resolved),
            period_end=end_date or max(e.discovered_at for e in resolved),
            mean_time=timedelta(hours=mean_hours),
            median_time=timedelta(hours=median_hours),
            min_time=timedelta(hours=min_hours),
            max_time=timedelta(hours=max_hours),
            sample_count=len(times),
            unit="hours"
        )
    
    def by_severity(self, start_date: Optional[datetime] = None,
                    end_date: Optional[datetime] = None) -> Dict[SeverityLevel, Optional[MTTRResult]]:
        """
        Calculate MTTR broken down by severity level.
        
        Args:
            start_date: Filter events from this date
            end_date: Filter events until this date
            
        Returns:
            Dict mapping SeverityLevel to MTTRResult
        """
        results = {}
        
        for severity in SeverityLevel:
            events = self._get_resolved_events(start_date, end_date)
            severity_events = [e for e in events if e.severity == severity]
            
            if not severity_events:
                results[severity] = None
                continue
            
            times = [e.remediation_time for e in severity_events if e.remediation_time]
            
            if not times:
                results[severity] = None
                continue
            
            hours_list = [t.total_seconds() / 3600 for t in times]
            
            mean_hours = statistics.mean(hours_list)
            median_hours = statistics.median(hours_list)
            min_hours = min(hours_list)
            max_hours = max(hours_list)
            
            results[severity] = MTTRResult(
                period_start=start_date or min(e.discovered_at for e in severity_events),
                period_end=end_date or max(e.discovered_at for e in severity_events),
                mean_time=timedelta(hours=mean_hours),
                median_time=timedelta(hours=median_hours),
                min_time=timedelta(hours=min_hours),
                max_time=timedelta(hours=max_hours),
                sample_count=len(times),
                unit="hours"
            )
        
        logger.info(f"MTTR by severity calculated for {len([v for v in results.values() if v])} levels")
        return results
    
    def by_asset(self, start_date: Optional[datetime] = None,
                 end_date: Optional[datetime] = None) -> Dict[str, Optional[MTTRResult]]:
        """
        Calculate MTTR broken down by asset.
        
        Args:
            start_date: Filter events from this date
            end_date: Filter events until this date
            
        Returns:
            Dict mapping asset_id to MTTRResult
        """
        events = self._get_resolved_events(start_date, end_date)
        
        # Group by asset
        by_asset = defaultdict(list)
        for event in events:
            by_asset[event.asset_id].append(event)
        
        results = {}
        for asset_id, asset_events in by_asset.items():
            times = [e.remediation_time for e in asset_events if e.remediation_time]
            
            if not times:
                results[asset_id] = None
                continue
            
            hours_list = [t.total_seconds() / 3600 for t in times]
            
            results[asset_id] = MTTRResult(
                period_start=start_date or min(e.discovered_at for e in asset_events),
                period_end=end_date or max(e.discovered_at for e in asset_events),
                mean_time=timedelta(hours=statistics.mean(hours_list)),
                median_time=timedelta(hours=statistics.median(hours_list)),
                min_time=timedelta(hours=min(hours_list)),
                max_time=timedelta(hours=max(hours_list)),
                sample_count=len(times),
                unit="hours"
            )
        
        return results
    
    def _get_resolved_events(self, start_date: Optional[datetime],
                             end_date: Optional[datetime],
                             include_open: bool = False) -> List[RemediationEvent]:
        """Filter events based on criteria."""
        filtered = self._events
        
        if start_date:
            filtered = [e for e in filtered if e.discovered_at >= start_date]
        if end_date:
            filtered = [e for e in filtered if e.discovered_at <= end_date]
        if not include_open:
            filtered = [e for e in filtered if e.remediated_at is not None]
        
        return filtered
    
    def get_summary_stats(self) -> Dict:
        """Get overall summary statistics."""
        total = len(self._events)
        resolved = len([e for e in self._events if e.remediated_at is not None])
        open_count = total - resolved
        
        by_severity = defaultdict(int)
        for e in self._events:
            by_severity[e.severity] += 1
        
        return {
            "total_findings": total,
            "resolved": resolved,
            "open": open_count,
            "resolution_rate": resolved / total if total > 0 else 0,
            "by_severity": {s.value: c for s, c in by_severity.items()}
        }
