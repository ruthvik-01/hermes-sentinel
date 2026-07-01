"""MTTR (Mean Time To Remediation) calculator.

Calculates:
- Mean Time To Remediation from resolved risks
- Per-severity MTTR tracking
- MTTR trends over time
- Remediation SLO compliance
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from statistics import mean, median

from hermes_sentinel.domain.value_objects.trend.metrics import (
    MTTRMetric,
    TrendDirection,
)
from hermes_sentinel.infrastructure.trends.time_series import TimeSeriesStorage


class MTTRCalculator:
    """Calculator for Mean Time To Remediation metrics.
    
    Computes remediation time statistics including:
    - Mean and median resolution times
    - P90 and P95 percentiles
    - Trends over time
    - Per-severity breakdown
    """
    
    def __init__(self, window_days: int = 30):
        """Initialize MTTR calculator.
        
        Args:
            window_days: Default time window for calculations
        """
        self.window_days = window_days
    
    def calculate_mttr(
        self,
        risks: List[Any],
        reference_time: Optional[datetime] = None,
        window_days: Optional[int] = None,
        severity_filter: Optional[str] = None
    ) -> MTTRMetric:
        """Calculate MTTR for resolved risks.
        
        Args:
            risks: List of risk entities with identified_at and mitigated_at
            reference_time: Reference time for window (defaults to now)
            window_days: Time window (defaults to self.window_days)
            severity_filter: Optional severity filter
        
        Returns:
            MTTRMetric value object with remediation statistics
        """
        if window_days is None:
            window_days = self.window_days
        
        if reference_time is None:
            reference_time = datetime.utcnow()
        
        cutoff = reference_time - timedelta(days=window_days)
        
        # Filter to resolved risks in window
        resolved_times = []
        
        for risk in risks:
            # Check if it's resolved
            status_val = None
            if hasattr(risk, 'status') and hasattr(risk.status, 'value'):
                status_val = risk.status.value
            elif hasattr(risk, 'status'):
                status_val = str(risk.status).lower()
            
            is_resolved = status_val in ["mitigated", "closed", "resolved", "remediated"]
            
            if not is_resolved:
                continue
            
            # Check severity filter
            if severity_filter:
                risk_sev = self._extract_severity(risk)
                if risk_sev != severity_filter.lower():
                    continue
            
            # Get resolution time
            identified_at = self._get_datetime(risk, 'identified_at') or self._get_datetime(risk, 'created_at')
            mitigated_at = self._get_datetime(risk, 'mitigated_at') or self._get_datetime(risk, 'resolved_at')
            
            if not identified_at or not mitigated_at:
                continue
            
            # Check window
            if mitigated_at < cutoff or mitigated_at > reference_time:
                continue
            
            # Calculate resolution time in hours
            resolution_hours = (mitigated_at - identified_at).total_seconds() / 3600
            
            # Must be positive and reasonable (< 1 year)
            if resolution_hours > 0 and resolution_hours < 8760:
                resolved_times.append(resolution_hours)
        
        total_count = len(resolved_times)
        
        if total_count == 0:
            return MTTRMetric(
                time_window_days=window_days,
                mean_hours=None,
                median_hours=None,
                p90_hours=None,
                p95_hours=None,
                total_count=0,
                severity=severity_filter
            )
        
        # Calculate statistics
        sorted_times = sorted(resolved_times)
        
        mean_hours = mean(resolved_times)
        median_hours = median(resolved_times)
        p90_hours = self._percentile(sorted_times, 0.90)
        p95_hours = self._percentile(sorted_times, 0.95)
        
        # Determine trend direction (would need historical data)
        # For now, use placeholder
        trend_direction = TrendDirection.STABLE
        
        return MTTRMetric(
            time_window_days=window_days,
            mean_hours=round(mean_hours, 2),
            median_hours=round(median_hours, 2),
            p90_hours=round(p90_hours, 2),
            p95_hours=round(p95_hours, 2),
            total_count=total_count,
            severity=severity_filter,
            trend_direction=trend_direction
        )
    
    def calculate_mttr_by_severity(
        self,
        risks: List[Any],
        reference_time: Optional[datetime] = None,
        window_days: Optional[int] = None
    ) -> Dict[str, MTTRMetric]:
        """Calculate MTTR broken down by severity.
        
        Returns a dictionary mapping severity levels
        to their respective MTTR metrics.
        """
        severities = ["critical", "high", "medium", "low"]
        result = {}
        
        for severity in severities:
            mttr = self.calculate_mttr(
                risks=risks,
                reference_time=reference_time,
                window_days=window_days,
                severity_filter=severity
            )
            result[severity] = mttr
        
        return result
    
    def calculate_mttr_trend(
        self,
        risks: List[Any],
        num_periods: int = 4,
        period_days: int = 7,
        reference_time: Optional[datetime] = None
    ) -> List[MTTRMetric]:
        """Calculate MTTR trend over multiple periods.
        
        Breaks down MTTR by time periods to show trend.
        
        Args:
            risks: List of risk entities
            num_periods: Number of periods to analyze
            period_days: Length of each period in days
            reference_time: End time reference
        
        Returns:
            List of MTTR metrics, one per period (oldest first)
        """
        if reference_time is None:
            reference_time = datetime.utcnow()
        
        period_metrics = []
        
        for i in range(num_periods):
            period_end = reference_time - timedelta(days=i * period_days)
            period_start = period_end - timedelta(days=period_days)
            
            metric = self.calculate_mttr(
                risks=risks,
                reference_time=period_end,
                window_days=period_days
            )
            period_metrics.append(metric)
        
        # Reverse to chronological order
        period_metrics.reverse()
        
        # Update trend direction based on progression
        if len(period_metrics) >= 2:
            for i, metric in enumerate(period_metrics[1:], 1):
                prev = period_metrics[i - 1]
                if prev.mean_hours and metric.mean_hours:
                    if metric.mean_hours < prev.mean_hours * 0.8:
                        # Replace with updated metric
                        new_metric = MTTRMetric(
                            time_window_days=metric.time_window_days,
                            mean_hours=metric.mean_hours,
                            median_hours=metric.median_hours,
                            p90_hours=metric.p90_hours,
                            p95_hours=metric.p95_hours,
                            total_count=metric.total_count,
                            severity=metric.severity,
                            trend_direction=TrendDirection.DECREASING  # Improving
                        )
                        period_metrics[i] = new_metric
                    elif metric.mean_hours > prev.mean_hours * 1.2:
                        new_metric = MTTRMetric(
                            time_window_days=metric.time_window_days,
                            mean_hours=metric.mean_hours,
                            median_hours=metric.median_hours,
                            p90_hours=metric.p90_hours,
                            p95_hours=metric.p95_hours,
                            total_count=metric.total_count,
                            severity=metric.severity,
                            trend_direction=TrendDirection.INCREASING  # Getting worse
                        )
                        period_metrics[i] = new_metric
        
        return period_metrics
    
    def compare_periods(
        self,
        risks: List[Any],
        current_window_days: int = 7,
        previous_window_days: int = 7,
        reference_time: Optional[datetime] = None
    ) -> Dict[str, Any]:
        """Compare MTTR between current and previous periods.
        
        Returns percentage change and trend analysis.
        """
        if reference_time is None:
            reference_time = datetime.utcnow()
        
        current_end = reference_time
        current_start = current_end - timedelta(days=current_window_days)
        previous_end = current_start
        previous_start = previous_end - timedelta(days=previous_window_days)
        
        # Calculate MTTR for both periods
        current_mttr = MTTRMetric(
            time_window_days=current_window_days,
            mean_hours=None,
            median_hours=None,
            p90_hours=None,
            p95_hours=None,
            total_count=0
        )
        
        previous_mttr = MTTRMetric(
            time_window_days=previous_window_days,
            mean_hours=None,
            median_hours=None,
            p90_hours=None,
            p95_hours=None,
            total_count=0
        )
        
        # Get times for each period
        current_times = []
        previous_times = []
        
        for risk in risks:
            status_val = None
            if hasattr(risk, 'status') and hasattr(risk.status, 'value'):
                status_val = risk.status.value
            elif hasattr(risk, 'status'):
                status_val = str(risk.status).lower()
            
            if status_val not in ["mitigated", "closed", "resolved", "remediated"]:
                continue
            
            mitigated_at = self._get_datetime(risk, 'mitigated_at') or self._get_datetime(risk, 'resolved_at')
            identified_at = self._get_datetime(risk, 'identified_at') or self._get_datetime(risk, 'created_at')
            
            if not mitigated_at or not identified_at:
                continue
            
            resolution_hours = (mitigated_at - identified_at).total_seconds() / 3600
            
            if current_start <= mitigated_at <= current_end:
                current_times.append(resolution_hours)
            elif previous_start <= mitigated_at <= previous_end:
                previous_times.append(resolution_hours)
        
        # Calculate stats
        if current_times:
            current_mttr = MTTRMetric(
                time_window_days=current_window_days,
                mean_hours=round(mean(current_times), 2),
                median_hours=round(median(current_times), 2),
                p90_hours=round(self._percentile(sorted(current_times), 0.90), 2),
                p95_hours=round(self._percentile(sorted(current_times), 0.95), 2),
                total_count=len(current_times)
            )
        
        if previous_times:
            previous_mttr = MTTRMetric(
                time_window_days=previous_window_days,
                mean_hours=round(mean(previous_times), 2),
                median_hours=round(median(previous_times), 2),
                p90_hours=round(self._percentile(sorted(previous_times), 0.90), 2),
                p95_hours=round(self._percentile(sorted(previous_times), 0.95), 2),
                total_count=len(previous_times)
            )
        
        # Calculate changes
        changes = {}
        if previous_mttr.mean_hours and current_mttr.mean_hours:
            changes["mean"] = {
                "absolute": round(current_mttr.mean_hours - previous_mttr.mean_hours, 2),
                "percent": round(
                    ((current_mttr.mean_hours - previous_mttr.mean_hours) / previous_mttr.mean_hours) * 100,
                    1
                )
            }
        
        return {
            "current": current_mttr.to_dict(),
            "previous": previous_mttr.to_dict(),
            "changes": changes,
            "trend_direction": "improving" if changes.get("mean", {}).get("percent", 0) < -5 else 
                          "degrading" if changes.get("mean", {}).get("percent", 0) > 5 else "stable"
        }
    
    def check_slo_compliance(
        self,
        mttr: MTTRMetric,
        slo_targets: Optional[Dict[str, float]] = None
    ) -> Dict[str, Any]:
        """Check MTTR against SLO targets.
        
        Args:
            mttr: Calculated MTTR metrics
            slo_targets: Dict of severity -> target hours
        
        Returns:
            SLO compliance status for each severity
        """
        if slo_targets is None:
            slo_targets = {
                "critical": 24.0,    # 1 day
                "high": 72.0,        # 3 days
                "medium": 168.0,     # 7 days
                "low": 336.0         # 14 days
            }
        
        compliance = {}
        
        for severity, target_hours in slo_targets.items():
            if mttr.mean_hours is None:
                compliance[severity] = {
                    "target_hours": target_hours,
                    "actual_hours": None,
                    "compliant": None,
                    "missed_by_percent": None
                }
            else:
                is_compliant = mttr.mean_hours <= target_hours
                missed_by = 0 if is_compliant else round(
                    ((mttr.mean_hours - target_hours) / target_hours) * 100,
                    1
                )
                
                compliance[severity] = {
                    "target_hours": target_hours,
                    "actual_hours": mttr.mean_hours,
                    "compliant": is_compliant,
                    "missed_by_percent": missed_by
                }
        
        return compliance
    
    def _extract_severity(self, risk: Any) -> Optional[str]:
        """Extract severity level from risk."""
        if hasattr(risk, 'level') and hasattr(risk.level, 'severity'):
            sev = risk.level.severity
            if hasattr(sev, 'value'):
                return sev.value.lower()
        
        if hasattr(risk, 'severity'):
            return str(risk.severity).lower()
        
        # Infer from CVSS if available
        if hasattr(risk, 'cvss_score'):
            score = risk.cvss_score
            if score >= 9.0:
                return "critical"
            elif score >= 7.0:
                return "high"
            elif score >= 4.0:
                return "medium"
            else:
                return "low"
        
        return None
    
    def _get_datetime(self, obj: Any, attr: str) -> Optional[datetime]:
        """Safely get datetime attribute."""
        if hasattr(obj, attr):
            val = getattr(obj, attr)
            if isinstance(val, datetime):
                return val
        return getattr(obj, f"_{attr}", None)
    
    def _percentile(self, sorted_data: List[float], percentile: float) -> float:
        """Calculate percentile from sorted data."""
        if not sorted_data:
            return 0.0
        
        k = (len(sorted_data) - 1) * percentile
        f = int(k)
        c = f + 1 if f + 1 < len(sorted_data) else f
        
        if f == c:
            return sorted_data[f]
        
        return sorted_data[f] * (c - k) + sorted_data[c] * (k - f)


async def store_mttr_time_series(
    storage: TimeSeriesStorage,
    mttr: MTTRMetric,
    scope_type: str = "global",
    scope_id: Optional[str] = None
) -> None:
    """Store MTTR metrics to time-series storage.
    
    Records multiple MTTR metrics for trend tracking.
    """
    now = datetime.utcnow()
    
    if mttr.mean_hours is not None:
        await storage.record_remediation_metric(
            metric_type="mttr_mean",
            value=mttr.mean_hours,
            timestamp=now,
            severity=mttr.severity,
            scope_type=scope_type,
            scope_id=scope_id
        )
    
    if mttr.p90_hours is not None:
        await storage.record_remediation_metric(
            metric_type="mttr_p90",
            value=mttr.p90_hours,
            timestamp=now,
            severity=mttr.severity,
            scope_type=scope_type,
            scope_id=scope_id
        )
    
    await storage.record_remediation_metric(
        metric_type="mttr_count",
        value=float(mttr.total_count),
        timestamp=now,
        severity=mttr.severity,
        scope_type=scope_type,
        scope_id=scope_id
    )
