"""
Time Series Repository for Risk Score History

Manages storage and retrieval of time series data for risk scores,
including data retention policies and trend analysis preparation.
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Union
from dataclasses import dataclass
from enum import Enum
import json
import logging

logger = logging.getLogger(__name__)


class AggregationPeriod(Enum):
    """Supported aggregation periods for trend data."""
    HOUR = "hour"
    DAY = "day"
    WEEK = "week"
    MONTH = "month"


@dataclass
class RiskScorePoint:
    """Single risk score measurement at a point in time."""
    timestamp: datetime
    score: float
    asset_id: str
    source: str
    metadata: Optional[Dict] = None


@dataclass
class TrendData:
    """Aggregated trend data for a time period."""
    period_start: datetime
    period_end: datetime
    avg_score: float
    max_score: float
    min_score: float
    data_points: int
    trend_direction: str  # "increasing", "decreasing", "stable"


class TimeSeriesRepository:
    """
    Repository for storing and retrieving risk score time series data.
    
    Handles data retention, aggregation, and trend calculation for
    historical risk analysis.
    """
    
    def __init__(self, storage_backend: Optional[object] = None, 
                 default_retention_days: int = 365):
        """
        Initialize the time series repository.
        
        Args:
            storage_backend: Optional external storage backend (defaults to memory)
            default_retention_days: Default number of days to retain data
        """
        self.storage = storage_backend or {}
        self.default_retention_days = default_retention_days
        self._mem_storage: List[RiskScorePoint] = []
        logger.info(f"TimeSeriesRepository initialized with retention: {default_retention_days} days")
    
    def store_risk_score_history(self, asset_id: str, score: float,
                                  timestamp: Optional[datetime] = None,
                                  source: str = "manual",
                                  metadata: Optional[Dict] = None) -> bool:
        """
        Store a risk score history entry.
        
        Args:
            asset_id: Unique identifier for the asset
            score: Risk score value (0-100)
            timestamp: When the score was recorded (defaults to now)
            source: Origin of the score (e.g., "scanner", "manual", "api")
            metadata: Additional contextual data
            
        Returns:
            True if stored successfully
        """
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        point = RiskScorePoint(
            timestamp=timestamp,
            score=max(0.0, min(100.0, score)),
            asset_id=asset_id,
            source=source,
            metadata=metadata or {}
        )
        
        self._mem_storage.append(point)
        logger.debug(f"Stored risk score for {asset_id}: {score} at {timestamp}")
        return True
    
    def get_trend_data(self, asset_id: Optional[str] = None,
                       start_date: Optional[datetime] = None,
                       end_date: Optional[datetime] = None,
                       period: AggregationPeriod = AggregationPeriod.DAY,
                       source: Optional[str] = None) -> List[TrendData]:
        """
        Retrieve aggregated trend data for analysis.
        
        Args:
            asset_id: Filter by specific asset (None for all assets)
            start_date: Start of the query range
            end_date: End of the query range
            period: Aggregation period (hour/day/week/month)
            source: Filter by data source
            
        Returns:
            List of TrendData objects aggregated by period
        """
        if end_date is None:
            end_date = datetime.utcnow()
        if start_date is None:
            start_date = end_date - timedelta(days=30)
        
        # Filter relevant data points
        filtered = [
            p for p in self._mem_storage
            if start_date <= p.timestamp <= end_date
            and (asset_id is None or p.asset_id == asset_id)
            and (source is None or p.source == source)
        ]
        
        if not filtered:
            return []
        
        # Group by period
        grouped = self._group_by_period(filtered, period)
        
        # Calculate trend data for each group
        trend_data = []
        for period_start, points in sorted(grouped.items()):
            scores = [p.score for p in points]
            avg_score = sum(scores) / len(scores)
            max_score = max(scores)
            min_score = min(scores)
            
            # Determine trend direction
            trend_direction = self._calculate_trend_direction(points)
            
            trend_data.append(TrendData(
                period_start=period_start,
                period_end=self._get_period_end(period_start, period),
                avg_score=avg_score,
                max_score=max_score,
                min_score=min_score,
                data_points=len(points),
                trend_direction=trend_direction
            ))
        
        return trend_data
    
    def _group_by_period(self, points: List[RiskScorePoint],
                         period: AggregationPeriod) -> Dict[datetime, List[RiskScorePoint]]:
        """Group data points by aggregation period."""
        from collections import defaultdict
        grouped = defaultdict(list)
        
        for point in points:
            key = self._truncate_to_period(point.timestamp, period)
            grouped[key].append(point)
        
        return dict(grouped)
    
    def _truncate_to_period(self, dt: datetime, period: AggregationPeriod) -> datetime:
        """Truncate datetime to period boundary."""
        if period == AggregationPeriod.HOUR:
            return dt.replace(minute=0, second=0, microsecond=0)
        elif period == AggregationPeriod.DAY:
            return dt.replace(hour=0, minute=0, second=0, microsecond=0)
        elif period == AggregationPeriod.WEEK:
            return dt - timedelta(days=dt.weekday())
        elif period == AggregationPeriod.MONTH:
            return dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return dt
    
    def _get_period_end(self, start: datetime, period: AggregationPeriod) -> datetime:
        """Calculate the end datetime for a period."""
        if period == AggregationPeriod.HOUR:
            return start + timedelta(hours=1)
        elif period == AggregationPeriod.DAY:
            return start + timedelta(days=1)
        elif period == AggregationPeriod.WEEK:
            return start + timedelta(weeks=1)
        elif period == AggregationPeriod.MONTH:
            # Approximate month handling
            if start.month == 12:
                return start.replace(year=start.year + 1, month=1)
            else:
                return start.replace(month=start.month + 1)
        return start
    
    def _calculate_trend_direction(self, points: List[RiskScorePoint]) -> str:
        """Determine if trend is increasing, decreasing, or stable."""
        if len(points) < 2:
            return "stable"
        
        sorted_points = sorted(points, key=lambda p: p.timestamp)
        first_half = sorted_points[:len(sorted_points)//2]
        second_half = sorted_points[len(sorted_points)//2:]
        
        if not first_half or not second_half:
            return "stable"
        
        first_avg = sum(p.score for p in first_half) / len(first_half)
        second_avg = sum(p.score for p in second_half) / len(second_half)
        
        diff = second_avg - first_avg
        threshold = first_avg * 0.05  # 5% threshold
        
        if diff > threshold:
            return "increasing"
        elif diff < -threshold:
            return "decreasing"
        return "stable"
    
    def apply_retention_policy(self, retention_days: Optional[int] = None) -> int:
        """
        Remove data older than retention period.
        
        Args:
            retention_days: Days to retain (uses default if not specified)
            
        Returns:
            Number of records removed
        """
        retention = retention_days or self.default_retention_days
        cutoff = datetime.utcnow() - timedelta(days=retention)
        
        original_count = len(self._mem_storage)
        self._mem_storage = [p for p in self._mem_storage if p.timestamp >= cutoff]
        removed_count = original_count - len(self._mem_storage)
        
        logger.info(f"Retention policy applied: removed {removed_count} records older than {cutoff}")
        return removed_count
    
    def get_data_summary(self) -> Dict:
        """Get summary statistics of stored data."""
        if not self._mem_storage:
            return {"total_records": 0, "date_range": None}
        
        timestamps = [p.timestamp for p in self._mem_storage]
        return {
            "total_records": len(self._mem_storage),
            "date_range": {
                "oldest": min(timestamps).isoformat(),
                "newest": max(timestamps).isoformat()
            },
            "unique_assets": len(set(p.asset_id for p in self._mem_storage)),
            "sources": list(set(p.source for p in self._mem_storage))
        }
