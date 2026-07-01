"""Value objects for trend analysis metrics.

This module defines immutable value objects for tracking and analyzing
trends in risk data, including:
- RiskVelocity: Rate of new risk discoveries
- MTTRMetric: Mean time to remediation
- TrendDirection: Classification of trend direction
- PredictiveScore: Future risk predictions
- TimeSeriesPoint: Individual time-series data point
- MetricAggregation: Aggregated metric data
- VelocityAlert: Alert threshold for velocity monitoring
- RiskTrajectory: Projected risk path over time
"""

from dataclasses import dataclass, field
from decimal import Decimal
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, List, Optional, Any, Tuple, Union


class TrendDirection(str, Enum):
    """Direction classification for trends."""
    INCREASING = "increasing"
    DECREASING = "decreasing"
    STABLE = "stable"
    VOLATILE = "volatile"
    SPIKING = "spiking"
    PLUNGING = "plunging"
    UNKNOWN = "unknown"


class SeverityLevel(str, Enum):
    """Risk severity levels for velocity tracking."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(frozen=True)
class TimeSeriesPoint:
    """Immutable data point in a time series.
    
    Attributes:
        timestamp: When the measurement was taken
        value: The measured value
        metadata: Additional context for this point
    """
    timestamp: datetime
    value: float
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        object.__setattr__(self, 'value', float(self.value))
    
    @property
    def is_anomaly(self, threshold: float = 2.0, mean: float = None, std: float = None) -> bool:
        """Check if this point is an outlier given population stats."""
        if mean is None or std is None:
            return False
        return abs(self.value - mean) > threshold * std
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "value": self.value,
            "metadata": self.metadata
        }


@dataclass(frozen=True)
class MetricAggregation:
    """Aggregated metrics for a time window.
    
    Immutable value object representing aggregated statistics
    for a time series over a specific window.
    """
    start_time: datetime
    end_time: datetime
    count: int
    sum_value: float
    avg_value: float
    min_value: float
    max_value: float
    std_dev: Optional[float] = None
    p50_value: Optional[float] = None
    p90_value: Optional[float] = None
    p95_value: Optional[float] = None
    p99_value: Optional[float] = None
    
    @property
    def range_value(self) -> float:
        """Value range (max - min)."""
        return self.max_value - self.min_value
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        result = {
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "count": self.count,
            "sum": self.sum_value,
            "avg": self.avg_value,
            "min": self.min_value,
            "max": self.max_value,
            "range": self.range_value
        }
        if self.std_dev is not None:
            result["std_dev"] = self.std_dev
            result["percentiles"] = {
                "p50": self.p50_value,
                "p90": self.p90_value,
                "p95": self.p95_value,
                "p99": self.p99_value
            }
        return result
    
    @classmethod
    def from_points(cls, points: List[TimeSeriesPoint]) -> Optional["MetricAggregation"]:
        """Calculate aggregation from a list of points."""
        if not points:
            return None
        
        values = [p.value for p in points]
        timestamps = [p.timestamp for p in points]
        
        count = len(values)
        total = sum(values)
        avg = total / count
        min_val = min(values)
        max_val = max(values)
        
        # Calculate standard deviation
        if count > 1:
            variance = sum((v - avg) ** 2 for v in values) / count
            std_dev = variance ** 0.5
        else:
            std_dev = 0.0
        
        # Calculate percentiles
        sorted_values = sorted(values)
        p50 = cls._percentile(sorted_values, 0.50)
        p90 = cls._percentile(sorted_values, 0.90)
        p95 = cls._percentile(sorted_values, 0.95)
        p99 = cls._percentile(sorted_values, 0.99)
        
        return cls(
            start_time=min(timestamps),
            end_time=max(timestamps),
            count=count,
            sum_value=total,
            avg_value=avg,
            min_value=min_val,
            max_value=max_val,
            std_dev=std_dev,
            p50_value=p50,
            p90_value=p90,
            p95_value=p95,
            p99_value=p99
        )
    
    @staticmethod
    def _percentile(sorted_data: List[float], percentile: float) -> float:
        """Calculate percentile from sorted data."""
        if not sorted_data:
            return 0.0
        k = (len(sorted_data) - 1) * percentile
        f = int(k)
        c = f + 1 if f + 1 < len(sorted_data) else f
        if f == c:
            return sorted_data[f]
        return sorted_data[f] * (c - k) + sorted_data[c] * (k - f)


@dataclass(frozen=True)
class RiskVelocity:
    """Immutable risk velocity metrics.
    
    Represents the rate at which new risks are being discovered
    across different severity levels.
    """
    time_window_days: int
    velocity_by_severity: Dict[SeverityLevel, float]
    cumulative_velocity: float
    trend_direction: TrendDirection
    calculated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def critical_velocity(self) -> float:
        """Velocity of critical severity risks."""
        return self.velocity_by_severity.get(SeverityLevel.CRITICAL, 0.0)
    
    @property
    def high_velocity(self) -> float:
        """Velocity of high severity risks."""
        return self.velocity_by_severity.get(SeverityLevel.HIGH, 0.0)
    
    @property
    def is_concerning(self, threshold: float = 1.0) -> bool:
        """Check if velocity indicates concerning trend."""
        return self.cumulative_velocity > threshold or self.critical_velocity > 0.1
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "time_window_days": self.time_window_days,
            "velocity_by_severity": {
                sev.value: vel for sev, vel in self.velocity_by_severity.items()
            },
            "cumulative_velocity": self.cumulative_velocity,
            "trend_direction": self.trend_direction.value,
            "calculated_at": self.calculated_at.isoformat(),
            "is_concerning": self.is_concerning
        }
    
    @classmethod
    def zero(cls, window_days: int = 30) -> "RiskVelocity":
        """Create a zero-velocity instance."""
        return cls(
            time_window_days=window_days,
            velocity_by_severity={sev: 0.0 for sev in SeverityLevel},
            cumulative_velocity=0.0,
            trend_direction=TrendDirection.STABLE
        )


@dataclass(frozen=True)
class MTTRMetric:
    """Mean Time To Remediation metric value object.
    
    Immutable representation of remediation time statistics.
    """
    time_window_days: int
    mean_hours: Optional[float]
    median_hours: Optional[float]
    p90_hours: Optional[float]
    p95_hours: Optional[float]
    total_count: int
    severity: Optional[str] = None
    trend_direction: TrendDirection = TrendDirection.STABLE
    calculated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def mean_days(self) -> Optional[float]:
        """Mean time to remediation in days."""
        if self.mean_hours is None:
            return None
        return self.mean_hours / 24
    
    @property
    def median_days(self) -> Optional[float]:
        """Median time to remediation in days."""
        if self.median_hours is None:
            return None
        return self.median_hours / 24
    
    @property
    def is_improving(self) -> Optional[bool]:
        """Check if MTTR trend is improving (decreasing)."""
        if self.trend_direction == TrendDirection.DECREASING:
            return True
        elif self.trend_direction == TrendDirection.INCREASING:
            return False
        return None
    
    @property
    def is_within_slo(self, target_hours: float = 168) -> Optional[bool]:
        """Check if MTTR meets SLO target (default 7 days)."""
        if self.mean_hours is None:
            return None
        return self.mean_hours <= target_hours
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        result = {
            "time_window_days": self.time_window_days,
            "total_count": self.total_count,
            "trend_direction": self.trend_direction.value,
            "calculated_at": self.calculated_at.isoformat(),
            "hours": {
                "mean": self.mean_hours,
                "median": self.median_hours,
                "p90": self.p90_hours,
                "p95": self.p95_hours
            },
            "days": {
                "mean": self.mean_days,
                "median": self.median_days
            },
            "is_improving": self.is_improving,
            "is_within_slo": self.is_within_slo(168) if self.mean_hours else None
        }
        if self.severity:
            result["severity"] = self.severity
        return result


@dataclass(frozen=True)
class PredictiveScore:
    """Predictive risk score value object.
    
    Immutable representation of a predicted future risk score
    with confidence intervals.
    """
    metric_name: str
    current_score: float
    predicted_7d: float
    predicted_30d: float
    predicted_90d: float
    confidence_interval_7d: Tuple[float, float]
    confidence_interval_30d: Tuple[float, float]
    confidence_interval_90d: Tuple[float, float]
    confidence_level: float = 0.95
    prediction_model: str = "linear_regression"
    calculated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def trajectory(self) -> TrendDirection:
        """Determine overall trajectory direction."""
        if self.predicted_30d > self.current_score * 1.1:
            return TrendDirection.INCREASING
        elif self.predicted_30d < self.current_score * 0.9:
            return TrendDirection.DECREASING
        return TrendDirection.STABLE
    
    @property
    def change_7d_percent(self) -> float:
        """Percentage change expected in 7 days."""
        if self.current_score == 0:
            return 0.0
        return ((self.predicted_7d - self.current_score) / self.current_score) * 100
    
    @property
    def change_30d_percent(self) -> float:
        """Percentage change expected in 30 days."""
        if self.current_score == 0:
            return 0.0
        return ((self.predicted_30d - self.current_score) / self.current_score) * 100
    
    @property
    def is_significant_change(self, threshold: float = 10.0) -> bool:
        """Check if predicted change is significant."""
        return abs(self.change_30d_percent) > threshold
    
    def get_confidence_width(self, horizon: int = 30) -> float:
        """Get confidence interval width for given horizon."""
        if horizon <= 7:
            interval = self.confidence_interval_7d
        elif horizon <= 30:
            interval = self.confidence_interval_30d
        else:
            interval = self.confidence_interval_90d
        return interval[1] - interval[0]
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "metric_name": self.metric_name,
            "current_score": round(self.current_score, 2),
            "predicted": {
                "7d": round(self.predicted_7d, 2),
                "30d": round(self.predicted_30d, 2),
                "90d": round(self.predicted_90d, 2)
            },
            "confidence_intervals": {
                "7d": {
                    "lower": round(self.confidence_interval_7d[0], 2),
                    "upper": round(self.confidence_interval_7d[1], 2)
                },
                "30d": {
                    "lower": round(self.confidence_interval_30d[0], 2),
                    "upper": round(self.confidence_interval_30d[1], 2)
                },
                "90d": {
                    "lower": round(self.confidence_interval_90d[0], 2),
                    "upper": round(self.confidence_interval_90d[1], 2)
                }
            },
            "trajectory": self.trajectory.value,
            "change_percent": {
                "7d": round(self.change_7d_percent, 2),
                "30d": round(self.change_30d_percent, 2)
            },
            "is_significant_change": self.is_significant_change,
            "prediction_model": self.prediction_model,
            "calculated_at": self.calculated_at.isoformat()
        }


@dataclass(frozen=True)
class VelocityAlert:
    """Alert configuration for velocity monitoring.
    
    Immutable threshold configuration for triggering velocity alerts.
    """
    severity_thresholds: Dict[SeverityLevel, float] = field(default_factory=lambda: {
        SeverityLevel.CRITICAL: 0.1,
        SeverityLevel.HIGH: 0.5,
        SeverityLevel.MEDIUM: 2.0,
        SeverityLevel.LOW: 5.0,
        SeverityLevel.INFO: 10.0
    })
    cumulative_threshold: float = 3.0
    window_days: int = 7
    
    def should_alert(self, velocity: RiskVelocity) -> Tuple[bool, List[str]]:
        """Check if velocity should trigger alert."""
        triggered = []
        
        for severity, threshold in self.severity_thresholds.items():
            actual = velocity.velocity_by_severity.get(severity, 0.0)
            if actual > threshold:
                triggered.append(
                    f"{severity.value}: {actual:.2f} > {threshold:.2f}"
                )
        
        if velocity.cumulative_velocity > self.cumulative_threshold:
            triggered.append(
                f"cumulative: {velocity.cumulative_velocity:.2f} > {self.cumulative_threshold:.2f}"
            )
        
        return len(triggered) > 0, triggered
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "severity_thresholds": {
                sev.value: thresh for sev, thresh in self.severity_thresholds.items()
            },
            "cumulative_threshold": self.cumulative_threshold,
            "window_days": self.window_days
        }


@dataclass(frozen=True)
class RiskTrajectory:
    """Projected risk trajectory.
    
    Immutable representation of predicted risk path over time,
    based on trend analysis and regression.
    """
    start_value: float
    start_date: datetime
    slope: float
    intercept: float
    r_squared: float
    forecast_points: List[Tuple[datetime, float]] = field(default_factory=list)
    
    @property
    def direction(self) -> TrendDirection:
        """Determine trajectory direction from slope."""
        if abs(self.slope) < 0.01:
            return TrendDirection.STABLE
        elif self.slope > 0.05:
            return TrendDirection.SPIKING
        elif self.slope < -0.05:
            return TrendDirection.PLUNGING
        elif self.slope > 0:
            return TrendDirection.INCREASING
        else:
            return TrendDirection.DECREASING
    
    @property
    def confidence(self) -> float:
        """Model confidence (R-squared)."""
        return self.r_squared
    
    def predict(self, days_ahead: int) -> float:
        """Predict value at future date."""
        return self.start_value + (self.slope * days_ahead)
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "start_value": self.start_value,
            "start_date": self.start_date.isoformat(),
            "slope": round(self.slope, 4),
            "intercept": round(self.intercept, 4),
            "r_squared": round(self.r_squared, 4),
            "direction": self.direction.value,
            "confidence": self.confidence,
            "forecast": [
                {"date": date.isoformat(), "value": round(val, 2)}
                for date, val in self.forecast_points
            ]
        }


@dataclass(frozen=True)
class TrendWindow:
    """A time window for trend analysis.
    
    Immutable specification of a time window with
    associated metadata.
    """
    start: datetime
    end: datetime
    granularity: str = "daily"  # raw, hourly, daily, weekly, monthly
    label: Optional[str] = None
    
    @property
    def duration_days(self) -> float:
        """Duration in days."""
        return (self.end - self.start).total_seconds() / 86400
    
    @property
    def is_valid(self) -> bool:
        """Check if window is valid."""
        return self.start < self.end and self.duration_days > 0
    
    def contains(self, timestamp: datetime) -> bool:
        """Check if timestamp is within window."""
        return self.start <= timestamp <= self.end
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "granularity": self.granularity,
            "duration_days": self.duration_days,
            "label": self.label
        }


@dataclass(frozen=True)
class ComparativeSnapshot:
    """Comparison between two time windows.
    
    Immutable value object representing a comparison
    between current and previous periods.
    """
    current_window: TrendWindow
    previous_window: TrendWindow
    current_avg: float
    previous_avg: float
    absolute_change: float
    percent_change: float
    
    @property
    def direction(self) -> TrendDirection:
        """Determine change direction."""
        if self.percent_change > 10:
            return TrendDirection.INCREASING
        elif self.percent_change < -10:
            return TrendDirection.DECREASING
        return TrendDirection.STABLE
    
    @property
    def is_significant(self, threshold: float = 10.0) -> bool:
        """Check if change is significant."""
        return abs(self.percent_change) >= threshold
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "current_window": self.current_window.to_dict(),
            "previous_window": self.previous_window.to_dict(),
            "current_avg": round(self.current_avg, 2),
            "previous_avg": round(self.previous_avg, 2),
            "absolute_change": round(self.absolute_change, 2),
            "percent_change": round(self.percent_change, 2),
            "direction": self.direction.value,
            "is_significant": self.is_significant
        }
