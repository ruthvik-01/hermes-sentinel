"""Trend analysis domain entities for Hermes Sentinel."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from enum import Enum
from typing import Dict, Any, List, Optional, Tuple
from uuid import UUID

import numpy as np


class TrendDirection(Enum):
    """Direction of a trend over time."""
    INCREASING = "increasing"
    DECREASING = "decreasing"
    STABLE = "stable"
    VOLATILE = "volatile"
    SPIKING = "spiking"
    PLUNGING = "plunging"


@dataclass
class TimeSeriesDataPoint:
    """Single data point in a time series."""
    timestamp: datetime
    value: float
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def is_outlier(self, mean: float, std: float, threshold: float = 2.0) -> bool:
        """Check if this data point is an outlier."""
        return abs(self.value - mean) > threshold * std


@dataclass
class RiskTrend:
    """Risk trend over time."""
    metric_name: str  # e.g., "critical_risk_count", "avg_risk_score"
    data_points: List[TimeSeriesDataPoint] = field(default_factory=list)
    window_size_hours: int = 24
    
    def add_point(self, value: float, timestamp: datetime = None, **metadata) -> None:
        """Add a new data point to the trend."""
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        self.data_points.append(TimeSeriesDataPoint(
            timestamp=timestamp,
            value=value,
            metadata=metadata
        ))
        
        # Sort by timestamp
        self.data_points.sort(key=lambda x: x.timestamp)
    
    def get_values(self, limit: int = None) -> List[float]:
        """Get list of values."""
        points = self.data_points[-limit:] if limit else self.data_points
        return [p.value for p in points]
    
    def get_timestamps(self, limit: int = None) -> List[datetime]:
        """Get list of timestamps."""
        points = self.data_points[-limit:] if limit else self.data_points
        return [p.timestamp for p in points]
    
    def analyze_trend(self, window: int = 7) -> Dict[str, Any]:
        """
        Analyze trend direction and strength.
        
        Returns trend statistics using linear regression on recent data points.
        """
        if len(self.data_points) < 2:
            return {
                "direction": TrendDirection.STABLE.value,
                "slope": 0.0,
                "strength": 0.0,
                "confidence": 0.0
            }
        
        # Use recent window
        points = self.data_points[-window:] if len(self.data_points) > window else self.data_points
        values = [p.value for p in points]
        timestamps = [(p.timestamp - points[0].timestamp).total_seconds() / 3600 for p in points]
        
        if len(values) < 2:
            return {
                "direction": TrendDirection.STABLE.value,
                "slope": 0.0,
                "strength": 0.0,
                "confidence": 0.0
            }
        
        # Linear regression
        n = len(values)
        x_mean = sum(timestamps) / n
        y_mean = sum(values) / n
        
        ss_xy = sum((x - x_mean) * (y - y_mean) for x, y in zip(timestamps, values))
        ss_xx = sum((x - x_mean) ** 2 for x in timestamps)
        
        if ss_xx == 0:
            return {
                "direction": TrendDirection.STABLE.value,
                "slope": 0.0,
                "strength": 0.0,
                "confidence": 1.0
            }
        
        slope = ss_xy / ss_xx
        
        # Calculate R-squared
        y_pred = [slope * (x - x_mean) + y_mean for x in timestamps]
        ss_res = sum((y - y_pred_i) ** 2 for y, y_pred_i in zip(values, y_pred))
        ss_tot = sum((y - y_mean) ** 2 for y in values)
        r_squared = 1 - (ss_res / ss_tot) if ss_tot != 0 else 0
        
        # Determine direction
        if abs(slope) < 0.01:
            direction = TrendDirection.STABLE
        elif slope > 0.05 and r_squared > 0.5:
            direction = TrendDirection.SPIKING
        elif slope < -0.05 and r_squared > 0.5:
            direction = TrendDirection.PLUNGING
        elif slope > 0:
            direction = TrendDirection.INCREASING
        else:
            direction = TrendDirection.DECREASING
        
        # Calculate volatility
        if len(values) > 1:
            volatility = np.std(values) if any(v != values[0] for v in values) else 0
            if volatility > y_mean * 0.2:  # 20% coefficient of variation
                direction = TrendDirection.VOLATILE
        
        return {
            "direction": direction.value,
            "slope": round(slope, 4),
            "strength": round(abs(slope), 4),
            "confidence": round(r_squared, 4),
            "avg_value": round(y_mean, 2),
            "data_points": len(points)
        }
    
    def detect_anomalies(self, threshold: float = 2.0) -> List[TimeSeriesDataPoint]:
        """Detect anomalous data points."""
        if len(self.data_points) < 10:
            return []
        
        values = self.get_values()
        mean = np.mean(values)
        std = np.std(values)
        
        return [p for p in self.data_points if p.is_outlier(mean, std, threshold)]
    
    def get_rate_of_change(self, periods: int = 1) -> float:
        """Calculate percentage rate of change over recent periods."""
        if len(self.data_points) < periods + 1:
            return 0.0
        
        recent = self.data_points[-1].value
        previous = self.data_points[-(periods + 1)].value
        
        if previous == 0:
            return 0.0
        
        return ((recent - previous) / previous) * 100


@dataclass
class RiskVelocity:
    """Risk velocity metrics - rate of new critical risks appearing."""
    time_window_days: int = 30
    velocity_by_severity: Dict[str, float] = field(default_factory=dict)
    cumulative_velocity: float = 0.0
    trend_direction: TrendDirection = TrendDirection.STABLE
    
    @classmethod
    def calculate(
        cls,
        risks: List[Any],
        window_days: int = 30
    ) -> "RiskVelocity":
        """
        Calculate risk velocity from a list of risks.
        
        Args:
            risks: List of risk entities with created_at and status
            window_days: Time window for calculation
        """
        now = datetime.utcnow()
        cutoff = now - timedelta(days=window_days)
        
        # Filter to recent risks
        recent_risks = [
            r for r in risks
            if hasattr(r, 'created_at') and r.created_at >= cutoff
        ]
        
        # Calculate velocity by severity
        velocity_by_severity = {}
        for severity in ["critical", "high", "medium", "low", "info"]:
            count = sum(
                1 for r in recent_risks
                if hasattr(r, 'level') and r.level.severity.value == severity
            )
            # Velocity = risks per day
            velocity_by_severity[severity] = round(count / window_days, 2)
        
        # Cumulative weighted velocity
        weights = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0.1}
        cumulative = sum(
            velocity_by_severity.get(sev, 0) * weight
            for sev, weight in weights.items()
        )
        
        # Determine trend direction based on velocity change
        if cumulative > 0.5:
            direction = TrendDirection.INCREASING
        elif cumulative > 0.1:
            direction = TrendDirection.SPIKING
        elif cumulative < 0.05:
            direction = TrendDirection.STABLE
        else:
            direction = TrendDirection.DECREASING
        
        return cls(
            time_window_days=window_days,
            velocity_by_severity=velocity_by_severity,
            cumulative_velocity=round(cumulative, 2),
            trend_direction=direction
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "time_window_days": self.time_window_days,
            "velocity_by_severity": self.velocity_by_severity,
            "cumulative_velocity": self.cumulative_velocity,
            "trend_direction": self.trend_direction.value
        }


@dataclass
class MTTRMetrics:
    """Mean Time To Remediation metrics."""
    time_window_days: int = 30
    mean_resolution_hours: Optional[float] = None
    median_resolution_hours: Optional[float] = None
    p90_resolution_hours: Optional[float] = None
    p95_resolution_hours: Optional[float] = None
    total_resolved: int = 0
    resolution_trend: TrendDirection = TrendDirection.STABLE
    
    @classmethod
    def calculate(
        cls,
        risks: List[Any],
        window_days: int = 30
    ) -> "MTTRMetrics":
        """
        Calculate MTTR from resolved risks.
        
        Args:
            risks: List of risk entities with identified_at and mitigated_at
            window_days: Time window for calculation
        """
        now = datetime.utcnow()
        cutoff = now - timedelta(days=window_days)
        
        # Get resolved risks
        resolved = [
            r for r in risks
            if hasattr(r, 'status') and r.status.value in ["mitigated", "closed"]
            and hasattr(r, 'identified_at') and hasattr(r, 'mitigated_at')
            and r.mitigated_at and r.mitigated_at >= cutoff
        ]
        
        if not resolved:
            return cls(time_window_days=window_days, total_resolved=0)
        
        # Calculate resolution times in hours
        resolution_times = []
        for risk in resolved:
            if risk.mitigated_at and risk.identified_at:
                hours = (risk.mitigated_at - risk.identified_at).total_seconds() / 3600
                if hours >= 0:  # Valid resolution time
                    resolution_times.append(hours)
        
        if not resolution_times:
            return cls(time_window_days=window_days, total_resolved=len(resolved))
        
        times = np.array(resolution_times)
        
        # Determine trend
        if len(times) >= 2:
            recent_avg = np.mean(times[-5:]) if len(times) >= 10 else np.mean(times[-len(times)//2:])
            older_avg = np.mean(times[:len(times)//2])
            
            if recent_avg < older_avg * 0.8:
                trend = TrendDirection.DECREASING  # Improving - MTTR going down
            elif recent_avg > older_avg * 1.2:
                trend = TrendDirection.INCREASING  # Getting worse
            else:
                trend = TrendDirection.STABLE
        else:
            trend = TrendDirection.STABLE
        
        return cls(
            time_window_days=window_days,
            mean_resolution_hours=round(float(np.mean(times)), 2),
            median_resolution_hours=round(float(np.median(times)), 2),
            p90_resolution_hours=round(float(np.percentile(times, 90)), 2),
            p95_resolution_hours=round(float(np.percentile(times, 95)), 2),
            total_resolved=len(resolved),
            resolution_trend=trend
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "time_window_days": self.time_window_days,
            "mean_resolution_hours": self.mean_resolution_hours,
            "median_resolution_hours": self.median_resolution_hours,
            "p90_resolution_hours": self.p90_resolution_hours,
            "p95_resolution_hours": self.p95_resolution_hours,
            "total_resolved": self.total_resolved,
            "resolution_trend": self.resolution_trend.value,
            "avg_days": round(self.mean_resolution_hours / 24, 2) if self.mean_resolution_hours else None
        }


@dataclass
class PredictiveRiskScore:
    """Predictive scoring for future risk levels."""
    current_score: float
    predicted_score_7d: float
    predicted_score_30d: float
    predicted_score_90d: float
    confidence_interval: Tuple[float, float]
    prediction_model: str
    
    @classmethod
    def calculate(
        cls,
        trend: RiskTrend,
        decay_rate: float = 0.02,  # Daily risk decay rate
        volatility_factor: float = 0.05
    ) -> "PredictiveRiskScore":
        """
        Calculate predictive scores based on trend.
        
        Uses exponential smoothing for prediction.
        
        Args:
            trend: Historical risk trend
            decay_rate: Expected daily risk reduction/decay rate
            volatility_factor: Market/environmental volatility adjustment
        """
        if len(trend.data_points) < 3:
            # Insufficient data - just extrapolate current
            current_score = trend.data_points[-1].value if trend.data_points else 5.0
            return cls(
                current_score=current_score,
                predicted_score_7d=current_score,
                predicted_score_30d=current_score,
                predicted_score_90d=current_score,
                confidence_interval=(current_score * 0.8, current_score * 1.2),
                prediction_model="insufficient_data"
            )
        
        values = trend.get_values(30)  # Last 30 points
        current_score = values[-1]
        
        # Simple exponential smoothing for prediction
        alpha = 0.3  # Smoothing factor
        smoothed = [values[0]]
        
        for value in values[1:]:
            smoothed.append(alpha * value + (1 - alpha) * smoothed[-1])
        
        current_smoothed = smoothed[-1]
        
        # Calculate trend slope
        trend_analysis = trend.analyze_trend(7)
        slope = trend_analysis.get("slope", 0)
        confidence = trend_analysis.get("confidence", 0.5)
        
        # Predict future values
        # Short term (7d): maintain current trend with slight decay
        growth_7d = slope * 7
        decay_7d = current_smoothed * decay_rate * 7 * confidence
        predicted_7d = current_smoothed + growth_7d - decay_7d
        
        # Medium term (30d): trend continues with diminishing confidence
        growth_30d = slope * 30 * confidence
        decay_30d = current_smoothed * decay_rate * 30
        predicted_30d = current_smoothed + growth_30d - decay_30d
        
        # Long term (90d): regression to mean expected with high uncertainty
        mean_value = np.mean(values)
        growth_90d = slope * 90 * (confidence ** 2)  # Very low confidence
        decay_90d = current_smoothed * decay_rate * 90
        # Pull towards mean over longer periods
        reversion_to_mean = (mean_value - current_smoothed) * 0.1
        predicted_90d = current_smoothed + growth_90d - decay_90d + reversion_to_mean
        
        # Calculate confidence interval
        std_dev = np.std(values)
        margin = 1.96 * std_dev * volatility_factor  # 95% CI
        
        return cls(
            current_score=round(current_score, 2),
            predicted_score_7d=round(max(0, predicted_7d), 2),
            predicted_score_30d=round(max(0, predicted_30d), 2),
            predicted_score_90d=round(max(0, predicted_90d), 2),
            confidence_interval=(
                round(max(0, predicted_30d - margin), 2),
                round(predicted_30d + margin, 2)
            ),
            prediction_model="exponential_smoothing_with_trend"
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "current_score": self.current_score,
            "predicted_score_7d": self.predicted_score_7d,
            "predicted_score_30d": self.predicted_score_30d,
            "predicted_score_90d": self.predicted_score_90d,
            "confidence_interval": {
                "lower": self.confidence_interval[0],
                "upper": self.confidence_interval[1]
            },
            "prediction_model": self.prediction_model
        }


@dataclass
class ComparativeAnalysis:
    """Period-over-period comparative analysis."""
    current_period: Dict[str, Any]
    previous_period: Dict[str, Any]
    comparison_type: str  # "week_over_week", "month_over_month", "quarter_over_quarter"
    
    # Calculated differences
    absolute_changes: Dict[str, float] = field(default_factory=dict)
    percentage_changes: Dict[str, float] = field(default_factory=dict)
    
    @classmethod
    def compare(
        cls,
        current_metrics: Dict[str, float],
        previous_metrics: Dict[str, float],
        comparison_type: str = "week_over_week"
    ) -> "ComparativeAnalysis":
        """
        Compare two periods.
        
        Args:
            current_metrics: Metrics from current period
            previous_metrics: Metrics from previous period
            comparison_type: Type of comparison
        """
        absolute = {}
        percentage = {}
        
        for key in set(current_metrics.keys()) & set(previous_metrics.keys()):
            current = current_metrics[key]
            previous = previous_metrics[key]
            
            absolute[key] = round(current - previous, 2)
            
            if previous != 0:
                percentage[key] = round(((current - previous) / previous) * 100, 2)
            else:
                percentage[key] = 100.0 if current > 0 else 0.0
        
        return cls(
            current_period=current_metrics,
            previous_period=previous_metrics,
            comparison_type=comparison_type,
            absolute_changes=absolute,
            percentage_changes=percentage
        )
    
    def get_significant_changes(
        self,
        threshold_percentage: float = 10.0
    ) -> List[Dict[str, Any]]:
        """Get metrics with significant changes."""
        significant = []
        
        for key, pct_change in self.percentage_changes.items():
            if abs(pct_change) >= threshold_percentage:
                significant.append({
                    "metric": key,
                    "current": self.current_period.get(key),
                    "previous": self.previous_period.get(key),
                    "change": self.absolute_changes.get(key),
                    "percentage_change": pct_change,
                    "direction": "increased" if pct_change > 0 else "decreased"
                })
        
        return sorted(significant, key=lambda x: abs(x["percentage_change"]), reverse=True)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "comparison_type": self.comparison_type,
            "current_period": self.current_period,
            "previous_period": self.previous_period,
            "absolute_changes": self.absolute_changes,
            "percentage_changes": self.percentage_changes,
            "significant_changes": self.get_significant_changes()
        }


@dataclass
class TrendSummary:
    """Complete trend analysis summary."""
    generated_at: datetime = field(default_factory=datetime.utcnow)
    risk_trends: Dict[str, RiskTrend] = field(default_factory=dict)
    velocity: Optional[RiskVelocity] = None
    mttr: Optional[MTTRMetrics] = None
    predictive_scores: Dict[str, PredictiveRiskScore] = field(default_factory=dict)
    comparative_analysis: Dict[str, ComparativeAnalysis] = field(default_factory=dict)
    anomalies: List[Dict[str, Any]] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "generated_at": self.generated_at.isoformat(),
            "risk_trends": {
                name: {
                    "metric_name": trend.metric_name,
                    "data_points": len(trend.data_points),
                    "analysis": trend.analyze_trend()
                }
                for name, trend in self.risk_trends.items()
            },
            "velocity": self.velocity.to_dict() if self.velocity else None,
            "mttr": self.mttr.to_dict() if self.mttr else None,
            "predictive_scores": {
                name: score.to_dict()
                for name, score in self.predictive_scores.items()
            },
            "comparative_analysis": {
                name: analysis.to_dict()
                for name, analysis in self.comparative_analysis.items()
            },
            "anomalies": self.anomalies
        }
