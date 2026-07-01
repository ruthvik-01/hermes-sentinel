"""Risk velocity calculator for trend analysis.

Calculates:
- Risk velocity (new critical/high risks per period)
- Trend direction (increasing/decreasing/stable)
- Velocity alerts for threshold breaches
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from enum import Enum

from hermes_sentinel.domain.value_objects.trend.metrics import (
    RiskVelocity,
    TrendDirection,
    SeverityLevel,
    VelocityAlert,
)
from hermes_sentinel.domain.entities.trend.trend_entity import RiskTrend


class VelocityCalculator:
    """Calculator for risk velocity metrics.
    
    Computes the rate at which new risks are appearing,
    broken down by severity level.
    """
    
    # Weights for cumulative velocity calculation
    SEVERITY_WEIGHTS = {
        SeverityLevel.CRITICAL: 10.0,
        SeverityLevel.HIGH: 5.0,
        SeverityLevel.MEDIUM: 2.0,
        SeverityLevel.LOW: 1.0,
        SeverityLevel.INFO: 0.1
    }
    
    def __init__(
        self,
        window_days: int = 30,
        alert_thresholds: Optional[Dict[SeverityLevel, float]] = None
    ):
        """Initialize velocity calculator.
        
        Args:
            window_days: Time window for velocity calculation
            alert_thresholds: Optional custom alert thresholds
        """
        self.window_days = window_days
        self.alert_thresholds = alert_thresholds or {
            SeverityLevel.CRITICAL: 0.1,
            SeverityLevel.HIGH: 0.5,
            SeverityLevel.MEDIUM: 2.0,
            SeverityLevel.LOW: 5.0,
            SeverityLevel.INFO: 10.0
        }
    
    def calculate_velocity(
        self,
        risks: List[Any],
        reference_time: Optional[datetime] = None
    ) -> RiskVelocity:
        """Calculate risk velocity from a list of risks.
        
        Args:
            risks: List of risk entities with created_at and severity
            reference_time: Reference time for calculation (defaults to now)
        
        Returns:
            RiskVelocity value object with velocity metrics
        """
        if reference_time is None:
            reference_time = datetime.utcnow()
        
        cutoff = reference_time - timedelta(days=self.window_days)
        
        # Filter to recent risks
        recent_risks = [
            r for r in risks
            if hasattr(r, 'created_at') and r.created_at
            and r.created_at >= cutoff
            and r.created_at <= reference_time
        ]
        
        # Calculate velocity by severity (risks per day)
        velocity_by_severity: Dict[SeverityLevel, float] = {}
        
        for severity in SeverityLevel:
            count = sum(
                1 for r in recent_risks
                if self._get_risk_severity(r) == severity
            )
            # Velocity = risks per day
            velocity = count / self.window_days if self.window_days > 0 else 0.0
            velocity_by_severity[severity] = round(velocity, 4)
        
        # Calculate cumulative weighted velocity
        cumulative = sum(
            velocity_by_severity.get(sev, 0.0) * weight
            for sev, weight in self.SEVERITY_WEIGHTS.items()
        )
        cumulative = round(cumulative, 4)
        
        # Determine trend direction
        direction = self._determine_direction(
            velocity_by_severity,
            cumulative
        )
        
        return RiskVelocity(
            time_window_days=self.window_days,
            velocity_by_severity=velocity_by_severity,
            cumulative_velocity=cumulative,
            trend_direction=direction
        )
    
    def _get_risk_severity(self, risk: Any) -> SeverityLevel:
        """Extract severity level from risk entity."""
        if hasattr(risk, 'level') and hasattr(risk.level, 'severity'):
            severity = risk.level.severity
            if hasattr(severity, 'value'):
                severity_str = severity.value.lower()
            else:
                severity_str = str(severity).lower()
            
            for level in SeverityLevel:
                if level.value == severity_str:
                    return level
        
        # Try alternative attributes
        if hasattr(risk, 'severity'):
            severity_str = str(risk.severity).lower()
            for level in SeverityLevel:
                if level.value == severity_str:
                    return level
        
        if hasattr(risk, 'cvss_score'):
            score = risk.cvss_score
            if score >= 9.0:
                return SeverityLevel.CRITICAL
            elif score >= 7.0:
                return SeverityLevel.HIGH
            elif score >= 4.0:
                return SeverityLevel.MEDIUM
            elif score > 0:
                return SeverityLevel.LOW
        
        return SeverityLevel.INFO
    
    def _determine_direction(
        self,
        velocity_by_severity: Dict[SeverityLevel, float],
        cumulative: float
    ) -> TrendDirection:
        """Determine trend direction based on velocity.
        
        Uses severity-weighted thresholds to classify trend.
        """
        critical = velocity_by_severity.get(SeverityLevel.CRITICAL, 0.0)
        high = velocity_by_severity.get(SeverityLevel.HIGH, 0.0)
        
        # Very concerning velocity
        if critical > 0.1 or cumulative > 2.0:
            return TrendDirection.SPIKING
        
        # Concerning velocity
        if critical > 0.05 or high > 0.3:
            return TrendDirection.INCREASING
        
        # Very low velocity
        if cumulative < 0.1:
            return TrendDirection.STABLE
        
        # Moderate velocity
        if cumulative < 0.5:
            return TrendDirection.DECREASING
        
        return TrendDirection.STABLE
    
    def check_velocity_alerts(
        self,
        velocity: RiskVelocity
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        """Check if velocity exceeds alert thresholds.
        
        Args:
            velocity: Calculated velocity metrics
        
        Returns:
            Tuple of (has_alert, list_of_triggered_thresholds)
        """
        alerts = []
        
        for severity, threshold in self.alert_thresholds.items():
            actual = velocity.velocity_by_severity.get(severity, 0.0)
            if actual > threshold:
                alerts.append({
                    "severity": severity.value,
                    "threshold": threshold,
                    "actual": actual,
                    "excess_percent": round(((actual - threshold) / threshold) * 100, 1) if threshold > 0 else 0,
                    "message": f"{severity.value} risk velocity ({actual:.2f}/day) exceeds threshold ({threshold:.2f}/day)"
                })
        
        # Check cumulative velocity
        cumulative_threshold = sum(self.alert_thresholds.values()) / len(self.alert_thresholds)
        if velocity.cumulative_velocity > cumulative_threshold * 2:
            alerts.append({
                "severity": "cumulative",
                "threshold": cumulative_threshold * 2,
                "actual": velocity.cumulative_velocity,
                "message": f"Cumulative risk velocity ({velocity.cumulative_velocity:.2f}) is concerning"
            })
        
        return len(alerts) > 0, alerts
    
    def calculate_velocity_trend(
        self,
        velocity_history: List[RiskVelocity]
    ) -> TrendDirection:
        """Analyze velocity trend from historical data.
        
        Determines if velocity is increasing, decreasing, or stable
        over time based on historical calculations.
        """
        if len(velocity_history) < 2:
            return TrendDirection.STABLE
        
        # Get recent velocities
        recent = velocity_history[-5:] if len(velocity_history) >= 5 else velocity_history
        
        # Compare recent vs older
        recent_avg = sum(v.cumulative_velocity for v in recent) / len(recent)
        older_avg = sum(v.cumulative_velocity for v in velocity_history[:-len(recent)]) / (len(velocity_history) - len(recent)) if len(velocity_history) > len(recent) else recent_avg * 0.9
        
        if recent_avg > older_avg * 1.3:
            return TrendDirection.INCREASING
        elif recent_avg < older_avg * 0.7:
            return TrendDirection.DECREASING
        
        return TrendDirection.STABLE
    
    def get_velocity_alert_config(self) -> VelocityAlert:
        """Get the alert configuration for velocity."""
        return VelocityAlert(
            severity_thresholds=self.alert_thresholds,
            window_days=self.window_days
        )


class TrendDirectionAnalyzer:
    """Analyzes trend direction from time-series data.
    
    Provides methods to determine if a trend is
    increasing, decreasing, stable, or volatile.
    """
    
    def analyze_direction(
        self,
        values: List[float],
        timestamps: Optional[List[datetime]] = None
    ) -> TrendDirection:
        """Analyze trend direction from value series.
        
        Uses linear regression slope and volatility to
        classify trend direction.
        """
        if len(values) < 2:
            return TrendDirection.STABLE
        
        # Calculate slope using simple linear regression
        n = len(values)
        
        # Generate timestamps if not provided
        if timestamps is None:
            timestamps = [
                datetime.utcnow() - timedelta(hours=n - i)
                for i in range(n)
            ]
        
        # Normalize to hours from start
        x_values = [
            (t - timestamps[0]).total_seconds() / 3600
            for t in timestamps
        ]
        
        x_mean = sum(x_values) / n
        y_mean = sum(values) / n
        
        # Calculate slope
        numerator = sum((x - x_mean) * (y - y_mean) for x, y in zip(x_values, values))
        denominator = sum((x - x_mean) ** 2 for x in x_values)
        
        if denominator == 0:
            return TrendDirection.STABLE
        
        slope = numerator / denominator
        
        # Calculate volatility (coefficient of variation)
        if y_mean != 0 and len(values) > 1:
            variance = sum((v - y_mean) ** 2 for v in values) / (n - 1)
            std_dev = variance ** 0.5
            cv = std_dev / abs(y_mean) if y_mean != 0 else 0
        else:
            cv = 0
        
        # High volatility takes precedence
        if cv > 0.25:
            return TrendDirection.VOLATILE
        
        # Classify by slope
        if slope > 0.1:
            return TrendDirection.SPIKING if cv > 0.15 else TrendDirection.INCREASING
        elif slope < -0.1:
            return TrendDirection.PLUNGING if cv > 0.15 else TrendDirection.DECREASING
        
        return TrendDirection.STABLE
    
    def analyze_risk_register_trend(
        self,
        trend: RiskTrend,
        window: int = 7
    ) -> Dict[str, Any]:
        """Comprehensive trend analysis for a risk trend.
        
        Returns detailed trend statistics including:
        - Direction classification
        - Slope and R-squared
        - Rate of change
        - Trend strength assessment
        """
        values = trend.get_values(window)
        timestamps = trend.get_timestamps(window)
        
        if len(values) < 2:
            return {
                "direction": TrendDirection.STABLE.value,
                "slope": 0.0,
                "strength": 0.0,
                "confidence": 0.0,
                "r_squared": 0.0,
                "rate_of_change": 0.0,
                "is_significant": False
            }
        
        # Normalize timestamps to hours
        x_values = [
            (t - timestamps[0]).total_seconds() / 3600
            for t in timestamps
        ]
        
        n = len(values)
        x_mean = sum(x_values) / n
        y_mean = sum(values) / n
        
        # Linear regression
        ss_xy = sum((x - x_mean) * (y - y_mean) for x, y in zip(x_values, values))
        ss_xx = sum((x - x_mean) ** 2 for x in x_values)
        
        if ss_xx == 0:
            return {
                "direction": TrendDirection.STABLE.value,
                "slope": 0.0,
                "strength": 0.0,
                "confidence": 1.0,
                "r_squared": 0.0,
                "rate_of_change": 0.0,
                "is_significant": False
            }
        
        slope = ss_xy / ss_xx
        
        # R-squared
        y_pred = [slope * (x - x_mean) + y_mean for x in x_values]
        ss_res = sum((y - yp) ** 2 for y, yp in zip(values, y_pred))
        ss_tot = sum((y - y_mean) ** 2 for y in values)
        r_squared = 1 - (ss_res / ss_tot) if ss_tot != 0 else 0
        
        # Direction
        direction = self.analyze_direction(values, timestamps)
        
        # Rate of change (last period vs previous)
        if len(values) >= 2:
            roc = ((values[-1] - values[-2]) / values[-2] * 100) if values[-2] != 0 else 0
        else:
            roc = 0
        
        # Significance threshold
        is_significant = abs(slope) > 0.01 or r_squared > 0.5
        
        return {
            "direction": direction.value,
            "slope": round(slope, 4),
            "strength": round(abs(slope), 4),
            "confidence": round(r_squared, 4),
            "r_squared": round(r_squared, 4),
            "rate_of_change": round(roc, 2),
            "is_significant": is_significant,
            "avg_value": round(y_mean, 2),
            "data_points": n
        }


def calculate_velocity_spike_detection(
    current_velocity: RiskVelocity,
    historical_velocities: List[RiskVelocity],
    threshold_std: float = 2.0
) -> bool:
    """Detect if current velocity represents a spike.
    
    Compares current velocity to historical average
    using Z-score thresholding.
    """
    if len(historical_velocities) < 3:
        return False
    
    historical_values = [v.cumulative_velocity for v in historical_velocities]
    
    mean = sum(historical_values) / len(historical_values)
    variance = sum((v - mean) ** 2 for v in historical_values) / len(historical_values)
    std_dev = variance ** 0.5
    
    if std_dev == 0:
        return False
    
    z_score = (current_velocity.cumulative_velocity - mean) / std_dev
    
    return z_score > threshold_std
