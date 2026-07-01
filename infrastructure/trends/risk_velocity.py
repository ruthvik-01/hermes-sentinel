"""
Risk Velocity Calculator

Calculates the rate of change in risk scores over time,
providing insights into how quickly risk is accumulating or
being mitigated across assets.
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import logging
import math

logger = logging.getLogger(__name__)


class TrendDirection(Enum):
    """Classification of trend direction."""
    ACCELERATING = "accelerating"
    DECELERATING = "decelerating"
    STABLE = "stable"
    VOLATILE = "volatile"


@dataclass
class VelocityResult:
    """Result of velocity calculation for a time period."""
    period_start: datetime
    period_end: datetime
    velocity: float  # Risk score change per day
    direction: TrendDirection
    confidence: float  # 0.0 to 1.0
    sample_count: int
    avg_daily_change: float


class RiskVelocityCalculator:
    """
    Calculator for risk velocity metrics.
    
    Velocity represents how quickly risk is changing over time,
    helping identify assets or periods with concerning risk acceleration.
    """
    
    def __init__(self, min_samples: int = 3):
        """
        Initialize the velocity calculator.
        
        Args:
            min_samples: Minimum data points required for calculation
        """
        self.min_samples = min_samples
        logger.info(f"RiskVelocityCalculator initialized (min_samples: {min_samples})")
    
    def calculate_velocity(self, risk_scores: List[Tuple[datetime, float]],
                          period_days: int = 7) -> Optional[VelocityResult]:
        """
        Calculate risk velocity for a given time period.
        
        Args:
            risk_scores: List of (timestamp, score) tuples
            period_days: Number of days to analyze
            
        Returns:
            VelocityResult or None if insufficient data
        """
        if len(risk_scores) < self.min_samples:
            logger.warning(f"Insufficient data: {len(risk_scores)} samples, need {self.min_samples}")
            return None
        
        # Sort by timestamp
        sorted_scores = sorted(risk_scores, key=lambda x: x[0])
        period_start = sorted_scores[0][0]
        period_end = sorted_scores[-1][0]
        
        # Calculate daily velocity using linear regression slope
        velocity = self._calculate_linear_slope(sorted_scores)
        
        # Determine direction based on velocity characteristics
        direction = self._classify_velocity(velocity, sorted_scores)
        
        # Calculate confidence based on sample size and variance
        confidence = self._calculate_confidence(sorted_scores)
        
        # Calculate average daily change
        total_change = sorted_scores[-1][1] - sorted_scores[0][1]
        days_span = max(1, (period_end - period_start).days)
        avg_daily_change = total_change / days_span
        
        return VelocityResult(
            period_start=period_start,
            period_end=period_end,
            velocity=velocity,
            direction=direction,
            confidence=confidence,
            sample_count=len(sorted_scores),
            avg_daily_change=avg_daily_change
        )
    
    def get_trend_direction(self, risk_scores: List[Tuple[datetime, float]]) -> TrendDirection:
        """
        Get the trend direction classification without full calculation.
        
        Args:
            risk_scores: List of (timestamp, score) tuples
            
        Returns:
            TrendDirection enum value
        """
        if len(risk_scores) < 2:
            return TrendDirection.STABLE
        
        velocity = self._calculate_linear_slope(risk_scores)
        return self._classify_velocity(velocity, risk_scores)
    
    def calculate_velocity_by_asset(self, asset_data: Dict[str, List[Tuple[datetime, float]]],
                                    period_days: int = 7) -> Dict[str, Optional[VelocityResult]]:
        """
        Calculate velocity for multiple assets.
        
        Args:
            asset_data: Dict mapping asset_id to list of (timestamp, score)
            period_days: Analysis period in days
            
        Returns:
            Dict mapping asset_id to VelocityResult
        """
        results = {}
        for asset_id, scores in asset_data.items():
            results[asset_id] = self.calculate_velocity(scores, period_days)
        return results
    
    def _calculate_linear_slope(self, data_points: List[Tuple[datetime, float]]) -> float:
        """
        Calculate slope using simple linear regression.
        
        Returns velocity as risk score change per day.
        """
        if len(data_points) < 2:
            return 0.0
        
        # Convert to day offsets from first point
        base_time = data_points[0][0]
        x_values = [(point[0] - base_time).total_seconds() / 86400 for point in data_points]
        y_values = [point[1] for point in data_points]
        
        n = len(x_values)
        sum_x = sum(x_values)
        sum_y = sum(y_values)
        sum_xy = sum(x * y for x, y in zip(x_values, y_values))
        sum_x2 = sum(x * x for x in x_values)
        
        # Avoid division by zero
        denominator = n * sum_x2 - sum_x * sum_x
        if denominator == 0:
            return 0.0
        
        slope = (n * sum_xy - sum_x * sum_y) / denominator
        return slope
    
    def _classify_velocity(self, velocity: float, 
                           data_points: List[Tuple[datetime, float]]) -> TrendDirection:
        """Classify the velocity into trend direction."""
        if len(data_points) < 2:
            return TrendDirection.STABLE
        
        # Calculate variance to detect volatility
        scores = [p[1] for p in data_points]
        mean_score = sum(scores) / len(scores)
        variance = sum((s - mean_score) ** 2 for s in scores) / len(scores)
        std_dev = math.sqrt(variance)
        
        # High volatility check
        if std_dev > 15:  # Threshold for high variance
            return TrendDirection.VOLATILE
        
        # Classify based on velocity magnitude
        if velocity > 0.5:
            return TrendDirection.ACCELERATING
        elif velocity < -0.5:
            return TrendDirection.DECELERATING
        
        return TrendDirection.STABLE
    
    def _calculate_confidence(self, data_points: List[Tuple[datetime, float]]) -> float:
        """
        Calculate confidence score based on data quality.
        
        Factors: sample size, time span, data consistency
        """
        if len(data_points) < self.min_samples:
            return 0.0
        
        # Base confidence from sample size (max 0.5)
        sample_confidence = min(len(data_points) / 20.0, 0.5)
        
        # Time span factor (max 0.3)
        time_span = (data_points[-1][0] - data_points[0][0]).days
        time_confidence = min(time_span / 14.0, 0.3)
        
        # Consistency factor (max 0.2)
        scores = [p[1] for p in data_points]
        mean_score = sum(scores) / len(scores)
        variance = sum((s - mean_score) ** 2 for s in scores) / len(scores)
        consistency_confidence = max(0.0, 0.2 - (variance / 500))
        
        return min(1.0, sample_confidence + time_confidence + consistency_confidence)
    
    def get_velocity_alert_threshold(self, baseline_velocity: float = 0.0) -> float:
        """
        Calculate threshold for triggering velocity-based alerts.
        
        Args:
            baseline_velocity: Expected/normal velocity
            
        Returns:
            Threshold value for alerts
        """
        return baseline_velocity + 2.0  # Alert when 2 points/day above baseline
