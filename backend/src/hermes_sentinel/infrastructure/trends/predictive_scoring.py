"""Predictive scoring using simple linear regression.

Implements:
- Simple linear regression for risk prediction
- Future risk score prediction
- Risk trajectory calculation
- Confidence intervals

Uses only standard library math (no external ML libraries).
"""

import math
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any, Tuple
from dataclasses import dataclass

from hermes_sentinel.domain.value_objects.trend.metrics import (
    PredictiveScore,
    RiskTrajectory,
    TrendDirection,
)
from hermes_sentinel.domain.entities.trend.trend_entity import (
    RiskTrend,
    TimeSeriesDataPoint,
)


@dataclass
class RegressionResult:
    """Linear regression result."""
    slope: float
    intercept: float
    r_squared: float
    std_error: float
    predictions: List[Tuple[datetime, float]]


class PredictiveScoringCalculator:
    """Calculator for predictive risk scores.
    
    Uses simple linear regression and exponential smoothing
    to predict future risk levels without requiring
    external ML libraries.
    """
    
    def __init__(
        self,
        confidence_level: float = 0.95,
        smoothing_factor: float = 0.3
    ):
        """Initialize predictor.
        
        Args:
            confidence_level: Confidence level for intervals (default 95%)
            smoothing_factor: Exponential smoothing alpha (0-1)
        """
        self.confidence_level = confidence_level
        self.smoothing_factor = smoothing_factor
        self.z_score = 1.96 if confidence_level >= 0.95 else 1.645  # 95% or 90%
    
    def calculate_linear_regression(
        self,
        trend: RiskTrend,
        days_to_predict: int = 90
    ) -> RegressionResult:
        """Calculate linear regression on trend data.
        
        Args:
            trend: Historical risk trend
            days_to_predict: Days to predict into future
        
        Returns:
            RegressionResult with slope, intercept, and predictions
        """
        points = trend.data_points
        
        if len(points) < 2:
            # Not enough data for regression
            return RegressionResult(
                slope=0.0,
                intercept=trend.data_points[-1].value if points else 0.0,
                r_squared=0.0,
                std_error=0.0,
                predictions=[]
            )
        
        # Normalize timestamps to days since first point
        base_time = points[0].timestamp
        x_values = [
            (p.timestamp - base_time).total_seconds() / 86400
            for p in points
        ]
        y_values = [p.value for p in points]
        
        n = len(x_values)
        
        # Calculate means
        x_mean = sum(x_values) / n
        y_mean = sum(y_values) / n
        
        # Calculate slope (m) and intercept (b)
        numerator = sum((x - x_mean) * (y - y_mean) for x, y in zip(x_values, y_values))
        denominator = sum((x - x_mean) ** 2 for x in x_values)
        
        if denominator == 0:
            slope = 0.0
        else:
            slope = numerator / denominator
        
        intercept = y_mean - slope * x_mean
        
        # Calculate R-squared
        y_pred = [slope * x + intercept for x in x_values]
        ss_res = sum((y - yp) ** 2 for y, yp in zip(y_values, y_pred))
        ss_tot = sum((y - y_mean) ** 2 for y in y_values)
        
        r_squared = 1 - (ss_res / ss_tot) if ss_tot != 0 else 0.0
        
        # Calculate standard error
        if n > 2:
            std_error = math.sqrt(ss_res / (n - 2)) if n > 2 else 0.0
        else:
            std_error = 0.0
        
        # Generate predictions
        predictions = []
        last_day = max(x_values)
        
        for day in range(1, days_to_predict + 1):
            future_day = last_day + day
            predicted_value = slope * future_day + intercept
            
            # Ensure non-negative
            predicted_value = max(0, predicted_value)
            
            future_time = base_time + timedelta(days=future_day)
            predictions.append((future_time, predicted_value))
        
        return RegressionResult(
            slope=slope,
            intercept=intercept,
            r_squared=r_squared,
            std_error=std_error,
            predictions=predictions
        )
    
    def calculate_predictive_score(
        self,
        trend: RiskTrend,
        metric_name: str = "risk_score"
    ) -> PredictiveScore:
        """Calculate predictive score for a trend.
        
        Args:
            trend: Historical trend data
            metric_name: Name of the metric being predicted
        
        Returns:
            PredictiveScore with 7d, 30d, 90d predictions
        """
        if len(trend.data_points) < 2:
            # Insufficient data
            current = trend.data_points[-1].value if trend.data_points else 5.0
            return PredictiveScore(
                metric_name=metric_name,
                current_score=current,
                predicted_7d=current,
                predicted_30d=current,
                predicted_90d=current,
                confidence_interval_7d=(current * 0.9, current * 1.1),
                confidence_interval_30d=(current * 0.8, current * 1.2),
                confidence_interval_90d=(current * 0.7, current * 1.3),
                prediction_model="insufficient_data"
            )
        
        # Get current score
        current = trend.data_points[-1].value
        
        # Apply exponential smoothing
        smoothed = self._exponential_smooth(trend)
        current_smoothed = smoothed[-1] if smoothed else current
        
        # Linear regression
        regression = self.calculate_linear_regression(trend, days_to_predict=90)
        slope = regression.slope
        r_squared = regression.r_squared
        std_error = regression.std_error
        
        # Calculate predictions with trend and decay
        # Short term (7d): higher confidence, less decay
        predicted_7d = self._predict_with_decay(
            current_smoothed, slope, days=7, r_squared=r_squared
        )
        
        # Medium term (30d): medium confidence, moderate decay
        predicted_30d = self._predict_with_decay(
            current_smoothed, slope, days=30, r_squared=r_squared ** 0.5
        )
        
        # Long term (90d): low confidence, mean reversion
        mean_value = sum(p.value for p in trend.data_points) / len(trend.data_points)
        predicted_90d_linear = self._predict_with_decay(
            current_smoothed, slope, days=90, r_squared=r_squared ** 0.25
        )
        # Pull towards mean (regression to mean)
        predicted_90d = predicted_90d_linear * 0.7 + mean_value * 0.3
        
        # Ensure non-negative
        predicted_7d = max(0, predicted_7d)
        predicted_30d = max(0, predicted_30d)
        predicted_90d = max(0, predicted_90d)
        
        # Calculate confidence intervals
        ci_7d = self._calculate_confidence_interval(
            predicted_7d, std_error, days=7, r_squared=r_squared
        )
        ci_30d = self._calculate_confidence_interval(
            predicted_30d, std_error, days=30, r_squared=r_squared ** 0.5
        )
        ci_90d = self._calculate_confidence_interval(
            predicted_90d, std_error, days=90, r_squared=r_squared ** 0.25
        )
        
        return PredictiveScore(
            metric_name=metric_name,
            current_score=round(current, 2),
            predicted_7d=round(predicted_7d, 2),
            predicted_30d=round(predicted_30d, 2),
            predicted_90d=round(predicted_90d, 2),
            confidence_interval_7d=ci_7d,
            confidence_interval_30d=ci_30d,
            confidence_interval_90d=ci_90d,
            confidence_level=self.confidence_level,
            prediction_model="linear_regression_with_decay"
        )
    
    def _exponential_smooth(self, trend: RiskTrend) -> List[float]:
        """Apply exponential smoothing to trend values."""
        values = trend.get_values()
        
        if not values:
            return []
        
        smoothed = [values[0]]
        
        for value in values[1:]:
            smoothed_value = (
                self.smoothing_factor * value +
                (1 - self.smoothing_factor) * smoothed[-1]
            )
            smoothed.append(smoothed_value)
        
        return smoothed
    
    def _predict_with_decay(
        self,
        current_value: float,
        slope: float,
        days: int,
        r_squared: float,
        decay_rate: float = 0.02
    ) -> float:
        """Predict value with trend continuation and decay.
        
        Args:
            current_value: Current smoothed value
            slope: Daily slope from regression
            days: Days to predict
            r_squared: Model confidence
            decay_rate: Daily decay/decline rate
        """
        # Expected growth from trend
        trend_growth = slope * days * r_squared
        
        # Decay over time (natural risk reduction)
        decay = current_value * decay_rate * days * 0.3
        
        return current_value + trend_growth - decay
    
    def _calculate_confidence_interval(
        self,
        predicted_value: float,
        std_error: float,
        days: int,
        r_squared: float
    ) -> Tuple[float, float]:
        """Calculate confidence interval for prediction.
        
        Wider intervals for longer-term predictions.
        """
        # Uncertainty increases with time
        time_factor = 1 + (days / 30) * (1 - r_squared)
        
        margin = self.z_score * std_error * time_factor
        
        lower = max(0, predicted_value - margin)
        upper = predicted_value + margin
        
        return (round(lower, 2), round(upper, 2))
    
    def calculate_risk_trajectory(
        self,
        trend: RiskTrend,
        forecast_days: int = 90
    ) -> RiskTrajectory:
        """Calculate projected risk trajectory.
        
        Returns trajectory with forecast points for visualization.
        """
        if len(trend.data_points) < 2:
            return RiskTrajectory(
                start_value=trend.data_points[-1].value if trend.data_points else 0.0,
                start_date=datetime.utcnow(),
                slope=0.0,
                intercept=trend.data_points[-1].value if trend.data_points else 0.0,
                r_squared=0.0,
                forecast_points=[]
            )
        
        regression = self.calculate_linear_regression(trend, forecast_days)
        
        # Build forecast points for each week
        forecast_points = []
        now = datetime.utcnow()
        
        for week in range(1, (forecast_days // 7) + 1):
            days_ahead = week * 7
            future_date = now + timedelta(days=days_ahead)
            
            # Use regression prediction (+ current time offset)
            base_time = trend.data_points[0].timestamp
            current_day = (trend.data_points[-1].timestamp - base_time).total_seconds() / 86400
            future_day = current_day + days_ahead
            predicted = regression.slope * future_day + regression.intercept
            predicted = max(0, predicted)
            
            forecast_points.append((future_date, predicted))
        
        return RiskTrajectory(
            start_value=trend.data_points[-1].value,
            start_date=now,
            slope=regression.slope,
            intercept=regression.intercept,
            r_squared=regression.r_squared,
            forecast_points=forecast_points
        )
    
    def calculate_multiple_predictions(
        self,
        trends: Dict[str, RiskTrend]
    ) -> Dict[str, PredictiveScore]:
        """Calculate predictions for multiple metrics.
        
        Args:
            trends: Dict of metric_name -> RiskTrend
        
        Returns:
            Dict of metric_name -> PredictiveScore
        """
        predictions = {}
        
        for metric_name, trend in trends.items():
            prediction = self.calculate_predictive_score(trend, metric_name)
            predictions[metric_name] = prediction
        
        return predictions
    
    def detect_significant_change(
        self,
        prediction: PredictiveScore,
        threshold_percent: float = 10.0
    ) -> Dict[str, Any]:
        """Detect if predicted change is significant.
        
        Args:
            prediction: Calculated prediction
            threshold_percent: Significance threshold
        
        Returns:
            Analysis of significant changes
        """
        changes = {
            "is_significant": False,
            "alerts": [],
            "direction": "stable"
        }
        
        # Check 7-day outlook
        change_7d = prediction.change_7d_percent
        if abs(change_7d) > threshold_percent:
            changes["is_significant"] = True
            direction = "increasing" if change_7d > 0 else "decreasing"
            changes["alerts"].append({
                "horizon": "7d",
                "change_percent": round(change_7d, 2),
                "direction": direction
            })
        
        # Check 30-day outlook
        change_30d = prediction.change_30d_percent
        if abs(change_30d) > threshold_percent * 1.5:  # Higher threshold for longer term
            changes["is_significant"] = True
            direction = "increasing" if change_30d > 0 else "decreasing"
            changes["alerts"].append({
                "horizon": "30d",
                "change_percent": round(change_30d, 2),
                "direction": direction
            })
            changes["direction"] = direction
        
        return changes
    
    def get_trend_confidence_assessment(
        self,
        trend: RiskTrend
    ) -> Dict[str, Any]:
        """Assess confidence in trend data.
        
        Returns metadata about data quality and
        prediction reliability.
        """
        points = len(trend.data_points)
        
        if points < 7:
            data_quality = "poor"
            confidence = "low"
        elif points < 14:
            data_quality = "fair"
            confidence = "medium"
        elif points < 30:
            data_quality = "good"
            confidence = "good"
        else:
            data_quality = "excellent"
            confidence = "high"
        
        regression = self.calculate_linear_regression(trend)
        
        return {
            "data_points": points,
            "data_quality": data_quality,
            "confidence_level": confidence,
            "r_squared": round(regression.r_squared, 4),
            "trend_strength": "strong" if regression.r_squared > 0.7 else 
                           "moderate" if regression.r_squared > 0.4 else "weak",
            "slope_per_day": round(regression.slope, 4),
            "prediction_reliability": confidence
        }


def predict_risk_scores(
    historical_data: List[float],
    dates: Optional[List[datetime]] = None,
    days_to_predict: int = 30
) -> Dict[str, Any]:
    """Simple prediction function for basic use cases.
    
    Creates a PredictiveScoringCalculator and predicts
    future values from raw data.
    """
    # Create synthetic trend
    trend = RiskTrend(metric_name="unknown")
    
    base_date = dates[0] if dates else datetime.utcnow() - timedelta(days=len(historical_data))
    
    for i, value in enumerate(historical_data):
        if dates:
            timestamp = dates[i]
        else:
            timestamp = base_date + timedelta(days=i)
        
        trend.add_point(value=value, timestamp=timestamp)
    
    calculator = PredictiveScoringCalculator()
    prediction = calculator.calculate_predictive_score(trend)
    
    return prediction.to_dict()
