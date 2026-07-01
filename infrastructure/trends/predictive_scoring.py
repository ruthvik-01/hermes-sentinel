"""
Predictive Scoring Module

Provides simple linear regression-based prediction for future risk scores,
enabling proactive risk management based on trend analysis.
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Union
from dataclasses import dataclass
from enum import Enum
import logging
import math

logger = logging.getLogger(__name__)


class PredictionConfidence(Enum):
    """Confidence level for predictions."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNRELIABLE = "unreliable"


@dataclass
class PredictionResult:
    """Result of a risk prediction."""
    predicted_score: float
    confidence: PredictionConfidence
    confidence_score: float  # 0.0 to 1.0
    prediction_date: datetime
    horizon_days: int
    trend_slope: float
    r_squared: float
    warning_threshold: float


class PredictiveScorer:
    """
    Simple linear regression predictor for risk scores.
    
    Uses historical data to forecast future risk levels,
    helping security teams prepare for upcoming challenges.
    """
    
    def __init__(self, warning_threshold: float = 75.0):
        """
        Initialize predictive scorer.
        
        Args:
            warning_threshold: Risk score level that triggers warnings
        """
        self.warning_threshold = warning_threshold
        self.min_data_points = 5
        logger.info(f"PredictiveScorer initialized (threshold: {warning_threshold})")
    
    def predict_future_risk(self, historical_data: List[Tuple[datetime, float]],
                            horizon_days: int = 7) -> Optional[PredictionResult]:
        """
        Predict future risk score based on historical trend.
        
        Args:
            historical_data: List of (timestamp, score) tuples
            horizon_days: Number of days to predict ahead
            
        Returns:
            PredictionResult or None if insufficient data
        """
        if len(historical_data) < self.min_data_points:
            logger.warning(f"Insufficient data: {len(historical_data)} points, need {self.min_data_points}")
            return None
        
        # Sort by timestamp
        sorted_data = sorted(historical_data, key=lambda x: x[0])
        
        # Perform linear regression
        slope, intercept, r_squared = self._linear_regression(sorted_data)
        
        # Calculate prediction
        last_timestamp = sorted_data[-1][0]
        last_days = (last_timestamp - sorted_data[0][0]).days
        future_days = last_days + horizon_days
        
        # Predict score
        predicted_score = slope * future_days + intercept
        predicted_score = max(0.0, min(100.0, predicted_score))  # Clamp to valid range
        
        # Calculate confidence
        confidence, confidence_score = self._calculate_prediction_confidence(
            sorted_data, r_squared, horizon_days
        )
        
        prediction_date = last_timestamp + timedelta(days=horizon_days)
        
        return PredictionResult(
            predicted_score=predicted_score,
            confidence=confidence,
            confidence_score=confidence_score,
            prediction_date=prediction_date,
            horizon_days=horizon_days,
            trend_slope=slope,
            r_squared=r_squared,
            warning_threshold=self.warning_threshold
        )
    
    def predict_multiple_horizons(self, historical_data: List[Tuple[datetime, float]],
                                   horizons: List[int] = [7, 14, 30]) -> Dict[int, PredictionResult]:
        """
        Predict risk at multiple time horizons.
        
        Args:
            historical_data: Historical risk score data
            horizons: List of days to predict ahead
            
        Returns:
            Dict mapping horizon days to PredictionResult
        """
        results = {}
        for horizon in horizons:
            result = self.predict_future_risk(historical_data, horizon)
            if result:
                results[horizon] = result
        return results
    
    def forecast_risk_trajectory(self, historical_data: List[Tuple[datetime, float]],
                                  days: int = 30) -> List[Tuple[datetime, float]]:
        """
        Generate daily risk predictions for a forecast period.
        
        Args:
            historical_data: Historical risk score data
            days: Number of days to forecast
            
        Returns:
            List of (date, predicted_score) tuples
        """
        if len(historical_data) < self.min_data_points:
            return []
        
        sorted_data = sorted(historical_data, key=lambda x: x[0])
        slope, intercept, _ = self._linear_regression(sorted_data)
        
        last_timestamp = sorted_data[-1][0]
        last_days = (last_timestamp - sorted_data[0][0]).days
        
        forecast = []
        for day in range(1, days + 1):
            future_day = last_days + day
            predicted = slope * future_day + intercept
            predicted = max(0.0, min(100.0, predicted))
            forecast_date = last_timestamp + timedelta(days=day)
            forecast.append((forecast_date, predicted))
        
        return forecast
    
    def _linear_regression(self, data: List[Tuple[datetime, float]]) -> Tuple[float, float, float]:
        """
        Perform simple linear regression on time series data.
        
        Returns:
            Tuple of (slope, intercept, r_squared)
        """
        if len(data) < 2:
            return 0.0, data[0][1] if data else 0.0, 0.0
        
        # Convert to day offsets
        base_time = data[0][0]
        x_values = [(d[0] - base_time).days for d in data]
        y_values = [d[1] for d in data]
        
        n = len(x_values)
        sum_x = sum(x_values)
        sum_y = sum(y_values)
        sum_xy = sum(x * y for x, y in zip(x_values, y_values))
        sum_x2 = sum(x * x for x in x_values)
        sum_y2 = sum(y * y for y in y_values)
        
        # Calculate slope and intercept
        denominator = n * sum_x2 - sum_x * sum_x
        if denominator == 0:
            return 0.0, sum_y / n, 0.0
        
        slope = (n * sum_xy - sum_x * sum_y) / denominator
        intercept = (sum_y - slope * sum_x) / n
        
        # Calculate R-squared
        ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(x_values, y_values))
        ss_tot = sum((y - sum_y / n) ** 2 for y in y_values)
        
        r_squared = 1 - (ss_res / ss_tot) if ss_tot != 0 else 0.0
        
        return slope, intercept, r_squared
    
    def _calculate_prediction_confidence(self, data: List[Tuple[datetime, float]],
                                        r_squared: float,
                                        horizon_days: int) -> Tuple[PredictionConfidence, float]:
        """
        Calculate confidence level for prediction.
        
        Returns:
            Tuple of (confidence enum, confidence score 0-1)
        """
        # Factors affecting confidence
        sample_score = min(len(data) / 30.0, 0.3)  # More data = better
        r2_score = max(0, r_squared) * 0.3  # Higher R² = better fit
        time_score = min(horizon_days / 30.0, 0.2)  # Shorter horizons = better
        variance_score = 0.2  # Base score
        
        # Calculate variance factor
        scores = [d[1] for d in data]
        if len(scores) > 1:
            mean = sum(scores) / len(scores)
            variance = sum((s - mean) ** 2 for s in scores) / len(scores)
            std_dev = math.sqrt(variance)
            variance_score = max(0.0, 0.2 - (std_dev / 100))
        
        total_score = sample_score + r2_score + time_score + variance_score
        
        # Classify confidence
        if total_score >= 0.7 and r_squared >= 0.5:
            confidence = PredictionConfidence.HIGH
        elif total_score >= 0.5 and r_squared >= 0.3:
            confidence = PredictionConfidence.MEDIUM
        elif total_score >= 0.3:
            confidence = PredictionConfidence.LOW
        else:
            confidence = PredictionConfidence.UNRELIABLE
        
        return confidence, round(total_score, 2)
    
    def is_prediction_actionable(self, result: PredictionResult) -> bool:
        """
        Determine if a prediction should trigger action.
        
        Args:
            result: Prediction result to evaluate
            
        Returns:
            True if action is recommended
        """
        if result.confidence == PredictionConfidence.UNRELIABLE:
            return False
        
        if result.predicted_score >= self.warning_threshold:
            return True
        
        if result.trend_slope > 0.5 and result.predicted_score > 50:
            return True
        
        return False
