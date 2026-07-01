"""
Trends Infrastructure Module

Provides time series analysis, risk velocity tracking, MTTR calculations,
and predictive scoring capabilities for the Hermes Sentinel platform.
"""

from .time_series import TimeSeriesRepository
from .risk_velocity import RiskVelocityCalculator
from .mttr_calculator import MTRRCalculator
from .predictive_scoring import PredictiveScorer

__all__ = [
    "TimeSeriesRepository",
    "RiskVelocityCalculator",
    "MTRRCalculator",
    "PredictiveScorer",
]

__version__ = "1.0.0"
