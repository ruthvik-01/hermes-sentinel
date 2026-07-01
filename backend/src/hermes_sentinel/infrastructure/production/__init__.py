"""
Production Readiness - Health Checks, Metrics, Rate Limiting, Authentication.

This module provides production-grade operational capabilities:
- Health checks with dependency validation
- Prometheus metrics export
- Rate limiting with Redis backend
- JWT authentication middleware
- Structured logging with correlation IDs
- Error tracking integration
"""

from .health import HealthChecker, HealthStatus, DependencyHealth
from .metrics import PrometheusMetrics, MetricsMiddleware
from .rate_limit import RateLimiter, RateLimitExceeded
from .auth import JWTAuth, APIKeyAuth, require_auth
from .logging_config import setup_logging, get_correlation_id
from .error_tracking import ErrorTracker

__version__ = "1.0.0"

__all__ = [
    # Health
    "HealthChecker",
    "HealthStatus",
    "DependencyHealth",
    # Metrics
    "PrometheusMetrics",
    "MetricsMiddleware",
    # Rate Limiting
    "RateLimiter",
    "RateLimitExceeded",
    # Auth
    "JWTAuth",
    "APIKeyAuth",
    "require_auth",
    # Logging
    "setup_logging",
    "get_correlation_id",
    # Error Tracking
    "ErrorTracker",
]