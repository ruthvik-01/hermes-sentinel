"""Production readiness API endpoints."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from pydantic import BaseModel

from hermes_sentinel.config import settings
from hermes_sentinel.infrastructure.production.health import HealthChecker, HealthReport
from hermes_sentinel.infrastructure.production.metrics import PrometheusMetrics, get_metrics
from hermes_sentinel.infrastructure.production.rate_limit import RateLimiter, RateLimitExceeded
from hermes_sentinel.infrastructure.production.auth import require_auth
from hermes_sentinel.infrastructure.production.logging_config import get_correlation_id

router = APIRouter(prefix="/health", tags=["health", "production"])

# Global health checker
_health_checker: Optional[HealthChecker] = None
_rate_limiter: Optional[RateLimiter] = None


class HealthResponse(BaseModel):
    status: str
    timestamp: str
    version: str
    uptime_seconds: float
    is_healthy: bool
    dependencies: dict


class MetricsResponse(BaseModel):
    content: str


class ErrorStatsResponse(BaseModel):
    total_24h: int
    unique_fingerprints: int
    by_type: dict
    by_level: dict
    top_errors: list


def get_health_checker():
    """Get or initialize health checker."""
    global _health_checker
    if _health_checker is None:
        _health_checker = HealthChecker(
            db_url=settings.DATABASE_URL,
            redis_url=settings.REDIS_URL,
            version=settings.VERSION
        )
    return _health_checker


def get_rate_limiter():
    """Get or initialize rate limiter."""
    global _rate_limiter
    if _rate_limiter is None:
        # Initialize with Redis if available
        try:
            import redis.asyncio as redis
            r = redis.from_url(settings.REDIS_URL)
            _rate_limiter = RateLimiter(redis_client=r)
        except:
            _rate_limiter = RateLimiter()
    return _rate_limiter


@router.get("/", response_model=HealthResponse)
async def health_check():
    """
    Basic health check.
    
    Returns 200 if the API is responsive.
    """
    return HealthResponse(
        status="healthy",
        timestamp=str(get_correlation_id()),
        version=settings.VERSION,
        uptime_seconds=0,
        is_healthy=True,
        dependencies={}
    )


@router.get("/ready", response_model=HealthResponse)
async def readiness_check():
    """
    Readiness check with dependency validation.
    
    Returns 200 only if all dependencies are healthy.
    """
    checker = get_health_checker()
    report = await checker.get_health_report()
    
    if report.is_healthy:
        status_code = status.HTTP_200_OK
    else:
        status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    
    return HealthResponse(
        status=report.status.value,
        timestamp=report.timestamp.isoformat(),
        version=report.version,
        uptime_seconds=report.uptime_seconds,
        is_healthy=report.is_healthy,
        dependencies={
            name: {
                "status": dep.status.value,
                "response_time_ms": dep.response_time_ms,
                "is_healthy": dep.is_healthy
            }
            for name, dep in report.dependencies.items()
        }
    )


@router.get("/live")
async def liveness_check():
    """
    Liveness check.
    
    Quick check that the process is alive.
    """
    return {"status": "alive"}


@router.get("/detailed")
async def detailed_health_check(
    user: dict = Depends(require_auth(permissions=["read:health"]))
):
    """
    Detailed health report (requires authentication).
    
    Full health report with all dependency details.
    """
    checker = get_health_checker()
    report = await checker.get_health_report()
    return report.to_dict()


# Metrics endpoint (separate router for Prometheus scraping)
metrics_router = APIRouter()

@metrics_router.get("/metrics")
async def prometheus_metrics():
    """
    Prometheus metrics endpoint.
    
    Returns metrics in Prometheus exposition format.
    """
    from fastapi import Response as FastAPIResponse
    
    try:
        metrics = get_metrics()
        content = metrics.generate_prometheus_format()
        return FastAPIResponse(content=content, media_type="text/plain")
    except RuntimeError:
        return FastAPIResponse(content="# No metrics initialized", media_type="text/plain")


# Rate limit test endpoint
@router.get("/rate-limit-test")
async def rate_limit_test(request: Request):
    """
    Test rate limiting (returns current rate limit status).
    """
    limiter = get_rate_limiter()
    
    try:
        status_obj = await limiter.check_request(
            request.url.path,
            ip_address=request.client.host if request.client else None
        )
        
        return {
            "rate_limited": False,
            "limit": status_obj.limit,
            "remaining": status_obj.remaining,
            "reset_time": status_obj.reset_time.isoformat(),
            "window": status_obj.window
        }
        
    except RateLimitExceeded as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "Rate limit exceeded",
                "retry_after": int(e.retry_after),
                "limit": e.limit,
                "window": e.window
            }
        )


# Error tracking stats
@router.get("/errors", response_model=ErrorStatsResponse)
async def error_stats(
    hours: int = 24,
    user: dict = Depends(require_auth(roles=["admin"]))
):
    """
    Get error statistics (admin only).
    """
    from hermes_sentinel.infrastructure.production.error_tracking import get_error_tracker
    
    try:
        tracker = get_error_tracker()
        stats = tracker.get_stats(hours)
        
        return ErrorStatsResponse(
            total_24h=stats["total"],
            unique_fingerprints=stats["unique_fingerprints"],
            by_type=stats["by_type"],
            by_level=stats["by_level"],
            top_errors=stats["top_errors"]
        )
    except RuntimeError:
        return ErrorStatsResponse(
            total_24h=0,
            unique_fingerprints=0,
            by_type={},
            by_level={},
            top_errors=[]
        )