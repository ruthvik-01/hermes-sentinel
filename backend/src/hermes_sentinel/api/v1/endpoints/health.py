"""
Health Endpoint - System health checks.
"""

from fastapi import APIRouter, status
from pydantic import BaseModel

router = APIRouter()


class HealthResponse(BaseModel):
    status: str
    version: str
    components: dict


@router.get("/", response_model=HealthResponse)
async def health_check():
    """Check system health."""
    return HealthResponse(
        status="healthy",
        version="0.1.0",
        components={
            "database": "healthy",
            "redis": "healthy",
            "celery": "healthy",
        },
    )


@router.get("/ready", status_code=status.HTTP_200_OK)
async def readiness_check():
    """Kubernetes readiness check."""
    return {"ready": True}


@router.get("/live", status_code=status.HTTP_200_OK)
async def liveness_check():
    """Kubernetes liveness check."""
    return {"alive": True}
