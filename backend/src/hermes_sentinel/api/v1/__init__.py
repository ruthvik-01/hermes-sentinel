"""
API v1 Router - Aggregates all v1 endpoints.
"""

from fastapi import APIRouter

from .endpoints import assessments, findings, health, risk, reports

api_router = APIRouter()

api_router.include_router(assessments.router, prefix="/assessments", tags=["assessments"])
api_router.include_router(findings.router, prefix="/findings", tags=["findings"])
api_router.include_router(health.router, prefix="/health", tags=["health"])
api_router.include_router(risk.router, prefix="/risk", tags=["risk"])
api_router.include_router(reports.router, prefix="/reports", tags=["reports"])
