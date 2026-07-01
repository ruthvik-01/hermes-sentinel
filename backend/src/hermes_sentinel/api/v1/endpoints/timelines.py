"""
Assessment Timeline API Endpoints.
"""

from datetime import datetime, timedelta
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from hermes_sentinel.domain.entities.assessment_timeline import (
    AssessmentTimeline,
    AssessmentPhaseInstance,
    RegressionDetection,
)
from hermes_sentinel.domain.value_objects.assessment_phases import (
    AssessmentPhase,
    PhaseStatus,
    PhaseMetrics,
)
from hermes_sentinel.infrastructure.memory import AssessmentMemoryService

router = APIRouter(prefix="/timelines", tags=["timelines"])


# === Request/Response Models ===

class PhaseTransitionRequest(BaseModel):
    """Request to transition to a new phase."""
    phase: str
    skip_current: bool = False
    skip_reason: Optional[str] = None


class PhaseMetricsResponse(BaseModel):
    """Response for phase metrics."""
    phase: str
    status: str
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    duration_seconds: Optional[float]
    findings_count: int
    issues_count: int
    flags: List[str]
    is_complete: bool


class TimelineResponse(BaseModel):
    """Response for timeline data."""
    assessment_id: str
    current_phase: Optional[str]
    phases: dict
    completed_phases: List[str]
    remaining_phases: List[str]
    progress_percentage: float
    total_duration_seconds: float
    regressions_count: int
    blockers: List[str]


class RegressionResponse(BaseModel):
    """Response for regression data."""
    regression_id: str
    detected_at: datetime
    metric_name: str
    baseline_value: float
    current_value: float
    deviation_percentage: float
    severity: str
    description: str
    phase: Optional[str]
    is_acknowledged: bool
    is_significant: bool


class AcknowledgeRegressionRequest(BaseModel):
    """Request to acknowledge a regression."""
    user: str


class HistoricalSnapshotRequest(BaseModel):
    """Request to create a historical snapshot."""
    auto_detect_regressions: bool = True
    threshold_percentage: float = 15.0


class TrendAnalysisResponse(BaseModel):
    """Response for trend analysis."""
    phase: str
    time_window_days: int
    statistics: dict
    trend_direction: Optional[str]
    trend_slope: Optional[float]


class BenchmarkResponse(BaseModel):
    """Response for benchmark data."""
    phase: str
    time_window_days: int
    statistics: dict
    benchmarks: dict
    recommendations: List[str]


# === API Endpoints ===

@router.get("/{assessment_id}", response_model=TimelineResponse)
async def get_timeline(
    assessment_id: UUID,
    service: AssessmentMemoryService = Depends()
) -> TimelineResponse:
    """Get the timeline for an assessment."""
    timeline = await service.repository.get_by_assessment_id(assessment_id)
    if not timeline:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Timeline not found for assessment {assessment_id}"
        )
    return TimelineResponse(**timeline.to_dict())


@router.post("/{assessment_id}/transition")
async def transition_phase(
    assessment_id: UUID,
    request: PhaseTransitionRequest,
    service: AssessmentMemoryService = Depends()
) -> dict:
    """Transition assessment to a new phase."""
    timeline = await service.repository.get_by_assessment_id(assessment_id)
    if not timeline:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Timeline not found for assessment {assessment_id}"
        )

    # Skip current phase if requested
    if request.skip_current and request.skip_reason:
        if timeline.current_phase:
            await service.repository.update(timeline)
            timeline.skip_phase(timeline.current_phase, request.skip_reason)

    # Transition to new phase
    try:
        new_phase = AssessmentPhase(request.phase)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid phase: {request.phase}"
        )

    timeline.transition_to(new_phase)
    await service.repository.save_phase(assessment_id, new_phase, timeline.phases[new_phase])

    return {
        "message": f"Transitioned to phase {new_phase.value}",
        "assessment_id": str(assessment_id),
        "current_phase": timeline.current_phase.value if timeline.current_phase else None,
        "progress": timeline.calculate_progress(),
    }


@router.post("/{assessment_id}/complete-phase")
async def complete_current_phase(
    assessment_id: UUID,
    service: AssessmentMemoryService = Depends()
) -> dict:
    """Complete the current phase."""
    timeline = await service.repository.get_by_assessment_id(assessment_id)
    if not timeline:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Timeline not found for assessment {assessment_id}"
        )

    if not timeline.current_phase:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No active phase to complete"
        )

    timeline.complete_current()
    await service.repository.save_phase(
        assessment_id,
        timeline.current_phase,
        timeline.phases[timeline.current_phase]
    )

    return {
        "message": f"Completed phase {timeline.current_phase.value}",
        "assessment_id": str(assessment_id),
        "progress": timeline.calculate_progress(),
    }


@router.post("/{assessment_id}/snapshot", response_model=dict)
async def create_snapshot(
    assessment_id: UUID,
    request: HistoricalSnapshotRequest,
    service: AssessmentMemoryService = Depends()
) -> dict:
    """Create a historical snapshot and optionally detect regressions."""
    timeline = await service.repository.get_by_assessment_id(assessment_id)
    if not timeline:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Timeline not found for assessment {assessment_id}"
        )

    snapshot = await service.record_timeline_snapshot(timeline)

    regressions_detected = []
    if request.auto_detect_regressions:
        all_regressions = await service.detect_all_regressions(
            timeline,
            threshold_percentage=request.threshold_percentage
        )
        regressions_detected = [r.to_dict() for r in all_regressions]

    return {
        "message": "Snapshot created successfully",
        "assessment_id": str(assessment_id),
        "timestamp": snapshot.timestamp.isoformat(),
        "progress": snapshot.overall_progress,
        "regressions_detected": regressions_detected,
    }


@router.get("/{assessment_id}/snapshots", response_model=List[dict])
async def get_historical_snapshots(
    assessment_id: UUID,
    limit: int = 100,
    service: AssessmentMemoryService = Depends()
) -> List[dict]:
    """Get historical snapshots for an assessment."""
    snapshots = await service.get_timeline_snapshots(assessment_id, limit)
    return [s.to_dict() for s in snapshots]


@router.get("/{assessment_id}/regressions", response_model=List[RegressionResponse])
async def get_regressions(
    assessment_id: UUID,
    include_acknowledged: bool = False,
    service: AssessmentMemoryService = Depends()
) -> List[dict]:
    """Get regressions for an assessment."""
    regressions = await service.repository.get_regressions(
        assessment_id,
        include_acknowledged=include_acknowledged
    )
    return [r.to_dict() for r in regressions]


@router.post("/{assessment_id}/regressions/{regression_id}/acknowledge")
async def acknowledge_regression(
    assessment_id: UUID,
    regression_id: UUID,
    request: AcknowledgeRegressionRequest,
    service: AssessmentMemoryService = Depends()
) -> dict:
    """Acknowledge a regression."""
    await service.acknowledge_regression(assessment_id, regression_id, request.user)
    return {
        "message": "Regression acknowledged successfully",
        "regression_id": str(regression_id),
        "acknowledged_by": request.user,
    }


@router.get("/analytics/phase-trends", response_model=List[TrendAnalysisResponse])
async def get_phase_trends(
    phase: Optional[str] = None,
    days: int = 30,
    service: AssessmentMemoryService = Depends()
) -> List[dict]:
    """Get trend analysis for a phase."""
    target_phase = AssessmentPhase(phase) if phase else None
    stats = await service.analyze_phase_durations(target_phase, days)
    return [stats]


@router.get("/analytics/benchmarks", response_model=BenchmarkResponse)
async def get_phase_benchmarks(
    phase: str,
    days: int = 30,
    service: AssessmentMemoryService = Depends()
) -> dict:
    """Get benchmarking data for a phase."""
    try:
        target_phase = AssessmentPhase(phase)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid phase: {phase}"
        )

    benchmarks = await service.get_phase_benchmarks(target_phase, days)
    return benchmarks


@router.get("/{assessment_id}/report", response_model=dict)
async def generate_historical_report(
    assessment_id: UUID,
    include_regressions: bool = True,
    service: AssessmentMemoryService = Depends()
) -> dict:
    """Generate a comprehensive historical report for an assessment."""
    report = await service.generate_historical_report(
        assessment_id,
        include_regressions=include_regressions
    )
    return report
