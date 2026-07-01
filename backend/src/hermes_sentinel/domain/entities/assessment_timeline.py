"""
Assessment Timeline Domain Entity - Tracks assessment phases and their progression.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Callable
from uuid import UUID, uuid4

from hermes_sentinel.domain.value_objects.assessment_phases import (
    AssessmentPhase,
    PhaseStatus,
    PhaseMetrics,
    AssessmentTimelineSnapshot,
)


@dataclass
class PhaseEvent:
    """Represents an event that occurred during a phase."""

    event_id: UUID = field(default_factory=uuid4)
    phase: AssessmentPhase = AssessmentPhase.PLANNING
    event_type: str = ""
    timestamp: datetime = field(default_factory=datetime.utcnow)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "phase": self.phase.value,
            "event_type": self.event_type,
            "timestamp": self.timestamp.isoformat(),
            "details": self.details,
        }


@dataclass
class RegressionDetection:
    """Detected regression in assessment metrics."""

    regression_id: UUID = field(default_factory=uuid4)
    detected_at: datetime = field(default_factory=datetime.utcnow)
    metric_name: str = ""
    baseline_value: float = 0.0
    current_value: float = 0.0
    deviation_percentage: float = 0.0
    severity: str = "medium"  # low, medium, high, critical
    description: str = ""
    phase: Optional[AssessmentPhase] = None
    is_acknowledged: bool = False
    acknowledged_at: Optional[datetime] = None
    acknowledged_by: Optional[str] = None

    @property
    def is_significant(self) -> bool:
        """Check if regression exceeds significance threshold."""
        return abs(self.deviation_percentage) >= 10.0

    def acknowledge(self, user: str) -> None:
        """Mark regression as acknowledged."""
        self.is_acknowledged = True
        self.acknowledged_at = datetime.utcnow()
        self.acknowledged_by = user

    def to_dict(self) -> Dict[str, Any]:
        return {
            "regression_id": str(self.regression_id),
            "detected_at": self.detected_at.isoformat(),
            "metric_name": self.metric_name,
            "baseline_value": self.baseline_value,
            "current_value": self.current_value,
            "deviation_percentage": self.deviation_percentage,
            "severity": self.severity,
            "description": self.description,
            "phase": self.phase.value if self.phase else None,
            "is_acknowledged": self.is_acknowledged,
            "is_significant": self.is_significant,
        }


@dataclass
class AssessmentPhaseInstance:
    """Instance of an assessment phase in the timeline."""

    phase: AssessmentPhase
    status: PhaseStatus = PhaseStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    events: List[PhaseEvent] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    blockers: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def start(self, timestamp: Optional[datetime] = None) -> None:
        """Mark phase as started."""
        self.status = PhaseStatus.IN_PROGRESS
        self.started_at = timestamp or datetime.utcnow()
        self.events.append(PhaseEvent(
            phase=self.phase,
            event_type="phase_started",
            timestamp=self.started_at,
        ))

    def complete(self, timestamp: Optional[datetime] = None) -> None:
        """Mark phase as completed."""
        self.status = PhaseStatus.COMPLETED
        self.completed_at = timestamp or datetime.utcnow()
        self.events.append(PhaseEvent(
            phase=self.phase,
            event_type="phase_completed",
            timestamp=self.completed_at,
        ))

    def fail(self, reason: str, timestamp: Optional[datetime] = None) -> None:
        """Mark phase as failed."""
        self.status = PhaseStatus.FAILED
        self.completed_at = timestamp or datetime.utcnow()
        self.events.append(PhaseEvent(
            phase=self.phase,
            event_type="phase_failed",
            timestamp=self.completed_at,
            details={"reason": reason},
        ))

    def skip(self, reason: str, timestamp: Optional[datetime] = None) -> None:
        """Mark phase as skipped."""
        self.status = PhaseStatus.SKIPPED
        self.completed_at = timestamp or datetime.utcnow()
        self.events.append(PhaseEvent(
            phase=self.phase,
            event_type="phase_skipped",
            timestamp=self.completed_at,
            details={"reason": reason},
        ))

    def block(self, reason: str) -> None:
        """Block the phase with a reason."""
        self.status = PhaseStatus.BLOCKED
        self.blockers.append(reason)
        self.events.append(PhaseEvent(
            phase=self.phase,
            event_type="phase_blocked",
            details={"reason": reason},
        ))

    def add_event(self, event: PhaseEvent) -> None:
        """Add an event to this phase."""
        self.events.append(event)

    def add_warning(self, message: str) -> None:
        """Add a warning to this phase."""
        self.warnings.append(message)

    @property
    def duration(self) -> Optional[timedelta]:
        """Calculate phase duration."""
        if self.started_at and self.completed_at:
            return self.completed_at - self.started_at
        elif self.started_at:
            return datetime.utcnow() - self.started_at
        return None

    @property
    def duration_seconds(self) -> Optional[float]:
        """Get duration in seconds."""
        duration = self.duration
        return duration.total_seconds() if duration else None

    def to_metrics(self) -> PhaseMetrics:
        """Convert to PhaseMetrics value object."""
        flags = []
        if self.warnings:
            flags.extend([f"warning: {w}" for w in self.warnings])
        if self.blockers:
            flags.extend([f"blocked: {b}" for b in self.blockers])
        if self.status == PhaseStatus.FAILED:
            flags.append("failed")
        if self.status == PhaseStatus.SKIPPED:
            flags.append("skipped")

        return PhaseMetrics(
            phase=self.phase,
            status=self.status,
            started_at=self.started_at,
            completed_at=self.completed_at,
            duration_seconds=self.duration_seconds,
            findings_count=self.metrics.get("findings_count", 0),
            issues_count=len(self.warnings),
            flags=flags,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase": self.phase.value,
            "status": self.status.value,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "events": [e.to_dict() for e in self.events],
            "metrics": self.metrics,
            "blockers": self.blockers,
            "warnings": self.warnings,
        }


@dataclass
class AssessmentTimeline:
    """
    Domain entity representing the complete timeline of an assessment.
    Tracks phases, events, metrics, and regression detection.
    """

    assessment_id: UUID
    phases: Dict[AssessmentPhase, AssessmentPhaseInstance] = field(
        default_factory=lambda: {
            phase: AssessmentPhaseInstance(phase=phase)
            for phase in AssessmentPhase
        }
    )
    current_phase: Optional[AssessmentPhase] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    metadata: Dict[str, Any] = field(default_factory=dict)
    regressions: List[RegressionDetection] = field(default_factory=list)
    on_phase_complete: Optional[Callable[[AssessmentPhase], None]] = field(default=None, repr=False)
    on_regression: Optional[Callable[[RegressionDetection], None]] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Initialize default phases if not provided."""
        if not self.phases:
            self.phases = {
                phase: AssessmentPhaseInstance(phase=phase)
                for phase in AssessmentPhase
            }

    def transition_to(self, phase: AssessmentPhase) -> None:
        """Transition to a new phase."""
        now = datetime.utcnow()

        # Complete current phase if exists
        if self.current_phase and self.current_phase in self.phases:
            current = self.phases[self.current_phase]
            if current.status == PhaseStatus.IN_PROGRESS:
                current.complete(now)
                if self.on_phase_complete:
                    self.on_phase_complete(self.current_phase)

        # Start new phase
        self.current_phase = phase
        phase_instance = self.phases[phase]
        phase_instance.start(now)
        self.updated_at = now

    def complete_current(self) -> None:
        """Complete the current phase."""
        if self.current_phase and self.current_phase in self.phases:
            self.phases[self.current_phase].complete()
            if self.on_phase_complete:
                self.on_phase_complete(self.current_phase)
            self.updated_at = datetime.utcnow()

    def skip_phase(self, phase: AssessmentPhase, reason: str) -> None:
        """Skip a phase with a reason."""
        self.phases[phase].skip(reason)
        self.updated_at = datetime.utcnow()

    def fail_phase(self, phase: AssessmentPhase, reason: str) -> None:
        """Fail a phase with a reason."""
        self.phases[phase].fail(reason)
        self.updated_at = datetime.utcnow()

    def block_phase(self, phase: AssessmentPhase, reason: str) -> None:
        """Block a phase with a reason."""
        self.phases[phase].block(reason)
        self.updated_at = datetime.utcnow()

    def add_event(self, phase: AssessmentPhase, event_type: str, details: Dict[str, Any] = None) -> PhaseEvent:
        """Add an event to a phase."""
        event = PhaseEvent(
            phase=phase,
            event_type=event_type,
            details=details or {},
        )
        self.phases[phase].add_event(event)
        self.updated_at = datetime.utcnow()
        return event

    def update_metrics(self, phase: AssessmentPhase, metrics: Dict[str, Any]) -> None:
        """Update metrics for a phase."""
        self.phases[phase].metrics.update(metrics)
        self.updated_at = datetime.utcnow()

    def add_regression(self, regression: RegressionDetection) -> None:
        """Add a detected regression."""
        self.regressions.append(regression)
        if self.on_regression:
            self.on_regression(regression)
        self.updated_at = datetime.utcnow()

    def get_phase(self, phase: AssessmentPhase) -> AssessmentPhaseInstance:
        """Get a phase instance by phase type."""
        return self.phases[phase]

    def get_completed_phases(self) -> List[AssessmentPhase]:
        """Get list of completed phases."""
        return [
            phase for phase, instance in self.phases.items()
            if instance.status == PhaseStatus.COMPLETED
        ]

    def get_remaining_phases(self) -> List[AssessmentPhase]:
        """Get list of phases not yet completed."""
        return [
            phase for phase, instance in self.phases.items()
            if instance.status in (PhaseStatus.PENDING, PhaseStatus.BLOCKED)
        ]

    def calculate_progress(self) -> float:
        """Calculate overall progress as percentage."""
        total = len(AssessmentPhase)
        completed = len(self.get_completed_phases())
        return (completed / total) * 100 if total > 0 else 0.0

    def get_duration_by_phase(self) -> Dict[AssessmentPhase, Optional[float]]:
        """Get duration in seconds for each phase."""
        return {
            phase: instance.duration_seconds
            for phase, instance in self.phases.items()
        }

    def get_total_duration(self) -> float:
        """Get total duration of the assessment in seconds."""
        if self.created_at:
            end_time = self.updated_at or datetime.utcnow()
            return (end_time - self.created_at).total_seconds()
        return 0.0

    def get_blockers(self) -> List[str]:
        """Get all blockers across all phases."""
        blockers = []
        for phase in AssessmentPhase:
            instance = self.phases[phase]
            for blocker in instance.blockers:
                blockers.append(f"{phase.value}: {blocker}")
        return blockers

    def has_regressions(self, include_acknowledged: bool = False) -> bool:
        """Check if there are any regressions."""
        if include_acknowledged:
            return len(self.regressions) > 0
        return any(not r.is_acknowledged for r in self.regressions)

    def get_significant_regressions(
        self,
        min_severity: str = "medium",
        include_acknowledged: bool = False
    ) -> List[RegressionDetection]:
        """Get significant regressions."""
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        min_level = severity_order.get(min_severity, 2)

        regressions = self.regressions
        if not include_acknowledged:
            regressions = [r for r in regressions if not r.is_acknowledged]

        return [
            r for r in regressions
            if severity_order.get(r.severity, 1) >= min_level and r.is_significant
        ]

    def create_snapshot(self) -> AssessmentTimelineSnapshot:
        """Create a snapshot of the current timeline state."""
        return AssessmentTimelineSnapshot(
            assessment_id=self.assessment_id,
            timestamp=datetime.utcnow(),
            current_phase=self.current_phase,
            phases=[self.phases[p].to_metrics() for p in AssessmentPhase],
            overall_progress=self.calculate_progress(),
            blockers=self.get_blockers(),
            metadata={
                "created_at": self.created_at.isoformat(),
                "updated_at": self.updated_at.isoformat(),
                "total_duration_seconds": self.get_total_duration(),
                "regression_count": len(self.regressions),
            }
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "assessment_id": str(self.assessment_id),
            "current_phase": self.current_phase.value if self.current_phase else None,
            "phases": {p.value: i.to_dict() for p, i in self.phases.items()},
            "completed_phases": [p.value for p in self.get_completed_phases()],
            "remaining_phases": [p.value for p in self.get_remaining_phases()],
            "progress_percentage": self.calculate_progress(),
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "metadata": self.metadata,
            "total_duration_seconds": self.get_total_duration(),
            "regressions": [r.to_dict() for r in self.regressions],
            "blockers": self.get_blockers(),
        }
