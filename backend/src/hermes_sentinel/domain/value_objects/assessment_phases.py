"""
Value Objects for Assessment Phases - Phase tracking and metrics.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, Any, List, Optional
from uuid import UUID


class AssessmentPhase(Enum):
    """Assessment phases representing the lifecycle."""

    PLANNING = "planning"
    DISCOVERY = "discovery"
    EXECUTION = "execution"
    EVIDENCE = "evidence"
    CORRELATION = "correlation"
    ANALYSIS = "analysis"
    REVIEW = "review"
    REPORTING = "reporting"

    @property
    def display_order(self) -> int:
        """Return the display order for this phase."""
        orders = {
            AssessmentPhase.PLANNING: 1,
            AssessmentPhase.DISCOVERY: 2,
            AssessmentPhase.EXECUTION: 3,
            AssessmentPhase.EVIDENCE: 4,
            AssessmentPhase.CORRELATION: 5,
            AssessmentPhase.ANALYSIS: 6,
            AssessmentPhase.REVIEW: 7,
            AssessmentPhase.REPORTING: 8,
        }
        return orders.get(self, 0)

    @property
    def is_interactive(self) -> bool:
        """Whether the phase requires human interaction."""
        interactive_phases = {
            AssessmentPhase.REVIEW,
        }
        return self in interactive_phases

    @property
    def description(self) -> str:
        """Human-readable description of the phase."""
        descriptions = {
            AssessmentPhase.PLANNING: "Define scope, objectives, and resources for the assessment",
            AssessmentPhase.DISCOVERY: "Identify assets, endpoints, and attack surface",
            AssessmentPhase.EXECUTION: "Execute security scans and gather initial findings",
            AssessmentPhase.EVIDENCE: "Collect supporting evidence for discovered findings",
            AssessmentPhase.CORRELATION: "Correlate findings and identify related issues",
            AssessmentPhase.ANALYSIS: "Perform detailed analysis and prioritize findings",
            AssessmentPhase.REVIEW: "Human review of findings and recommendations",
            AssessmentPhase.REPORTING: "Generate final reports and distribute to stakeholders",
        }
        return descriptions.get(self, "")


class PhaseStatus(Enum):
    """Status of an assessment phase."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    FAILED = "failed"
    BLOCKED = "blocked"

    @property
    def is_terminal(self) -> bool:
        """Whether this status represents a terminal state."""
        return self in {PhaseStatus.COMPLETED, PhaseStatus.SKIPPED, PhaseStatus.FAILED}


@dataclass(frozen=True)
class PhaseMetrics:
    """Metrics for a single phase occurrence."""

    phase: AssessmentPhase
    status: PhaseStatus
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    findings_count: int = 0
    issues_count: int = 0
    flags: List[str] = field(default_factory=list)

    @property
    def is_complete(self) -> bool:
        """Check if the phase has been completed."""
        return self.status == PhaseStatus.COMPLETED

    @property
    def has_issues(self) -> bool:
        """Check if the phase encountered issues."""
        return self.issues_count > 0 or len(self.flags) > 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase": self.phase.value,
            "status": self.status.value,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "findings_count": self.findings_count,
            "issues_count": self.issues_count,
            "flags": self.flags,
            "is_complete": self.is_complete,
            "has_issues": self.has_issues,
        }


@dataclass(frozen=True)
class AssessmentTimelineSnapshot:
    """Snapshot of assessment timeline at a point in time."""

    assessment_id: UUID
    timestamp: datetime
    current_phase: Optional[AssessmentPhase] = None
    phases: List[PhaseMetrics] = field(default_factory=list)
    overall_progress: float = 0.0
    blockers: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def completed_phases(self) -> List[PhaseMetrics]:
        """Get all completed phases."""
        return [p for p in self.phases if p.is_complete]

    @property
    def is_blocked(self) -> bool:
        """Check if assessment is currently blocked."""
        return len(self.blockers) > 0

    def get_phase_metrics(self, phase: AssessmentPhase) -> Optional[PhaseMetrics]:
        """Get metrics for a specific phase."""
        for p in self.phases:
            if p.phase == phase:
                return p
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "assessment_id": str(self.assessment_id),
            "timestamp": self.timestamp.isoformat(),
            "current_phase": self.current_phase.value if self.current_phase else None,
            "phases": [p.to_dict() for p in self.phases],
            "completed_phases_count": len(self.completed_phases),
            "total_phases": len(AssessmentPhase),
            "overall_progress": self.overall_progress,
            "is_blocked": self.is_blocked,
            "blockers": self.blockers,
            "metadata": self.metadata,
        }
