"""
Domain Entities - Pure business logic with no external dependencies.
These represent the core business concepts of Hermes Sentinel.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from enum import Enum, auto
from typing import Any, List, Optional
from uuid import UUID, uuid4


class AssessmentStatus(str, Enum):
    """Status of an assessment."""

    CREATED = "created"
    PLANNING = "planning"
    DISCOVERING = "discovering"
    SCANNING = "scanning"
    ANALYZING = "analyzing"
    REPORTING = "reporting"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class SeverityLevel(str, Enum):
    """Severity levels for findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Team(str, Enum):
    """Teams that can be assigned findings."""

    FRONTEND = "frontend"
    BACKEND = "backend"
    API = "api"
    DATABASE = "database"
    CLOUD = "cloud"
    DEVOPS = "devops"
    SECURITY = "security"
    MANAGEMENT = "management"


class AssessmentType(str, Enum):
    """Types of security assessments."""

    ASSET_DISCOVERY = "asset_discovery"
    WEB_SECURITY = "web_security"
    API_SECURITY = "api_security"
    AUTHENTICATION_REVIEW = "authentication_review"
    CLOUD_SECURITY = "cloud_security"
    INFRASTRUCTURE_REVIEW = "infrastructure_review"
    DATABASE_REVIEW = "database_review"
    DEVOPS_REVIEW = "devops_review"
    CONFIGURATION_REVIEW = "configuration_review"
    COMPLIANCE_REVIEW = "compliance_review"
    FULL_ENTERPRISE = "full_enterprise"


class Evidence:
    """Evidence supporting a finding."""

    def __init__(
        self,
        tool: str,
        raw_data: Any,
        extracted_value: Optional[str] = None,
        screenshot_path: Optional[str] = None,
        request: Optional[dict] = None,
        response: Optional[dict] = None,
        timestamp: Optional[datetime] = None,
    ) -> None:
        self.id = uuid4()
        self.tool = tool
        self.raw_data = raw_data
        self.extracted_value = extracted_value
        self.screenshot_path = screenshot_path
        self.request = request
        self.response = response
        self.timestamp = timestamp or datetime.utcnow()

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "tool": self.tool,
            "extracted_value": self.extracted_value,
            "screenshot_path": self.screenshot_path,
            "timestamp": self.timestamp.isoformat(),
        }


class Recommendation:
    """Recommendation for fixing a finding."""

    def __init__(
        self,
        description: str,
        estimated_time: str,
        difficulty: str,
        code_example: Optional[str] = None,
        references: Optional[List[str]] = None,
    ) -> None:
        self.description = description
        self.estimated_time = estimated_time
        self.difficulty = difficulty
        self.code_example = code_example
        self.references = references or []

    def to_dict(self) -> dict:
        return {
            "description": self.description,
            "estimated_time": self.estimated_time,
            "difficulty": self.difficulty,
            "code_example": self.code_example,
            "references": self.references,
        }


class Finding:
    """A security finding discovered during assessment."""

    def __init__(
        self,
        assessment_id: UUID,
        title: str,
        description: str,
        severity: SeverityLevel,
        confidence: float,
        affected_team: Team,
        finding_type: str,
        cwe_id: Optional[str] = None,
        owasp_category: Optional[str] = None,
    ) -> None:
        self.id = uuid4()
        self.assessment_id = assessment_id
        self.title = title
        self.description = description
        self.severity = severity
        self.confidence = max(0.0, min(1.0, confidence))  # Clamp 0-1
        self.affected_team = affected_team
        self.finding_type = finding_type
        self.cwe_id = cwe_id
        self.owasp_category = owasp_category
        self.business_impact: Optional[str] = None
        self.evidence: List[Evidence] = []
        self.recommendation: Optional[Recommendation] = None
        self.related_findings: List[UUID] = []
        self.tool_source: Optional[str] = None
        self.created_at = datetime.utcnow()

    def add_evidence(self, evidence: Evidence) -> None:
        """Add evidence to this finding."""
        self.evidence.append(evidence)

    def set_recommendation(self, recommendation: Recommendation) -> None:
        """Set the recommendation for this finding."""
        self.recommendation = recommendation

    def calculate_risk_score(self) -> int:
        """Calculate risk score 0-100 based on severity and confidence."""
        severity_weights = {
            SeverityLevel.CRITICAL: 100,
            SeverityLevel.HIGH: 75,
            SeverityLevel.MEDIUM: 50,
            SeverityLevel.LOW: 25,
            SeverityLevel.INFO: 10,
        }
        base_score = severity_weights.get(self.severity, 0)
        return int(base_score * self.confidence)

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "assessment_id": str(self.assessment_id),
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "business_impact": self.business_impact,
            "affected_team": self.affected_team.value,
            "finding_type": self.finding_type,
            "cwe_id": self.cwe_id,
            "owasp_category": self.owasp_category,
            "evidence": [e.to_dict() for e in self.evidence],
            "recommendation": self.recommendation.to_dict() if self.recommendation else None,
            "related_findings": [str(f) for f in self.related_findings],
            "tool_source": self.tool_source,
            "created_at": self.created_at.isoformat(),
        }


class AssessmentTeam:
    """Team assigned to assessment."""

    def __init__(
        self,
        team: Team,
        status: str = "waiting",
        progress: int = 0,
        checks_completed: int = 0,
        checks_total: int = 0,
    ) -> None:
        self.team = team
        self.status = status
        self.progress = progress
        self.checks_completed = checks_completed
        self.checks_total = checks_total


class Assessment:
    """Core assessment entity."""

    def __init__(
        self,
        target: str,
        assessment_types: List[AssessmentType],
        created_by: str,
        name: Optional[str] = None,
    ) -> None:
        self.id = uuid4()
        self.target = target
        self.name = name or f"Assessment of {target}"
        self.assessment_types = assessment_types
        self.created_by = created_by
        self.status = AssessmentStatus.CREATED
        self.teams: List[AssessmentTeam] = []
        self.findings: List[Finding] = []
        self.metadata: dict = {}
        self.current_tool: Optional[str] = None
        self.estimated_duration: Optional[int] = None  # seconds
        self.started_at: Optional[datetime] = None
        self.completed_at: Optional[datetime] = None
        self.created_at = datetime.utcnow()

    def start(self) -> None:
        """Start the assessment."""
        self.status = AssessmentStatus.PLANNING
        self.started_at = datetime.utcnow()

    def transition_to(self, status: AssessmentStatus) -> None:
        """Transition assessment to new status."""
        self.status = status

    def add_finding(self, finding: Finding) -> None:
        """Add a finding to this assessment."""
        self.findings.append(finding)

    def get_findings_by_severity(self, severity: SeverityLevel) -> List[Finding]:
        """Get findings filtered by severity."""
        return [f for f in self.findings if f.severity == severity]

    def get_findings_by_team(self, team: Team) -> List[Finding]:
        """Get findings filtered by affected team."""
        return [f for f in self.findings if f.affected_team == team]

    def calculate_security_score(self) -> int:
        """Calculate overall security score 0-100."""
        if not self.findings:
            return 100

        severity_weights = {
            SeverityLevel.CRITICAL: 50,
            SeverityLevel.HIGH: 25,
            SeverityLevel.MEDIUM: 10,
            SeverityLevel.LOW: 5,
            SeverityLevel.INFO: 1,
        }

        total_penalty = sum(
            severity_weights.get(f.severity, 0) * f.confidence
            for f in self.findings
        )

        return max(0, int(100 - min(total_penalty, 100)))

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "target": self.target,
            "name": self.name,
            "assessment_types": [t.value for t in self.assessment_types],
            "created_by": self.created_by,
            "status": self.status.value,
            "security_score": self.calculate_security_score(),
            "findings_count": len(self.findings),
            "critical_count": len(self.get_findings_by_severity(SeverityLevel.CRITICAL)),
            "high_count": len(self.get_findings_by_severity(SeverityLevel.HIGH)),
            "progress": self._calculate_progress(),
            "current_tool": self.current_tool,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "created_at": self.created_at.isoformat(),
        }

    def _calculate_progress(self) -> int:
        """Calculate overall progress percentage."""
        if not self.teams:
            return 0
        total_progress = sum(t.progress for t in self.teams)
        return total_progress // len(self.teams)
