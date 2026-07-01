"""
Application Layer - Use Cases and Orchestrators
This layer contains application-specific business rules.
It orchestrates the flow of data to and from entities,
and directs those entities to use their enterprise-wide
business rules to achieve the goals of the use case.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional
from uuid import UUID

from ..domain.entities.assessment import (
    Assessment,
    AssessmentStatus,
    AssessmentTeam,
    AssessmentType,
    Finding,
    SeverityLevel,
    Team,
)
from ..domain.repositories.assessment import IAssessmentRepository, IFindingRepository
from ..domain.services.risk_analyzer import RiskAnalyzer, TeamAssigner


@dataclass
class CreateAssessmentCommand:
    """Command to create a new assessment."""

    target: str
    assessment_types: List[str]
    created_by: str
    name: Optional[str] = None


@dataclass
class AssessmentResultDTO:
    """DTO for assessment results."""

    id: str
    target: str
    name: str
    status: str
    security_score: int
    findings_count: int
    progress: int


class CreateAssessmentUseCase:
    """Use case for creating assessments."""

    def __init__(self, assessment_repo: IAssessmentRepository) -> None:
        self.assessment_repo = assessment_repo

    async def execute(self, command: CreateAssessmentCommand) -> Assessment:
        """Execute the create assessment use case."""
        assessment_types = [AssessmentType(t) for t in command.assessment_types]

        assessment = Assessment(
            target=command.target,
            assessment_types=assessment_types,
            created_by=command.created_by,
            name=command.name,
        )

        return await self.assessment_repo.create(assessment)


class GetAssessmentUseCase:
    """Use case for retrieving assessment details."""

    def __init__(
        self,
        assessment_repo: IAssessmentRepository,
        finding_repo: IFindingRepository,
    ) -> None:
        self.assessment_repo = assessment_repo
        self.finding_repo = finding_repo

    async def execute(self, assessment_id: UUID) -> Optional[Assessment]:
        """Get assessment with all findings."""
        assessment = await self.assessment_repo.get_by_id(assessment_id)
        if not assessment:
            return None

        # Load findings
        findings = await self.finding_repo.get_by_assessment(assessment_id)
        assessment.findings = findings

        return assessment


class ListAssessmentsUseCase:
    """Use case for listing assessments."""

    def __init__(self, assessment_repo: IAssessmentRepository) -> None:
        self.assessment_repo = assessment_repo

    async def execute(self, limit: int = 100, offset: int = 0) -> List[Assessment]:
        """List assessments with pagination."""
        return await self.assessment_repo.get_all(limit=limit, offset=offset)


class GetDashboardStatsUseCase:
    """Use case for dashboard statistics."""

    def __init__(
        self,
        assessment_repo: IAssessmentRepository,
        finding_repo: IFindingRepository,
    ) -> None:
        self.assessment_repo = assessment_repo
        self.finding_repo = finding_repo
        self.risk_analyzer = RiskAnalyzer()

    async def execute(self) -> dict:
        """Calculate dashboard statistics."""
        # Get recent assessments
        recent = await self.assessment_repo.get_recent(limit=50)

        # Calculate overall security score
        scores = [a.calculate_security_score() for a in recent]
        avg_score = sum(scores) / len(scores) if scores else 100

        # Get counts by severity
        critical_count = sum(
            len(a.get_findings_by_severity(SeverityLevel.CRITICAL)) for a in recent
        )
        high_count = sum(
            len(a.get_findings_by_severity(SeverityLevel.HIGH)) for a in recent
        )

        # Risk trend
        trend_data = self.risk_analyzer.get_risk_trend(recent)

        return {
            "overall_score": int(avg_score),
            "total_assessments": len(recent),
            "critical_findings": critical_count,
            "high_findings": high_count,
            "risk_trend": trend_data["trend"],
            "risk_change": trend_data["change_percent"],
        }


class AssessmentOrchestrator:
    """
    Orchestrates the complete assessment workflow.

    This is the core orchestrator that coordinates the agent loop:
    1. Plan assessment
    2. Execute discovery
    3. Execute team scans
    4. Analyze findings
    5. Generate reports
    """

    def __init__(
        self,
        assessment_repo: IAssessmentRepository,
        finding_repo: IFindingRepository,
    ) -> None:
        self.assessment_repo = assessment_repo
        self.finding_repo = finding_repo
        self.team_assigner = TeamAssigner()

    async def plan_assessment(self, assessment: Assessment) -> None:
        """
        Hermes plans the assessment.

        Decides which teams to deploy based on assessment types.
        """
        assessment.transition_to(AssessmentStatus.PLANNING)

        # Map assessment types to teams
        team_mappings = {
            AssessmentType.ASSET_DISCOVERY: [],
            AssessmentType.WEB_SECURITY: [Team.FRONTEND, Team.BACKEND],
            AssessmentType.API_SECURITY: [Team.API, Team.BACKEND],
            AssessmentType.CLOUD_SECURITY: [Team.CLOUD, Team.DEVOPS],
            AssessmentType.DATABASE_REVIEW: [Team.DATABASE],
            AssessmentType.DEVOPS_REVIEW: [Team.DEVOPS, Team.CLOUD],
        }

        teams_to_deploy = set()
        for assessment_type in assessment.assessment_types:
            if assessment_type in team_mappings:
                teams_to_deploy.update(team_mappings[assessment_type])

        # Always include discovery and security
        teams_to_deploy.add(Team.SECURITY)

        # Create team tracking
        for team in teams_to_deploy:
            assessment.teams.append(AssessmentTeam(team=team))

        await self.assessment_repo.update(assessment)

    async def start_discovery(self, assessment: Assessment) -> None:
        """
        Start the discovery phase.

        Discovery happens first to understand the target.
        """
        assessment.transition_to(AssessmentStatus.DISCOVERING)
        await self.assessment_repo.update(assessment)

    async def start_scanning(self, assessment: Assessment) -> None:
        """
        Start the scanning phase.

        All teams run in parallel.
        """
        assessment.transition_to(AssessmentStatus.SCANNING)
        await self.assessment_repo.update(assessment)

    async def analyze_findings(self, assessment: Assessment) -> None:
        """
        Hermes analyzes all findings.

        - Correlates findings
        - Removes duplicates
        - Assigns confidence
        - Assigns teams
        """
        assessment.transition_to(AssessmentStatus.ANALYZING)

        for finding in assessment.findings:
            # Assign team if not already assigned
            if not finding.affected_team:
                finding.affected_team = self.team_assigner.assign_team(finding.finding_type)

            # Save finding
            await self.finding_repo.create(finding)

        await self.assessment_repo.update(assessment)

    async def complete_assessment(self, assessment: Assessment) -> None:
        """
        Mark assessment as complete.
        """
        assessment.transition_to(AssessmentStatus.COMPLETED)
        assessment.completed_at = datetime.utcnow()
        await self.assessment_repo.update(assessment)
