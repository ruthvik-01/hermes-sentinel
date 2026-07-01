"""
PostgreSQL Repository Implementations - Infrastructure layer.
"""

from typing import List, Optional
from uuid import UUID

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...domain.entities.assessment import (
    Assessment,
    AssessmentStatus,
    AssessmentTeam,
    AssessmentType,
    Evidence,
    Finding,
    Recommendation,
    SeverityLevel,
    Team,
)
from ...domain.repositories.assessment import IAssessmentRepository, IFindingRepository
from ..database.models import AssessmentModel, AssessmentTeamModel, EvidenceModel, FindingModel


class PostgresAssessmentRepository(IAssessmentRepository):
    """PostgreSQL implementation of assessment repository."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _to_entity(self, model: AssessmentModel) -> Assessment:
        """Convert database model to domain entity."""
        assessment = Assessment(
            target=model.target,
            assessment_types=[AssessmentType(t) for t in model.assessment_types],
            created_by=model.created_by,
            name=model.name,
        )
        assessment.id = model.id
        assessment.status = AssessmentStatus(model.status)
        assessment.current_tool = model.current_tool
        assessment.estimated_duration = model.estimated_duration
        assessment.started_at = model.started_at
        assessment.completed_at = model.completed_at
        assessment.created_at = model.created_at

        # Map teams
        for team_model in model.teams:
            team = AssessmentTeam(
                team=Team(team_model.team),
                status=team_model.status,
                progress=team_model.progress,
                checks_completed=team_model.checks_completed,
                checks_total=team_model.checks_total,
            )
            assessment.teams.append(team)

        return assessment

    def _to_model(self, entity: Assessment) -> AssessmentModel:
        """Convert domain entity to database model."""
        return AssessmentModel(
            id=entity.id,
            target=entity.target,
            name=entity.name,
            status=entity.status.value,
            assessment_types=[t.value for t in entity.assessment_types],
            created_by=entity.created_by,
            metadata=entity.metadata,
            current_tool=entity.current_tool,
            estimated_duration=entity.estimated_duration,
            started_at=entity.started_at,
            completed_at=entity.completed_at,
        )

    async def create(self, assessment: Assessment) -> Assessment:
        """Create assessment in database."""
        model = self._to_model(assessment)
        self.session.add(model)
        await self.session.commit()
        await self.session.refresh(model)
        return assessment

    async def get_by_id(self, assessment_id: UUID) -> Optional[Assessment]:
        """Get assessment by ID."""
        result = await self.session.execute(
            select(AssessmentModel).where(AssessmentModel.id == assessment_id)
        )
        model = result.scalar_one_or_none()
        if not model:
            return None
        return self._to_entity(model)

    async def get_all(self, limit: int = 100, offset: int = 0) -> List[Assessment]:
        """Get all assessments with pagination."""
        result = await self.session.execute(
            select(AssessmentModel)
            .order_by(desc(AssessmentModel.created_at))
            .limit(limit)
            .offset(offset)
        )
        models = result.scalars().all()
        return [self._to_entity(m) for m in models]

    async def update(self, assessment: Assessment) -> Assessment:
        """Update assessment."""
        result = await self.session.execute(
            select(AssessmentModel).where(AssessmentModel.id == assessment.id)
        )
        model = result.scalar_one_or_none()
        if model:
            model.status = assessment.status.value
            model.current_tool = assessment.current_tool
            model.completed_at = assessment.completed_at
            await self.session.commit()
        return assessment

    async def delete(self, assessment_id: UUID) -> bool:
        """Delete assessment."""
        result = await self.session.execute(
            select(AssessmentModel).where(AssessmentModel.id == assessment_id)
        )
        model = result.scalar_one_or_none()
        if model:
            await self.session.delete(model)
            await self.session.commit()
            return True
        return False

    async def get_by_status(self, status: AssessmentStatus) -> List[Assessment]:
        """Get assessments by status."""
        result = await self.session.execute(
            select(AssessmentModel).where(AssessmentModel.status == status.value)
        )
        models = result.scalars().all()
        return [self._to_entity(m) for m in models]

    async def get_recent(self, limit: int = 10) -> List[Assessment]:
        """Get recent assessments."""
        result = await self.session.execute(
            select(AssessmentModel)
            .order_by(desc(AssessmentModel.created_at))
            .limit(limit)
        )
        models = result.scalars().all()
        return [self._to_entity(m) for m in models]


class PostgresFindingRepository(IFindingRepository):
    """PostgreSQL implementation of finding repository."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _to_entity(self, model: FindingModel) -> Finding:
        """Convert database model to domain entity."""
        finding = Finding(
            assessment_id=model.assessment_id,
            title=model.title,
            description=model.description,
            severity=SeverityLevel(model.severity),
            confidence=model.confidence,
            affected_team=Team(model.affected_team),
            finding_type=model.finding_type,
            cwe_id=model.cwe_id,
            owasp_category=model.owasp_category,
        )
        finding.id = model.id
        finding.business_impact = model.business_impact
        finding.tool_source = model.tool_source
        finding.created_at = model.created_at

        # Map recommendation
        if model.recommendation:
            finding.recommendation = Recommendation(**model.recommendation)

        # Map evidence
        for evidence_model in model.evidence:
            evidence = Evidence(
                tool=evidence_model.tool,
                raw_data=evidence_model.raw_data,
                extracted_value=evidence_model.extracted_value,
                screenshot_path=evidence_model.screenshot_path,
                request=evidence_model.request,
                response=evidence_model.response,
                timestamp=evidence_model.timestamp,
            )
            evidence.id = evidence_model.id
            finding.add_evidence(evidence)

        return finding

    def _to_model(self, entity: Finding) -> FindingModel:
        """Convert domain entity to database model."""
        return FindingModel(
            id=entity.id,
            assessment_id=entity.assessment_id,
            title=entity.title,
            description=entity.description,
            severity=entity.severity.value,
            confidence=entity.confidence,
            business_impact=entity.business_impact,
            affected_team=entity.affected_team.value,
            finding_type=entity.finding_type,
            cwe_id=entity.cwe_id,
            owasp_category=entity.owasp_category,
            recommendation=entity.recommendation.to_dict() if entity.recommendation else None,
            related_findings=[str(f) for f in entity.related_findings],
            tool_source=entity.tool_source,
        )

    async def create(self, finding: Finding) -> Finding:
        """Create finding in database."""
        model = self._to_model(finding)
        self.session.add(model)
        await self.session.commit()
        await self.session.refresh(model)
        return finding

    async def get_by_id(self, finding_id: UUID) -> Optional[Finding]:
        """Get finding by ID."""
        result = await self.session.execute(
            select(FindingModel).where(FindingModel.id == finding_id)
        )
        model = result.scalar_one_or_none()
        if not model:
            return None
        return self._to_entity(model)

    async def get_by_assessment(self, assessment_id: UUID) -> List[Finding]:
        """Get findings for assessment."""
        result = await self.session.execute(
            select(FindingModel)
            .where(FindingModel.assessment_id == assessment_id)
            .order_by(desc(FindingModel.severity), desc(FindingModel.confidence))
        )
        models = result.scalars().all()
        return [self._to_entity(m) for m in models]

    async def update(self, finding: Finding) -> Finding:
        """Update finding."""
        result = await self.session.execute(
            select(FindingModel).where(FindingModel.id == finding.id)
        )
        model = result.scalar_one_or_none()
        if model:
            model.business_impact = finding.business_impact
            await self.session.commit()
        return finding

    async def delete(self, finding_id: UUID) -> bool:
        """Delete finding."""
        result = await self.session.execute(
            select(FindingModel).where(FindingModel.id == finding_id)
        )
        model = result.scalar_one_or_none()
        if model:
            await self.session.delete(model)
            await self.session.commit()
            return True
        return False

    async def get_by_severity(self, assessment_id: UUID, severity: str) -> List[Finding]:
        """Get findings by severity."""
        result = await self.session.execute(
            select(FindingModel)
            .where(
                FindingModel.assessment_id == assessment_id,
                FindingModel.severity == severity,
            )
        )
        models = result.scalars().all()
        return [self._to_entity(m) for m in models]

    async def get_by_team(self, assessment_id: UUID, team: str) -> List[Finding]:
        """Get findings by team."""
        result = await self.session.execute(
            select(FindingModel)
            .where(
                FindingModel.assessment_id == assessment_id,
                FindingModel.affected_team == team,
            )
        )
        models = result.scalars().all()
        return [self._to_entity(m) for m in models]
