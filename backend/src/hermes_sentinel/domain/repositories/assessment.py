"""
Repository interfaces (Ports) - Abstract base classes for data access.
These define the contract that infrastructure implementations must follow.
"""

from abc import ABC, abstractmethod
from typing import List, Optional
from uuid import UUID

from ...domain.entities.assessment import Assessment, AssessmentStatus, Finding


class IAssessmentRepository(ABC):
    """Abstract repository for assessments."""

    @abstractmethod
    async def create(self, assessment: Assessment) -> Assessment:
        """Create a new assessment."""
        pass

    @abstractmethod
    async def get_by_id(self, assessment_id: UUID) -> Optional[Assessment]:
        """Get assessment by ID."""
        pass

    @abstractmethod
    async def get_all(self, limit: int = 100, offset: int = 0) -> List[Assessment]:
        """Get all assessments with pagination."""
        pass

    @abstractmethod
    async def update(self, assessment: Assessment) -> Assessment:
        """Update an assessment."""
        pass

    @abstractmethod
    async def delete(self, assessment_id: UUID) -> bool:
        """Delete an assessment."""
        pass

    @abstractmethod
    async def get_by_status(self, status: AssessmentStatus) -> List[Assessment]:
        """Get assessments by status."""
        pass

    @abstractmethod
    async def get_recent(self, limit: int = 10) -> List[Assessment]:
        """Get most recent assessments."""
        pass


class IFindingRepository(ABC):
    """Abstract repository for findings."""

    @abstractmethod
    async def create(self, finding: Finding) -> Finding:
        """Create a new finding."""
        pass

    @abstractmethod
    async def get_by_id(self, finding_id: UUID) -> Optional[Finding]:
        """Get finding by ID."""
        pass

    @abstractmethod
    async def get_by_assessment(self, assessment_id: UUID) -> List[Finding]:
        """Get all findings for an assessment."""
        pass

    @abstractmethod
    async def update(self, finding: Finding) -> Finding:
        """Update a finding."""
        pass

    @abstractmethod
    async def delete(self, finding_id: UUID) -> bool:
        """Delete a finding."""
        pass

    @abstractmethod
    async def get_by_severity(self, assessment_id: UUID, severity: str) -> List[Finding]:
        """Get findings filtered by severity."""
        pass

    @abstractmethod
    async def get_by_team(self, assessment_id: UUID, team: str) -> List[Finding]:
        """Get findings filtered by team."""
        pass
