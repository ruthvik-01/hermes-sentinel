"""
Assessment Timeline Repository Interface - Defines the contract for timeline persistence.
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, Any, List, Optional
from uuid import UUID

from hermes_sentinel.domain.entities.assessment_timeline import (
    AssessmentTimeline,
    AssessmentPhaseInstance,
    RegressionDetection,
    PhaseEvent,
)
from hermes_sentinel.domain.value_objects.assessment_phases import (
    AssessmentPhase,
    AssessmentTimelineSnapshot,
)


class AssessmentTimelineRepository(ABC):
    """
    Repository interface for AssessmentTimeline persistence.
    
    This defines the contract that any persistence implementation must fulfill.
    Implementations could use SQL databases, NoSQL databases, or in-memory storage.
    """

    @abstractmethod
    async def get_by_assessment_id(self, assessment_id: UUID) -> Optional[AssessmentTimeline]:
        """
        Retrieve a timeline by assessment ID.
        
        Args:
            assessment_id: The unique identifier of the assessment
            
        Returns:
            The timeline if found, None otherwise
        """
        pass

    @abstractmethod
    async def create(self, timeline: AssessmentTimeline) -> AssessmentTimeline:
        """
        Create a new timeline.
        
        Args:
            timeline: The timeline entity to persist
            
        Returns:
            The created timeline
        """
        pass

    @abstractmethod
    async def update(self, timeline: AssessmentTimeline) -> AssessmentTimeline:
        """
        Update an existing timeline.
        
        Args:
            timeline: The timeline entity to update
            
        Returns:
            The updated timeline
        """
        pass

    @abstractmethod
    async def save_phase(self, assessment_id: UUID, phase: AssessmentPhase, phase_instance: AssessmentPhaseInstance) -> None:
        """
        Save a phase instance update.
        
        Args:
            assessment_id: The assessment ID
            phase: The phase being updated
            phase_instance: The phase instance data
        """
        pass

    @abstractmethod
    async def save_snapshot(self, snapshot: AssessmentTimelineSnapshot) -> None:
        """
        Save a timeline snapshot.
        
        Args:
            snapshot: The snapshot to save
        """
        pass

    @abstractmethod
    async def get_snapshots(self, assessment_id: UUID, limit: int = 100) -> List[AssessmentTimelineSnapshot]:
        """
        Get historical snapshots for an assessment.
        
        Args:
            assessment_id: The assessment ID
            limit: Maximum number of snapshots to return
            
        Returns:
            List of snapshots
        """
        pass

    @abstractmethod
    async def save_regression(self, assessment_id: UUID, regression: RegressionDetection) -> None:
        """
        Save a regression detection.
        
        Args:
            assessment_id: The assessment ID
            regression: The regression to save
        """
        pass

    @abstractmethod
    async def get_regressions(
        self,
        assessment_id: UUID,
        include_acknowledged: bool = False
    ) -> List[RegressionDetection]:
        """
        Get regressions for an assessment.
        
        Args:
            assessment_id: The assessment ID
            include_acknowledged: Whether to include acknowledged regressions
            
        Returns:
            List of regressions
        """
        pass

    @abstractmethod
    async def acknowledge_regression(
        self,
        assessment_id: UUID,
        regression_id: UUID,
        user: str
    ) -> None:
        """
        Acknowledge a regression.
        
        Args:
            assessment_id: The assessment ID
            regression_id: The regression ID
            user: The user acknowledging
        """
        pass

    @abstractmethod
    async def get_timelines_by_date_range(
        self,
        start: datetime,
        end: datetime,
        limit: int = 100
    ) -> List[AssessmentTimeline]:
        """
        Get timelines within a date range.
        
        Args:
            start: Start date
            end: End date
            limit: Maximum number to return
            
        Returns:
            List of timelines
        """
        pass

    @abstractmethod
    async def get_phase_duration_statistics(
        self,
        phase: Optional[AssessmentPhase] = None,
        days: int = 30
    ) -> Dict[str, Any]:
        """
        Get statistical data about phase durations.
        
        Args:
            phase: Optional specific phase to analyze
            days: Number of days to look back
            
        Returns:
            Statistics dictionary
        """
        pass

    @abstractmethod
    async def delete(self, assessment_id: UUID) -> bool:
        """
        Delete a timeline and all associated data.
        
        Args:
            assessment_id: The assessment ID to delete
            
        Returns:
            True if deleted, False otherwise
        """
        pass
