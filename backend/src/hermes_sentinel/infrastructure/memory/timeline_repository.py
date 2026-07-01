"""
SQLAlchemy Implementation of AssessmentTimeline Repository.
"""

from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Type
from uuid import UUID
import statistics

from sqlalchemy import select, desc, func, and_, update
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession

from hermes_sentinel.domain.entities.assessment_timeline import (
    AssessmentTimeline,
    AssessmentPhaseInstance,
    RegressionDetection,
    PhaseEvent,
)
from hermes_sentinel.domain.value_objects.assessment_phases import (
    AssessmentPhase,
    AssessmentTimelineSnapshot,
    PhaseMetrics,
    PhaseStatus,
)
from hermes_sentinel.domain.repositories.assessment_timeline_repository import AssessmentTimelineRepository
from hermes_sentinel.infrastructure.memory.models import (
    AssessmentTimelineModel,
    TimelinePhaseSnapshotModel,
    TimelineRegressionModel,
    TimelineHistoryModel,
    PhaseDurationStatisticsModel,
)


class SQLAlchemyAssessmentTimelineRepository(AssessmentTimelineRepository):
    """
    SQLAlchemy implementation of AssessmentTimeline repository.
    Provides persistence and querying for assessment timelines.
    """

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _to_domain(self, db_timeline: AssessmentTimelineModel) -> AssessmentTimeline:
        """Convert database model to domain entity."""
        timeline = AssessmentTimeline(
            assessment_id=db_timeline.assessment_id,
            created_at=db_timeline.created_at,
            updated_at=db_timeline.updated_at,
            metadata=db_timeline.metadata or {},
        )

        if db_timeline.current_phase:
            timeline.current_phase = AssessmentPhase(db_timeline.current_phase)

        # Load phase data from latest snapshots
        for db_snapshot in db_timeline.phase_snapshots:
            phase = AssessmentPhase(db_snapshot.phase)
            instance = AssessmentPhaseInstance(
                phase=phase,
                status=PhaseStatus(db_snapshot.status),
                started_at=db_snapshot.started_at,
                completed_at=db_snapshot.completed_at,
            )
            # Load events
            for event_data in db_snapshot.events or []:
                instance.events.append(PhaseEvent(
                    phase=phase,
                    event_type=event_data.get("event_type", ""),
                    timestamp=datetime.fromisoformat(event_data.get("timestamp", "")) if event_data.get("timestamp") else datetime.utcnow(),
                    details=event_data.get("details", {}),
                ))
            instance.metrics = db_snapshot.metrics or {}
            instance.warnings = db_snapshot.flags or []
            timeline.phases[phase] = instance

        # Load regressions
        for db_regression in db_timeline.reggressions:
            timeline.regressions.append(RegressionDetection(
                regression_id=db_regression.id,
                detected_at=db_regression.detected_at,
                metric_name=db_regression.metric_name,
                baseline_value=db_regression.baseline_value,
                current_value=db_regression.current_value,
                deviation_percentage=db_regression.deviation_percentage,
                severity=db_regression.severity,
                description=db_regression.description or "",
                phase=AssessmentPhase(db_regression.phase) if db_regression.phase else None,
                is_acknowledged=db_regression.is_acknowledged,
                acknowledged_at=db_regression.acknowledged_at,
                acknowledged_by=db_regression.acknowledged_by,
            ))

        return timeline

    def _to_db_model(self, timeline: AssessmentTimeline) -> AssessmentTimelineModel:
        """Convert domain entity to database model."""
        return AssessmentTimelineModel(
            assessment_id=timeline.assessment_id,
            current_phase=timeline.current_phase.value if timeline.current_phase else None,
            created_at=timeline.created_at,
            updated_at=timeline.updated_at,
            metadata=timeline.metadata,
        )

    async def get_by_assessment_id(self, assessment_id: UUID) -> Optional[AssessmentTimeline]:
        """Retrieve a timeline by assessment ID."""
        result = await self.session.execute(
            select(AssessmentTimelineModel)
            .where(AssessmentTimelineModel.assessment_id == assessment_id)
            .options(
                selectinload(AssessmentTimelineModel.phase_snapshots),
                selectinload(AssessmentTimelineModel.regressions)
            )
        )
        db_timeline = result.scalar_one_or_none()
        return self._to_domain(db_timeline) if db_timeline else None

    async def create(self, timeline: AssessmentTimeline) -> AssessmentTimeline:
        """Create a new timeline."""
        db_timeline = self._to_db_model(timeline)
        self.session.add(db_timeline)
        await self.session.flush()

        # Create initial phase snapshots
        for phase, instance in timeline.phases.items():
            snapshot = TimelinePhaseSnapshotModel(
                timeline_id=db_timeline.id,
                assessment_id=timeline.assessment_id,
                phase=instance.phase.value,
                status=instance.status.value,
                started_at=instance.started_at,
                completed_at=instance.completed_at,
                duration_seconds=instance.duration_seconds,
                findings_count=instance.metrics.get("findings_count", 0),
                metrics=instance.metrics,
                events=[e.to_dict() for e in instance.events],
            )
            self.session.add(snapshot)

        await self.session.commit()
        return timeline

    async def update(self, timeline: AssessmentTimeline) -> AssessmentTimeline:
        """Update an existing timeline."""
        result = await self.session.execute(
            select(AssessmentTimelineModel)
            .where(AssessmentTimelineModel.assessment_id == timeline.assessment_id)
        )
        db_timeline = result.scalar_one_or_none()

        if db_timeline:
            db_timeline.current_phase = timeline.current_phase.value if timeline.current_phase else None
            db_timeline.updated_at = timeline.updated_at
            db_timeline.metadata = timeline.metadata
            await self.session.merge(db_timeline)

        await self.session.commit()
        return timeline

    async def save_phase(
        self,
        assessment_id: UUID,
        phase: AssessmentPhase,
        phase_instance: AssessmentPhaseInstance
    ) -> None:
        """Save a phase instance update."""
        # Get timeline record
        result = await self.session.execute(
            select(AssessmentTimelineModel)
            .where(AssessmentTimelineModel.assessment_id == assessment_id)
        )
        db_timeline = result.scalar_one_or_none()

        if not db_timeline:
            # Create if doesn't exist
            await self.create(AssessmentTimeline(
                assessment_id=assessment_id,
                phases={p: AssessmentPhaseInstance(p) for p in AssessmentPhase}
            ))
            result = await self.session.execute(
                select(AssessmentTimelineModel)
                .where(AssessmentTimelineModel.assessment_id == assessment_id)
            )
            db_timeline = result.scalar_one()

        # Create snapshot
        snapshot = TimelinePhaseSnapshotModel(
            timeline_id=db_timeline.id,
            assessment_id=assessment_id,
            phase=phase_instance.phase.value,
            status=phase_instance.status.value,
            started_at=phase_instance.started_at,
            completed_at=phase_instance.completed_at,
            duration_seconds=phase_instance.duration_seconds,
            findings_count=phase_instance.metrics.get("findings_count", 0),
            issues_count=len(phase_instance.warnings),
            flags=phase_instance.warnings + phase_instance.blockers,
            metrics=phase_instance.metrics,
            events=[e.to_dict() for e in phase_instance.events],
        )
        self.session.add(snapshot)
        await self.session.commit()

    async def save_snapshot(self, snapshot: AssessmentTimelineSnapshot) -> None:
        """Save a timeline snapshot."""
        db_snapshot = TimelineHistoryModel(
            assessment_id=snapshot.assessment_id,
            snapshot_timestamp=snapshot.timestamp,
            current_phase=snapshot.current_phase.value if snapshot.current_phase else None,
            progress_percentage=snapshot.overall_progress,
            phases_data={p.phase.value: p.to_dict() for p in snapshot.phases},
            blockers=snapshot.blockers,
            metadata=snapshot.metadata,
        )
        self.session.add(db_snapshot)
        await self.session.commit()

    async def get_snapshots(
        self,
        assessment_id: UUID,
        limit: int = 100
    ) -> List[AssessmentTimelineSnapshot]:
        """Get historical snapshots for an assessment."""
        result = await self.session.execute(
            select(TimelineHistoryModel)
            .where(TimelineHistoryModel.assessment_id == assessment_id)
            .order_by(desc(TimelineHistoryModel.snapshot_timestamp))
            .limit(limit)
        )

        snapshots = []
        for db_snapshot in result.scalars():
            phase_metrics = []
            for phase_data in db_snapshot.phases_data.values():
                phase_metrics.append(PhaseMetrics(
                    phase=AssessmentPhase(phase_data["phase"]),
                    status=PhaseStatus(phase_data["status"]),
                    started_at=datetime.fromisoformat(phase_data["started_at"]) if phase_data.get("started_at") else None,
                    completed_at=datetime.fromisoformat(phase_data["completed_at"]) if phase_data.get("completed_at") else None,
                    duration_seconds=phase_data.get("duration_seconds"),
                    findings_count=phase_data.get("findings_count", 0),
                    issues_count=phase_data.get("issues_count", 0),
                    flags=phase_data.get("flags", []),
                ))

            snapshots.append(AssessmentTimelineSnapshot(
                assessment_id=db_snapshot.assessment_id,
                timestamp=db_snapshot.snapshot_timestamp,
                current_phase=AssessmentPhase(db_snapshot.current_phase) if db_snapshot.current_phase else None,
                phases=phase_metrics,
                overall_progress=db_snapshot.progress_percentage,
                blockers=db_snapshot.blockers,
                metadata=db_snapshot.metadata,
            ))

        return snapshots

    async def save_regression(
        self,
        assessment_id: UUID,
        regression: RegressionDetection
    ) -> None:
        """Save a regression detection."""
        result = await self.session.execute(
            select(AssessmentTimelineModel)
            .where(AssessmentTimelineModel.assessment_id == assessment_id)
        )
        db_timeline = result.scalar_one_or_none()

        if db_timeline:
            db_regression = TimelineRegressionModel(
                timeline_id=db_timeline.id,
                assessment_id=assessment_id,
                id=regression.regression_id,
                detected_at=regression.detected_at,
                metric_name=regression.metric_name,
                baseline_value=regression.baseline_value,
                current_value=regression.current_value,
                deviation_percentage=regression.deviation_percentage,
                severity=regression.severity,
                description=regression.description,
                phase=regression.phase.value if regression.phase else None,
                is_acknowledged=regression.is_acknowledged,
                acknowledged_at=regression.acknowledged_at,
                acknowledged_by=regression.acknowledged_by,
            )
            self.session.add(db_regression)
            await self.session.commit()

    async def get_regressions(
        self,
        assessment_id: UUID,
        include_acknowledged: bool = False
    ) -> List[RegressionDetection]:
        """Get regressions for an assessment."""
        query = select(TimelineRegressionModel).where(
            TimelineRegressionModel.assessment_id == assessment_id
        )

        if not include_acknowledged:
            query = query.where(TimelineRegressionModel.is_acknowledged == False)

        result = await self.session.execute(query)

        regressions = []
        for db_reg in result.scalars():
            regressions.append(RegressionDetection(
                regression_id=db_reg.id,
                detected_at=db_reg.detected_at,
                metric_name=db_reg.metric_name,
                baseline_value=db_reg.baseline_value,
                current_value=db_reg.current_value,
                deviation_percentage=db_reg.deviation_percentage,
                severity=db_reg.severity,
                description=db_reg.description or "",
                phase=AssessmentPhase(db_reg.phase) if db_reg.phase else None,
                is_acknowledged=db_reg.is_acknowledged,
                acknowledged_at=db_reg.acknowledged_at,
                acknowledged_by=db_reg.acknowledged_by,
            ))

        return regressions

    async def acknowledge_regression(
        self,
        assessment_id: UUID,
        regression_id: UUID,
        user: str
    ) -> None:
        """Acknowledge a regression."""
        await self.session.execute(
            update(TimelineRegressionModel)
            .where(
                TimelineRegressionModel.id == regression_id,
                TimelineRegressionModel.assessment_id == assessment_id
            )
            .values(
                is_acknowledged=True,
                acknowledged_at=datetime.utcnow(),
                acknowledged_by=user
            )
        )
        await self.session.commit()

    async def get_timelines_by_date_range(
        self,
        start: datetime,
        end: datetime,
        limit: int = 100
    ) -> List[AssessmentTimeline]:
        """Get timelines within a date range."""
        result = await self.session.execute(
            select(AssessmentTimelineModel)
            .where(
                and_(
                    AssessmentTimelineModel.created_at >= start,
                    AssessmentTimelineModel.created_at <= end
                )
            )
            .order_by(desc(AssessmentTimelineModel.created_at))
            .limit(limit)
        )

        return [self._to_domain(t) for t in result.scalars()]

    async def get_phase_duration_statistics(
        self,
        phase: Optional[AssessmentPhase] = None,
        days: int = 30
    ) -> Dict[str, Any]:
        """Get statistical data about phase durations."""
        cutoff = datetime.utcnow() - timedelta(days=days)

        query = select(TimelinePhaseSnapshotModel).where(
            and_(
                TimelinePhaseSnapshotModel.completed_at >= cutoff,
                TimelinePhaseSnapshotModel.duration_seconds.is_not(None)
            )
        )

        if phase:
            query = query.where(TimelinePhaseSnapshotModel.phase == phase.value)

        result = await self.session.execute(query)
        snapshots = result.scalars().all()

        if not snapshots:
            return {
                "count": 0,
                "mean": None,
                "median": None,
                "std": None,
                "min": None,
                "max": None,
                "p90": None,
                "p95": None,
            }

        durations = [s.duration_seconds for s in snapshots if s.duration_seconds is not None]

        if not durations:
            return {
                "count": 0,
                "mean": None,
                "median": None,
                "std": None,
                "min": None,
                "max": None,
                "p90": None,
                "p95": None,
            }

        durations.sort()
        n = len(durations)

        # Calculate percentiles
        def percentile(data, p):
            k = (len(data) - 1) * p / 100
            f = int(k) if k == int(k) else int(k)
            c = f + 1
            if c >= len(data):
                return data[-1]
            return data[f] + (k - f) * (data[c] - data[f])

        stats = {
            "count": n,
            "mean": statistics.mean(durations),
            "median": statistics.median(durations),
        }

        if n >= 2:
            stats["std"] = statistics.stdev(durations)
        else:
            stats["std"] = 0.0

        if n >= 2:
            stats["min"] = min(durations)
            stats["max"] = max(durations)
            stats["p90"] = percentile(durations, 90)
            stats["p95"] = percentile(durations, 95)
        else:
            stats["min"] = durations[0]
            stats["max"] = durations[0]
            stats["p90"] = durations[0]
            stats["p95"] = durations[0]

        # Store computed statistics
        for phase_name in set(s.phase for s in snapshots):
            phase_durations = [
                s.duration_seconds for s in snapshots
                if s.phase == phase_name and s.duration_seconds is not None
            ]
            if phase_durations:
                phase_durations.sort()
                stats_model = PhaseDurationStatisticsModel(
                    phase=phase_name,
                    time_window_days=days,
                    count=len(phase_durations),
                    mean_duration=statistics.mean(phase_durations),
                    median_duration=statistics.median(phase_durations),
                    std_dev=statistics.stdev(phase_durations) if len(phase_durations) >= 2 else 0.0,
                    min_duration=min(phase_durations),
                    max_duration=max(phase_durations),
                    p90=percentile(phase_durations, 90),
                    p95=percentile(phase_durations, 95),
                )
                self.session.add(stats_model)

        await self.session.commit()
        return stats

    async def delete(self, assessment_id: UUID) -> bool:
        """Delete a timeline and all associated data."""
        result = await self.session.execute(
            select(AssessmentTimelineModel)
            .where(AssessmentTimelineModel.assessment_id == assessment_id)
        )
        db_timeline = result.scalar_one_or_none()

        if db_timeline:
            await self.session.delete(db_timeline)
            await self.session.commit()
            return True

        return False
