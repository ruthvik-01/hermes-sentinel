"""
Database Models for Assessment Timeline and Memory Layer.
Time-series and historical tracking for assessment phases.
"""

from datetime import datetime
from typing import Optional, List
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Boolean,
)
from sqlalchemy.dialects.postgresql import UUID as PGUUID, ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship

from hermes_sentinel.infrastructure.database.models import Base


class AssessmentTimelineModel(Base):
    """
    Database model for assessment timelines.
    Stores the current state of an assessment timeline.
    """

    __tablename__ = "assessment_timelines"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    assessment_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        unique=True,
        index=True,
        nullable=False
    )
    current_phase: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow,
        onupdate=datetime.utcnow
    )
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)

    # Relationships
    phase_snapshots: Mapped[List["TimelinePhaseSnapshotModel"]] = relationship(
        back_populates="timeline",
        cascade="all, delete-orphan",
        lazy="dynamic"
    )
    regressions: Mapped[List["TimelineRegressionModel"]] = relationship(
        back_populates="timeline",
        cascade="all, delete-orphan",
        lazy="dynamic"
    )


class TimelinePhaseSnapshotModel(Base):
    """
    Database model for storing phase snapshots.
    Captures the state of a phase at a specific point in time.
    """

    __tablename__ = "timeline_phase_snapshots"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    timeline_id: Mapped[UUID] = mapped_column(
        ForeignKey("assessment_timelines.id", ondelete="CASCADE"),
        index=True,
        nullable=False
    )
    assessment_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        index=True,
        nullable=False
    )
    phase: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(50), nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    issues_count: Mapped[int] = mapped_column(Integer, default=0)
    flags: Mapped[List[str]] = mapped_column(ARRAY(String), default=list)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    events: Mapped[list] = mapped_column(JSON, default=list)  # List of phase events
    snapshot_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow,
        index=True
    )

    # Relationships
    timeline: Mapped["AssessmentTimelineModel"] = relationship(back_populates="phase_snapshots")

    __table_args__ = (
        Index(
            "ix_phase_snapshot_assessment_phase",
            "assessment_id",
            "phase"
        ),
        Index(
            "ix_phase_snapshot_timestamp",
            "snapshot_at",
        ),
    )


class TimelineRegressionModel(Base):
    """
    Database model for storing regression detections.
    Tracks metrics that have regressed compared to baseline.
    """

    __tablename__ = "timeline_regressions"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    timeline_id: Mapped[UUID] = mapped_column(
        ForeignKey("assessment_timelines.id", ondelete="CASCADE"),
        index=True,
        nullable=False
    )
    assessment_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        index=True,
        nullable=False
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow,
        index=True
    )
    metric_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    baseline_value: Mapped[float] = mapped_column(Float, nullable=False)
    current_value: Mapped[float] = mapped_column(Float, nullable=False)
    deviation_percentage: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    phase: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    is_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)

    # Relationships
    timeline: Mapped["AssessmentTimelineModel"] = relationship(back_populates="regressions")

    __table_args__ = (
        Index(
            "ix_regression_assessment_ack",
            "assessment_id",
            "is_acknowledged"
        ),
        Index(
            "ix_regression_severity",
            "severity",
            "detected_at"
        ),
    )


class TimelineHistoryModel(Base):
    """
    Database model for storing complete timeline history.
    Captures full snapshots of the assessment timeline at key points.
    """

    __tablename__ = "timeline_history"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    assessment_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        index=True,
        nullable=False
    )
    snapshot_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow,
        index=True
    )
    current_phase: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    progress_percentage: Mapped[float] = mapped_column(Float, default=0.0)
    phases_data: Mapped[dict] = mapped_column(JSON, default=dict)  # Full phases state
    total_duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    blockers: Mapped[List[str]] = mapped_column(ARRAY(String), default=list)
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)

    __table_args__ = (
        Index(
            "ix_timeline_history_assessment_time",
            "assessment_id",
            "snapshot_timestamp"
        ),
    )


class PhaseDurationStatisticsModel(Base):
    """
    Pre-computed statistics for phase durations.
    Used for trend analysis and regression detection.
    """

    __tablename__ = "phase_duration_statistics"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    phase: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow,
        index=True
    )
    time_window_days: Mapped[int] = mapped_column(Integer, default=30)
    # Statistics
    count: Mapped[int] = mapped_column(Integer, default=0)
    mean_duration: Mapped[float] = mapped_column(Float, default=0.0)
    median_duration: Mapped[float] = mapped_column(Float, default=0.0)
    std_dev: Mapped[float] = mapped_column(Float, default=0.0)
    min_duration: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    max_duration: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    p25: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    p75: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    p90: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    p95: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    p99: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    # Trend
    trend_direction: Mapped[str] = mapped_column(String(50), default="stable")
    trend_slope: Mapped[float] = mapped_column(Float, default=0.0)

    __table_args__ = (
        Index(
            "ix_phase_stats_phase_time",
            "phase",
            "computed_at"
        ),
    )


class AssessmentTrendModel(Base):
    """
    Time-series data for assessment trends.
    Tracks metrics over time for trend detection.
    """

    __tablename__ = "assessment_trends"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    assessment_id: Mapped[Optional[UUID]] = mapped_column(
        PGUUID(as_uuid=True),
        nullable=True,
        index=True
    )
    metric_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    value: Mapped[float] = mapped_column(Float, nullable=False)
    # Scope identifiers
    scope_type: Mapped[str] = mapped_column(String(50), default="assessment")  # assessment, phase, global
    scope_id: Mapped[Optional[UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    granularity: Mapped[str] = mapped_column(String(20), default="raw")  # raw, hourly, daily
    # Metadata
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    tags: Mapped[List[str]] = mapped_column(ARRAY(String), default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )

    __table_args__ = (
        Index(
            "ix_assessment_trend_time_scope",
            "timestamp",
            "scope_type",
            "scope_id"
        ),
        Index(
            "ix_assessment_trend_metric_time",
            "metric_type",
            "timestamp"
        ),
    )
