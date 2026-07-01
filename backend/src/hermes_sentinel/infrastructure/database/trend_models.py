"""Database models for time-series and trend analysis."""

from datetime import datetime
from typing import Optional
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import UUID as PGUUID, ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from hermes_sentinel.infrastructure.database.models import Base


class RiskTimeSeriesModel(Base):
    """Time-series data for risk metrics."""
    
    __tablename__ = "risk_time_series"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    metric_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True
    )  # e.g., "risk_count", "avg_score", "critical_count"
    value: Mapped[float] = mapped_column(Float, nullable=False)
    
    # Scope identifiers
    scope_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="global"
    )  # "global", "register", "asset", "team"
    scope_id: Mapped[Optional[UUID]] = mapped_column(
        PGUUID(as_uuid=True),
        nullable=True,
        index=True
    )
    
    # Granularity
    granularity: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="hourly"
    )  # "raw", "hourly", "daily", "weekly", "monthly"
    
    # Additional metadata
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    tags: Mapped[Optional[list]] = mapped_column(ARRAY(String), default=list)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )
    
    # Composite indexes for time-series queries
    __table_args__ = (
        Index(
            "ix_risk_ts_timestamp_scope",
            "timestamp",
            "scope_type",
            "scope_id"
        ),
        Index(
            "ix_risk_ts_metric_timestamp",
            "metric_type",
            "timestamp"
        ),
    )


class FindingTimeSeriesModel(Base):
    """Time-series data for finding metrics."""
    
    __tablename__ = "finding_time_series"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    metric_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True
    )  # "finding_count", "severity_critical", etc.
    value: Mapped[float] = mapped_column(Float, nullable=False)
    
    scope_type: Mapped[str] = mapped_column(String(50), nullable=False, default="global")
    scope_id: Mapped[Optional[UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    granularity: Mapped[str] = mapped_column(String(20), nullable=False, default="hourly")
    
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )
    
    __table_args__ = (
        Index(
            "ix_finding_ts_metric_timestamp",
            "metric_type",
            "timestamp"
        ),
    )


class RemediationTimeSeriesModel(Base):
    """Time-series data for remediation metrics (MTTR tracking)."""
    
    __tablename__ = "remediation_time_series"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    
    metric_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )  # "mttr_mean", "mttr_median", "resolved_count"
    value: Mapped[float] = mapped_column(Float, nullable=False)
    
    # Scope
    severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    scope_type: Mapped[str] = mapped_column(String(50), nullable=False, default="global")
    scope_id: Mapped[Optional[UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )
    
    __table_args__ = (
        Index(
            "ix_remediation_ts_severity_timestamp",
            "severity",
            "timestamp"
        ),
    )


class VelocityMetricsModel(Base):
    """Risk velocity metrics storage."""
    
    __tablename__ = "velocity_metrics"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    calculated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    
    time_window_days: Mapped[int] = mapped_column(Integer, default=30)
    cumulative_velocity: Mapped[float] = mapped_column(Float, nullable=False)
    trend_direction: Mapped[str] = mapped_column(String(50), nullable=False)
    
    # Detail breakdown
    velocity_by_severity: Mapped[dict] = mapped_column(JSON, default=dict)
    velocity_by_category: Mapped[dict] = mapped_column(JSON, default=dict)
    
    scope_type: Mapped[str] = mapped_column(String(50), nullable=False, default="global")
    scope_id: Mapped[Optional[UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )


class PredictiveScoreModel(Base):
    """Predictive risk scores storage."""
    
    __tablename__ = "predictive_scores"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    calculated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    
    metric_name: Mapped[str] = mapped_column(String(100), nullable=False)
    current_score: Mapped[float] = mapped_column(Float, nullable=False)
    predicted_7d: Mapped[float] = mapped_column(Float, nullable=False)
    predicted_30d: Mapped[float] = mapped_column(Float, nullable=False)
    predicted_90d: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_lower: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_upper: Mapped[float] = mapped_column(Float, nullable=False)
    
    prediction_model: Mapped[str] = mapped_column(String(100), nullable=False)
    model_inputs: Mapped[dict] = mapped_column(JSON, default=dict)
    
    scope_type: Mapped[str] = mapped_column(String(50), nullable=False, default="global")
    scope_id: Mapped[Optional[UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )


class ComparativeMetricsModel(Base):
    """Period-over-period comparative metrics."""
    
    __tablename__ = "comparative_metrics"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    calculated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    
    comparison_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )  # "week_over_week", "month_over_month", etc.
    
    current_period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    current_period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    previous_period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    previous_period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    
    current_metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    previous_metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    absolute_changes: Mapped[dict] = mapped_column(JSON, default=dict)
    percentage_changes: Mapped[dict] = mapped_column(JSON, default=dict)
    
    significant_changes: Mapped[dict] = mapped_column(JSON, default=dict)
    
    scope_type: Mapped[str] = mapped_column(String(50), nullable=False, default="global")
    scope_id: Mapped[Optional[UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )


class DataRetentionPolicyModel(Base):
    """Data retention policies for time-series data."""
    
    __tablename__ = "data_retention_policies"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    
    metric_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        unique=True
    )  # "risk_metrics", "finding_metrics", etc.
    
    # Retention periods (days)
    raw_retention_days: Mapped[int] = mapped_column(Integer, default=30)
    hourly_retention_days: Mapped[int] = mapped_column(Integer, default=90)
    daily_retention_days: Mapped[int] = mapped_column(Integer, default=365)
    weekly_retention_days: Mapped[int] = mapped_column(Integer, default=730)
    monthly_retention_days: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    
    # Aggregation settings for archival
    aggregation_function: Mapped[str] = mapped_column(
        String(20),
        default="avg"
    )  # "avg", "sum", "max", "min"
    
    is_active: Mapped[bool] = mapped_column(default=True)
    last_cleanup_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow,
        onupdate=datetime.utcnow
    )


class TrendAnomalyModel(Base):
    """Detected anomalies in risk trends."""
    
    __tablename__ = "trend_anomalies"
    
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )
    
    metric_type: Mapped[str] = mapped_column(String(100), nullable=False)
    anomaly_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )  # "spike", "dip", "outlier", "trend_break"
    
    expected_value: Mapped[float] = mapped_column(Float, nullable=False)
    actual_value: Mapped[float] = mapped_column(Float, nullable=False)
    deviation_percentage: Mapped[float] = mapped_column(Float, nullable=False)
    
    scope_type: Mapped[str] = mapped_column(String(50), nullable=False, default="global")
    scope_id: Mapped[Optional[UUID]] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    
    is_acknowledged: Mapped[bool] = mapped_column(default=False)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(255))
    
    metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow
    )
