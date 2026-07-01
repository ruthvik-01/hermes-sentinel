"""Time-series storage for trend analysis.

PostgreSQL-backed time-series storage with:
- Risk score history tracking
- Finding count over time
- Data retention policy implementation
- Efficient time-series queries with indexes
"""

from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any, Tuple, Union
from uuid import UUID, uuid4

from sqlalchemy import (
    select, insert, delete, update, and_, or_, func, desc, asc,
    text, between, Index
)
from sqlalchemy.dialects.postgresql import (
    insert as pg_insert, UUID as PGUUID
)

from hermes_sentinel.infrastructure.database.trend_models import (
    RiskTimeSeriesModel,
    FindingTimeSeriesModel,
    RemediationTimeSeriesModel,
    DataRetentionPolicyModel,
)


class TimeSeriesStorage:
    """PostgreSQL time-series storage manager.
    
    Provides efficient storage and retrieval of time-series data
    for risk metrics, findings, and remediation statistics.
    """
    
    def __init__(self, db_session):
        self.session = db_session
    
    # ============================================================
    # Risk Score History
    # ============================================================
    
    async def record_risk_score_history(
        self,
        metric_type: str,
        value: float,
        timestamp: Optional[datetime] = None,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None,
        granularity: str = "hourly",
        metadata: Optional[Dict[str, Any]] = None
    ) -> RiskTimeSeriesModel:
        """Record a risk score data point.
        
        Args:
            metric_type: Type of metric (e.g., "critical_risk_count")
            value: Metric value
            timestamp: When measured (defaults to now)
            scope_type: Scope type (global, register, asset, team)
            scope_id: Optional scope ID
            granularity: Data granularity (raw, hourly, daily, weekly, monthly)
            metadata: Additional JSON metadata
        """
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        point = RiskTimeSeriesModel(
            id=uuid4(),
            timestamp=timestamp,
            metric_type=metric_type,
            value=float(value),
            scope_type=scope_type,
            scope_id=scope_id,
            granularity=granularity,
            metadata=metadata or {},
            tags=[]
        )
        
        self.session.add(point)
        await self.session.commit()
        return point
    
    async def get_risk_score_history(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: Optional[datetime] = None,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None,
        granularity: Optional[str] = None,
        limit: Optional[int] = None
    ) -> List[RiskTimeSeriesModel]:
        """Get risk score history for a time range.
        
        Uses time-series indexes for efficient queries.
        """
        if end_time is None:
            end_time = datetime.utcnow()
        
        query = select(RiskTimeSeriesModel).where(
            and_(
                RiskTimeSeriesModel.metric_type == metric_type,
                RiskTimeSeriesModel.timestamp >= start_time,
                RiskTimeSeriesModel.timestamp <= end_time,
                RiskTimeSeriesModel.scope_type == scope_type
            )
        ).order_by(asc(RiskTimeSeriesModel.timestamp))
        
        if scope_id:
            query = query.where(RiskTimeSeriesModel.scope_id == scope_id)
        
        if granularity:
            query = query.where(RiskTimeSeriesModel.granularity == granularity)
        
        if limit:
            query = query.limit(limit)
        
        result = await self.session.execute(query)
        return result.scalars().all()
    
    async def get_latest_risk_score(
        self,
        metric_type: str,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None
    ) -> Optional[RiskTimeSeriesModel]:
        """Get most recent risk score value."""
        query = select(RiskTimeSeriesModel).where(
            and_(
                RiskTimeSeriesModel.metric_type == metric_type,
                RiskTimeSeriesModel.scope_type == scope_type
            )
        ).order_by(desc(RiskTimeSeriesModel.timestamp)).limit(1)
        
        if scope_id:
            query = query.where(RiskTimeSeriesModel.scope_id == scope_id)
        
        result = await self.session.execute(query)
        return result.scalar_one_or_none()
    
    # ============================================================
    # Finding Count Over Time
    # ============================================================
    
    async def record_finding_count(
        self,
        metric_type: str,
        value: float,
        timestamp: Optional[datetime] = None,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None,
        granularity: str = "daily",
        metadata: Optional[Dict[str, Any]] = None
    ) -> FindingTimeSeriesModel:
        """Record a finding count data point.
        
        Args:
            metric_type: Type of finding metric (e.g., "finding_count", "severity_critical")
            value: Count value
            timestamp: When measured
            scope_type: Scope type
            scope_id: Optional scope ID
            granularity: Data granularity
            metadata: Additional metadata
        """
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        point = FindingTimeSeriesModel(
            id=uuid4(),
            timestamp=timestamp,
            metric_type=metric_type,
            value=float(value),
            scope_type=scope_type,
            scope_id=scope_id,
            granularity=granularity,
            metadata=metadata or {}
        )
        
        self.session.add(point)
        await self.session.commit()
        return point
    
    async def get_finding_count_history(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: Optional[datetime] = None,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None,
        granularity: Optional[str] = None
    ) -> List[FindingTimeSeriesModel]:
        """Get finding count history for a time range."""
        if end_time is None:
            end_time = datetime.utcnow()
        
        query = select(FindingTimeSeriesModel).where(
            and_(
                FindingTimeSeriesModel.metric_type == metric_type,
                FindingTimeSeriesModel.timestamp >= start_time,
                FindingTimeSeriesModel.timestamp <= end_time,
                FindingTimeSeriesModel.scope_type == scope_type
            )
        ).order_by(asc(FindingTimeSeriesModel.timestamp))
        
        if scope_id:
            query = query.where(FindingTimeSeriesModel.scope_id == scope_id)
        
        if granularity:
            query = query.where(FindingTimeSeriesModel.granularity == granularity)
        
        result = await self.session.execute(query)
        return result.scalars().all()
    
    # ============================================================
    # Remediation (MTTR) Time Series
    # ============================================================
    
    async def record_remediation_metric(
        self,
        metric_type: str,
        value: float,
        timestamp: Optional[datetime] = None,
        severity: Optional[str] = None,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> RemediationTimeSeriesModel:
        """Record remediation time-series metric.
        
        Used for MTTR tracking over time.
        """
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        point = RemediationTimeSeriesModel(
            id=uuid4(),
            timestamp=timestamp,
            metric_type=metric_type,
            value=float(value),
            severity=severity,
            scope_type=scope_type,
            scope_id=scope_id,
            metadata=metadata or {}
        )
        
        self.session.add(point)
        await self.session.commit()
        return point
    
    async def get_remediation_history(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: Optional[datetime] = None,
        severity: Optional[str] = None,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None
    ) -> List[RemediationTimeSeriesModel]:
        """Get remediation metrics history."""
        if end_time is None:
            end_time = datetime.utcnow()
        
        query = select(RemediationTimeSeriesModel).where(
            and_(
                RemediationTimeSeriesModel.metric_type == metric_type,
                RemediationTimeSeriesModel.timestamp >= start_time,
                RemediationTimeSeriesModel.timestamp <= end_time,
                RemediationTimeSeriesModel.scope_type == scope_type
            )
        ).order_by(asc(RemediationTimeSeriesModel.timestamp))
        
        if severity:
            query = query.where(RemediationTimeSeriesModel.severity == severity)
        
        if scope_id:
            query = query.where(RemediationTimeSeriesModel.scope_id == scope_id)
        
        result = await self.session.execute(query)
        return result.scalars().all()
    
    # ============================================================
    # Time-Series Aggregation Queries
    # ============================================================
    
    async def aggregate_risk_metrics(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: datetime,
        aggregation: str = "avg",
        bucket_size: str = "day",
        scope_type: str = "global",
        scope_id: Optional[UUID] = None
    ) -> List[Dict[str, Any]]:
        """Aggregate risk metrics by time bucket.
        
        Uses PostgreSQL date_trunc for efficient bucketing.
        
        Args:
            metric_type: Metric to aggregate
            start_time: Start of range
            end_time: End of range
            aggregation: Aggregation function (avg, sum, max, min, count)
            bucket_size: Time bucket size (hour, day, week, month)
            scope_type: Scope filter
            scope_id: Optional scope ID
        
        Returns:
            List of {timestamp, value} dicts
        """
        # Build aggregation function
        if aggregation == "avg":
            agg_func = func.avg(RiskTimeSeriesModel.value)
        elif aggregation == "sum":
            agg_func = func.sum(RiskTimeSeriesModel.value)
        elif aggregation == "max":
            agg_func = func.max(RiskTimeSeriesModel.value)
        elif aggregation == "min":
            agg_func = func.min(RiskTimeSeriesModel.value)
        elif aggregation == "count":
            agg_func = func.count(RiskTimeSeriesModel.value)
        else:
            agg_func = func.avg(RiskTimeSeriesModel.value)
        
        # Time bucket using date_trunc
        bucket = func.date_trunc(bucket_size, RiskTimeSeriesModel.timestamp)
        
        query = select(
            bucket.label("timestamp"),
            agg_func.label("value")
        ).where(
            and_(
                RiskTimeSeriesModel.metric_type == metric_type,
                RiskTimeSeriesModel.timestamp >= start_time,
                RiskTimeSeriesModel.timestamp <= end_time,
                RiskTimeSeriesModel.scope_type == scope_type
            )
        ).group_by(bucket).order_by(asc(bucket))
        
        if scope_id:
            query = query.where(RiskTimeSeriesModel.scope_id == scope_id)
        
        result = await self.session.execute(query)
        
        return [
            {
                "timestamp": row.timestamp,
                "value": float(row.value) if row.value else 0.0
            }
            for row in result.fetchall()
        ]
    
    async def get_aggregated_summary(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: datetime,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None
    ) -> Dict[str, float]:
        """Get summary statistics for a metric over time range."""
        query = select(
            func.avg(RiskTimeSeriesModel.value).label("avg"),
            func.min(RiskTimeSeriesModel.value).label("min"),
            func.max(RiskTimeSeriesModel.value).label("max"),
            func.sum(RiskTimeSeriesModel.value).label("sum"),
            func.count(RiskTimeSeriesModel.value).label("count")
        ).where(
            and_(
                RiskTimeSeriesModel.metric_type == metric_type,
                RiskTimeSeriesModel.timestamp >= start_time,
                RiskTimeSeriesModel.timestamp <= end_time,
                RiskTimeSeriesModel.scope_type == scope_type
            )
        )
        
        if scope_id:
            query = query.where(RiskTimeSeriesModel.scope_id == scope_id)
        
        result = await self.session.execute(query)
        row = result.fetchone()
        
        return {
            "avg": float(row.avg) if row.avg else 0.0,
            "min": float(row.min) if row.min else 0.0,
            "max": float(row.max) if row.max else 0.0,
            "sum": float(row.sum) if row.sum else 0.0,
            "count": int(row.count) if row.count else 0
        }
    
    # ============================================================
    # Data Retention Policy Implementation
    # ============================================================
    
    async def create_retention_policy(
        self,
        metric_type: str,
        raw_retention_days: int = 7,
        hourly_retention_days: int = 30,
        daily_retention_days: int = 365,
        weekly_retention_days: int = 730,
        monthly_retention_days: Optional[int] = None,
        aggregation_function: str = "avg"
    ) -> DataRetentionPolicyModel:
        """Create a data retention policy for a metric type.
        
        Retention policies help manage storage by automatically
        aggregating and purging old data.
        """
        policy = DataRetentionPolicyModel(
            id=uuid4(),
            metric_type=metric_type,
            raw_retention_days=raw_retention_days,
            hourly_retention_days=hourly_retention_days,
            daily_retention_days=daily_retention_days,
            weekly_retention_days=weekly_retention_days,
            monthly_retention_days=monthly_retention_days,
            aggregation_function=aggregation_function,
            is_active=True
        )
        
        self.session.add(policy)
        await self.session.commit()
        return policy
    
    async def get_retention_policy(
        self,
        metric_type: str
    ) -> Optional[DataRetentionPolicyModel]:
        """Get retention policy for a metric type."""
        result = await self.session.execute(
            select(DataRetentionPolicyModel).where(
                and_(
                    DataRetentionPolicyModel.metric_type == metric_type,
                    DataRetentionPolicyModel.is_active == True
                )
            )
        )
        return result.scalar_one_or_none()
    
    async def apply_retention_policy(
        self,
        metric_type: str,
        granularity: str,
        retention_days: int
    ) -> int:
        """Apply retention policy and delete expired data.
        
        Args:
            metric_type: Type of metric to clean
            granularity: Granularity level to clean
            retention_days: Days to retain
        
        Returns:
            Number of records deleted
        """
        cutoff = datetime.utcnow() - timedelta(days=retention_days)
        
        if granularity == "risk":
            result = await self.session.execute(
                delete(RiskTimeSeriesModel).where(
                    and_(
                        RiskTimeSeriesModel.metric_type == metric_type,
                        RiskTimeSeriesModel.timestamp < cutoff
                    )
                )
            )
        elif granularity == "finding":
            result = await self.session.execute(
                delete(FindingTimeSeriesModel).where(
                    and_(
                        FindingTimeSeriesModel.metric_type == metric_type,
                        FindingTimeSeriesModel.timestamp < cutoff
                    )
                )
            )
        elif granularity == "remediation":
            result = await self.session.execute(
                delete(RemediationTimeSeriesModel).where(
                    and_(
                        RemediationTimeSeriesModel.metric_type == metric_type,
                        RemediationTimeSeriesModel.timestamp < cutoff
                    )
                )
            )
        else:
            return 0
        
        await self.session.commit()
        return result.rowcount
    
    async def run_retention_cleanup(
        self,
        metric_type: str
    ) -> Dict[str, int]:
        """Run full retention cleanup for a metric type.
        
        Applies retention policies for all granularities
        and returns deletion counts.
        """
        policy = await self.get_retention_policy(metric_type)
        
        if not policy:
            return {}
        
        results = {}
        
        # Apply each retention period
        for granularity, days in [
            ("risk", policy.raw_retention_days),
            ("finding", policy.hourly_retention_days),
            ("remediation", policy.weekly_retention_days),
        ]:
            if days:
                deleted = await self.apply_retention_policy(
                    metric_type=metric_type,
                    granularity=granularity,
                    retention_days=days
                )
                results[granularity] = deleted
        
        # Update last cleanup timestamp
        if policy:
            policy.last_cleanup_at = datetime.utcnow()
            await self.session.commit()
        
        return results
    
    # ============================================================
    # Windowed Queries for Trend Analysis
    # ============================================================
    
    async def get_rolling_window(
        self,
        metric_type: str,
        window_days: int = 7,
        end_time: Optional[datetime] = None,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None
    ) -> List[RiskTimeSeriesModel]:
        """Get data for a rolling time window.
        
        Efficiently queries the last N days of data.
        """
        if end_time is None:
            end_time = datetime.utcnow()
        
        start_time = end_time - timedelta(days=window_days)
        
        return await self.get_risk_score_history(
            metric_type=metric_type,
            start_time=start_time,
            end_time=end_time,
            scope_type=scope_type,
            scope_id=scope_id
        )
    
    async def compare_time_periods(
        self,
        metric_type: str,
        current_start: datetime,
        current_end: datetime,
        previous_start: datetime,
        previous_end: datetime,
        scope_type: str = "global",
        scope_id: Optional[UUID] = None
    ) -> Tuple[Dict[str, float], Dict[str, float]]:
        """Compare two time periods for a metric.
        
        Returns summary statistics for both periods.
        """
        current_stats = await self.get_aggregated_summary(
            metric_type=metric_type,
            start_time=current_start,
            end_time=current_end,
            scope_type=scope_type,
            scope_id=scope_id
        )
        
        previous_stats = await self.get_aggregated_summary(
            metric_type=metric_type,
            start_time=previous_start,
            end_time=previous_end,
            scope_type=scope_type,
            scope_id=scope_id
        )
        
        return current_stats, previous_stats
    
    # ============================================================
    # Downsample Operations
    # ============================================================
    
    async def downsample_risk_metrics(
        self,
        metric_type: str,
        source_granularity: str,
        target_granularity: str,
        start_time: datetime,
        end_time: datetime
    ) -> int:
        """Downsample data to lower granularity.
        
        Aggregates data from finer to coarser granularity
        (e.g., hourly -> daily) for storage efficiency.
        """
        # Get source data
        source_data = await self.get_risk_score_history(
            metric_type=metric_type,
            start_time=start_time,
            end_time=end_time,
            granularity=source_granularity
        )
        
        if not source_data:
            return 0
        
        # Group by target bucket using date_trunc
        bucket = func.date_trunc(target_granularity, RiskTimeSeriesModel.timestamp)
        
        agg_query = select(
            bucket.label("bucket"),
            func.avg(RiskTimeSeriesModel.value).label("avg_value"),
            func.min(RiskTimeSeriesModel.value).label("min_value"),
            func.max(RiskTimeSeriesModel.value).label("max_value"),
            func.sum(RiskTimeSeriesModel.value).label("sum_value"),
            func.count(RiskTimeSeriesModel.value).label("count")
        ).where(
            and_(
                RiskTimeSeriesModel.metric_type == metric_type,
                RiskTimeSeriesModel.timestamp >= start_time,
                RiskTimeSeriesModel.timestamp <= end_time,
                RiskTimeSeriesModel.granularity == source_granularity
            )
        ).group_by(bucket).order_by(asc(bucket))
        
        result = await self.session.execute(agg_query)
        rows = result.fetchall()
        
        # Insert downsampled data
        count = 0
        for row in rows:
            # Create new coarse-grained point
            point = RiskTimeSeriesModel(
                id=uuid4(),
                timestamp=row.bucket,
                metric_type=metric_type,
                value=float(row.avg_value),
                granularity=target_granularity,
                metadata={
                    "downsampled_from": source_granularity,
                    "original_count": int(row.count),
                    "min_value": float(row.min_value) if row.min_value else None,
                    "max_value": float(row.max_value) if row.max_value else None,
                    "sum_value": float(row.sum_value) if row.sum_value else None
                }
            )
            self.session.add(point)
            count += 1
        
        await self.session.commit()
        return count
