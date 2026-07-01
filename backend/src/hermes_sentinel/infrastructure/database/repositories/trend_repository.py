"""Repository for trend data persistence."""

from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
from uuid import UUID

from sqlalchemy import select, func, desc, asc, delete, and_, or_
from sqlalchemy.dialects.postgresql import insert as pg_insert

from hermes_sentinel.infrastructure.database.trend_models import (
    RiskTimeSeriesModel,
    FindingTimeSeriesModel,
    RemediationTimeSeriesModel,
    VelocityMetricsModel,
    PredictiveScoreModel,
    ComparativeMetricsModel,
    DataRetentionPolicyModel,
    TrendAnomalyModel,
)


class TrendRepository:
    """Repository for trend and time-series data."""
    
    def __init__(self, db_session):
        self.session = db_session
    
    # Risk Time Series Operations
    
    async def store_risk_metric(
        self,
        metric_type: str,
        value: float,
        timestamp: datetime = None,
        scope_type: str = "global",
        scope_id: UUID = None,
        granularity: str = "hourly",
        metadata: dict = None
    ) -> RiskTimeSeriesModel:
        """Store a risk metric data point."""
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        metric = RiskTimeSeriesModel(
            timestamp=timestamp,
            metric_type=metric_type,
            value=value,
            scope_type=scope_type,
            scope_id=scope_id,
            granularity=granularity,
            metadata=metadata or {}
        )
        
        self.session.add(metric)
        await self.session.commit()
        return metric
    
    async def get_risk_metrics(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: datetime = None,
        scope_type: str = "global",
        scope_id: UUID = None,
        granularity: str = None
    ) -> List[RiskTimeSeriesModel]:
        """Get risk metrics for a time range."""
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
        
        result = await self.session.execute(query)
        return result.scalars().all()
    
    async def get_latest_risk_metric(
        self,
        metric_type: str,
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> Optional[RiskTimeSeriesModel]:
        """Get the most recent risk metric."""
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
    
    # Finding Time Series Operations
    
    async def store_finding_metric(
        self,
        metric_type: str,
        value: float,
        timestamp: datetime = None,
        scope_type: str = "global",
        scope_id: UUID = None,
        metadata: dict = None
    ) -> FindingTimeSeriesModel:
        """Store a finding metric data point."""
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        metric = FindingTimeSeriesModel(
            timestamp=timestamp,
            metric_type=metric_type,
            value=value,
            scope_type=scope_type,
            scope_id=scope_id,
            metadata=metadata or {}
        )
        
        self.session.add(metric)
        await self.session.commit()
        return metric
    
    async def get_finding_metrics(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: datetime = None,
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> List[FindingTimeSeriesModel]:
        """Get finding metrics for a time range."""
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
        
        result = await self.session.execute(query)
        return result.scalars().all()
    
    # Velocity Metrics Operations
    
    async def store_velocity_metrics(
        self,
        velocity_data: Dict[str, Any],
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> VelocityMetricsModel:
        """Store velocity metrics."""
        metric = VelocityMetricsModel(
            calculated_at=datetime.utcnow(),
            time_window_days=velocity_data.get("time_window_days", 30),
            cumulative_velocity=velocity_data["cumulative_velocity"],
            trend_direction=velocity_data["trend_direction"],
            velocity_by_severity=velocity_data.get("velocity_by_severity", {}),
            velocity_by_category=velocity_data.get("velocity_by_category", {}),
            scope_type=scope_type,
            scope_id=scope_id
        )
        
        self.session.add(metric)
        await self.session.commit()
        return metric
    
    async def get_latest_velocity_metrics(
        self,
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> Optional[VelocityMetricsModel]:
        """Get the most recent velocity metrics."""
        query = select(VelocityMetricsModel).where(
            VelocityMetricsModel.scope_type == scope_type
        ).order_by(desc(VelocityMetricsModel.calculated_at)).limit(1)
        
        if scope_id:
            query = query.where(VelocityMetricsModel.scope_id == scope_id)
        
        result = await self.session.execute(query)
        return result.scalar_one_or_none()
    
    # Predictive Score Operations
    
    async def store_predictive_score(
        self,
        metric_name: str,
        predicted_data: Dict[str, Any],
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> PredictiveScoreModel:
        """Store predictive scores."""
        metric = PredictiveScoreModel(
            calculated_at=datetime.utcnow(),
            metric_name=metric_name,
            current_score=predicted_data["current_score"],
            predicted_7d=predicted_data["predicted_score_7d"],
            predicted_30d=predicted_data["predicted_score_30d"],
            predicted_90d=predicted_data["predicted_score_90d"],
            confidence_lower=predicted_data["confidence_interval"][0],
            confidence_upper=predicted_data["confidence_interval"][1],
            prediction_model=predicted_data["prediction_model"],
            scope_type=scope_type,
            scope_id=scope_id
        )
        
        self.session.add(metric)
        await self.session.commit()
        return metric
    
    async def get_predictive_scores(
        self,
        metric_name: str = None,
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> List[PredictiveScoreModel]:
        """Get predictive scores."""
        query = select(PredictiveScoreModel).where(
            PredictiveScoreModel.scope_type == scope_type
        ).order_by(desc(PredictiveScoreModel.calculated_at))
        
        if metric_name:
            query = query.where(PredictiveScoreModel.metric_name == metric_name)
        
        if scope_id:
            query = query.where(PredictiveScoreModel.scope_id == scope_id)
        
        result = await self.session.execute(query)
        return result.scalars().all()
    
    # Comparative Metrics Operations
    
    async def store_comparative_metrics(
        self,
        comparison_type: str,
        comparison_data: Dict[str, Any],
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> ComparativeMetricsModel:
        """Store comparative metrics."""
        metric = ComparativeMetricsModel(
            calculated_at=datetime.utcnow(),
            comparison_type=comparison_type,
            current_period_start=datetime.fromisoformat(comparison_data["current_period"].get("start", datetime.utcnow().isoformat())),
            current_period_end=datetime.fromisoformat(comparison_data["current_period"].get("end", datetime.utcnow().isoformat())),
            previous_period_start=datetime.fromisoformat(comparison_data["previous_period"].get("start", datetime.utcnow().isoformat())),
            previous_period_end=datetime.fromisoformat(comparison_data["previous_period"].get("end", datetime.utcnow().isoformat())),
            current_metrics=comparison_data.get("current_metrics", {}),
            previous_metrics=comparison_data.get("previous_metrics", {}),
            absolute_changes=comparison_data.get("absolute_changes", {}),
            percentage_changes=comparison_data.get("percentage_changes", {}),
            significant_changes=comparison_data.get("significant_changes", {}),
            scope_type=scope_type,
            scope_id=scope_id
        )
        
        self.session.add(metric)
        await self.session.commit()
        return metric
    
    # Retention Policy Operations
    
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
        """Apply retention policy and delete old data."""
        cutoff = datetime.utcnow() - timedelta(days=retention_days)
        
        if metric_type == "risk_metrics":
            result = await self.session.execute(
                delete(RiskTimeSeriesModel).where(
                    and_(
                        RiskTimeSeriesModel.metric_type == metric_type,
                        RiskTimeSeriesModel.granularity == granularity,
                        RiskTimeSeriesModel.timestamp < cutoff
                    )
                )
            )
        elif metric_type == "finding_metrics":
            result = await self.session.execute(
                delete(FindingTimeSeriesModel).where(
                    and_(
                        FindingTimeSeriesModel.metric_type == metric_type,
                        FindingTimeSeriesModel.granularity == granularity,
                        FindingTimeSeriesModel.timestamp < cutoff
                    )
                )
            )
        else:
            return 0
        
        await self.session.commit()
        return result.rowcount
    
    # Anomaly Operations
    
    async def store_anomaly(
        self,
        metric_type: str,
        anomaly_type: str,
        expected_value: float,
        actual_value: float,
        scope_type: str = "global",
        scope_id: UUID = None,
        metadata: dict = None
    ) -> TrendAnomalyModel:
        """Store a detected anomaly."""
        if expected_value == 0:
            deviation_pct = 0.0
        else:
            deviation_pct = abs((actual_value - expected_value) / expected_value) * 100
        
        anomaly = TrendAnomalyModel(
            detected_at=datetime.utcnow(),
            metric_type=metric_type,
            anomaly_type=anomaly_type,
            expected_value=expected_value,
            actual_value=actual_value,
            deviation_percentage=deviation_pct,
            scope_type=scope_type,
            scope_id=scope_id,
            metadata=metadata or {}
        )
        
        self.session.add(anomaly)
        await self.session.commit()
        return anomaly
    
    async def get_anomalies(
        self,
        acknowledged: bool = None,
        start_time: datetime = None,
        scope_type: str = "global",
        scope_id: UUID = None
    ) -> List[TrendAnomalyModel]:
        """Get detected anomalies."""
        query = select(TrendAnomalyModel)
        
        if acknowledged is not None:
            query = query.where(TrendAnomalyModel.is_acknowledged == acknowledged)
        
        if start_time:
            query = query.where(TrendAnomalyModel.detected_at >= start_time)
        
        if scope_type:
            query = query.where(TrendAnomalyModel.scope_type == scope_type)
        
        if scope_id:
            query = query.where(TrendAnomalyModel.scope_id == scope_id)
        
        query = query.order_by(desc(TrendAnomalyModel.detected_at))
        
        result = await self.session.execute(query)
        return result.scalars().all()
    
    async def acknowledge_anomaly(
        self,
        anomaly_id: UUID,
        acknowledged_by: str
    ) -> bool:
        """Acknowledge an anomaly."""
        result = await self.session.execute(
            select(TrendAnomalyModel).where(TrendAnomalyModel.id == anomaly_id)
        )
        anomaly = result.scalar_one_or_none()
        
        if not anomaly:
            return False
        
        anomaly.is_acknowledged = True
        anomaly.acknowledged_at = datetime.utcnow()
        anomaly.acknowledged_by = acknowledged_by
        
        await self.session.commit()
        return True
    
    # Aggregate Operations
    
    async def get_aggregated_metrics(
        self,
        metric_type: str,
        start_time: datetime,
        end_time: datetime,
        aggregation: str = "avg",
        bucket_size: str = "day"
    ) -> List[Dict[str, Any]]:
        """Get aggregated metrics by time bucket."""
        # This is a PostgreSQL-specific implementation
        bucket_func = func.date_trunc(bucket_size, RiskTimeSeriesModel.timestamp)
        
        if aggregation == "avg":
            agg_func = func.avg(RiskTimeSeriesModel.value)
        elif aggregation == "sum":
            agg_func = func.sum(RiskTimeSeriesModel.value)
        elif aggregation == "max":
            agg_func = func.max(RiskTimeSeriesModel.value)
        elif aggregation == "min":
            agg_func = func.min(RiskTimeSeriesModel.value)
        else:
            agg_func = func.avg(RiskTimeSeriesModel.value)
        
        query = select(
            bucket_func.label("bucket"),
            agg_func.label("value")
        ).where(
            and_(
                RiskTimeSeriesModel.metric_type == metric_type,
                RiskTimeSeriesModel.timestamp >= start_time,
                RiskTimeSeriesModel.timestamp <= end_time
            )
        ).group_by(
            bucket_func
        ).order_by(
            asc("bucket")
        )
        
        result = await self.session.execute(query)
        return [
            {"timestamp": row.bucket, "value": row.value}
            for row in result.fetchall()
        ]
