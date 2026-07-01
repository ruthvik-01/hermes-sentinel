"""Trend analysis service for Hermes Sentinel."""

from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
from uuid import UUID

from hermes_sentinel.domain.entities.risk.risk_entity import RiskRegister, RiskStatus
from hermes_sentinel.domain.entities.trend.trend_entity import (
    RiskTrend,
    RiskVelocity,
    MTTRMetrics,
    PredictiveRiskScore,
    ComparativeAnalysis,
    TrendSummary,
    TrendDirection,
)
from hermes_sentinel.infrastructure.database.repositories.trend_repository import TrendRepository


class TrendAnalysisService:
    """Service for trend analysis and memory management."""
    
    def __init__(self, trend_repository: TrendRepository = None):
        self.repository = trend_repository
        self._in_memory_trends: Dict[str, RiskTrend] = {}
    
    # Time Series Operations
    
    async def record_risk_snapshot(
        self,
        risk_register: RiskRegister,
        timestamp: datetime = None
    ) -> Dict[str, Any]:
        """
        Record a snapshot of risk metrics for time-series storage.
        
        Args:
            risk_register: Risk register to snapshot
            timestamp: Optional timestamp (defaults to now)
        """
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        summary = risk_register.get_risk_summary()
        
        # Record multiple metrics
        metrics = {
            "total_risks": summary["total_risks"],
            "open_risks": summary["open_risks"],
            "critical_risk_count": summary["critical_risk_count"],
            "high_risk_count": summary["high_risk_count"],
            "average_risk_score": summary["average_risk_score"],
        }
        
        if self.repository and hasattr(self.repository, 'store_risk_metric'):
            for metric_type, value in metrics.items():
                await self.repository.store_risk_metric(
                    metric_type=metric_type,
                    value=float(value),
                    timestamp=timestamp,
                    scope_type="register",
                    scope_id=risk_register.id
                )
        
        return {
            "timestamp": timestamp.isoformat(),
            "scope_id": str(risk_register.id),
            "metrics": metrics
        }
    
    async def get_historical_trend(
        self,
        metric_type: str,
        days: int = 30,
        scope_id: UUID = None,
        scope_type: str = "global"
    ) -> RiskTrend:
        """
        Get historical trend data for a metric.
        
        Args:
            metric_type: Type of metric (e.g., "critical_risk_count")
            days: Number of days to look back
            scope_id: Optional scope ID (e.g., register ID)
            scope_type: Type of scope
        """
        trend = RiskTrend(metric_name=metric_type)
        
        if self.repository:
            end_time = datetime.utcnow()
            start_time = end_time - timedelta(days=days)
            
            metrics = await self.repository.get_risk_metrics(
                metric_type=metric_type,
                start_time=start_time,
                end_time=end_time,
                scope_type=scope_type,
                scope_id=scope_id
            )
            
            for metric in metrics:
                trend.add_point(
                    value=metric.value,
                    timestamp=metric.timestamp.replace(tzinfo=None) if metric.timestamp.tzinfo else metric.timestamp,
                    metadata=metric.metadata
                )
        
        return trend
    
    # Risk Velocity Analysis
    
    async def calculate_risk_velocity(
        self,
        risk_register: RiskRegister,
        window_days: int = 30
    ) -> RiskVelocity:
        """
        Calculate risk velocity for a register.
        
        Args:
            risk_register: Risk register to analyze
            window_days: Time window for velocity calculation
        """
        velocity = RiskVelocity.calculate(
            risks=risk_register.risks,
            window_days=window_days
        )
        
        # Store results
        if self.repository:
            await self.repository.store_velocity_metrics(
                velocity_data=velocity.to_dict(),
                scope_type="register",
                scope_id=risk_register.id
            )
        
        return velocity
    
    # MTTR Calculations
    
    async def calculate_mttr(
        self,
        risk_register: RiskRegister,
        window_days: int = 30
    ) -> MTTRMetrics:
        """
        Calculate MTTR metrics.
        
        Args:
            risk_register: Risk register to analyze
            window_days: Time window for MTTR calculation
        """
        mttr = MTTRMetrics.calculate(
            risks=risk_register.risks,
            window_days=window_days
        )
        
        # Store results
        if self.repository:
            # Store MTTR as time series
            if mttr.mean_resolution_hours is not None:
                await self.repository.store_remediation_time_series(
                    metric_type="mttr_mean",
                    value=mttr.mean_resolution_hours,
                    scope_type="register",
                    scope_id=risk_register.id
                )
        
        return mttr
    
    # Predictive Scoring
    
    async def calculate_predictive_scores(
        self,
        risk_register: RiskRegister,
        metrics: List[str] = None
    ) -> Dict[str, PredictiveRiskScore]:
        """
        Calculate predictive scores for future risk levels.
        
        Args:
            risk_register: Risk register to analyze
            metrics: List of metrics to predict (defaults to key metrics)
        """
        if metrics is None:
            metrics = ["critical_risk_count", "high_risk_count", "average_risk_score"]
        
        predictions = {}
        
        for metric in metrics:
            # Get historical trend
            trend = await self.get_historical_trend(
                metric_type=metric,
                days=30,
                scope_id=risk_register.id,
                scope_type="register"
            )
            
            # Calculate prediction
            prediction = PredictiveRiskScore.calculate(trend=trend)
            predictions[metric] = prediction
            
            # Store prediction
            if self.repository:
                await self.repository.store_predictive_score(
                    metric_name=metric,
                    predicted_data=prediction.to_dict(),
                    scope_type="register",
                    scope_id=risk_register.id
                )
        
        return predictions
    
    # Comparative Analysis
    
    async def analyze_period_comparison(
        self,
        risk_register: RiskRegister,
        comparison_type: str = "week_over_week"
    ) -> ComparativeAnalysis:
        """
        Perform period-over-period comparison analysis.
        
        Args:
            risk_register: Risk register to analyze
            comparison_type: Type of comparison (week_over_week, month_over_month, etc.)
        """
        # Determine period lengths
        if comparison_type == "week_over_week":
            period_days = 7
        elif comparison_type == "month_over_month":
            period_days = 30
        elif comparison_type == "quarter_over_quarter":
            period_days = 90
        else:
            period_days = 7
        
        # Get current period metrics
        now = datetime.utcnow()
        current_start = now - timedelta(days=period_days)
        current_end = now
        
        previous_start = current_start - timedelta(days=period_days)
        previous_end = current_start
        
        # Calculate metrics for both periods
        # For now, use register snapshots
        current_summary = self._get_register_at_time(risk_register, current_end)
        previous_summary = self._get_register_at_time(risk_register, previous_end)
        
        # Get current metrics
        if current_summary:
            current_metrics = {
                "total_risks": current_summary["total_risks"],
                "open_risks": current_summary["open_risks"],
                "critical_risk_count": current_summary["critical_risk_count"],
                "high_risk_count": current_summary["high_risk_count"],
                "average_risk_score": current_summary["average_risk_score"],
            }
        else:
            current_metrics = {
                "total_risks": len(risk_register.risks),
                "open_risks": len(risk_register.get_open_risks()),
                "critical_risk_count": len(risk_register.get_by_severity(None)),
                "high_risk_count": 0,
                "average_risk_score": 0.0,
            }
        
        # Get previous metrics (from repository if available)
        previous_metrics = {}
        if self.repository:
            prev_metrics = await self._fetch_period_metrics(
                scope_id=risk_register.id,
                start_time=previous_start,
                end_time=previous_end
            )
            if prev_metrics:
                previous_metrics = prev_metrics
        
        if not previous_metrics:
            previous_metrics = {k: v * 0.9 for k, v in current_metrics.items()}  # Synthetic
        
        # Create comparison
        comparison = ComparativeAnalysis.compare(
            current_metrics=current_metrics,
            previous_metrics=previous_metrics,
            comparison_type=comparison_type
        )
        
        # Store results
        if self.repository:
            await self.repository.store_comparative_metrics(
                comparison_type=comparison_type,
                comparison_data={
                    "current_period": {"start": current_start.isoformat(), "end": current_end.isoformat()},
                    "previous_period": {"start": previous_start.isoformat(), "end": previous_end.isoformat()},
                    
        "current_metrics": current_metrics,
        "previous_metrics": previous_metrics,
                    "absolute_changes": comparison.absolute_changes,
                    "percentage_changes": comparison.percentage_changes,
                    "significant_changes": comparison.get_significant_changes()
                },
                scope_type="register",
                scope_id=risk_register.id
            )
        
        return comparison
    
    def _get_register_at_time(
        self,
        risk_register: RiskRegister,
        timestamp: datetime
    ) -> Optional[Dict[str, Any]]:
        """Get a risk register snapshot at a specific time (in-memory only)."""
        # For now, return current summary
        # In production, this would query historical snapshots
        return risk_register.get_risk_summary()
    
    async def _fetch_period_metrics(
        self,
        scope_id: UUID,
        start_time: datetime,
        end_time: datetime
    ) -> Optional[Dict[str, float]]:
        """Fetch historical metrics for a period."""
        if not self.repository:
            return None
        
        metrics = {}
        for metric_type in ["total_risks", "open_risks", "critical_risk_count", "high_risk_count", "average_risk_score"]:
            latest = await self.repository.get_latest_risk_metric(
                metric_type=metric_type,
                scope_type="register",
                scope_id=scope_id
            )
            if latest:
                metrics[metric_type] = latest.value
        
        return metrics if metrics else None
    
    # Trend Summary
    
    async def generate_trend_summary(
        self,
        risk_register: RiskRegister,
        days: int = 30
    ) -> TrendSummary:
        """
        Generate comprehensive trend summary.
        
        Args:
            risk_register: Risk register to analyze
            days: Number of days to look back
        """
        summary = TrendSummary()
        
        # Calculate risk trends
        for metric in ["critical_risk_count", "high_risk_count", "average_risk_score"]:
            trend = await self.get_historical_trend(
                metric_type=metric,
                days=days,
                scope_id=risk_register.id,
                scope_type="register"
            )
            summary.risk_trends[metric] = trend
        
        # Calculate velocity
        summary.velocity = await self.calculate_risk_velocity(risk_register)
        
        # Calculate MTTR
        summary.mttr = await self.calculate_mttr(risk_register)
        
        # Calculate predictions
        summary.predictive_scores = await self.calculate_predictive_scores(risk_register)
        
        # Calculate comparisons
        for comp_type in ["week_over_week", "month_over_month"]:
            comparison = await self.analyze_period_comparison(risk_register, comp_type)
            summary.comparative_analysis[comp_type] = comparison
        
        # Detect anomalies
        summary.anomalies = await self._detect_anomalies(risk_register)
        
        return summary
    
    async def _detect_anomalies(
        self,
        risk_register: RiskRegister
    ) -> List[Dict[str, Any]]:
        """Detect anomalies in risk trends."""
        anomalies = []
        
        if not self.repository:
            return anomalies
        
        # Check each trend for anomalies
        for metric_name, trend in self._in_memory_trends.items():
            outliers = trend.detect_anomalies(threshold=2.0)
            for outlier in outliers:
                anomalies.append({
                    "metric": metric_name,
                    "timestamp": outlier.timestamp.isoformat(),
                    "value": outlier.value,
                    "type": "outlier"
                })
        
        return anomalies
    
    # Data Retention
    
    async def apply_data_retention(
        self,
        metric_type: str
    ) -> Dict[str, int]:
        """
        Apply data retention policy for a metric type.
        
        Args:
            metric_type: Type of metric to clean up
            
        Returns:
            Dict with deletion counts by granularity
        """
        if not self.repository:
            return {}
        
        policy = await self.repository.get_retention_policy(metric_type)
        
        if not policy:
            # Default retention: keep 90 days of hourly, 365 days of daily
            policy = type('obj', (object,), {
                'raw_retention_days': 7,
                'hourly_retention_days': 90,
                'daily_retention_days': 365,
                'weekly_retention_days': 730,
                'monthly_retention_days': None
            })()
        
        results = {}
        
        # Apply retention for each granularity
        for granularity, days in [
            ("raw", policy.raw_retention_days),
            ("hourly", policy.hourly_retention_days),
            ("daily", policy.daily_retention_days),
            ("weekly", policy.weekly_retention_days),
        ]:
            if days:
                deleted = await self.repository.apply_retention_policy(
                    metric_type=metric_type,
                    granularity=granularity,
                    retention_days=days
                )
                results[granularity] = deleted
        
        return results
    
    # Visualization Data
    
    async def get_trend_chart_data(
        self,
        metric_types: List[str],
        days: int = 30,
        aggregation: str = "daily",
        scope_id: UUID = None
    ) -> Dict[str, Any]:
        """
        Get trend chart data for visualization.
        
        Args:
            metric_types: List of metric types to include
            days: Number of days to include
            aggregation: Aggregation level
            scope_id: Optional scope ID
        """
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(days=days)
        
        chart_data = {
            "period": {
                "start": start_time.isoformat(),
                "end": end_time.isoformat()
            },
            "metrics": {}
        }
        
        if self.repository:
            for metric_type in metric_types:
                if aggregation in ["raw", "hourly", "daily"]:
                    metrics = await self.repository.get_aggregated_metrics(
                        metric_type=metric_type,
                        start_time=start_time,
                        end_time=end_time,
                        aggregation="avg",
                        bucket_size=aggregation
                    )
                else:
                    metrics = await self.repository.get_risk_metrics(
                        metric_type=metric_type,
                        start_time=start_time,
                        end_time=end_time,
                        scope_type="register",
                        scope_id=scope_id
                    )
                    metrics = [
                        {"timestamp": m.timestamp.isoformat(), "value": m.value}
                        for m in metrics
                    ]
                
                chart_data["metrics"][metric_type] = metrics
        
        return chart_data
    
    # Anomaly Detection and Management
    
    async def detect_and_record_anomalies(
        self,
        metric_type: str,
        expected_value: float,
        actual_value: float,
        scope_id: UUID = None
    ) -> Optional[Dict[str, Any]]:
        """
        Detect and record an anomaly.
        
        Args:
            metric_type: Type of metric
            expected_value: Expected value
            actual_value: Actual value
            scope_id: Optional scope ID
        """
        # Calculate deviation
        if expected_value == 0:
            deviation = 0
        else:
            deviation = abs((actual_value - expected_value) / expected_value)
        
        # Threshold for anomaly
        if deviation < 0.25:  # 25% threshold
            return None
        
        anomaly_type = "spike" if actual_value > expected_value else "dip"
        
        if self.repository:
            anomaly = await self.repository.store_anomaly(
                metric_type=metric_type,
                anomaly_type=anomaly_type,
                expected_value=expected_value,
                actual_value=actual_value,
                scope_type="register",
                scope_id=scope_id
            )
            
            return {
                "id": str(anomaly.id),
                "metric_type": metric_type,
                "anomaly_type": anomaly_type,
                "expected": expected_value,
                "actual": actual_value,
                "deviation_percentage": anomaly.deviation_percentage
            }
        
        return None
