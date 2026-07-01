"""
Trend Analysis API Endpoints for Hermes Sentinel.

Provides endpoints for:
- Risk velocity metrics
- MTTR calculations
- Predictive scoring
- Trend analysis
- Comparative analysis
- Time-series data queries
"""

from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from hermes_sentinel.domain.entities.trend.trend_entity import (
    TrendDirection,
    RiskTrend,
    RiskVelocity,
    MTTRMetrics,
    PredictiveRiskScore,
    ComparativeAnalysis,
    TrendSummary,
)

router = APIRouter(prefix="/trends", tags=["trends"])


# Request/Response Models

class TimeRangeRequest(BaseModel):
    start_date: datetime
    end_date: datetime
    granularity: str = "daily"  # raw, hourly, daily, weekly, monthly


class TrendDataPoint(BaseModel):
    timestamp: str
    value: float
    metadata: Optional[Dict[str, Any]] = None


class TrendAnalysisResponse(BaseModel):
    metric_name: str
    data_points: int
    direction: str
    slope: float
    strength: float
    confidence: float
    avg_value: float


class RiskVelocityResponse(BaseModel):
    time_window_days: int
    velocity_by_severity: Dict[str, float]
    cumulative_velocity: float
    trend_direction: str


class MTTRResponse(BaseModel):
    time_window_days: int
    mean_resolution_hours: Optional[float]
    median_resolution_hours: Optional[float]
    p90_resolution_hours: Optional[float]
    p95_resolution_hours: Optional[float]
    total_resolved: int
    resolution_trend: str
    avg_days: Optional[float]


class PredictiveScoreResponse(BaseModel):
    metric_name: str
    current_score: float
    predicted_score_7d: float
    predicted_score_30d: float
    predicted_score_90d: float
    confidence_interval: Dict[str, float]
    prediction_model: str


class ComparativeChangeItem(BaseModel):
    metric: str
    current: float
    previous: float
    change: float
    percentage_change: float
    direction: str


class ComparativeAnalysisResponse(BaseModel):
    comparison_type: str
    current_period: Dict[str, Any]
    previous_period: Dict[str, Any]
    absolute_changes: Dict[str, float]
    percentage_changes: Dict[str, float]
    significant_changes: List[ComparativeChangeItem]


class AnomalyResponse(BaseModel):
    id: str
    detected_at: str
    metric_type: str
    anomaly_type: str
    expected_value: float
    actual_value: float
    deviation_percentage: float
    is_acknowledged: bool


class TrendSummaryResponse(BaseModel):
    generated_at: str
    risk_trends: Dict[str, Any]
    velocity: Optional[RiskVelocityResponse]
    mttr: Optional[MTTRResponse]
    predictive_scores: Dict[str, PredictiveScoreResponse]
    comparative_analysis: Dict[str, ComparativeAnalysisResponse]
    anomalies: List[Dict[str, Any]]


class ChartDataRequest(BaseModel):
    metric_types: List[str]
    days: int = Field(default=30, ge=1, le=365)
    aggregation: str = "daily"
    scope_id: Optional[str] = None


class ChartDataResponse(BaseModel):
    period: Dict[str, str]
    metrics: Dict[str, List[TrendDataPoint]]


# In-memory storage for demo (replace with database)
trend_cache: Dict[str, Any] = {}
velocity_cache: Dict[str, Any] = {}
mttr_cache: Dict[str, Any] = {}
predictive_cache: Dict[str, Any] = {}
comparative_cache: Dict[str, Any] = {}
anomalies_cache: List[Dict[str, Any]] = []


def _get_mock_risk_register(register_id: str):
    """Get or create a mock risk register for demo."""
    from hermes_sentinel.domain.entities.risk.risk_entity import RiskRegister, Risk, RiskStatus
    from hermes_sentinel.domain.value_objects.risk.risk_level import RiskLevel, RiskSeverity
    from hermes_sentinel.domain.value_objects.risk.risk_category import RiskCategory
    from uuid import uuid4
    
    register = RiskRegister(
        id=register_id if _is_valid_uuid(register_id) else str(uuid4()),
        name=f"Demo Register {register_id}",
        description="Demo risk register for trend analysis"
    )
    
    # Add some mock risks with varying dates
    now = datetime.utcnow()
    
    risks = [
        Risk(
            title="SQL Injection",
            description="SQL injection in login module",
            level=RiskLevel(RiskSeverity.CRITICAL, 9.8),
            category=RiskCategory.INJECTION,
            status=RiskStatus.IDENTIFIED,
            likelihood=0.9,
            business_impact=0.8,
            remediation_effort="medium",
            identified_at=now - timedelta(days=5),
            created_at=now - timedelta(days=5),
        ),
        Risk(
            title="XSS Vulnerability",
            description="Stored XSS in comment section",
            level=RiskLevel(RiskSeverity.HIGH, 7.5),
            category=RiskCategory.XSS,
            status=RiskStatus.IDENTIFIED,
            likelihood=0.7,
            business_impact=0.6,
            remediation_effort="low",
            identified_at=now - timedelta(days=10),
            created_at=now - timedelta(days=10),
        ),
        Risk(
            title="Missing Rate Limiting",
            description="API lacks rate limiting",
            level=RiskLevel(RiskSeverity.HIGH, 7.2),
            category=RiskCategory.SECURITY_MISCONFIGURATION,
            status=RiskStatus.MITIGATED,
            likelihood=0.8,
            business_impact=0.5,
            remediation_effort="low",
            identified_at=now - timedelta(days=15),
            created_at=now - timedelta(days=15),
            mitigated_at=now - timedelta(days=3)
        ),
        Risk(
            title="Weak Password Policy",
            description="Password complexity requirements weak",
            level=RiskLevel(RiskSeverity.MEDIUM, 5.5),
            category=RiskCategory.BROKEN_AUTHENTICATION,
            status=RiskStatus.IDENTIFIED,
            likelihood=0.6,
            business_impact=0.4,
            remediation_effort="low",
            identified_at=now - timedelta(days=20),
            created_at=now - timedelta(days=20),
        ),
    ]
    
    for risk in risks:
        register.add_risk(risk)
    
    return register


def _is_valid_uuid(value: str) -> bool:
    """Check if string is a valid UUID."""
    try:
        UUID(value)
        return True
    except ValueError:
        return False


# Time Series Endpoints

@router.get("/metrics/{metric_type}", response_model=List[TrendDataPoint])
async def get_historical_metrics(
    metric_type: str,
    register_id: str = Query(..., description="Risk register ID"),
    days: int = Query(30, ge=1, le=365),
    granularity: str = Query("daily", enum=["raw", "hourly", "daily", "weekly", "monthly"])
):
    """Get historical trend data for a specific metric."""
    # Generate mock trend data
    points = []
    now = datetime.utcnow()
    
    # Base values based on metric type
    base_values = {
        "critical_risk_count": 2.0,
        "high_risk_count": 5.0,
        "average_risk_score": 6.5,
        "total_risks": 25.0,
        "open_risks": 18.0,
    }
    base = base_values.get(metric_type, 5.0)
    
    for i in range(days):
        timestamp = now - timedelta(days=days - i - 1)
        # Add some realistic variation
        import random
        value = base + random.uniform(-0.5, 0.5) * (base * 0.1)
        value = max(0, value)
        
        points.append(TrendDataPoint(
            timestamp=timestamp.isoformat(),
            value=round(value, 2)
        ))
    
    return points


@router.get("/metrics/{metric_type}/analysis", response_model=TrendAnalysisResponse)
async def analyze_trend(
    metric_type: str,
    register_id: str = Query(..., description="Risk register ID"),
    window: int = Query(7, ge=2, le=30, description="Analysis window in days")
):
    """Analyze trend direction and strength for a metric."""
    # Create a risk trend and analyze it
    trend = RiskTrend(metric_name=metric_type)
    
    # Populate with mock data
    now = datetime.utcnow()
    base_value = 5.0
    if "critical" in metric_type:
        base_value = 2.0
    elif "high" in metric_type:
        base_value = 5.0
    
    import random
    for i in range(window):
        trend.add_point(
            value=base_value + random.uniform(-0.3, 0.3),
            timestamp=now - timedelta(days=window - i - 1)
        )
    
    analysis = trend.analyze_trend()
    
    return TrendAnalysisResponse(
        metric_name=metric_type,
        data_points=len(trend.data_points),
        direction=analysis["direction"],
        slope=analysis.get("slope", 0),
        strength=analysis.get("strength", 0),
        confidence=analysis.get("confidence", 0),
        avg_value=analysis.get("avg_value", base_value)
    )


# Risk Velocity Endpoints

@router.get("/velocity/{register_id}", response_model=RiskVelocityResponse)
async def get_risk_velocity(
    register_id: str,
    window_days: int = Query(30, ge=1, le=90)
):
    """Calculate and return risk velocity metrics."""
    register = _get_mock_risk_register(register_id)
    velocity = RiskVelocity.calculate(register.risks, window_days=window_days)
    
    # Cache for later
    velocity_cache[register_id] = velocity.to_dict()
    
    return RiskVelocityResponse(
        time_window_days=velocity.time_window_days,
        velocity_by_severity=velocity.velocity_by_severity,
        cumulative_velocity=velocity.cumulative_velocity,
        trend_direction=velocity.trend_direction.value
    )


@router.get("/velocity/{register_id}/trend", response_model=List[TrendDataPoint])
async def get_velocity_trend(
    register_id: str,
    days: int = Query(30, ge=7, le=90)
):
    """Get velocity trend over time."""
    points = []
    now = datetime.utcnow()
    
    import random
    for i in range(days):
        timestamp = now - timedelta(days=days - i - 1)
        value = random.uniform(0.05, 0.5)  # Risks per day
        
        points.append(TrendDataPoint(
            timestamp=timestamp.isoformat(),
            value=round(value, 2)
        ))
    
    return points


# MTTR Endpoints

@router.get("/mttr/{register_id}", response_model=MTTRResponse)
async def get_mttr_metrics(
    register_id: str,
    window_days: int = Query(30, ge=7, le=180)
):
    """Calculate and return MTTR (Mean Time To Remediation) metrics."""
    register = _get_mock_risk_register(register_id)
    mttr = MTTRMetrics.calculate(register.risks, window_days=window_days)
    
    # Cache for later
    mttr_cache[register_id] = mttr.to_dict()
    
    return MTTRResponse(
        time_window_days=mttr.time_window_days,
        mean_resolution_hours=mttr.mean_resolution_hours,
        median_resolution_hours=mttr.median_resolution_hours,
        p90_resolution_hours=mttr.p90_resolution_hours,
        p95_resolution_hours=mttr.p95_resolution_hours,
        total_resolved=mttr.total_resolved,
        resolution_trend=mttr.resolution_trend.value,
        avg_days=mttr.to_dict().get("avg_days")
    )


@router.get("/mttr/{register_id}/by-severity", response_model=Dict[str, MTTRResponse])
async def get_mttr_by_severity(
    register_id: str,
    window_days: int = Query(30, ge=7, le=180)
):
    """Get MTTR breakdown by severity level."""
    # Mock data for different severities
    severities = ["critical", "high", "medium", "low"]
    result = {}
    
    for severity in severities:
        base_hours = {
            "critical": 48,
            "high": 96,
            "medium": 168,
            "low": 336
        }.get(severity, 100)
        
        import random
        mean_hours = base_hours + random.uniform(-10, 10)
        
        result[severity] = MTTRResponse(
            time_window_days=window_days,
            mean_resolution_hours=round(mean_hours, 2),
            median_resolution_hours=round(mean_hours * 0.8, 2),
            p90_resolution_hours=round(mean_hours * 1.5, 2),
            p95_resolution_hours=round(mean_hours * 2.0, 2),
            total_resolved=random.randint(5, 50),
            resolution_trend="stable",
            avg_days=round(mean_hours / 24, 2)
        )
    
    return result


# Predictive Scoring Endpoints

@router.get("/predictive/{register_id}", response_model=Dict[str, PredictiveScoreResponse])
async def get_predictive_scores(
    register_id: str,
    metrics: List[str] = Query(
        default=["critical_risk_count", "high_risk_count", "average_risk_score"],
        description="Metrics to predict"
    )
):
    """Calculate predictive scores for risk levels."""
    register = _get_mock_risk_register(register_id)
    
    # Create trends and calculate predictions
    predictions = {}
    now = datetime.utcnow()
    
    import random
    for metric in metrics:
        trend = RiskTrend(metric_name=metric)
        
        # Base values
        base = {
            "critical_risk_count": 2.0,
            "high_risk_count": 5.0,
            "average_risk_score": 6.5
        }.get(metric, 5.0)
        
        # Populate trend
        for i in range(30):
            trend.add_point(
                value=base + random.uniform(-0.2, 0.2),
                timestamp=now - timedelta(days=30 - i - 1)
            )
        
        prediction = PredictiveRiskScore.calculate(trend)
        
        predictions[metric] = PredictiveScoreResponse(
            metric_name=metric,
            current_score=prediction.current_score,
            predicted_score_7d=prediction.predicted_score_7d,
            predicted_score_30d=prediction.predicted_score_30d,
            predicted_score_90d=prediction.predicted_score_90d,
            confidence_interval={
                "lower": prediction.confidence_interval[0],
                "upper": prediction.confidence_interval[1]
            },
            prediction_model=prediction.prediction_model
        )
        
        # Cache
        predictive_cache[f"{register_id}:{metric}"] = prediction.to_dict()
    
    return predictions


@router.post("/predictive/{register_id}", response_model=Dict[str, PredictiveScoreResponse])
async def calculate_predictive_scores(
    register_id: str,
    request: ChartDataRequest
):
    """Recalculate predictive scores based on custom parameters."""
    # Delegate to GET endpoint with query params
    return await get_predictive_scores(register_id, request.metric_types)


# Comparative Analysis Endpoints

@router.get("/compare/{register_id}", response_model=Dict[str, ComparativeAnalysisResponse])
async def get_comparative_analysis(
    register_id: str,
    comparison_types: List[str] = Query(
        default=["week_over_week", "month_over_month"],
        enum=["week_over_week", "month_over_month", "quarter_over_quarter"]
    )
):
    """Perform period-over-period comparative analysis."""
    register = _get_mock_risk_register(register_id)
    results = {}
    
    for comp_type in comparison_types:
        # Mock comparison data
        current = {
            "total_risks": 25,
            "open_risks": 18,
            "critical_risk_count": 2,
            "high_risk_count": 5,
            "average_risk_score": 6.5
        }
        
        # Previous period slightly different
        previous = {k: v * 0.9 for k, v in current.items()}
        previous["total_risks"] = 22
        
        comparison = ComparativeAnalysis.compare(
            current_metrics=current,
            previous_metrics=previous,
            comparison_type=comp_type
        )
        
        # Build significant changes
        sig_changes = [
            ComparativeChangeItem(
                metric=item["metric"],
                current=item["current"],
                previous=item["previous"],
                change=item["change"],
                percentage_change=item["percentage_change"],
                direction=item["direction"]
            )
            for item in comparison.get_significant_changes()
        ]
        
        results[comp_type] = ComparativeAnalysisResponse(
            comparison_type=comp_type,
            current_period={
                "start": (datetime.utcnow() - timedelta(days=7)).isoformat() if "week" in comp_type else (datetime.utcnow() - timedelta(days=30)).isoformat(),
                "end": datetime.utcnow().isoformat(),
                "metrics": current
            },
            previous_period={
                "start": (datetime.utcnow() - timedelta(days=14)).isoformat() if "week" in comp_type else (datetime.utcnow() - timedelta(days=60)).isoformat(),
                "end": (datetime.utcnow() - timedelta(days=7)).isoformat() if "week" in comp_type else (datetime.utcnow() - timedelta(days=30)).isoformat(),
                "metrics": previous
            },
            absolute_changes=comparison.absolute_changes,
            percentage_changes=comparison.percentage_changes,
            significant_changes=sig_changes
        )
        
        comparative_cache[f"{register_id}:{comp_type}"] = comparison.to_dict()
    
    return results


# Comprehensive Summary

@router.get("/summary/{register_id}", response_model=TrendSummaryResponse)
async def get_trend_summary(
    register_id: str,
    days: int = Query(30, ge=7, le=90)
):
    """Generate comprehensive trend analysis summary."""
    register = _get_mock_risk_register(register_id)
    
    # Risk trends
    trends = {}
    for metric in ["critical_risk_count", "high_risk_count", "average_risk_score"]:
        trend = RiskTrend(metric_name=metric)
        trend.add_point(
            value=2.0 if "critical" in metric else (5.0 if "high" in metric else 6.5),
            timestamp=datetime.utcnow()
        )
        
        analysis = trend.analyze_trend()
        trends[metric] = {
            "metric_name": metric,
            "data_points": len(trend.data_points),
            "analysis": analysis
        }
    
    # Velocity
    velocity_data = await get_risk_velocity(register_id, days)
    
    # MTTR
    mttr_data = await get_mttr_metrics(register_id, days)
    
    # Predictive scores
    predictive_data = await get_predictive_scores(register_id)
    
    # Comparative analysis
    comparative_data = await get_comparative_analysis(register_id)
    
    return TrendSummaryResponse(
        generated_at=datetime.utcnow().isoformat(),
        risk_trends=trends,
        velocity=velocity_data,
        mttr=mttr_data,
        predictive_scores=predictive_data,
        comparative_analysis=comparative_data,
        anomalies=[]
    )


# Anomaly Detection

@router.get("/anomalies", response_model=List[AnomalyResponse])
async def list_anomalies(
    acknowledged: Optional[bool] = None,
    start_date: Optional[datetime] = None,
    scope_id: Optional[str] = None
):
    """List detected anomalies."""
    # Mock anomalies
    anomalies = [
        AnomalyResponse(
            id="anomaly-1",
            detected_at=(datetime.utcnow() - timedelta(days=2)).isoformat(),
            metric_type="critical_risk_count",
            anomaly_type="spike",
            expected_value=1.5,
            actual_value=3.0,
            deviation_percentage=100.0,
            is_acknowledged=False
        ),
        AnomalyResponse(
            id="anomaly-2",
            detected_at=(datetime.utcnow() - timedelta(days=5)).isoformat(),
            metric_type="average_risk_score",
            anomaly_type="dip",
            expected_value=7.0,
            actual_value=5.5,
            deviation_percentage=-21.4,
            is_acknowledged=True
        )
    ]
    
    result = anomalies
    if acknowledged is not None:
        result = [a for a in result if a.is_acknowledged == acknowledged]
    
    return result


@router.post("/anomalies/{anomaly_id}/acknowledge")
async def acknowledge_anomaly(
    anomaly_id: str,
    acknowledged_by: str = Query(..., description="User acknowledging the anomaly")
):
    """Acknowledge an anomaly."""
    # In real implementation, update database
    return {
        "id": anomaly_id,
        "acknowledged": True,
        "acknowledged_at": datetime.utcnow().isoformat(),
        "acknowledged_by": acknowledged_by
    }


# Chart Data

@router.post("/chart-data", response_model=ChartDataResponse)
async def get_chart_data(request: ChartDataRequest):
    """Get trend data formatted for chart visualization."""
    metrics_data = {}
    
    for metric_type in request.metric_types:
        points = await get_historical_metrics(
            metric_type=metric_type,
            register_id=request.scope_id or "default",
            days=request.days,
            granularity=request.aggregation
        )
        metrics_data[metric_type] = points
    
    end_time = datetime.utcnow()
    start_time = end_time - timedelta(days=request.days)
    
    return ChartDataResponse(
        period={
            "start": start_time.isoformat(),
            "end": end_time.isoformat()
        },
        metrics=metrics_data
    )


# Data Retention

@router.post("/retention/apply")
async def apply_retention_policy(
    metric_type: str,
    retention_days: int = Query(90, ge=1, le=3650)
):
    """Apply data retention policy."""
    # Mock implementation
    return {
        "metric_type": metric_type,
        "retention_days": retention_days,
        "deleted_granularities": {
            "raw": 120,
            "hourly": 45,
            "daily": 0
        },
        "total_deleted": 165,
        "applied_at": datetime.utcnow().isoformat()
    }


@router.get("/retention/policies")
async def get_retention_policies():
    """Get configured retention policies."""
    return [
        {
            "metric_type": "risk_metrics",
            "raw_retention_days": 30,
            "hourly_retention_days": 90,
            "daily_retention_days": 365,
            "weekly_retention_days": 730,
            "monthly_retention_days": None,
            "is_active": True
        },
        {
            "metric_type": "finding_metrics",
            "raw_retention_days": 30,
            "hourly_retention_days": 90,
            "daily_retention_days": 365,
            "weekly_retention_days": 730,
            "monthly_retention_days": None,
            "is_active": True
        }
    ]
