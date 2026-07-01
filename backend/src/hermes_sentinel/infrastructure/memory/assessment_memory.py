"""
Assessment Memory System

Hermes remembers past assessments, learns patterns, and tracks improvements.

Provides:
- Historical analysis
- Trend detection
- Recurring issue identification
- Organizational learning
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

import statistics


class TrendDirection(str, Enum):
    """Direction of security trend."""
    IMPROVING = "improving"
    DECLINING = "declining"
    STABLE = "stable"
    VOLATILE = "volatile"


class FindingPattern(str, Enum):
    """Patterns in findings over time."""
    RECURRING = "recurring"      # Same issue appears multiple times
    REGRESSION = "regression"    # Fixed issue returned
    NEW = "new"                  # New type of issue
    RESOLVED = "resolved"        # Issue no longer appears
    PERSISTENT = "persistent"    # Issue never resolved


@dataclass
class FindingSignature:
    """Unique signature for a type of finding."""
    category: str = ""
    title_pattern: str = ""
    severity: str = ""
    asset_type: str = ""
    
    def matches(self, finding: Dict[str, Any]) -> bool:
        """Check if a finding matches this signature."""
        return (
            finding.get("category") == self.category and
            finding.get("severity") == self.severity
        )
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "title_pattern": self.title_pattern,
            "severity": self.severity,
            "asset_type": self.asset_type,
        }


@dataclass
class HistoricalFinding:
    """A finding tracked over time."""
    signature: FindingSignature = field(default_factory=FindingSignature)
    first_seen: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    occurrences: List[UUID] = field(default_factory=list)  # Assessment IDs
    
    # Resolution tracking
    resolved_at: Optional[datetime] = None
    resolution_time_days: Optional[int] = None
    
    # Pattern
    pattern: FindingPattern = FindingPattern.NEW
    
    def update_pattern(self) -> None:
        """Update the finding pattern based on history."""
        if self.resolved_at and len(self.occurrences) > 1:
            self.pattern = FindingPattern.REGRESSION if self.last_seen > self.resolved_at else FindingPattern.RESOLVED
        elif len(self.occurrences) > 3:
            self.pattern = FindingPattern.PERSISTENT
        else:
            self.pattern = FindingPattern.RECURRING


@dataclass
class SecurityTrend:
    """A security trend over time."""
    metric_name: str = ""
    time_period: str = ""  # e.g., "30d", "90d", "1y"
    direction: TrendDirection = TrendDirection.STABLE
    
    # Values
    current_value: Decimal = Decimal("0")
    previous_value: Decimal = Decimal("0")
    change_percent: Decimal = Decimal("0")
    
    # Historical data
    data_points: List[Tuple[datetime, Decimal]] = field(default_factory=list)
    
    def calculate_direction(self) -> None:
        """Calculate trend direction from data points."""
        if len(self.data_points) < 2:
            self.direction = TrendDirection.STABLE
            return
        
        # Calculate simple trend
        first_val = self.data_points[0][1]
        last_val = self.data_points[-1][1]
        
        if last_val > first_val * Decimal("1.1"):
            self.direction = TrendDirection.DECLINING
        elif last_val < first_val * Decimal("0.9"):
            self.direction = TrendDirection.IMPROVING
        else:
            # Check volatility
            values = [v for _, v in self.data_points]
            if len(values) > 2:
                std_dev = statistics.stdev(values)
                mean = statistics.mean(values)
                if std_dev / mean > Decimal("0.2"):
                    self.direction = TrendDirection.VOLATILE
                else:
                    self.direction = TrendDirection.STABLE


@dataclass
class OrganizationalLearning:
    """Insights about organizational security patterns."""
    generated_at: datetime = field(default_factory=datetime.utcnow)
    
    # Common weaknesses
    recurring_weaknesses: List[FindingSignature] = field(default_factory=list)
    
    # Improvement areas
    improvement_trends: List[SecurityTrend] = field(default_factory=list)
    
    # Team patterns
    team_performance: Dict[str, TeamPerformance] = field(default_factory=dict)
    
    # Recommendations based on history
    historical_recommendations: List[str] = field(default_factory=list)


@dataclass
class TeamPerformance:
    """Performance metrics for a security team."""
    team_name: str = ""
    average_resolution_time_days: float = 0.0
    findings_assigned: int = 0
    findings_resolved: int = 0
    resolution_rate: Decimal = Decimal("0")
    trend: TrendDirection = TrendDirection.STABLE


class AssessmentMemory:
    """
    Assessment Memory System.
    
    Hermes remembers and learns from past assessments.
    
    Usage:
        memory = AssessmentMemory(repository)
        memory.record_assessment(assessment)
        trends = memory.analyze_trends(period="90d")
        recurring = memory.find_recurring_issues()
    """
    
    def __init__(self, repository=None):
        self.repository = repository
        self._historical_findings: Dict[str, HistoricalFinding] = {}
        self._trends: List[SecurityTrend] = []
        self._learning: Optional[OrganizationalLearning] = None
    
    async def record_assessment(self, assessment_id: UUID, findings: List[Dict]) -> None:
        """Record findings from an assessment."""
        for finding in findings:
            await self._record_finding(assessment_id, finding)
    
    async def _record_finding(
        self,
        assessment_id: UUID,
        finding: Dict[str, Any]
    ) -> None:
        """Record a single finding."""
        signature = FindingSignature(
            category=finding.get("category", ""),
            severity=finding.get("severity", ""),
            title_pattern=finding.get("title", "")[:50],
        )
        
        key = f"{signature.category}:{signature.severity}:{signature.title_pattern}"
        
        if key in self._historical_findings:
            hist = self._historical_findings[key]
            hist.last_seen = datetime.utcnow()
            hist.occurrences.append(assessment_id)
        else:
            hist = HistoricalFinding(
                signature=signature,
                occurrences=[assessment_id],
            )
            self._historical_findings[key] = hist
        
        hist.update_pattern()
    
    async def analyze_trends(
        self,
        period: str = "90d",
        metrics: Optional[List[str]] = None
    ) -> List[SecurityTrend]:
        """Analyze security trends over time."""
        metrics = metrics or [
            "risk_score",
            "critical_findings",
            "high_findings",
            "mean_time_to_remediation",
            "security_score",
        ]
        
        trends = []
        for metric in metrics:
            trend = await self._calculate_metric_trend(metric, period)
            trends.append(trend)
        
        self._trends = trends
        return trends
    
    async def _calculate_metric_trend(
        self,
        metric: str,
        period: str
    ) -> SecurityTrend:
        """Calculate trend for a specific metric."""
        # Parse period
        days = self._parse_period(period)
        
        # Get historical data (placeholder)
        data_points = [(datetime.utcnow(), Decimal("75.0"))]
        
        trend = SecurityTrend(
            metric_name=metric,
            time_period=period,
            current_value=data_points[-1][1] if data_points else Decimal("0"),
            previous_value=data_points[0][1] if data_points else Decimal("0"),
            data_points=data_points,
        )
        
        trend.calculate_direction()
        return trend
    
    def _parse_period(self, period: str) -> int:
        """Parse period string to days."""
        units = {
            "d": 1,
            "w": 7,
            "m": 30,
            "y": 365,
        }
        value = int(period[:-1])
        unit = period[-1]
        return value * units.get(unit, 1)
    
    def find_recurring_issues(self, min_occurrences: int = 3) -> List[HistoricalFinding]:
        """Find issues that keep recurring."""
        return [
            h for h in self._historical_findings.values()
            if len(h.occurrences) >= min_occurrences
        ]
    
    def find_regression(self) -> List[HistoricalFinding]:
        """Find issues that were fixed but returned."""
        return [
            h for h in self._historical_findings.values()
            if h.pattern == FindingPattern.REGRESSION
        ]
    
    def generate_learning(self) -> OrganizationalLearning:
        """Generate organizational learning insights."""
        learning = OrganizationalLearning()
        
        # Find recurring weaknesses
        learning.recurring_weaknesses = [
            h.signature for h in self._historical_findings.values()
            if len(h.occurrences) >= 3
        ]
        
        # Analyze trends
        learning.improvement_trends = self._trends
        
        # Generate recommendations
        learning.historical_recommendations = self._generate_recommendations()
        
        self._learning = learning
        return learning
    
    def _generate_recommendations(self) -> List[str]:
        """Generate recommendations based on historical data."""
        recommendations = []
        
        # Check for persistent issues
        persistent = [h for h in self._historical_findings.values()
                     if h.pattern == FindingPattern.PERSISTENT]
        if persistent:
            categories = set(s.signature.category for s in persistent)
            recommendations.append(
                f"Consider architectural review for persistent issues in: {', '.join(categories)}"
            )
        
        # Check for regressions
        regressions = self.find_regression()
        if regressions:
            recommendations.append(
                f"Implement regression tests for {len(regressions)} previously fixed issues"
            )
        
        # Check trends
        declining = [t for t in self._trends if t.direction == TrendDirection.DECLINING]
        if declining:
            recommendations.append(
                f"Urgent: {len(declining)} security metrics trending downward"
            )
        
        return recommendations
    
    def export_memory(self) -> Dict[str, Any]:
        """Export all memory data."""
        return {
            "historical_findings": [
                {
                    "signature": h.signature.to_dict(),
                    "first_seen": h.first_seen.isoformat(),
                    "last_seen": h.last_seen.isoformat(),
                    "occurrences": [str(o) for o in h.occurrences],
                    "pattern": h.pattern.value,
                }
                for h in self._historical_findings.values()
            ],
            "trends": [
                {
                    "metric": t.metric_name,
                    "direction": t.direction.value,
                    "current": float(t.current_value),
                    "change": float(t.change_percent),
                }
                for t in self._trends
            ],
            "learning": self._learning.to_dict() if self._learning else None,
        }
    
    def get_security_score_trend(self) -> Optional[SecurityTrend]:
        """Get the overall security score trend."""
        for trend in self._trends:
            if trend.metric_name == "security_score":
                return trend
        return None
    
    def predict_next_assessment_risk(self) -> Decimal:
        """Predict risk level for next assessment based on trends."""
        if not self._trends:
            return Decimal("50")
        
        # Weight trends by recency
        total_weight = Decimal("0")
        weighted_sum = Decimal("0")
        
        for trend in self._trends:
            weight = Decimal("1.0")
            if trend.direction == TrendDirection.IMPROVING:
                weighted_sum += trend.current_value * weight
            elif trend.direction == TrendDirection.DECLINING:
                weighted_sum += trend.current_value * weight * Decimal("1.2")
            else:
                weighted_sum += trend.current_value * weight
            total_weight += weight
        
        if total_weight == 0:
            return Decimal("50")
        
        return (weighted_sum / total_weight).quantize(Decimal("0.1"))
