"""
RiskProfile Entity

Multi-dimensional risk profile entity that captures comprehensive
risk assessment data for assets, applications, and infrastructure.
Part of the Risk Intelligence Engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

from ....domain.entities.assessment import SeverityLevel


class AssetType(str, Enum):
    """Types of assets that can have risk profiles."""
    APPLICATION = "application"
    DATABASE = "database"
    API = "api"
    INFRASTRUCTURE = "infrastructure"
    CLOUD_RESOURCE = "cloud_resource"
    IDENTITY = "identity"
    NETWORK = "network"
    CONTAINER = "container"
    SERVERLESS = "serverless"
    STORAGE = "storage"


class BusinessCriticality(str, Enum):
    """Business criticality levels for assets."""
    CRITICAL = "critical"       # Revenue-generating, customer-facing
    HIGH = "high"              # Important business functions
    MEDIUM = "medium"          # Supporting systems
    LOW = "low"                # Internal tools
    MINIMAL = "minimal"        # Non-essential


@dataclass
class RiskDimensions:
    """
    Multi-dimensional risk factors.
    
    Captures the various dimensions of risk assessment
    on a normalized 0.0-1.0 scale.
    """
    # Likelihood factors
    likelihood: float = 0.5  # Probability of occurrence
    threat_frequency: float = 0.5  # How often threats occur
    vulnerability_prevalence: float = 0.5  # How widespread the vuln is
    
    # Impact factors
    impact: float = 0.5  # Overall impact severity
    business_impact: float = 0.5  # Impact on business operations
    technical_impact: float = 0.5  # Impact on technical systems
    data_impact: float = 0.5  # Impact on data confidentiality/integrity
    
    # Exploitability factors
    exploitability: float = 0.5  # Ease of exploitation
    exploit_availability: float = 0.0  # Public exploit available (0-1)
    attack_complexity: float = 0.5  # Complexity of attack (0=easy, 1=hard)
    privileges_required: float = 0.5  # Privileges needed (0=none, 1=admin)
    user_interaction: float = 0.5  # User interaction needed (0=none, 1=required)
    
    # Exposure factors
    exposure: float = 0.5  # Exposure to threats
    attack_surface: float = 0.5  # Size of attack surface
    network_accessibility: float = 0.5  # Network exposure (0=internal, 1=internet)
    
    # Asset value factors
    asset_value: float = 0.5  # Value of the asset
    data_classification: float = 0.5  # Data sensitivity (0=public, 1=secret)
    compliance_scope: float = 0.0  # In scope for compliance (0-1)
    
    # Confidence factors
    confidence: float = 1.0  # Confidence in assessment (0-1)
    evidence_strength: float = 0.5  # Strength of evidence
    verification_status: float = 0.0  # Verification level (0=unverified, 1=verified)
    
    def __post_init__(self):
        """Normalize all values to 0.0-1.0 range."""
        for attr_name in self.__dataclass_fields__:
            value = getattr(self, attr_name)
            if isinstance(value, (int, float, Decimal)):
                setattr(self, attr_name, max(0.0, min(1.0, float(value))))
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "likelihood": {
                "likelihood": self.likelihood,
                "threat_frequency": self.threat_frequency,
                "vulnerability_prevalence": self.vulnerability_prevalence,
            },
            "impact": {
                "impact": self.impact,
                "business_impact": self.business_impact,
                "technical_impact": self.technical_impact,
                "data_impact": self.data_impact,
            },
            "exploitability": {
                "exploitability": self.exploitability,
                "exploit_availability": self.exploit_availability,
                "attack_complexity": self.attack_complexity,
                "privileges_required": self.privileges_required,
                "user_interaction": self.user_interaction,
            },
            "exposure": {
                "exposure": self.exposure,
                "attack_surface": self.attack_surface,
                "network_accessibility": self.network_accessibility,
            },
            "asset_value": {
                "asset_value": self.asset_value,
                "data_classification": self.data_classification,
                "compliance_scope": self.compliance_scope,
            },
            "confidence": {
                "confidence": self.confidence,
                "evidence_strength": self.evidence_strength,
                "verification_status": self.verification_status,
            }
        }


@dataclass
class SecurityScore:
    """
    Security score for a specific domain.
    
    Captures score value, previous score for trending,
    and contributing factors.
    """
    name: str
    score: float  # 0-100, higher is better
    previous_score: Optional[float] = None
    weight: float = 1.0  # Weight in overall calculation
    
    # Contributing factors
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    info_findings: int = 0
    
    # Sub-scores
    coverage_score: float = 0.0  # Assessment coverage
    maturity_score: float = 0.0  # Security maturity
    compliance_score: float = 0.0  # Compliance adherence
    
    calculated_at: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        self.score = max(0.0, min(100.0, float(self.score)))
        if self.previous_score is not None:
            self.previous_score = max(0.0, min(100.0, float(self.previous_score)))
    
    @property
    def trend_direction(self) -> str:
        """Determine trend direction."""
        if self.previous_score is None:
            return "unknown"
        diff = self.score - self.previous_score
        if abs(diff) < 1.0:
            return "stable"
        return "improving" if diff > 0 else "degrading"
    
    @property
    def trend_percentage(self) -> Optional[float]:
        """Calculate trend percentage change."""
        if self.previous_score is None or self.previous_score == 0:
            return None
        return round(((self.score - self.previous_score) / self.previous_score) * 100, 2)
    
    @property
    def risk_weighted_score(self) -> float:
        """Calculate score weighted by finding severities."""
        penalty = (
            self.critical_findings * 25 +
            self.high_findings * 10 +
            self.medium_findings * 4 +
            self.low_findings * 1 +
            self.info_findings * 0.1
        )
        return max(0.0, self.score - penalty)
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "name": self.name,
            "score": round(self.score, 2),
            "previous_score": round(self.previous_score, 2) if self.previous_score else None,
            "trend_direction": self.trend_direction,
            "trend_percentage": self.trend_percentage,
            "weight": self.weight,
            "findings": {
                "critical": self.critical_findings,
                "high": self.high_findings,
                "medium": self.medium_findings,
                "low": self.low_findings,
                "info": self.info_findings,
                "total": (
                    self.critical_findings + self.high_findings +
                    self.medium_findings + self.low_findings + self.info_findings
                )
            },
            "sub_scores": {
                "coverage": round(self.coverage_score, 2),
                "maturity": round(self.maturity_score, 2),
                "compliance": round(self.compliance_score, 2),
            },
            "risk_weighted_score": round(self.risk_weighted_score, 2),
            "calculated_at": self.calculated_at.isoformat(),
        }


@dataclass
class ScoreTrend:
    """
    Security score trend over time.
    
    Tracks historical scores and provides trend analysis.
    """
    history: List[Tuple[datetime, float]] = field(default_factory=list)
    window_days: int = 30
    
    def add_score(self, score: float, timestamp: Optional[datetime] = None):
        """Add a score to the history."""
        if timestamp is None:
            timestamp = datetime.utcnow()
        self.history.append((timestamp, max(0.0, min(100.0, float(score)))))
        # Keep only last 90 days
        cutoff = datetime.utcnow() - __import__('datetime').timedelta(days=90)
        self.history = [(t, s) for t, s in self.history if t >= cutoff]
    
    @property
    def current(self) -> Optional[float]:
        """Get current score."""
        return self.history[-1][1] if self.history else None
    
    @property
    def previous(self) -> Optional[float]:
        """Get previous score."""
        return self.history[-2][1] if len(self.history) > 1 else None
    
    @property
    def average(self, days: int = 30) -> Optional[float]:
        """Calculate average score over time period."""
        cutoff = datetime.utcnow() - __import__('datetime').timedelta(days=days)
        recent = [s for t, s in self.history if t >= cutoff]
        return sum(recent) / len(recent) if recent else None
    
    @property
    def trend_direction(self) -> str:
        """Calculate overall trend direction."""
        if len(self.history) < 2:
            return "unknown"
        
        recent = self.average(7) or self.current or 0
        older = self.average(30) or self.previous or recent
        
        if recent > older * 1.05:
            return "improving"
        elif recent < older * 0.95:
            return "degrading"
        return "stable"
    
    @property
    def volatility(self) -> Optional[float]:
        """Calculate score volatility (standard deviation)."""
        if len(self.history) < 2:
            return None
        scores = [s for _, s in self.history]
        mean = sum(scores) / len(scores)
        variance = sum((s - mean) ** 2 for s in scores) / len(scores)
        return round(variance ** 0.5, 2)
    
    def projected_score(self, days_ahead: int = 30) -> Optional[float]:
        """Project future score using simple linear regression."""
        if len(self.history) < 2:
            return None
        
        import statistics
        
        # Use last 30 days for projection
        cutoff = datetime.utcnow() - __import__('datetime').timedelta(days=30)
        recent = [(t, s) for t, s in self.history if t >= cutoff]
        
        if len(recent) < 2:
            return self.current
        
        # Convert to days from now
        now = datetime.utcnow()
        x = [(t - now).days for t, _ in recent]
        y = [s for _, s in recent]
        
        try:
            slope = statistics.correlation(x, y) * (statistics.stdev(y) / statistics.stdev(x))
        except:
            slope = 0
        
        current = y[-1]
        return max(0.0, min(100.0, current + (slope * days_ahead)))
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "current": self.current,
            "previous": self.previous,
            "average_30d": self.average(30),
            "trend_direction": self.trend_direction,
            "volatility": self.volatility,
            "projected_30d": self.projected_score(30),
            "data_points": len(self.history),
        }


@dataclass
class RiskProfile:
    """
    Comprehensive Risk Profile entity.
    
    Captures multi-dimensional risk assessment and security scores
    for assets, applications, and infrastructure.
    """
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    asset_id: Optional[UUID] = None
    asset_type: AssetType = AssetType.APPLICATION
    business_criticality: BusinessCriticality = BusinessCriticality.MEDIUM
    
    # Risk dimensions
    dimensions: RiskDimensions = field(default_factory=RiskDimensions)
    
    # Security scores by domain
    application_security_score: SecurityScore = field(
        default_factory=lambda: SecurityScore(name="application_security", score=100.0)
    )
    cloud_security_score: SecurityScore = field(
        default_factory=lambda: SecurityScore(name="cloud_security", score=100.0)
    )
    infrastructure_security_score: SecurityScore = field(
        default_factory=lambda: SecurityScore(name="infrastructure_security", score=100.0)
    )
    identity_security_score: SecurityScore = field(
        default_factory=lambda: SecurityScore(name="identity_security", score=100.0)
    )
    
    # Overall score trend
    overall_score_trend: ScoreTrend = field(default_factory=ScoreTrend)
    
    # Associated findings and risks
    finding_ids: List[UUID] = field(default_factory=list)
    risk_ids: List[UUID] = field(default_factory=list)
    
    # Tags and metadata
    tags: Set[str] = field(default_factory=set)
    environment: str = "production"  # production, staging, development
    region: Optional[str] = None
    owner: Optional[str] = None
    team: Optional[str] = None
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    assessed_at: Optional[datetime] = None
    next_assessment_due: Optional[datetime] = None
    
    def __post_init__(self):
        """Validate and initialize risk profile."""
        if not self.name:
            self.name = f"Risk Profile {self.id}"
    
    @property
    def overall_security_score(self) -> SecurityScore:
        """
        Calculate overall security score from component scores.
        
        Weighted average of all domain security scores.
        """
        scores = [
            (self.application_security_score, 0.30),
            (self.cloud_security_score, 0.25),
            (self.infrastructure_security_score, 0.25),
            (self.identity_security_score, 0.20),
        ]
        
        total_weight = sum(weight for _, weight in scores if _.score > 0)
        if total_weight == 0:
            weighted_score = 100.0
        else:
            weighted_score = sum(
                score.score * weight for score, weight in scores
            ) / total_weight
        
        # Calculate total findings
        total_critical = sum(s.critical_findings for s, _ in scores)
        total_high = sum(s.high_findings for s, _ in scores)
        total_medium = sum(s.medium_findings for s, _ in scores)
        total_low = sum(s.low_findings for s, _ in scores)
        total_info = sum(s.info_findings for s, _ in scores)
        
        # Get previous overall from trend
        previous = self.overall_score_trend.previous
        
        return SecurityScore(
            name="overall_security",
            score=round(weighted_score, 2),
            previous_score=previous,
            weight=1.0,
            critical_findings=total_critical,
            high_findings=total_high,
            medium_findings=total_medium,
            low_findings=total_low,
            info_findings=total_info,
            calculated_at=datetime.utcnow()
        )
    
    @property
    def business_risk_score(self) -> float:
        """
        Calculate business risk score based on dimensions.
        
        Combines business impact with likelihood and asset value.
        """
        d = self.dimensions
        
        # Business risk = likelihood * business_impact * asset_value / confidence
        base_risk = d.likelihood * d.business_impact * d.asset_value
        
        # Adjust for compliance
        compliance_multiplier = 1.0 + (d.compliance_scope * 0.5)
        
        # Adjust for data classification
        data_multiplier = 1.0 + (d.data_classification * 0.3)
        
        risk_score = base_risk * compliance_multiplier * data_multiplier
        
        # Apply confidence adjustment
        risk_score = risk_score * d.confidence
        
        return round(min(1.0, risk_score), 4)
    
    @property
    def inherent_risk(self) -> float:
        """
        Calculate inherent risk before controls.
        
        Based on impact, likelihood, and exposure.
        """
        d = self.dimensions
        return round(
            min(1.0, d.impact * d.likelihood * (1.0 + d.exposure)),
            4
        )
    
    @property
    def residual_risk(self) -> float:
        """
        Calculate residual risk after controls.
        
        Inherent risk reduced by security score.
    """
        security_effectiveness = self.overall_security_score.score / 100.0
        return round(
            self.inherent_risk * (1.0 - security_effectiveness * 0.8),
            4
        )
    
    @property
    def risk_level(self) -> SeverityLevel:
        """Determine overall risk level from residual risk."""
        rr = self.residual_risk
        if rr >= 0.8:
            return SeverityLevel.CRITICAL
        elif rr >= 0.6:
            return SeverityLevel.HIGH
        elif rr >= 0.4:
            return SeverityLevel.MEDIUM
        elif rr >= 0.2:
            return SeverityLevel.LOW
        return SeverityLevel.INFO
    
    def update_dimension(self, name: str, value: float) -> None:
        """Update a specific risk dimension."""
        if hasattr(self.dimensions, name):
            setattr(self.dimensions, name, max(0.0, min(1.0, float(value))))
            self.updated_at = datetime.utcnow()
    
    def update_security_score(
        self,
        score_type: str,
        score: float,
        findings: Optional[Dict[SeverityLevel, int]] = None
    ) -> None:
        """Update a specific security score."""
        score = max(0.0, min(100.0, float(score)))
        
        score_obj = SecurityScore(name=score_type, score=score)
        if findings:
            score_obj.critical_findings = findings.get(SeverityLevel.CRITICAL, 0)
            score_obj.high_findings = findings.get(SeverityLevel.HIGH, 0)
            score_obj.medium_findings = findings.get(SeverityLevel.MEDIUM, 0)
            score_obj.low_findings = findings.get(SeverityLevel.LOW, 0)
            score_obj.info_findings = findings.get(SeverityLevel.INFO, 0)
        
        if score_type == "application_security":
            self.application_security_score = score_obj
        elif score_type == "cloud_security":
            self.cloud_security_score = score_obj
        elif score_type == "infrastructure_security":
            self.infrastructure_security_score = score_obj
        elif score_type == "identity_security":
            self.identity_security_score = score_obj
        
        self.updated_at = datetime.utcnow()
    
    def record_assessment(self) -> None:
        """Record current scores to trend history."""
        overall = self.overall_security_score
        self.overall_score_trend.add_score(overall.score)
        self.assessed_at = datetime.utcnow()
        self.next_assessment_due = datetime.utcnow() + __import__('datetime').timedelta(days=30)
        self.updated_at = datetime.utcnow()
    
    def add_finding(self, finding_id: UUID) -> None:
        """Add a finding to this risk profile."""
        if finding_id not in self.finding_ids:
            self.finding_ids.append(finding_id)
            self.updated_at = datetime.utcnow()
    
    def add_risk(self, risk_id: UUID) -> None:
        """Add a risk to this risk profile."""
        if risk_id not in self.risk_ids:
            self.risk_ids.append(risk_id)
            self.updated_at = datetime.utcnow()
    
    def add_tag(self, tag: str) -> None:
        """Add a tag to this profile."""
        self.tags.add(tag)
        self.updated_at = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize risk profile to dictionary."""
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "asset": {
                "id": str(self.asset_id) if self.asset_id else None,
                "type": self.asset_type.value,
                "criticality": self.business_criticality.value,
            },
            "dimensions": self.dimensions.to_dict(),
            "risk_scores": {
                "business_risk": self.business_risk_score,
                "inherent_risk": self.inherent_risk,
                "residual_risk": self.residual_risk,
                "risk_level": self.risk_level.value,
            },
            "security_scores": {
                "overall": self.overall_security_score.to_dict(),
                "application": self.application_security_score.to_dict(),
                "cloud": self.cloud_security_score.to_dict(),
                "infrastructure": self.infrastructure_security_score.to_dict(),
                "identity": self.identity_security_score.to_dict(),
                "trend": self.overall_score_trend.to_dict(),
            },
            "findings": {
                "count": len(self.finding_ids),
                "ids": [str(fid) for fid in self.finding_ids],
            },
            "risks": {
                "count": len(self.risk_ids),
                "ids": [str(rid) for rid in self.risk_ids],
            },
            "metadata": {
                "tags": list(self.tags),
                "environment": self.environment,
                "region": self.region,
                "owner": self.owner,
                "team": self.team,
            },
            "timestamps": {
                "created_at": self.created_at.isoformat(),
                "updated_at": self.updated_at.isoformat(),
                "assessed_at": self.assessed_at.isoformat() if self.assessed_at else None,
                "next_assessment_due": self.next_assessment_due.isoformat() if self.next_assessment_due else None,
            }
        }


@dataclass
class RiskProfileCollection:
    """
    Collection of risk profiles with aggregation capabilities.
    """
    profiles: List[RiskProfile] = field(default_factory=list)
    name: str = ""
    description: str = ""
    
    def add_profile(self, profile: RiskProfile) -> None:
        """Add a risk profile to the collection."""
        self.profiles.append(profile)
    
    def get_by_asset_type(self, asset_type: AssetType) -> List[RiskProfile]:
        """Filter profiles by asset type."""
        return [p for p in self.profiles if p.asset_type == asset_type]
    
    def get_by_criticality(self, criticality: BusinessCriticality) -> List[RiskProfile]:
        """Filter profiles by business criticality."""
        return [p for p in self.profiles if p.business_criticality == criticality]
    
    def get_high_risk_profiles(self, threshold: float = 0.6) -> List[RiskProfile]:
        """Get profiles with residual risk above threshold."""
        return [p for p in self.profiles if p.residual_risk >= threshold]
    
    @property
    def aggregate_security_score(self) -> SecurityScore:
        """Calculate aggregate security score across all profiles."""
        if not self.profiles:
            return SecurityScore(name="aggregate", score=100.0)
        
        scores = [p.overall_security_score.score for p in self.profiles]
        avg_score = sum(scores) / len(scores)
        
        # Findings
        total_critical = sum(p.overall_security_score.critical_findings for p in self.profiles)
        total_high = sum(p.overall_security_score.high_findings for p in self.profiles)
        total_medium = sum(p.overall_security_score.medium_findings for p in self.profiles)
        total_low = sum(p.overall_security_score.low_findings for p in self.profiles)
        total_info = sum(p.overall_security_score.info_findings for p in self.profiles)
        
        return SecurityScore(
            name="aggregate",
            score=round(avg_score, 2),
            critical_findings=total_critical,
            high_findings=total_high,
            medium_findings=total_medium,
            low_findings=total_low,
            info_findings=total_info
        )
    
    def get_risk_distribution(self) -> Dict[str, int]:
        """Get distribution of risk levels across profiles."""
        distribution = {level.value: 0 for level in SeverityLevel}
        for profile in self.profiles:
            distribution[profile.risk_level.value] += 1
        return distribution
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize collection to dictionary."""
        return {
            "name": self.name,
            "description": self.description,
            "profile_count": len(self.profiles),
            "aggregate_score": self.aggregate_security_score.to_dict(),
            "risk_distribution": self.get_risk_distribution(),
            "profiles": [p.to_dict() for p in self.profiles],
        }
