"""Risk entity for the Risk Intelligence Engine."""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Set
from uuid import UUID, uuid4
from datetime import datetime
from enum import Enum

from hermes_sentinel.domain.value_objects.risk.risk_level import RiskLevel, RiskSeverity
from hermes_sentinel.domain.value_objects.risk.risk_category import RiskCategory, RiskTaxonomy, RiskMetadata
from hermes_sentinel.domain.value_objects.risk.cvss_scoring import CVSSVector, EPSSScore, CompositeRiskScore


class RiskStatus(str, Enum):
    """Risk lifecycle status."""
    IDENTIFIED = "identified"
    VERIFIED = "verified"
    ACCEPTED = "accepted"
    MITIGATED = "mitigated"
    TRANSFERRED = "transferred"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


@dataclass
class Risk:
    """
    Core Risk entity representing a security risk.
    
    Aggregates risk level, categorization, scoring, and lifecycle.
    """
    id: UUID = field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    
    # Core Risk Attributes
    level: RiskLevel = field(default_factory=lambda: RiskLevel(RiskSeverity.INFO, 0.0))
    category: RiskCategory = RiskCategory.SECURITY_MISCONFIGURATION
    taxonomy: Optional[RiskTaxonomy] = None
    status: RiskStatus = RiskStatus.IDENTIFIED
    
    # Scoring
    cvss_vector: Optional[CVSSVector] = None
    cvss_score: Optional[float] = None
    epss_score: Optional[EPSSScore] = None
    composite_score: Optional[CompositeRiskScore] = None
    
    # Context
    asset_id: Optional[UUID] = None
    finding_ids: List[UUID] = field(default_factory=list)
    threat_ids: List[str] = field(default_factory=list)  # MITRE ATT&CK IDs
    
    # Risk Assessment
    likelihood: float = 0.5  # 0.0 to 1.0
    business_impact: float = 0.5  # 0.0 to 1.0
    technical_impact: float = 0.5  # 0.0 to 1.0
    
    # Remediation
    remediation_effort: str = "medium"  # low, medium, high
    remediation_complexity: str = "medium"
    estimated_fix_time_hours: Optional[float] = None
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    identified_at: datetime = field(default_factory=datetime.utcnow)
    verified_at: Optional[datetime] = None
    mitigated_at: Optional[datetime] = None
    
    # Metadata
    metadata: RiskMetadata = field(default_factory=lambda: RiskMetadata(
        discovered_at=datetime.utcnow()
    ))
    tags: Set[str] = field(default_factory=set)
    custom_fields: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        if self.taxonomy is None:
            self.taxonomy = RiskTaxonomy.from_category(self.category)
        self._calculate_composite_if_needed()
    
    def _calculate_composite_if_needed(self):
        """Calculate composite score if both CVSS and EPSS available."""
        if self.cvss_score and self.epss_score and not self.composite_score:
            self.composite_score = CompositeRiskScore.calculate(
                self.cvss_score,
                self.epss_score.epss_score
            )
            # Update risk level based on composite score
            self.level = RiskLevel.from_cvss(self.composite_score.combined_score)
    
    def update_cvss(self, vector: CVSSVector):
        """Update risk with CVSS vector and recalculate score."""
        self.cvss_vector = vector
        self.cvss_score = vector.calculate_score()
        self._calculate_composite_if_needed()
        self.updated_at = datetime.utcnow()
    
    def update_epss(self, epss: EPSSScore):
        """Update risk with EPSS score."""
        self.epss_score = epss
        self._calculate_composite_if_needed()
        self.updated_at = datetime.utcnow()
    
    def transition(self, new_status: RiskStatus):
        """Transition risk to new status."""
        self.status = new_status
        self.updated_at = datetime.utcnow()
        
        if new_status == RiskStatus.VERIFIED:
            self.verified_at = datetime.utcnow()
            self.metadata.verified_at = datetime.utcnow()
        elif new_status == RiskStatus.MITIGATED:
            self.mitigated_at = datetime.utcnow()
    
    def add_finding(self, finding_id: UUID):
        """Add correlated finding to this risk."""
        if finding_id not in self.finding_ids:
            self.finding_ids.append(finding_id)
            self.updated_at = datetime.utcnow()
    
    def add_threat(self, threat_id: str):
        """Add MITRE ATT&CK threat ID."""
        if threat_id not in self.threat_ids:
            self.threat_ids.append(threat_id)
            self.updated_at = datetime.utcnow()
    
    def calculate_priority_score(self) -> float:
        """
        Calculate priority score for remediation (0-100).
        
        Considers risk level, likelihood, business impact, and remediation effort.
        """
        base_score = self.level.score * 10  # 0-100
        
        # Adjust for likelihood
        likelihood_multiplier = 1.0 + (self.likelihood * 0.5)  # 1.0 to 1.5
        
        # Adjust for business impact
        impact_multiplier = 1.0 + (self.business_impact * 0.3)  # 1.0 to 1.3
        
        # Adjust for effort (lower effort = higher priority)
        effort_factors = {"low": 1.2, "medium": 1.0, "high": 0.8}
        effort_multiplier = effort_factors.get(self.remediation_effort, 1.0)
        
        priority = base_score * likelihood_multiplier * impact_multiplier * effort_multiplier
        return min(priority, 100.0)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert risk to dictionary."""
        return {
            "id": str(self.id),
            "title": self.title,
            "description": self.description,
            "level": {
                "severity": self.level.severity.value,
                "score": self.level.score
            },
            "category": self.category.value,
            "status": self.status.value,
            "cvss_score": self.cvss_score,
            "epss_score": self.epss_score.epss_score if self.epss_score else None,
            "composite_score": self.composite_score.combined_score if self.composite_score else None,
            "likelihood": self.likelihood,
            "business_impact": self.business_impact,
            "priority_score": self.calculate_priority_score(),
            "remediation_effort": self.remediation_effort,
            "estimated_fix_time_hours": self.estimated_fix_time_hours,
            "asset_id": str(self.asset_id) if self.asset_id else None,
            "finding_count": len(self.finding_ids),
            "threat_ids": self.threat_ids,
            "created_at": self.created_at.isoformat(),
            "status_age_days": (datetime.utcnow() - self.identified_at).days
        }


@dataclass
class RiskRegister:
    """Collection of risks for an assessment or scope."""
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    assessment_id: Optional[UUID] = None
    risks: List[Risk] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def add_risk(self, risk: Risk):
        """Add risk to register."""
        self.risks.append(risk)
    
    def remove_risk(self, risk_id: UUID) -> bool:
        """Remove risk from register."""
        initial_len = len(self.risks)
        self.risks = [r for r in self.risks if r.id != risk_id]
        return len(self.risks) < initial_len
    
    def get_by_severity(self, severity: RiskSeverity) -> List[Risk]:
        """Filter risks by severity."""
        return [r for r in self.risks if r.level.severity == severity]
    
    def get_by_category(self, category: RiskCategory) -> List[Risk]:
        """Filter risks by category."""
        return [r for r in self.risks if r.category == category]
    
    def get_by_status(self, status: RiskStatus) -> List[Risk]:
        """Filter risks by status."""
        return [r for r in self.risks if r.status == status]
    
    def get_open_risks(self) -> List[Risk]:
        """Get all open (non-closed) risks."""
        return [r for r in self.risks 
                if r.status not in [RiskStatus.CLOSED, RiskStatus.FALSE_POSITIVE]]
    
    def get_priority_risks(self, limit: int = 10) -> List[Risk]:
        """Get top priority risks by score."""
        open_risks = self.get_open_risks()
        sorted_risks = sorted(open_risks, key=lambda r: r.calculate_priority_score(), reverse=True)
        return sorted_risks[:limit]
    
    def get_risk_summary(self) -> Dict[str, Any]:
        """Generate summary statistics for the risk register."""
        total = len(self.risks)
        open_count = len(self.get_open_risks())
        
        severity_counts = {}
        for risk in self.risks:
            sev = risk.level.severity.value
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        
        category_counts = {}
        for risk in self.risks:
            cat = risk.category.value
            category_counts[cat] = category_counts.get(cat, 0) + 1
        
        avg_score = sum(r.level.score for r in self.risks) / total if total > 0 else 0
        
        return {
            "total_risks": total,
            "open_risks": open_count,
            "closed_risks": total - open_count,
            "severity_distribution": severity_counts,
            "category_distribution": category_counts,
            "average_risk_score": round(avg_score, 2),
            "critical_risk_count": severity_counts.get("critical", 0),
            "high_risk_count": severity_counts.get("high", 0)
        }