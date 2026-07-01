"""Cloud Security Score and Maturity Level value objects."""

from enum import Enum, auto
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional
from datetime import datetime


class MaturityLevel(str, Enum):
    """Security maturity levels for cloud environments."""
    INITIAL = "initial"           # Ad-hoc, undocumented processes
    DEVELOPING = "developing"     # Basic processes defined but not consistently applied
    DEFINED = "defined"             # Standard processes established
    MANAGED = "managed"             # Processes measured and controlled
    OPTIMIZING = "optimizing"       # Continuous improvement focus


class SecurityDomain(str, Enum):
    """Security domains for cloud assessment."""
    NETWORKING = "networking"
    IAM = "iam"
    STORAGE = "storage"
    ENCRYPTION = "encryption"
    SECRETS = "secrets"
    MONITORING = "monitoring"
    LOGGING = "logging"
    PUBLIC_EXPOSURE = "public_exposure"
    COMPUTE = "compute"
    ARCHITECTURE = "architecture"


@dataclass
class DomainScore:
    """Score for a specific security domain."""
    domain: SecurityDomain
    score: float  # 0-100
    weight: float  # Domain importance weight
    findings_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    passed_checks: int = 0
    total_checks: int = 0
    recommendations: List[str] = field(default_factory=list)
    
    @property
    def weighted_score(self) -> float:
        """Calculate weighted score for this domain."""
        return self.score * self.weight
    
    @property
    def compliance_percentage(self) -> float:
        """Calculate compliance percentage."""
        if self.total_checks == 0:
            return 0.0
        return (self.passed_checks / self.total_checks) * 100
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain.value,
            "score": round(self.score, 2),
            "weight": self.weight,
            "weighted_score": round(self.weighted_score, 2),
            "findings_count": self.findings_count,
            "severity_breakdown": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
            },
            "compliance_percentage": round(self.compliance_percentage, 2),
            "passed_checks": self.passed_checks,
            "total_checks": self.total_checks,
            "recommendations": self.recommendations[:5],  # Top 5
        }


@dataclass
class CloudSecurityScore:
    """Comprehensive cloud security score across all domains."""
    # Overall scores
    overall_score: float  # 0-100
    weighted_score: float  # Weight-adjusted score
    
    # Domain-specific scores
    domain_scores: Dict[SecurityDomain, DomainScore] = field(default_factory=dict)
    
    # Maturity assessment
    maturity_level: MaturityLevel = MaturityLevel.INITIAL
    maturity_score: float = 0.0  # 0-100
    
    # Provider info
    provider: str = ""
    account_id: Optional[str] = None
    
    # Assessment metadata
    assessment_id: str = ""
    assessed_at: datetime = field(default_factory=datetime.utcnow)
    assessment_duration_seconds: Optional[float] = None
    
    # Summary stats
    total_resources: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    
    # Compliance summary
    compliant_frameworks: List[str] = field(default_factory=list)
    non_compliant_frameworks: List[str] = field(default_factory=list)
    partial_compliance_frameworks: List[str] = field(default_factory=list)
    
    # Top risks
    top_risks: List[Dict[str, Any]] = field(default_factory=list)
    
    # Recommendations
    priority_recommendations: List[str] = field(default_factory=list)
    
    def get_domain_score(self, domain: SecurityDomain) -> Optional[DomainScore]:
        """Get score for a specific domain."""
        return self.domain_scores.get(domain)
    
    def get_lowest_scoring_domain(self) -> Optional[SecurityDomain]:
        """Identify the domain with the lowest score."""
        if not self.domain_scores:
            return None
        return min(self.domain_scores.keys(), key=lambda d: self.domain_scores[d].score)
    
    def get_highest_risk_domain(self) -> Optional[SecurityDomain]:
        """Identify the domain with the most critical/high findings."""
        if not self.domain_scores:
            return None
        return max(
            self.domain_scores.keys(),
            key=lambda d: (self.domain_scores[d].critical_count * 10 + 
                          self.domain_scores[d].high_count * 5)
        )
    
    def calculate_maturity_level(self) -> MaturityLevel:
        """Determine maturity level based on scores and practices."""
        if self.overall_score >= 90 and self.maturity_score >= 85:
            return MaturityLevel.OPTIMIZING
        elif self.overall_score >= 80 and self.maturity_score >= 70:
            return MaturityLevel.MANAGED
        elif self.overall_score >= 65 and self.maturity_score >= 55:
            return MaturityLevel.DEFINED
        elif self.overall_score >= 45 and self.maturity_score >= 35:
            return MaturityLevel.DEVELOPING
        return MaturityLevel.INITIAL
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "overall_score": round(self.overall_score, 2),
            "weighted_score": round(self.weighted_score, 2),
            "maturity_level": self.maturity_level.value,
            "maturity_score": round(self.maturity_score, 2),
            "provider": self.provider,
            "account_id": self.account_id,
            "assessment_id": self.assessment_id,
            "assessed_at": self.assessed_at.isoformat(),
            "assessment_duration_seconds": self.assessment_duration_seconds,
            "domain_scores": {
                domain.value: score.to_dict()
                for domain, score in self.domain_scores.items()
            },
            "summary": {
                "total_resources": self.total_resources,
                "total_findings": self.total_findings,
                "severity_breakdown": {
                    "critical": self.critical_findings,
                    "high": self.high_findings,
                    "medium": self.medium_findings,
                    "low": self.low_findings,
                },
            },
            "compliance": {
                "compliant": self.compliant_frameworks,
                "non_compliant": self.non_compliant_frameworks,
                "partial": self.partial_compliance_frameworks,
            },
            "top_risks": self.top_risks[:10],
            "priority_recommendations": self.priority_recommendations[:10],
            "lowest_scoring_domain": self.get_lowest_scoring_domain().value if self.get_lowest_scoring_domain() else None,
            "highest_risk_domain": self.get_highest_risk_domain().value if self.get_highest_risk_domain() else None,
        }


@dataclass
class CloudSecurityAssessment:
    """Complete cloud security assessment including score and detailed findings."""
    assessment_id: str
    score: CloudSecurityScore
    findings: List[Dict[str, Any]] = field(default_factory=list)
    resources: List[Dict[str, Any]] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "assessment_id": self.assessment_id,
            "score": self.score.to_dict(),
            "findings_count": len(self.findings),
            "resources_count": len(self.resources),
            "created_at": self.created_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "score_summary": {
                "overall_score": self.score.overall_score,
                "maturity_level": self.score.maturity_level.value,
                "critical_findings": self.score.critical_findings,
            },
        }
