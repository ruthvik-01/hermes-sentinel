"""Risk Category value objects for Risk Intelligence Engine."""

from enum import Enum, auto
from dataclasses import dataclass
from typing import Optional, Set, List
from datetime import datetime


class RiskCategory(str, Enum):
    """Comprehensive risk categories for security assessment."""
    # Technical Risks
    INJECTION = "injection"
    BROKEN_AUTHENTICATION = "broken_authentication"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    XXE = "xxe"
    BROKEN_ACCESS_CONTROL = "broken_access_control"
    SECURITY_MISCONFIGURATION = "security_misconfiguration"
    XSS = "xss"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    USING_KNOWN_VULNERABLE_COMPONENTS = "using_known_vulnerable_components"
    INSUFFICIENT_LOGGING_MONITORING = "insufficient_logging_monitoring"
    
    # Cloud Risks
    IAM_MISCONFIGURATION = "iam_misconfiguration"
    NETWORK_EXPOSURE = "network_exposure"
    DATA_EXFILTRATION = "data_exfiltration"
    DENIAL_OF_SERVICE = "denial_of_service"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    
    # Compliance Risks
    GDPR = "gdpr"
    HIPAA = "hipaa"
    PCI_DSS = "pci_dss"
    SOC2 = "soc2"
    ISO27001 = "iso27001"
    NIST_800_53 = "nist_800_53"
    CWE_MAPPING = "cwe_mapping"
    
    # Business Risks
    REPUTATIONAL_DAMAGE = "reputational_damage"
    FINANCIAL_LOSS = "financial_loss"
    BUSINESS_DISRUPTION = "business_disruption"
    REGULATORY_PENALTY = "regulatory_penalty"


class RiskType(str, Enum):
    """Types of risk classifications."""
    VULNERABILITY = "vulnerability"
    THREAT = "threat"
    COMPLIANCE_GAP = "compliance_gap"
    BUSINESS_IMPACT = "business_impact"
    OPERATIONAL = "operational"
    STRATEGIC = "strategic"


@dataclass(frozen=True)
class RiskTaxonomy:
    """Maps risk to industry frameworks and standards."""
    category: RiskCategory
    risk_type: RiskType
    owasp_top_10: Optional[str] = None
    cwe_ids: Optional[Set[str]] = None
    
    def __post_init__(self):
        if self.cwe_ids is None:
            # Use object.__setattr__ because dataclass is frozen
            object.__setattr__(self, 'cwe_ids', set())
    
    # OWASP Top 10 2021 mappings
    OWASP_MAPPINGS = {
        RiskCategory.INJECTION: "A01:2021",
        RiskCategory.BROKEN_AUTHENTICATION: "A07:2021",
        RiskCategory.SENSITIVE_DATA_EXPOSURE: "A02:2021",
        RiskCategory.XXE: "A05:2021",
        RiskCategory.BROKEN_ACCESS_CONTROL: "A01:2021",
        RiskCategory.SECURITY_MISCONFIGURATION: "A05:2021",
        RiskCategory.XSS: "A03:2021",
        RiskCategory.INSECURE_DESERIALIZATION: "A08:2021",
        RiskCategory.USING_KNOWN_VULNERABLE_COMPONENTS: "A06:2021",
        RiskCategory.INSUFFICIENT_LOGGING_MONITORING: "A09:2021",
    }
    
    @classmethod
    def from_category(cls, category: RiskCategory) -> "RiskTaxonomy":
        """Create taxonomy from category with automatic mappings."""
        owasp = cls.OWASP_MAPPINGS.get(category)
        
        # Determine risk type from category
        if category in [RiskCategory.GDPR, RiskCategory.HIPAA, RiskCategory.PCI_DSS,
                      RiskCategory.SOC2, RiskCategory.ISO27001]:
            risk_type = RiskType.COMPLIANCE_GAP
        elif category in [RiskCategory.INJECTION, RiskCategory.XSS, RiskCategory.XXE,
                          RiskCategory.INSECURE_DESERIALIZATION]:
            risk_type = RiskType.VULNERABILITY
        else:
            risk_type = RiskType.THREAT
            
        return cls(
            category=category,
            risk_type=risk_type,
            owasp_top_10=owasp
        )


@dataclass
class RiskMetadata:
    """Additional context for risk classification."""
    discovered_at: datetime
    verified_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    confidence_score: float = 1.0  # 0.0 to 1.0
    false_positive_rate: float = 0.0
    
    def is_expired(self) -> bool:
        """Check if risk assessment has expired."""
        if self.expires_at is None:
            return False
        return datetime.utcnow() > self.expires_at