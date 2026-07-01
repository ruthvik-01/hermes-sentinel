"""Security finding value objects for Cloud Security Intelligence."""

from enum import Enum, auto
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from datetime import datetime
from uuid import UUID, uuid4


class SecurityFindingSeverity(str, Enum):
    """Severity levels for cloud security findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SecurityFindingStatus(str, Enum):
    """Status of a security finding."""
    NEW = "new"
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    SUPPRESSED = "suppressed"
    FALSE_POSITIVE = "false_positive"


@dataclass
class CloudSecurityFinding:
    """A security finding in cloud infrastructure."""
    finding_type: str
    title: str
    description: str
    severity: SecurityFindingSeverity
    status: SecurityFindingStatus = SecurityFindingStatus.NEW
    
    # Identifiers
    id: UUID = field(default_factory=uuid4)
    finding_id: Optional[str] = None  # Provider-specific ID
    
    # Resource context
    resource_id: Optional[str] = None
    resource_type: Optional[str] = None
    provider: Optional[str] = None
    region: Optional[str] = None
    
    # CIS Benchmark
    cis_benchmark_id: Optional[str] = None
    cis_control: Optional[str] = None
    cis_description: Optional[str] = None
    
    # Details
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    
    # Risk scoring
    risk_score: float = 0.0
    exploitability_score: float = 0.0
    impact_score: float = 0.0
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None
    
    # Compliance
    compliance_frameworks: List[str] = field(default_factory=list)
    
    def update_status(self, new_status: SecurityFindingStatus):
        """Update finding status."""
        self.status = new_status
        self.updated_at = datetime.utcnow()
        if new_status == SecurityFindingStatus.RESOLVED:
            self.resolved_at = datetime.utcnow()
    
    def is_active(self) -> bool:
        """Check if finding is active (not resolved)."""
        return self.status not in [
            SecurityFindingStatus.RESOLVED,
            SecurityFindingStatus.FALSE_POSITIVE
        ]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": str(self.id),
            "finding_id": self.finding_id,
            "finding_type": self.finding_type,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "status": self.status.value,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "provider": self.provider,
            "region": self.region,
            "cis_benchmark_id": self.cis_benchmark_id,
            "cis_control": self.cis_control,
            "cis_description": self.cis_description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
            "risk_score": self.risk_score,
            "exploitability_score": self.exploitability_score,
            "impact_score": self.impact_score,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "compliance_frameworks": self.compliance_frameworks,
        }


@dataclass
class PrivilegeEscalationFinding(CloudSecurityFinding):
    """Finding for IAM privilege escalation risks."""
    iam_entity_type: Optional[str] = None  # user, role, policy
    iam_entity_name: Optional[str] = None
    escalation_path: List[str] = field(default_factory=list)
    overprivileged_permissions: List[str] = field(default_factory=list)
    wildcard_permissions: bool = False
    trust_policy_issues: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        if not self.finding_type:
            self.finding_type = "privilege_escalation"


@dataclass
class NetworkExposureFinding(CloudSecurityFinding):
    """Finding for network security group exposure."""
    security_group_id: Optional[str] = None
    security_group_name: Optional[str] = None
    vpc_id: Optional[str] = None
    open_ports: List[Dict[str, Any]] = field(default_factory=list)
    unrestricted_access: bool = False
    exposed_to_internet: bool = False
    rule_direction: Optional[str] = None  # ingress, egress
    
    def __post_init__(self):
        if not self.finding_type:
            self.finding_type = "network_exposure"


@dataclass
class StorageExposureFinding(CloudSecurityFinding):
    """Finding for storage bucket/container exposure."""
    bucket_name: Optional[str] = None
    public_access_enabled: bool = False
    encryption_enabled: bool = True
    encryption_type: Optional[str] = None
    versioning_enabled: bool = False
    logging_enabled: bool = False
    public_policy: bool = False
    public_acl: bool = False
    
    def __post_init__(self):
        if not self.finding_type:
            self.finding_type = "storage_exposure"


@dataclass
class IAMMisconfigurationFinding(CloudSecurityFinding):
    """Finding for IAM misconfigurations."""
    iam_entity_type: Optional[str] = None  # user, role, policy, group
    iam_entity_name: Optional[str] = None
    missing_mfa: bool = False
    password_policy_issues: List[str] = field(default_factory=list)
    inline_policies_with_issues: List[str] = field(default_factory=list)
    attached_policies_with_issues: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        if not self.finding_type:
            self.finding_type = "iam_misconfiguration"
