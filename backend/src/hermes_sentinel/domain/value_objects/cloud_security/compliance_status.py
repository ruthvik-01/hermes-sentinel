"""Compliance status value objects."""

from enum import Enum, auto
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from datetime import datetime
from uuid import UUID, uuid4


class ComplianceStatus(str, Enum):
    """Compliance status for a finding or resource."""
    PASS = "pass"
    FAIL = "fail"
    WARNING = "warning"
    NOT_APPLICABLE = "not_applicable"
    MANUAL_VERIFICATION = "manual_verification"


class ComplianceFramework(str, Enum):
    """Compliance frameworks supported."""
    # CIS Benchmarks
    CIS_AWS_FOUNDATIONS = "cis_aws_foundations"
    CIS_AZURE_FOUNDATIONS = "cis_azure_foundations"
    CIS_GCP_FOUNDATIONS = "cis_gcp_foundations"
    CIS_KUBERNETES = "cis_kubernetes"
    CIS_DOCKER = "cis_docker"
    
    # Regulatory
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"
    GDPR = "gdpr"
    SOC2 = "soc2"
    ISO27001 = "iso27001"
    NIST_800_53 = "nist_800_53"
    NIST_CSF = "nist_csf"
    
    # Cloud-specific
    AWS_WELL_ARCHITECTED = "aws_well_architected"
    AZURE_WELL_ARCHITECTED = "azure_well_architected"
    GCP_SECURITY_BENCHMARK = "gcp_security_benchmark"


@dataclass
class CISBenchmarkControl:
    """CIS Benchmark control definition."""
    benchmark_id: str  # e.g., "1.1"
    benchmark_version: str  # e.g., "1.5.0"
    title: str
    description: str
    severity: str
    rationale: str
    audit_procedure: str
    remediation: str
    impact: Optional[str] = None
    default_value: Optional[str] = None
    references: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "benchmark_id": self.benchmark_id,
            "benchmark_version": self.benchmark_version,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "rationale": self.rationale,
            "audit_procedure": self.audit_procedure,
            "remediation": self.remediation,
            "impact": self.impact,
            "default_value": self.default_value,
            "references": self.references,
        }


@dataclass
class ComplianceFinding:
    """Compliance finding mapping findings to frameworks."""
    framework: ComplianceFramework
    control_id: str
    control_version: str
    status: ComplianceStatus
    evidence: Dict[str, Any] = field(default_factory=dict)
    resource_id: Optional[str] = None
    resource_type: Optional[str] = None
    provider: Optional[str] = None
    region: Optional[str] = None
    
    # Timestamps
    assessed_at: datetime = field(default_factory=datetime.utcnow)
    last_checked: datetime = field(default_factory=datetime.utcnow)
    
    # Identifiers
    id: UUID = field(default_factory=uuid4)
    
    def update_status(self, status: ComplianceStatus, evidence: Optional[Dict[str, Any]] = None):
        """Update compliance status."""
        self.status = status
        if evidence:
            self.evidence.update(evidence)
        self.last_checked = datetime.utcnow()
    
    def is_compliant(self) -> bool:
        """Check if resource is compliant."""
        return self.status == ComplianceStatus.PASS


@dataclass
class ComplianceSummary:
    """Summary of compliance for a scan."""
    framework: ComplianceFramework
    total_controls: int = 0
    passed: int = 0
    failed: int = 0
    warnings: int = 0
    not_applicable: int = 0
    manual_verification: int = 0
    compliance_score: float = 0.0
    
    def calculate_score(self) -> float:
        """Calculate compliance score."""
        applicable = self.total_controls - self.not_applicable - self.manual_verification
        if applicable == 0:
            self.compliance_score = 0.0
        else:
            self.compliance_score = round(self.passed / applicable * 100, 2)
        return self.compliance_score
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework.value,
            "total_controls": self.total_controls,
            "passed": self.passed,
            "failed": self.failed,
            "warnings": self.warnings,
            "not_applicable": self.not_applicable,
            "manual_verification": self.manual_verification,
            "compliance_score": self.compliance_score,
        }
