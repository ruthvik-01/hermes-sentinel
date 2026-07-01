"""Cloud Security domain entities."""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from datetime import datetime
from uuid import UUID, uuid4

from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus
)
from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudResource, CloudResourceType, ScanScope
)
from hermes_sentinel.domain.value_objects.cloud_security.compliance_status import (
    ComplianceFinding, ComplianceStatus, ComplianceFramework, ComplianceSummary
)


@dataclass
class CloudScan:
    """Entity representing a cloud security scan."""
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    scope: Optional[ScanScope] = None
    
    # Status
    status: str = "pending"  # pending, running, completed, failed, cancelled
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    
    # Results
    findings: List[CloudSecurityFinding] = field(default_factory=list)
    resources_scanned: int = 0
    
    # Statistics
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    
    def start(self):
        """Mark scan as started."""
        self.status = "running"
        self.started_at = datetime.utcnow()
    
    def complete(self):
        """Mark scan as completed."""
        self.status = "completed"
        self.completed_at = datetime.utcnow()
        self._update_counts()
    
    def fail(self, error: str = ""):
        """Mark scan as failed."""
        self.status = "failed"
        self.completed_at = datetime.utcnow()
    
    def cancel(self):
        """Cancel scan."""
        self.status = "cancelled"
        self.completed_at = datetime.utcnow()
    
    def add_finding(self, finding: CloudSecurityFinding):
        """Add a finding to the scan."""
        self.findings.append(finding)
        self._update_counts()
    
    def _update_counts(self):
        """Update severity counts."""
        self.critical_count = sum(1 for f in self.findings 
                                  if f.severity == SecurityFindingSeverity.CRITICAL and f.is_active())
        self.high_count = sum(1 for f in self.findings 
                              if f.severity == SecurityFindingSeverity.HIGH and f.is_active())
        self.medium_count = sum(1 for f in self.findings 
                                if f.severity == SecurityFindingSeverity.MEDIUM and f.is_active())
        self.low_count = sum(1 for f in self.findings 
                             if f.severity == SecurityFindingSeverity.LOW and f.is_active())
        self.info_count = sum(1 for f in self.findings 
                              if f.severity == SecurityFindingSeverity.INFO)
    
    def get_active_findings(self) -> List[CloudSecurityFinding]:
        """Get all active (non-resolved) findings."""
        return [f for f in self.findings if f.is_active()]
    
    def get_findings_by_severity(self, severity: SecurityFindingSeverity) -> List[CloudSecurityFinding]:
        """Get findings by severity."""
        return [f for f in self.findings 
                if f.severity == severity and f.is_active()]
    
    def get_findings_by_resource(self, resource_id: str) -> List[CloudSecurityFinding]:
        """Get findings for a specific resource."""
        return [f for f in self.findings if f.resource_id == resource_id and f.is_active()]
    
    def get_risk_score(self) -> float:
        """Calculate overall risk score for the scan."""
        weights = {
            SecurityFindingSeverity.CRITICAL: 10,
            SecurityFindingSeverity.HIGH: 7,
            SecurityFindingSeverity.MEDIUM: 5,
            SecurityFindingSeverity.LOW: 2,
            SecurityFindingSeverity.INFO: 0.5,
        }
        
        active_findings = self.get_active_findings()
        if not active_findings:
            return 0.0
        
        total_score = sum(weights.get(f.severity, 1) for f in active_findings)
        return min(total_score / len(active_findings) * 10, 100)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "scope": {
                "provider": self.scope.provider.value if self.scope else None,
                "regions": self.scope.regions if self.scope else [],
            },
            "status": self.status,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "findings_count": len(self.findings),
            "resources_scanned": self.resources_scanned,
            "severity_counts": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
            },
            "risk_score": self.get_risk_score(),
        }


@dataclass
class CloudScanResult:
    """Results of a cloud security scan."""
    scan_id: UUID
    findings: List[CloudSecurityFinding] = field(default_factory=list)
    compliance_results: List[ComplianceFinding] = field(default_factory=list)
    scanned_resources: List[CloudResource] = field(default_factory=list)
    
    # Statistics
    total_resources: int = 0
    failed_resources: List[str] = field(default_factory=list)
    
    # Compliance summaries
    compliance_summaries: Dict[ComplianceFramework, ComplianceSummary] = field(default_factory=dict)
    
    def add_finding(self, finding: CloudSecurityFinding):
        """Add a finding to results."""
        self.findings.append(finding)
    
    def add_compliance_finding(self, finding: ComplianceFinding):
        """Add a compliance finding."""
        self.compliance_results.append(finding)
        
        # Update summary
        framework = finding.framework
        if framework not in self.compliance_summaries:
            self.compliance_summaries[framework] = ComplianceSummary(framework=framework)
        
        summary = self.compliance_summaries[framework]
        summary.total_controls += 1
        
        if finding.status == ComplianceStatus.PASS:
            summary.passed += 1
        elif finding.status == ComplianceStatus.FAIL:
            summary.failed += 1
        elif finding.status == ComplianceStatus.WARNING:
            summary.warnings += 1
        elif finding.status == ComplianceStatus.NOT_APPLICABLE:
            summary.not_applicable += 1
        elif finding.status == ComplianceStatus.MANUAL_VERIFICATION:
            summary.manual_verification += 1
        
        summary.calculate_score()
    
    def get_findings_by_type(self, finding_type: str) -> List[CloudSecurityFinding]:
        """Get findings by type."""
        return [f for f in self.findings if f.finding_type == finding_type]
    
    def get_high_severity_findings(self) -> List[CloudSecurityFinding]:
        """Get high and critical severity findings."""
        return [f for f in self.findings 
                if f.severity in [SecurityFindingSeverity.CRITICAL, SecurityFindingSeverity.HIGH]
                and f.is_active()]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "scan_id": str(self.scan_id),
            "total_findings": len(self.findings),
            "total_resources": self.total_resources,
            "failed_resources": self.failed_resources,
            "findings": [f.to_dict() for f in self.findings],
            "compliance_summaries": {
                k.value: v.to_dict() for k, v in self.compliance_summaries.items()
            },
        }


@dataclass
class CloudSecurityDashboardConfig:
    """Configuration for cloud security dashboard."""
    id: UUID = field(default_factory=uuid4)
    name: str = "Cloud Security Dashboard"
    
    # Filters
    providers: List[CloudProvider] = field(default_factory=list)
    regions: List[str] = field(default_factory=list)
    resource_types: List[CloudResourceType] = field(default_factory=list)
    severity_filter: List[SecurityFindingSeverity] = field(default_factory=list)
    
    # View preferences
    show_resolved: bool = False
    group_by_resource: bool = True
    sort_by: str = "severity"  # severity, date, risk_score
    
    # Auto-refresh
    auto_refresh: bool = True
    refresh_interval_seconds: int = 300
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "name": self.name,
            "providers": [p.value for p in self.providers],
            "regions": self.regions,
            "resource_types": [r.value for r in self.resource_types],
            "severity_filter": [s.value for s in self.severity_filter],
            "show_resolved": self.show_resolved,
            "group_by_resource": self.group_by_resource,
            "sort_by": self.sort_by,
            "auto_refresh": self.auto_refresh,
            "refresh_interval_seconds": self.refresh_interval_seconds,
        }
