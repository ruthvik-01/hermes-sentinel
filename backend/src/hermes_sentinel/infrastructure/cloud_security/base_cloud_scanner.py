"""Base class for cloud security scanners."""

from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID, uuid4

from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudResource, CloudResourceType, CloudCredentials, ScanScope
)
from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus
)
from hermes_sentinel.domain.value_objects.cloud_security.compliance_status import (
    ComplianceFinding, ComplianceStatus, ComplianceFramework
)


@dataclass
class ProvisionedResource:
    """A cloud resource discovered during scanning."""
    resource_id: str
    resource_type: CloudResourceType
    provider: CloudProvider
    name: str
    region: Optional[str] = None
    arn: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    tags: Dict[str, str] = field(default_factory=dict)
    created_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "resource_type": self.resource_type.value,
            "provider": self.provider.value,
            "name": self.name,
            "region": self.region,
            "arn": self.arn,
            "tags": self.tags,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "metadata": self.metadata,
        }


@dataclass
class ScannerResult:
    """Results from a cloud security scan."""
    scanner_id: str
    provider: CloudProvider
    status: str = "pending"  # pending, running, completed, failed
    started_at: datetime = field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    
    # Results
    resources: List[ProvisionedResource] = field(default_factory=list)
    findings: List[CloudSecurityFinding] = field(default_factory=list)
    compliance_findings: List[ComplianceFinding] = field(default_factory=list)
    
    # Stats
    total_resources_scanned: int = 0
    failed_resources: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    
    def add_finding(self, finding: CloudSecurityFinding):
        """Add a security finding."""
        self.findings.append(finding)
    
    def add_resource(self, resource: ProvisionedResource):
        """Add a discovered resource."""
        self.resources.append(resource)
        self.total_resources_scanned += 1
    
    def complete(self):
        """Mark scan as completed."""
        self.status = "completed"
        self.completed_at = datetime.utcnow()
    
    def fail(self, error: str):
        """Mark scan as failed."""
        self.status = "failed"
        self.completed_at = datetime.utcnow()
        self.errors.append(error)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner_id": self.scanner_id,
            "provider": self.provider.value,
            "status": self.status,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "total_resources": self.total_resources_scanned,
            "total_findings": len(self.findings),
            "failed_resources": self.failed_resources,
            "errors": self.errors,
        }


class BaseCloudScanner(ABC):
    """Abstract base class for cloud security scanners."""
    
    def __init__(self, credentials: CloudCredentials):
        self.credentials = credentials
        self.provider = credentials.provider
        self.client = None
        self._authenticated = False
    
    @abstractmethod
    async def authenticate(self) -> bool:
        """
        Authenticate with the cloud provider.
        
        Returns:
            True if authentication successful, False otherwise.
        """
        pass
    
    @abstractmethod
    async def scan_iam(self) -> List[CloudSecurityFinding]:
        """
        Scan IAM configurations and policies.
        
        Returns:
            List of security findings related to IAM.
        """
        pass
    
    @abstractmethod
    async def scan_network(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """
        Scan network security groups and configurations.
        
        Args:
            scope: Scan scope defining regions and resource types.
            
        Returns:
            List of security findings related to network security.
        """
        pass
    
    @abstractmethod
    async def scan_storage(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """
        Scan storage resources (buckets, containers, etc.).
        
        Args:
            scope: Scan scope defining regions and resource types.
            
        Returns:
            List of security findings related to storage.
        """
        pass
    
    @abstractmethod
    async def scan_activity_logs(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """
        Scan activity/audit logs for anomalies and security events.
        
        Args:
            scope: Scan scope defining regions and resource types.
            
        Returns:
            List of security findings related to activity logs.
        """
        pass
    
    @abstractmethod
    async def scan_compliance(self, framework: ComplianceFramework, scope: ScanScope) -> List[ComplianceFinding]:
        """
        Scan for compliance against a specific framework.
        
        Args:
            framework: Compliance framework to check against.
            scope: Scan scope defining regions and resource types.
            
        Returns:
            List of compliance findings.
        """
        pass
    
    @abstractmethod
    async def list_resources(self, scope: ScanScope) -> List[ProvisionedResource]:
        """
        List all resources in the scope.
        
        Args:
            scope: Scan scope defining regions and resource types.
            
        Returns:
            List of provisioned resources.
        """
        pass
    
    async def execute_full_scan(self, scope: ScanScope) -> ScannerResult:
        """
        Execute a full security scan.
        
        Args:
            scope: Scan scope defining what to scan.
            
        Returns:
            Complete scan results.
        """
        result = ScannerResult(
            scanner_id=str(uuid4()),
            provider=self.provider,
            status="running"
        )
        
        try:
            # Authenticate
            if not await self.authenticate():
                result.fail("Authentication failed")
                return result
            
            # List resources
            resources = await self.list_resources(scope)
            for resource in resources:
                result.add_resource(resource)
            
            # Scan various components
            iam_findings = await self.scan_iam()
            for finding in iam_findings:
                result.add_finding(finding)
            
            network_findings = await self.scan_network(scope)
            for finding in network_findings:
                result.add_finding(finding)
            
            storage_findings = await self.scan_storage(scope)
            for finding in storage_findings:
                result.add_finding(finding)
            
            activity_findings = await self.scan_activity_logs(scope)
            for finding in activity_findings:
                result.add_finding(finding)
            
            # Compliance scan
            compliance_findings = await self.scan_compliance(
                ComplianceFramework.CIS_AWS_FOUNDATIONS if self.provider == CloudProvider.AWS 
                else ComplianceFramework.CIS_AZURE_FOUNDATIONS if self.provider == CloudProvider.AZURE
                else ComplianceFramework.CIS_GCP_FOUNDATIONS,
                scope
            )
            for finding in compliance_findings:
                result.compliance_findings.append(finding)
            
            result.complete()
            
        except Exception as e:
            result.fail(str(e))
        
        return result
    
    def _create_finding(
        self,
        title: str,
        description: str,
        severity: SecurityFindingSeverity,
        finding_type: str,
        resource_id: Optional[str] = None,
        resource_type: Optional[str] = None,
        remediation: Optional[str] = None,
        cis_benchmark_id: Optional[str] = None,
    ) -> CloudSecurityFinding:
        """Helper to create a standardized finding."""
        finding = CloudSecurityFinding(
            finding_type=finding_type,
            title=title,
            description=description,
            severity=severity,
            resource_id=resource_id,
            resource_type=resource_type,
            provider=self.provider.value,
            remediation=remediation,
            cis_benchmark_id=cis_benchmark_id,
        )
        return finding
