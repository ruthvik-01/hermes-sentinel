"""
AWS Cloud Security Scanners

Provides scanners for AWS S3 buckets, IAM policies, and Security Groups.
These scanners detect misconfigurations and security vulnerabilities.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set
import logging


logger = logging.getLogger(__name__)


class SeverityLevel(Enum):
    """Vulnerability severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    """Represents a security finding"""
    resource_id: str
    resource_type: str
    finding_type: str
    severity: SeverityLevel
    message: str
    remediation: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    """Result of a security scan"""
    scanner_type: str
    resource_count: int
    findings: List[Finding]
    scan_duration_ms: float
    scanned_at: datetime = field(default_factory=datetime.utcnow)


class BaseAWSScanner(ABC):
    """Base class for AWS security scanners"""
    
    def __init__(self, region: str = "us-east-1"):
        self.region = region
        self.findings: List[Finding] = []
        self.scanned_resources: Set[str] = set()
        
    @abstractmethod
    def scan(self, resource_ids: Optional[List[str]] = None) -> ScanResult:
        """Execute the scan and return results"""
        pass
    
    def add_finding(self, finding: Finding) -> None:
        """Add a finding to the results"""
        self.findings.append(finding)
        
    def clear_findings(self) -> None:
        """Clear all findings"""
        self.findings.clear()
        self.scanned_resources.clear()


class AWSS3Scanner(BaseAWSScanner):
    """
    Scanner for AWS S3 bucket security configurations.
    
    Scans S3 buckets for public access, encryption, and versioning issues.
    """
    
    def __init__(self, region: str = "us-east-1"):
        super().__init__(region)
        self.scanner_name = "AWSS3Scanner"
        
    def scan(self, resource_ids: Optional[List[str]] = None) -> ScanResult:
        """
        Scan S3 buckets for security misconfigurations.
        
        Args:
            resource_ids: Optional list of bucket names to scan. If None, scans all buckets.
            
        Returns:
            ScanResult containing findings
        """
        import time
        start_time = time.time()
        
        self.clear_findings()
        
        # Simulate bucket enumeration (in real implementation, use boto3)
        buckets = resource_ids if resource_ids else self._list_buckets()
        
        for bucket in buckets:
            self.scanned_resources.add(bucket)
            
            # Check for public access
            self.public_bucket_check(bucket)
            
            # Check for encryption
            self.encryption_check(bucket)
            
        duration = (time.time() - start_time) * 1000
        
        return ScanResult(
            scanner_type=self.scanner_name,
            resource_count=len(self.scanned_resources),
            findings=self.findings,
            scan_duration_ms=duration
        )
    
    def _list_buckets(self) -> List[str]:
        """List all S3 buckets in the region"""
        # Placeholder - would use boto3 to list buckets
        return ["example-bucket-1", "example-bucket-2", "logs-bucket"]
    
    def public_bucket_check(self, bucket_name: str) -> Optional[Finding]:
        """
        Check if an S3 bucket is publicly accessible.
        
        Args:
            bucket_name: Name of the S3 bucket to check
            
        Returns:
            Finding if bucket is public, None otherwise
        """
        # Simulate checking bucket policy and ACL
        # In real implementation, would call get_bucket_acl and get_bucket_policy
        
        # Check if bucket allows public access
        is_public = self._check_bucket_public_access(bucket_name)
        
        if is_public:
            finding = Finding(
                resource_id=bucket_name,
                resource_type="s3_bucket",
                finding_type="public_bucket",
                severity=SeverityLevel.HIGH,
                message=f"S3 bucket '{bucket_name}' is publicly accessible",
                remediation="Update bucket policy to remove public access. Enable Block Public Access settings.",
                metadata={
                    "bucket_name": bucket_name,
                    "public_access": True,
                    "policy_violation": "s3-bucket-public-read-prohibited"
                }
            )
            self.add_finding(finding)
            logger.warning(f"Public S3 bucket detected: {bucket_name}")
            return finding
            
        return None
    
    def _check_bucket_public_access(self, bucket_name: str) -> bool:
        """Check if bucket has public access enabled"""
        # Placeholder - would use boto3 to check ACL and policy
        # Return simulated results for demonstration
        return bucket_name.startswith("public") or "test" in bucket_name.lower()
    
    def encryption_check(self, bucket_name: str) -> Optional[Finding]:
        """
        Check if an S3 bucket has encryption enabled.
        
        Args:
            bucket_name: Name of the S3 bucket to check
            
        Returns:
            Finding if bucket lacks encryption, None otherwise
        """
        # Simulate checking bucket encryption configuration
        encryption_enabled = self._check_bucket_encryption(bucket_name)
        
        if not encryption_enabled:
            finding = Finding(
                resource_id=bucket_name,
                resource_type="s3_bucket",
                finding_type="unencrypted_bucket",
                severity=SeverityLevel.MEDIUM,
                message=f"S3 bucket '{bucket_name}' does not have default encryption enabled",
                remediation="Enable default encryption using S3 bucket settings. Use AES256 or aws:kms.",
                metadata={
                    "bucket_name": bucket_name,
                    "encryption_enabled": False,
                    "compliance_framework": "CIS 2.1.1"
                }
            )
            self.add_finding(finding)
            logger.warning(f"Unencrypted S3 bucket detected: {bucket_name}")
            return finding
            
        return None
    
    def _check_bucket_encryption(self, bucket_name: str) -> bool:
        """Check if bucket has encryption enabled"""
        # Placeholder - would use boto3 to check encryption
        return bucket_name.endswith("-encrypted")


class AWSIAMScanner(BaseAWSScanner):
    """
    Scanner for AWS IAM security configurations.
    
    Scans IAM users, roles, and policies for overly permissive permissions.
    """
    
    def __init__(self, region: str = "us-east-1"):
        super().__init__(region)
        self.scanner_name = "AWSIAMScanner"
        
    def scan(self, resource_ids: Optional[List[str]] = None) -> ScanResult:
        """
        Scan IAM entities for security misconfigurations.
        
        Args:
            resource_ids: Optional list of IAM user/role ARNs to scan
            
        Returns:
            ScanResult containing findings
        """
        import time
        start_time = time.time()
        
        self.clear_findings()
        
        entities = resource_ids if resource_ids else self._list_iam_entities()
        
        for entity in entities:
            self.scanned_resources.add(entity)
            
            # Check for overly permissive policies
            self.overly_permissive_check(entity)
            
        duration = (time.time() - start_time) * 1000
        
        return ScanResult(
            scanner_type=self.scanner_name,
            resource_count=len(self.scanned_resources),
            findings=self.findings,
            scan_duration_ms=duration
        )
    
    def _list_iam_entities(self) -> List[str]:
        """List all IAM users and roles"""
        return ["arn:aws:iam::123456789012:user/admin", 
                "arn:aws:iam::123456789012:role/ec2-role"]
    
    def overly_permissive_check(self, entity_arn: str) -> List[Finding]:
        """
        Check if an IAM entity has overly permissive policies.
        
        Detects wildcard permissions, admin access, and excessive privileges.
        
        Args:
            entity_arn: IAM user or role ARN
            
        Returns:
            List of findings for overly permissive permissions
        """
        findings = []
        
        # Check for admin access
        if self._has_admin_access(entity_arn):
            finding = Finding(
                resource_id=entity_arn,
                resource_type="iam_entity",
                finding_type="overly_permissive_policy",
                severity=SeverityLevel.CRITICAL,
                message=f"IAM entity '{entity_arn}' has administrative privileges",
                remediation="Apply principle of least privilege. Remove *:* permissions and use specific actions.",
                metadata={
                    "entity_arn": entity_arn,
                    "policy_violation": "iam-user-no-policies-check",
                    "risk": "full_account_takeover"
                }
            )
            findings.append(finding)
            self.add_finding(finding)
            
        # Check for wildcard permissions
        wildcards = self._check_wildcard_permissions(entity_arn)
        if wildcards:
            finding = Finding(
                resource_id=entity_arn,
                resource_type="iam_entity",
                finding_type="wildcard_permissions",
                severity=SeverityLevel.HIGH,
                message=f"IAM entity '{entity_arn}' has wildcard (*) permissions in {len(wildcards)} actions",
                remediation="Replace wildcard (*) actions with specific action names.",
                metadata={
                    "entity_arn": entity_arn,
                    "wildcard_actions": wildcards,
                    "policy_violation": "iam-policy-no-statements-with-admin-access"
                }
            )
            findings.append(finding)
            self.add_finding(finding)
            
        return findings
    
    def _has_admin_access(self, entity_arn: str) -> bool:
        """Check if entity has administrator access"""
        return "admin" in entity_arn.lower() or "Administrator" in entity_arn
    
    def _check_wildcard_permissions(self, entity_arn: str) -> List[str]:
        """Check for wildcard permissions"""
        if "admin" in entity_arn.lower():
            return ["*:*", "s3:*", "ec2:*"]
        return []


class AWSSecurityGroupScanner(BaseAWSScanner):
    """
    Scanner for AWS Security Group configurations.
    
    Detects overly permissive ingress and egress rules.
    """
    
    def __init__(self, region: str = "us-east-1"):
        super().__init__(region)
        self.scanner_name = "AWSSecurityGroupScanner"
        self.dangerous_ports = {
            22: "SSH",
            23: "Telnet",
            3389: "RDP",
            1433: "MSSQL",
            3306: "MySQL",
            5432: "PostgreSQL",
            6379: "Redis",
            27017: "MongoDB",
            9200: "Elasticsearch"
        }
        
    def scan(self, resource_ids: Optional[List[str]] = None) -> ScanResult:
        """
        Scan security groups for insecure configurations.
        
        Args:
            resource_ids: Optional list of security group IDs to scan
            
        Returns:
            ScanResult containing findings
        """
        import time
        start_time = time.time()
        
        self.clear_findings()
        
        security_groups = resource_ids if resource_ids else self._list_security_groups()
        
        for sg_id in security_groups:
            self.scanned_resources.add(sg_id)
            
            # Check for open ports
            self.open_port_check(sg_id)
            
        duration = (time.time() - start_time) * 1000
        
        return ScanResult(
            scanner_type=self.scanner_name,
            resource_count=len(self.scanned_resources),
            findings=self.findings,
            scan_duration_ms=duration
        )
    
    def _list_security_groups(self) -> List[str]:
        """List all security groups in the region"""
        return ["sg-12345678", "sg-87654321", "sg-public-web"]
    
    def open_port_check(self, security_group_id: str) -> List[Finding]:
        """
        Check if a security group has overly permissive port access.
        
        Detects 0.0.0.0/0 access to sensitive ports like SSH, RDP, databases.
        
        Args:
            security_group_id: Security Group ID
            
        Returns:
            List of findings for open port vulnerabilities
        """
        findings = []
        
        # Get security group rules
        rules = self._get_security_group_rules(security_group_id)
        
        for rule in rules:
            # Check for 0.0.0.0/0 access
            if self._is_internet_accessible(rule):
                from_port = rule.get("FromPort", 0)
                to_port = rule.get("ToPort", 65535)
                
                # Check if any dangerous ports are exposed
                for port, service in self.dangerous_ports.items():
                    if from_port <= port <= to_port:
                        finding = Finding(
                            resource_id=security_group_id,
                            resource_type="security_group",
                            finding_type="open_port_to_internet",
                            severity=self._get_port_severity(port),
                            message=f"Security group '{security_group_id}' allows {service} (port {port}) access from 0.0.0.0/0",
                            remediation=f"Restrict {service} access to specific IP ranges or security groups.",
                            metadata={
                                "security_group_id": security_group_id,
                                "port": port,
                                "service": service,
                                "source_cidr": "0.0.0.0/0",
                                "protocol": rule.get("IpProtocol", "tcp"),
                                "compliance_framework": "CIS 4.1"
                            }
                        )
                        findings.append(finding)
                        self.add_finding(finding)
                        logger.warning(f"Open port detected in {security_group_id}: {port}")
                        
        return findings
    
    def _get_security_group_rules(self, sg_id: str) -> List[Dict]:
        """Get ingress rules for security group"""
        # Simulated rules
        return [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ]
    
    def _is_internet_accessible(self, rule: Dict) -> bool:
        """Check if rule allows internet access"""
        for ip_range in rule.get("IpRanges", []):
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                return True
        return False
    
    def _get_port_severity(self, port: int) -> SeverityLevel:
        """Get severity level based on port sensitivity"""
        critical_ports = {22, 3389}  # SSH, RDP
        high_ports = {23, 1433, 3306, 5432, 6379}
        
        if port in critical_ports:
            return SeverityLevel.CRITICAL
        elif port in high_ports:
            return SeverityLevel.HIGH
        return SeverityLevel.MEDIUM
