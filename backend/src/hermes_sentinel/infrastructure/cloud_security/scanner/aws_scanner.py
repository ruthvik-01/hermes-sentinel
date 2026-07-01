"""AWS-specific security scanners for Cloud Security Intelligence.

This module provides specialized scanners for AWS services including:
- S3 bucket security
- IAM policy analysis
- Security group auditing
"""

from typing import Dict, Any, List, Optional, Set
from datetime import datetime, timedelta
from dataclasses import dataclass, field

from hermes_sentinel.infrastructure.cloud_security.base_cloud_scanner import (
    BaseCloudScanner, ProvisionedResource, ScannerResult
)
from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudResourceType, CloudCredentials, ScanScope
)
from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus,
    StorageExposureFinding, NetworkExposureFinding, IAMMisconfigurationFinding,
    PrivilegeEscalationFinding
)
from hermes_sentinel.domain.value_objects.cloud_security.compliance_status import (
    ComplianceFinding, ComplianceStatus, ComplianceFramework
)


@dataclass
class S3BucketConfig:
    """Configuration for S3 bucket security scanning."""
    check_public_access: bool = True
    check_encryption: bool = True
    check_versioning: bool = True
    check_logging: bool = True
    check_policy_permissions: bool = True
    check_acl_permissions: bool = True
    sensitive_file_patterns: List[str] = field(default_factory=lambda: [
        "*.pem", "*.key", "*.pfx", "*.p12", "*password*", "*secret*",
        "*credential*", "*token*", "*api*key*"
    ])


class AWSS3Scanner:
    """Scanner for AWS S3 bucket security."""
    
    def __init__(self, config: Optional[S3BucketConfig] = None):
        self.config = config or S3BucketConfig()
    
    def public_bucket_check(
        self,
        bucket_name: str,
        bucket_policy: Optional[Dict[str, Any]] = None,
        acl_permissions: Optional[Dict[str, Any]] = None,
        public_access_block: Optional[Dict[str, Any]] = None
    ) -> List[StorageExposureFinding]:
        """
        Check S3 bucket for public accessibility issues.
        
        Args:
            bucket_name: Name of the S3 bucket
            bucket_policy: The bucket policy document
            acl_permissions: ACL permissions configuration
            public_access_block: Public access block configuration
            
        Returns:
            List of findings related to public bucket exposure
        """
        findings = []
        
        # Check public access block settings
        if public_access_block:
            block_public_acls = public_access_block.get("BlockPublicAcls", False)
            block_public_policy = public_access_block.get("BlockPublicPolicy", False)
            ignore_public_acls = public_access_block.get("IgnorePublicAcls", False)
            restrict_public_buckets = public_access_block.get("RestrictPublicBuckets", False)
            
            if not all([block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets]):
                finding = StorageExposureFinding(
                    finding_type="storage_exposure",
                    title="S3 Bucket Public Access Block Not Fully Enabled",
                    description=f"S3 bucket '{bucket_name}' does not have all public access block settings enabled.",
                    severity=SecurityFindingSeverity.HIGH,
                    resource_id=bucket_name,
                    resource_type="s3_bucket",
                    provider="aws",
                    public_access_enabled=True,
                    remediation="Enable all S3 public access block settings: BlockPublicAcls, BlockPublicPolicy, IgnorePublicAcls, RestrictPublicBuckets"
                )
                finding.evidence = {
                    "public_access_block": public_access_block
                }
                findings.append(finding)
        
        # Check bucket policy for public access
        if bucket_policy and self._has_public_access_in_policy(bucket_policy):
            finding = StorageExposureFinding(
                title="S3 Bucket Policy Allows Public Access",
                description=f"S3 bucket '{bucket_name}' has a bucket policy that allows public access.",
                severity=SecurityFindingSeverity.CRITICAL,
                resource_id=bucket_name,
                resource_type="s3_bucket",
                provider="aws",
                public_access_enabled=True,
                public_policy=True,
                remediation="Review and remove public access from bucket policy. Use principal 'AWS': '*' with caution."
            )
            finding.evidence = {
                "bucket_policy": bucket_policy
            }
            findings.append(finding)
        
        # Check ACL for public access
        if acl_permissions and self._has_public_acl(acl_permissions):
            finding = StorageExposureFinding(
                title="S3 Bucket Has Public ACL",
                description=f"S3 bucket '{bucket_name}' has ACL permissions granting public access.",
                severity=SecurityFindingSeverity.CRITICAL,
                resource_id=bucket_name,
                resource_type="s3_bucket",
                provider="aws",
                public_access_enabled=True,
                public_acl=True,
                remediation="Remove public ACL grants from the bucket. Use AllUsers or AuthenticatedUsers with caution."
            )
            finding.evidence = {
                "acl_permissions": acl_permissions
            }
            findings.append(finding)
        
        return findings
    
    def encryption_check(
        self,
        bucket_name: str,
        server_side_encryption: Optional[Dict[str, Any]] = None,
        bucket_policy: Optional[Dict[str, Any]] = None
    ) -> List[CloudSecurityFinding]:
        """
        Check S3 bucket for encryption configuration.
        
        Args:
            bucket_name: Name of the S3 bucket
            server_side_encryption: Server-side encryption configuration
            bucket_policy: The bucket policy document for deny unencrypted uploads check
            
        Returns:
            List of findings related to bucket encryption
        """
        findings = []
        
        # Check if encryption is enabled
        if not server_side_encryption:
            finding = StorageExposureFinding(
                title="S3 Bucket Encryption Not Enabled",
                description=f"S3 bucket '{bucket_name}' does not have default encryption configured.",
                severity=SecurityFindingSeverity.HIGH,
                resource_id=bucket_name,
                resource_type="s3_bucket",
                provider="aws",
                encryption_enabled=False,
                remediation="Enable default encryption using SSE-S3 or SSE-KMS. Add bucket policy to enforce encryption."
            )
            findings.append(finding)
        else:
            # Check encryption algorithm
            algorithm = server_side_encryption.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
            if algorithm == "AES256":
                # SSE-S3 is used, recommend KMS for sensitive data
                finding = StorageExposureFinding(
                    title="S3 Bucket Uses SSE-S3 Encryption",
                    description=f"S3 bucket '{bucket_name}' uses SSE-S3 (AES256) encryption. Consider using SSE-KMS for additional control.",
                    severity=SecurityFindingSeverity.LOW,
                    resource_id=bucket_name,
                    resource_type="s3_bucket",
                    provider="aws",
                    encryption_enabled=True,
                    encryption_type="SSE-S3",
                    remediation="For enhanced security, consider using SSE-KMS with customer-managed keys for sensitive data."
                )
                finding.evidence = {
                    "encryption_config": server_side_encryption
                }
                findings.append(finding)
            elif algorithm == "aws:kms":
                kms_key = server_side_encryption.get("ApplyServerSideEncryptionByDefault", {}).get("KMSMasterKeyID")
                if not kms_key:
                    finding = StorageExposureFinding(
                        title="S3 Bucket Uses AWS Managed KMS Key",
                        description=f"S3 bucket '{bucket_name}' uses AWS-managed KMS key. Consider using customer-managed keys.",
                        severity=SecurityFindingSeverity.INFO,
                        resource_id=bucket_name,
                        resource_type="s3_bucket",
                        provider="aws",
                        encryption_enabled=True,
                        encryption_type="SSE-KMS (AWS managed)",
                        remediation="For compliance, consider creating a customer-managed KMS key with rotation enabled."
                    )
                    findings.append(finding)
        
        return findings
    
    def _has_public_access_in_policy(self, policy: Dict[str, Any]) -> bool:
        """Check if policy grants public access."""
        statements = policy.get("Statement", [])
        for stmt in statements:
            principal = stmt.get("Principal", {})
            effect = stmt.get("Effect", "")
            if effect == "Allow":
                # Check for wildcard principal
                if principal == "*" or principal == {"AWS": "*"}:
                    return True
                if isinstance(principal, dict) and principal.get("AWS") == "*":
                    return True
        return False
    
    def _has_public_acl(self, acl: Dict[str, Any]) -> bool:
        """Check if ACL grants public access."""
        grants = acl.get("Grants", [])
        public_uris = [
            "http://acs.amazonaws.com/groups/global/AllUsers",
            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
        ]
        for grant in grants:
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")
            if uri in public_uris:
                return True
        return False


class AWSIAMScanner:
    """Scanner for AWS IAM security."""
    
    PRIVILEGE_ESCALATION_ACTIONS = [
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:PassRole",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile",
        "iam:AttachUserPolicy",
        "iam:AttachGroupPolicy",
        "iam:AttachRolePolicy",
        "iam:PutUserPolicy",
        "iam:PutGroupPolicy",
        "iam:PutRolePolicy",
        "iam:AddUserToGroup",
        "iam:UpdateAssumeRolePolicy",
        "sts:AssumeRole",
        "sts:AssumeRoleWithSAML",
        "sts:AssumeRoleWithWebIdentity",
    ]
    
    DANGEROUS_WILDCARD_ACTIONS = [
        "*",
        "iam:*",
        "ec2:*",
        "s3:*",
        "lambda:*",
        "rds:*",
        "dynamodb:*",
    ]
    
    def overly_permissive_check(
        self,
        policy_document: Dict[str, Any],
        entity_name: str,
        entity_type: str  # user, role, group, policy
    ) -> List[CloudSecurityFinding]:
        """
        Check IAM policy for overly permissive configurations.
        
        Args:
            policy_document: The IAM policy document
            entity_name: Name of the IAM entity
            entity_type: Type of IAM entity (user, role, group, policy)
            
        Returns:
            List of findings related to overly permissive policies
        """
        findings = []
        statements = policy_document.get("Statement", [])
        
        wildcard_permissions = []
        privilege_escalation_paths = []
        resource_wildcards = []
        
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            
            actions = self._normalize_to_list(stmt.get("Action", []))
            resources = self._normalize_to_list(stmt.get("Resource", []))
            
            # Check for dangerous wildcards
            for action in actions:
                if action in self.DANGEROUS_WILDCARD_ACTIONS:
                    wildcard_permissions.append(action)
                if action in self.PRIVILEGE_ESCALATION_ACTIONS:
                    privilege_escalation_paths.append(action)
            
            # Check for wildcard resources
            if "*" in resources:
                resource_wildcards.extend(resources)
        
        # Create finding if wildcard permissions exist
        if wildcard_permissions:
            severity = SecurityFindingSeverity.CRITICAL if "*" in wildcard_permissions else SecurityFindingSeverity.HIGH
            finding = IAMMisconfigurationFinding(
                title=f"IAM {entity_type.capitalize()} Has Overly Permissive Actions",
                description=f"{entity_type.capitalize()} '{entity_name}' contains wildcard actions: {', '.join(set(wildcard_permissions))}",
                severity=severity,
                resource_id=entity_name,
                resource_type=f"iam_{entity_type}",
                provider="aws",
                iam_entity_type=entity_type,
                iam_entity_name=entity_name,
                wildcard_permissions=True,
                remediation="Replace wildcard actions with specific required permissions. Follow least privilege principle."
            )
            finding.evidence = {
                "wildcard_actions": wildcard_permissions,
                "policy_document": policy_document
            }
            findings.append(finding)
        
        # Create finding for privilege escalation potential
        if privilege_escalation_paths:
            finding = PrivilegeEscalationFinding(
                title=f"IAM {entity_type.capitalize()} Has Privilege Escalation Risk",
                description=f"{entity_type.capitalize()} '{entity_name}' has permissions that could be used for privilege escalation: {', '.join(set(privilege_escalation_paths))}",
                severity=SecurityFindingSeverity.HIGH,
                resource_id=entity_name,
                resource_type=f"iam_{entity_type}",
                provider="aws",
                iam_entity_type=entity_type,
                iam_entity_name=entity_name,
                escalation_path=privilege_escalation_paths,
                overprivileged_permissions=list(set(privilege_escalation_paths)),
                remediation="Review and remove unnecessary permissions. Use IAM Access Analyzer to validate external access."
            )
            finding.evidence = {
                "escalation_actions": privilege_escalation_paths,
                "policy_document": policy_document
            }
            findings.append(finding)
        
        # Create finding for resource wildcards
        if resource_wildcards:
            finding = IAMMisconfigurationFinding(
                title=f"IAM {entity_type.capitalize()} Uses Wildcard Resources",
                description=f"{entity_type.capitalize()} '{entity_name}' grants permissions on all resources ('*').",
                severity=SecurityFindingSeverity.MEDIUM,
                resource_id=entity_name,
                resource_type=f"iam_{entity_type}",
                provider="aws",
                iam_entity_type=entity_type,
                iam_entity_name=entity_name,
                remediation="Specify explicit resource ARNs in policy statements. Avoid using '*' for resources."
            )
            findings.append(finding)
        
        return findings
    
    def _normalize_to_list(self, value: Any) -> List[str]:
        """Normalize value to a list of strings."""
        if isinstance(value, str):
            return [value]
        elif isinstance(value, list):
            return value
        return []


class AWSSecurityGroupScanner:
    """Scanner for AWS Security Group configurations."""
    
    HIGH_RISK_PORTS = {
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        3389: "RDP",
        3306: "MySQL",
        5432: "PostgreSQL",
        1433: "MSSQL",
        27017: "MongoDB",
        6379: "Redis",
        9200: "Elasticsearch",
        11211: "Memcached",
        5433: "Aurora PostgreSQL",
        5439: "Redshift",
        1521: "Oracle",
        33060: "MySQL X Protocol",
    }
    
    MEDIUM_RISK_PORTS = {
        80: "HTTP",
        443: "HTTPS",
        8080: "HTTP Alternate",
        8443: "HTTPS Alternate",
        21: "FTP",
        53: "DNS",
        445: "SMB",
        139: "NetBIOS",
        2049: "NFS",
    }
    
    def open_port_check(
        self,
        security_group_id: str,
        security_group_name: str,
        inbound_rules: List[Dict[str, Any]],
        outbound_rules: List[Dict[str, Any]],
        vpc_id: Optional[str] = None
    ) -> List[CloudSecurityFinding]:
        """
        Check security group for open port issues.
        
        Args:
            security_group_id: Security group ID
            security_group_name: Security group name
            inbound_rules: List of inbound rule configurations
            outbound_rules: List of outbound rule configurations
            vpc_id: VPC ID where security group exists
            
        Returns:
            List of findings related to open ports
        """
        findings = []
        
        # Check inbound rules
        for rule in inbound_rules:
            rule_findings = self._analyze_inbound_rule(
                security_group_id, security_group_name, rule, vpc_id
            )
            findings.extend(rule_findings)
        
        # Check outbound rules for overly permissive egress
        for rule in outbound_rules:
            rule_findings = self._analyze_outbound_rule(
                security_group_id, security_group_name, rule, vpc_id
            )
            findings.extend(rule_findings)
        
        return findings
    
    def _analyze_inbound_rule(
        self,
        sg_id: str,
        sg_name: str,
        rule: Dict[str, Any],
        vpc_id: Optional[str] = None
    ) -> List[CloudSecurityFinding]:
        """Analyze an inbound security group rule."""
        findings = []
        
        ip_ranges = rule.get("IpRanges", [])
        ipv6_ranges = rule.get("Ipv6Ranges", [])
        user_id_group_pairs = rule.get("UserIdGroupPairs", [])
        
        # Check for open to internet (0.0.0.0/0 or ::/0)
        open_to_internet = False
        for ip_range in ip_ranges:
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                open_to_internet = True
                break
        for ipv6_range in ipv6_ranges:
            if ipv6_range.get("CidrIpv6") == "::/0":
                open_to_internet = True
                break
        
        if not open_to_internet:
            return findings
        
        from_port = rule.get("FromPort", 0)
        to_port = rule.get("ToPort", 65535)
        protocol = rule.get("IpProtocol", "tcp")
        
        # Determine risk based on ports
        high_risk_open = []
        medium_risk_open = []
        
        for port in range(from_port, to_port + 1):
            if port in self.HIGH_RISK_PORTS:
                high_risk_open.append(port)
            elif port in self.MEDIUM_RISK_PORTS:
                medium_risk_open.append(port)
        
        # Create findings for high-risk ports
        if high_risk_open:
            ports_desc = ", ".join([f"{p} ({self.HIGH_RISK_PORTS.get(p, 'Unknown')})" for p in high_risk_open[:5]])
            if len(high_risk_open) > 5:
                ports_desc += f" and {len(high_risk_open) - 5} more"
            
            open_ports_detail = [
                {"port": p, "service": self.HIGH_RISK_PORTS.get(p, "Unknown"), "protocol": protocol}
                for p in high_risk_open
            ]
            
            finding = NetworkExposureFinding(
                title=f"Security Group Allows Open Access to High-Risk Ports",
                description=f"Security group '{sg_name}' exposes high-risk ports to the internet: {ports_desc}",
                severity=SecurityFindingSeverity.CRITICAL,
                resource_id=sg_id,
                resource_type="security_group",
                provider="aws",
                security_group_id=sg_id,
                security_group_name=sg_name,
                vpc_id=vpc_id,
                open_ports=open_ports_detail,
                unrestricted_access=True,
                exposed_to_internet=True,
                rule_direction="ingress",
                remediation="Restrict access to specific IP ranges or security groups. Use AWS Systems Manager Session Manager for SSH/RDP instead of direct access."
            )
            finding.evidence = {
                "rule": rule,
                "high_risk_ports": high_risk_open
            }
            findings.append(finding)
        
        # Create findings for medium-risk ports
        if medium_risk_open:
            ports_desc = ", ".join([f"{p} ({self.MEDIUM_RISK_PORTS.get(p, 'Unknown')})" for p in medium_risk_open[:5]])
            if len(medium_risk_open) > 5:
                ports_desc += f" and {len(medium_risk_open) - 5} more"
            
            open_ports_detail = [
                {"port": p, "service": self.MEDIUM_RISK_PORTS.get(p, "Unknown"), "protocol": protocol}
                for p in medium_risk_open
            ]
            
            finding = NetworkExposureFinding(
                title=f"Security Group Allows Open Access to Medium-Risk Ports",
                description=f"Security group '{sg_name}' exposes service ports to the internet: {ports_desc}",
                severity=SecurityFindingSeverity.MEDIUM,
                resource_id=sg_id,
                resource_type="security_group",
                provider="aws",
                security_group_id=sg_id,
                security_group_name=sg_name,
                vpc_id=vpc_id,
                open_ports=open_ports_detail,
                unrestricted_access=True,
                exposed_to_internet=True,
                rule_direction="ingress",
                remediation="Use load balancers or CloudFront instead of direct port access. Restrict CIDR ranges where possible."
            )
            findings.append(finding)
        
        # Flag overly permissive range (all ports)
        if from_port == 0 and to_port == 65535:
            finding = NetworkExposureFinding(
                title="Security Group Allows All Traffic from Internet",
                description=f"Security group '{sg_name}' allows all traffic (0-65535) from any IP address.",
                severity=SecurityFindingSeverity.CRITICAL,
                resource_id=sg_id,
                resource_type="security_group",
                provider="aws",
                security_group_id=sg_id,
                security_group_name=sg_name,
                vpc_id=vpc_id,
                open_ports=[{"port": "0-65535", "protocol": protocol}],
                unrestricted_access=True,
                exposed_to_internet=True,
                rule_direction="ingress",
                remediation="Follow least privilege principle. Open only required ports with specific CIDR ranges."
            )
            findings.append(finding)
        
        return findings
    
    def _analyze_outbound_rule(
        self,
        sg_id: str,
        sg_name: str,
        rule: Dict[str, Any],
        vpc_id: Optional[str] = None
    ) -> List[CloudSecurityFinding]:
        """Analyze an outbound security group rule for overly permissive egress."""
        findings = []
        
        # Check for all traffic allowed outbound
        ip_ranges = rule.get("IpRanges", [])
        
        for ip_range in ip_ranges:
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                from_port = rule.get("FromPort", 0)
                to_port = rule.get("ToPort", 65535)
                protocol = rule.get("IpProtocol", "-1")
                
                # Only flag if truly unrestricted (all ports or all traffic)
                if protocol == "-1" or (from_port == 0 and to_port == 65535):
                    finding = NetworkExposureFinding(
                        title="Security Group Has Unrestricted Outbound Access",
                        description=f"Security group '{sg_name}' allows unrestricted outbound traffic to any destination.",
                        severity=SecurityFindingSeverity.LOW,
                        resource_id=sg_id,
                        resource_type="security_group",
                        provider="aws",
                        security_group_id=sg_id,
                        security_group_name=sg_name,
                        vpc_id=vpc_id,
                        unrestricted_access=True,
                        exposed_to_internet=False,
                        rule_direction="egress",
                        remediation="Restrict outbound access to specific destinations. Use VPC endpoints for AWS services."
                    )
                    finding.evidence = {
                        "rule": rule
                    }
                    findings.append(finding)
        
        return findings
