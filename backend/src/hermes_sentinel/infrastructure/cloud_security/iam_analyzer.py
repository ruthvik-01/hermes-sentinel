"""IAM Security Analyzer for Cloud Security Intelligence.

This module provides comprehensive IAM security analysis including:
- Privilege escalation detection
- Unused credential identification
- Permission boundary analysis
"""

from typing import Dict, Any, List, Optional, Set, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from enum import Enum, auto

from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudResourceType
)
from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus,
    PrivilegeEscalationFinding, IAMMisconfigurationFinding
)


class CredentialStatus(Enum):
    """Status of IAM credentials."""
    ACTIVE = "active"
    UNUSED = "unused"
    STALE = "stale"
    ROTATION_DUE = "rotation_due"
    EXPIRED = "expired"


@dataclass
class IAMUserCredentials:
    """IAM user credential information."""
    user_name: str
    arn: str
    access_keys: List[Dict[str, Any]] = field(default_factory=list)
    password_last_used: Optional[datetime] = None
    password_enabled: bool = False
    mfa_enabled: bool = False
    last_activity: Optional[datetime] = None
    created_at: Optional[datetime] = None
    
    def get_credential_age_days(self) -> Optional[int]:
        """Calculate age of credentials in days."""
        if self.created_at:
            return (datetime.utcnow() - self.created_at).days
        return None
    
    def get_days_since_last_activity(self) -> Optional[int]:
        """Calculate days since last credential use."""
        if self.last_activity:
            return (datetime.utcnow() - self.last_activity).days
        return None


@dataclass
class IAMRoleTrustPolicy:
    """IAM role trust policy analysis."""
    role_name: str
    arn: str
    trust_policy: Dict[str, Any]
    external_principals: List[Dict[str, Any]] = field(default_factory=list)
    wildcard_principals: bool = False
    cross_account_access: List[str] = field(default_factory=list)
    
    def has_external_access(self) -> bool:
        """Check if role allows access from external entities."""
        return len(self.external_principals) > 0 or len(self.cross_account_access) > 0


@dataclass
class PermissionAnalysis:
    """Analysis of IAM permissions."""
    entity_name: str
    entity_type: str  # user, role, group, policy
    attached_policies: List[str] = field(default_factory=list)
    inline_policies: List[Dict[str, Any]] = field(default_factory=list)
    effective_permissions: Set[str] = field(default_factory=set)
    dangerous_permissions: List[str] = field(default_factory=list)
    unused_permissions: List[str] = field(default_factory=list)
    
    def has_dangerous_permissions(self) -> bool:
        """Check if entity has high-risk permissions."""
        return len(self.dangerous_permissions) > 0


class IAMAnalyzer:
    """Analyzer for IAM security configurations."""
    
    # Actions that can lead to privilege escalation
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
    
    # Actions that provide administrative access
    ADMINISTRATIVE_ACTIONS = [
        "*",
        "iam:*",
        "ec2:*",
        "s3:*",
        "lambda:*",
        "rds:*",
        "dynamodb:*",
        "cloudformation:*",
        "kms:*",
        "secretsmanager:*",
    ]
    
    def __init__(self, unused_credential_threshold_days: int = 90):
        """
        Initialize IAM analyzer.
        
        Args:
            unused_credential_threshold_days: Number of days before credentials are considered unused/stale
        """
        self.unused_credential_threshold = unused_credential_threshold_days
    
    def privilege_escalation_detection(
        self,
        policy_document: Dict[str, Any],
        entity_name: str,
        entity_type: str,
        entity_arn: Optional[str] = None,
        attached_role_arns: Optional[List[str]] = None
    ) -> List[PrivilegeEscalationFinding]:
        """
        Detect potential privilege escalation paths in IAM policies.
        
        Args:
            policy_document: The IAM policy document to analyze
            entity_name: Name of the IAM entity (user, role, etc.)
            entity_type: Type of IAM entity (user, role, group, policy)
            entity_arn: ARN of the IAM entity
            attached_role_arns: List of role ARNs that can be assumed
            
        Returns:
            List of findings for potential privilege escalation paths
        """
        findings = []
        statements = policy_document.get("Statement", [])
        
        escalation_paths = []
        admin_permissions = []
        resource_exposure_risks = []
        
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            
            actions = self._normalize_to_list(stmt.get("Action", []))
            resources = self._normalize_to_list(stmt.get("Resource", []))
            
            # Check for privilege escalation actions
            for action in actions:
                if action in self.PRIVILEGE_ESCALATION_ACTIONS:
                    escalation_paths.append({
                        "action": action,
                        "resource": resources,
                        "statement": stmt
                    })
                
                if action in self.ADMINISTRATIVE_ACTIONS:
                    admin_permissions.append(action)
            
            # Check for resource-level permissions allowing privilege escalation
            for resource in resources:
                if "role/" in resource.lower() or resource == "*":
                    for action in actions:
                        if "PassRole" in action or "AssumeRole" in action:
                            resource_exposure_risks.append({
                                "action": action,
                                "resource": resource
                            })
        
        # Report privilege escalation findings
        if escalation_paths:
            # Analyze specific escalation techniques
            techniques = self._analyze_escalation_techniques(escalation_paths)
            
            finding = PrivilegeEscalationFinding(
                title=f"Privilege Escalation Risk in {entity_type.capitalize()}",
                description=self._build_escalation_description(entity_name, entity_type, techniques),
                severity=self._determine_escalation_severity(escalation_paths, admin_permissions),
                resource_id=entity_name,
                resource_type=f"iam_{entity_type}",
                provider="aws",
                iam_entity_type=entity_type,
                iam_entity_name=entity_name,
                escalation_path=[p["action"] for p in escalation_paths],
                overprivileged_permissions=self._extract_dangerous_permissions(escalation_paths),
                wildcard_permissions="*" in [p["action"] for p in escalation_paths],
                remediation="Review IAM permissions using least privilege principle. Remove unnecessary PassRole, CreatePolicyVersion, and other escalation-prone permissions. Use permission boundaries to limit maximum permissions."
            )
            finding.evidence = {
                "escalation_paths": escalation_paths,
                "techniques_detected": techniques,
                "policy_document": policy_document,
                "affected_arn": entity_arn
            }
            finding.references = [
                "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws_my-sec-creds-self-manage.html",
                "https://github.com/RhinoSecurityLabs/AWS-IAM-Privilege-Escalation"
            ]
            findings.append(finding)
        
        # Report admin-level permissions
        if admin_permissions and not escalation_paths:
            finding = IAMMisconfigurationFinding(
                title=f"{entity_type.capitalize()} Has Administrative Permissions",
                description=f"{entity_type.capitalize()} '{entity_name}' has broad administrative permissions.",
                severity=SecurityFindingSeverity.HIGH,
                resource_id=entity_name,
                resource_type=f"iam_{entity_type}",
                provider="aws",
                iam_entity_type=entity_type,
                iam_entity_name=entity_name,
                attached_policies_with_issues=admin_permissions,
                remediation="Use specific permissions instead of wildcards. Apply service control policies to limit maximum permissions."
            )
            findings.append(finding)
        
        return findings
    
    def unused_credential_check(
        self,
        credentials: IAMUserCredentials,
        check_inactive_console: bool = True,
        check_unused_access_keys: bool = True,
        check_old_passwords: bool = True
    ) -> List[IAMMisconfigurationFinding]:
        """
        Check for unused IAM credentials.
        
        Args:
            credentials: IAM user credential information
            check_inactive_console: Whether to check console login credentials
            check_unused_access_keys: Whether to check access key usage
            check_old_passwords: Whether to check password age
            
        Returns:
            List of findings for unused or stale credentials
        """
        findings = []
        
        days_since_activity = credentials.get_days_since_last_activity()
        credential_age = credentials.get_credential_age_days()
        
        # Check for unused console access
        if check_inactive_console and credentials.password_enabled:
            if days_since_activity is None:
                # Never used
                finding = IAMMisconfigurationFinding(
                    title="Unused Console Password",
                    description=f"IAM user '{credentials.user_name}' has console password enabled but has never logged in.",
                    severity=SecurityFindingSeverity.MEDIUM,
                    resource_id=credentials.user_name,
                    resource_type="iam_user",
                    provider="aws",
                    iam_entity_type="user",
                    iam_entity_name=credentials.user_name,
                    remediation="Disable console access if not needed. Consider using SSO/SAML federation instead of IAM users.",
                    password_policy_issues=["unused_console_password"]
                )
                findings.append(finding)
            elif days_since_activity > self.unused_credential_threshold:
                # Stale console access
                finding = IAMMisconfigurationFinding(
                    title="Stale Console Access",
                    description=f"IAM user '{credentials.user_name}' has not used console access in {days_since_activity} days.",
                    severity=SecurityFindingSeverity.LOW,
                    resource_id=credentials.user_name,
                    resource_type="iam_user",
                    provider="aws",
                    iam_entity_type="user",
                    iam_entity_name=credentials.user_name,
                    remediation="Disable console access or delete user if no longer needed. Rotate credentials for reactivation.",
                    password_policy_issues=["stale_console_access"]
                )
                findings.append(finding)
        
        # Check for unused access keys
        if check_unused_access_keys and credentials.access_keys:
            for access_key in credentials.access_keys:
                key_id = access_key.get("AccessKeyId", "unknown")
                last_used = access_key.get("LastUsedDate")
                status = access_key.get("Status", "Unknown")
                created_date = access_key.get("CreateDate")
                
                if status == "Active":
                    if last_used is None:
                        # Never used access key
                        days_since_created = None
                        if created_date:
                            if isinstance(created_date, str):
                                created_date = datetime.fromisoformat(created_date.replace('Z', '+00:00'))
                            days_since_created = (datetime.utcnow() - created_date.replace(tzinfo=None)).days
                        
                        finding = IAMMisconfigurationFinding(
                            title="Unused Active Access Key",
                            description=f"Access key '{key_id[:12]}...' for user '{credentials.user_name}' has never been used since creation {days_since_created or 'Unknown'} days ago.",
                            severity=SecurityFindingSeverity.MEDIUM,
                            resource_id=credentials.user_name,
                            resource_type="iam_user",
                            provider="aws",
                            iam_entity_type="user",
                            iam_entity_name=credentials.user_name,
                            remediation="Deactivate or delete unused access keys. Rotate access keys regularly."
                        )
                        finding.evidence = {
                            "access_key_id": key_id,
                            "created_date": str(created_date)
                        }
                        findings.append(finding)
                    elif isinstance(last_used, (str, datetime)):
                        if isinstance(last_used, str):
                            last_used = datetime.fromisoformat(last_used.replace('Z', '+00:00'))
                        days_unused = (datetime.utcnow() - last_used.replace(tzinfo=None)).days
                        
                        if days_unused > self.unused_credential_threshold:
                            finding = IAMMisconfigurationFinding(
                                title="Stale Access Key",
                                description=f"Access key '{key_id[:12]}...' for user '{credentials.user_name}' has not been used in {days_unused} days.",
                                severity=SecurityFindingSeverity.LOW,
                                resource_id=credentials.user_name,
                                resource_type="iam_user",
                                provider="aws",
                                iam_entity_type="user",
                                iam_entity_name=credentials.user_name,
                                remediation="Deactivate unused access keys. Review if the key is still needed before deletion."
                            )
                            finding.evidence = {
                                "access_key_id": key_id,
                                "last_used": str(last_used),
                                "days_unused": days_unused
                            }
                            findings.append(finding)
        
        # Check for MFA requirement violations
        if credentials.password_enabled and not credentials.mfa_enabled:
            finding = IAMMisconfigurationFinding(
                title="Console Access Without MFA",
                description=f"IAM user '{credentials.user_name}' has console access without MFA enabled.",
                severity=SecurityFindingSeverity.HIGH,
                resource_id=credentials.user_name,
                resource_type="iam_user",
                provider="aws",
                iam_entity_type="user",
                iam_entity_name=credentials.user_name,
                missing_mfa=True,
                remediation="Enable MFA for all IAM users with console access. Consider enforcing MFA at the account level."
            )
            findings.append(finding)
        
        return findings
    
    def _analyze_escalation_techniques(
        self,
        escalation_paths: List[Dict[str, Any]]
    ) -> List[str]:
        """Analyze escalation paths to identify specific techniques."""
        techniques = []
        actions = [p["action"] for p in escalation_paths]
        
        if "iam:CreatePolicyVersion" in actions or "iam:SetDefaultPolicyVersion" in actions:
            techniques.append("Create/SetDefault Policy Version")
        if "iam:PassRole" in actions:
            techniques.append("Pass Existing Role to New Resource")
        if "iam:CreateAccessKey" in actions or "iam:CreateLoginProfile" in actions:
            techniques.append("Create Access Keys/Credentials")
        if "sts:AssumeRole" in actions:
            techniques.append("Assume Role Privilege Escalation")
        if "iam:Attach*Policy" in str(actions) or "iam:Put*Policy" in str(actions):
            techniques.append("Attach Policy Privilege Escalation")
        if "iam:AddUserToGroup" in actions:
            techniques.append("Group Membership Escalation")
            
        return techniques
    
    def _build_escalation_description(
        self,
        entity_name: str,
        entity_type: str,
        techniques: List[str]
    ) -> str:
        """Build description for privilege escalation finding."""
        base = f"{entity_type.capitalize()} '{entity_name}' has permissions that could be exploited for privilege escalation."
        if techniques:
            base += f" Potential techniques: {', '.join(techniques)}."
        return base
    
    def _determine_escalation_severity(
        self,
        escalation_paths: List[Dict[str, Any]],
        admin_permissions: List[str]
    ) -> SecurityFindingSeverity:
        """Determine severity based on escalation capabilities."""
        if "*" in admin_permissions:
            return SecurityFindingSeverity.CRITICAL
        
        actions = [p["action"] for p in escalation_paths]
        critical_count = len([a for a in actions if any(x in a for x in ["CreatePolicyVersion", "*"])])
        
        if critical_count > 0:
            return SecurityFindingSeverity.CRITICAL
        return SecurityFindingSeverity.HIGH
    
    def _extract_dangerous_permissions(
        self,
        escalation_paths: List[Dict[str, Any]]
    ) -> List[str]:
        """Extract unique dangerous permissions from escalation paths."""
        return list(set([p["action"] for p in escalation_paths]))
    
    def _normalize_to_list(self, value: Any) -> List[str]:
        """Normalize value to a list of strings."""
        if isinstance(value, str):
            return [value]
        elif isinstance(value, list):
            return value
        return []
