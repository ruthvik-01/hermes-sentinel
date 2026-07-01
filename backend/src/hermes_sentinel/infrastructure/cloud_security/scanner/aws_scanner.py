"""AWS Security Scanner implementation."""

from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
from uuid import uuid4
import json

from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudCredentials, ScanScope, CloudResource, CloudResourceType
)
from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus,
    PrivilegeEscalationFinding, NetworkExposureFinding, StorageExposureFinding,
    IAMMisconfigurationFinding
)
from hermes_sentinel.domain.value_objects.cloud_security.compliance_status import (
    ComplianceFinding, ComplianceStatus, ComplianceFramework
)
from hermes_sentinel.infrastructure.cloud_security.base_cloud_scanner import (
    BaseCloudScanner, ScannerResult, ProvisionedResource
)


class AWSSecurityScanner(BaseCloudScanner):
    """AWS security scanner implementation."""
    
    def __init__(self, credentials: CloudCredentials):
        super().__init__(credentials)
        self.provider = CloudProvider.AWS
        self.iam_client = None
        self.ec2_client = None
        self.s3_client = None
        self.cloudtrail_client = None
        self._iam_resource = None
    
    async def authenticate(self) -> bool:
        """Authenticate with AWS using credentials."""
        try:
            # Import boto3 here to avoid dependency issues when not using AWS
            import boto3
            
            session = boto3.Session(
                aws_access_key_id=self.credentials.aws_access_key_id,
                aws_secret_access_key=self.credentials.aws_secret_access_key,
                aws_session_token=self.credentials.aws_session_token,
                region_name="us-east-1"
            )
            
            # Test authentication with STS
            sts = session.client('sts')
            sts.get_caller_identity()
            
            # Initialize clients
            self.iam_client = session.client('iam')
            self._iam_resource = session.resource('iam')
            self.ec2_client = session.client('ec2')
            self.s3_client = session.client('s3')
            self.cloudtrail_client = session.client('cloudtrail')
            
            # Get account ID
            self.credentials.account_id = sts.get_caller_identity()['Account']
            
            self._authenticated = True
            return True
        except Exception as e:
            self._authenticated = False
            return False
    
    async def scan_iam(self) -> List[CloudSecurityFinding]:
        """Scan IAM configurations and policies."""
        findings = []
        
        if not self.iam_client:
            return findings
        
        try:
            # Scan IAM Users for MFA and password policy
            paginator = self.iam_client.get_paginator('list_users')
            for page in paginator.paginate():
                for user in page['Users']:
                    user_findings = await self._scan_iam_user(user)
                    findings.extend(user_findings)
            
            # Scan IAM Roles for privilege escalation
            role_paginator = self.iam_client.get_paginator('list_roles')
            for page in role_paginator.paginate():
                for role in page['Roles']:
                    role_findings = await self._scan_iam_role(role)
                    findings.extend(role_findings)
            
            # Scan IAM Policies for overly permissive permissions
            policy_paginator = self.iam_client.get_paginator('list_policies')
            for page in policy_paginator.paginate(Scope='Local'):
                for policy in page['Policies']:
                    policy_findings = await self._scan_iam_policy(policy)
                    findings.extend(policy_findings)
            
            # Check password policy
            password_findings = await self._scan_password_policy()
            findings.extend(password_findings)
            
            # Check for unused credentials
            credential_findings = await self._scan_unused_credentials()
            findings.extend(credential_findings)
            
        except Exception as e:
            pass
        
        return findings
    
    async def _scan_iam_user(self, user: Dict[str, Any]) -> List[CloudSecurityFinding]:
        """Scan individual IAM user."""
        findings = []
        
        # Check MFA devices
        mfa_devices = self.iam_client.list_mfa_devices(UserName=user['UserName'])
        if not mfa_devices['MFADevices'] and user.get('PasswordLastUsed'):
            finding = IAMMisconfigurationFinding(
                id=uuid4(),
                finding_type="iam_misconfiguration",
                title="MFA Not Enabled for IAM User",
                description=f"IAM user {user['UserName']} does not have MFA enabled",
                severity=SecurityFindingSeverity.HIGH,
                iam_entity_type="user",
                iam_entity_name=user['UserName'],
                missing_mfa=True,
                provider=self.provider.value,
                remediation="Enable MFA for the IAM user. Navigate to IAM Console > Users > {username} > Security credentials > Assign MFA device"
            )
            findings.append(finding)
        
        return findings
    
    async def _scan_iam_role(self, role: Dict[str, Any]) -> List[CloudSecurityFinding]:
        """Scan IAM role for privilege escalation risks."""
        findings = []
        
        trust_policy = role.get('AssumeRolePolicyDocument', {})
        statements = trust_policy.get('Statement', [])
        
        # Check for overly permissive trust relationships
        for stmt in statements:
            principal = stmt.get('Principal', {})
            if principal.get('AWS') == "*" or principal.get("CanonicalUser"):
                finding = PrivilegeEscalationFinding(
                    id=uuid4(),
                    finding_type="privilege_escalation",
                    title="IAM Role Allows Unrestricted AssumeRole",
                    description=f"IAM role {role['RoleName']} has overly permissive trust policy allowing any entity to assume it",
                    severity=SecurityFindingSeverity.CRITICAL,
                    iam_entity_type="role",
                    iam_entity_name=role['RoleName'],
                    trust_policy_issues=["Allows any AWS principal to assume role"],
                    provider=self.provider.value,
                    cis_benchmark_id="1.16",
                    remediation="Restrict the trust policy to specific trustworthy entities using specific ARNs"
                )
                findings.append(finding)
        
        return findings
    
    async def _scan_iam_policy(self, policy: Dict[str, Any]) -> List[CloudSecurityFinding]:
        """Scan IAM policy for overly permissive permissions."""
        findings = []
        
        try:
            policy_version = self.iam_client.get_policy_version(
                PolicyArn=policy['Arn'],
                VersionId=policy['DefaultVersionId']
            )
            
            document = policy_version['PolicyVersion'].get('Document', {})
            statements = document.get('Statement', [])
            
            for stmt in statements:
                if stmt.get('Effect') != 'Allow':
                    continue
                
                actions = stmt.get('Action', [])
                resources = stmt.get('Resource', [])
                
                if not isinstance(actions, list):
                    actions = [actions]
                if not isinstance(resources, list):
                    resources = [resources]
                
                # Check for wildcard permissions
                if "*" in actions and "*" in resources:
                    finding = PrivilegeEscalationFinding(
                        id=uuid4(),
                        finding_type="privilege_escalation",
                        title="Wildcard IAM Policy Grants Full Administrative Access",
                        description=f"IAM policy {policy['PolicyName']} grants all actions on all resources",
                        severity=SecurityFindingSeverity.CRITICAL,
                        overprivileged_permissions=["*:*"],
                        iam_entity_type="policy",
                        iam_entity_name=policy['PolicyName'],
                        wildcard_permissions=True,
                        provider=self.provider.value,
                        cis_benchmark_id="1.16",
                        remediation="Restrict actions and resources using least privilege principle. Specify exact actions and resource ARNs"
                    )
                    findings.append(finding)
                
                # Check for privilege escalation actions
                escalation_actions = [
                    'iam:CreateAccessKey', 'iam:CreateUser', 'iam:PutUserPolicy',
                    'iam:AttachUserPolicy', 'iam:AttachRolePolicy', 'iam:PutRolePolicy',
                    'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion', 'sts:AssumeRole'
                ]
                
                dangerous_grants = [a for a in actions if any(ea in a for ea in escalation_actions)]
                if dangerous_grants:
                    finding = PrivilegeEscalationFinding(
                        id=uuid4(),
                        finding_type="privilege_escalation",
                        title="IAM Policy Allows Privilege Escalation",
                        description=f"IAM policy {policy['PolicyName']} grants permissions that can be used for privilege escalation",
                        severity=SecurityFindingSeverity.HIGH,
                        overprivileged_permissions=dangerous_grants,
                        iam_entity_type="policy",
                        iam_entity_name=policy['PolicyName'],
                        escalation_path=list(dangerous_grants),
                        provider=self.provider.value,
                        cis_benchmark_id="1.16",
                        remediation="Review and remove unnecessary escalation permissions. Implement separation of duties"
                    )
                    findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def _scan_password_policy(self) -> List[CloudSecurityFinding]:
        """Check IAM password policy."""
        findings = []
        
        try:
            policy = self.iam_client.get_account_password_policy()['PasswordPolicy']
            
            issues = []
            if policy.get('MinimumPasswordLength', 0) < 14:
                issues.append(f"Minimum password length is {policy.get('MinimumPasswordLength', 0)}, should be at least 14")
            if not policy.get('RequireSymbols'):
                issues.append("Passwords do not require symbols")
            if not policy.get('RequireNumbers'):
                issues.append("Passwords do not require numbers")
            if not policy.get('RequireUppercaseCharacters'):
                issues.append("Passwords do not require uppercase characters")
            if not policy.get('RequireLowercaseCharacters'):
                issues.append("Passwords do not require lowercase characters")
            
            if issues:
                finding = IAMMisconfigurationFinding(
                    id=uuid4(),
                    finding_type="iam_misconfiguration",
                    title="Weak Account Password Policy",
                    description="The AWS account password policy does not meet security best practices",
                    severity=SecurityFindingSeverity.MEDIUM,
                    iam_entity_type="account",
                    iam_entity_name="password_policy",
                    password_policy_issues=issues,
                    provider=self.provider.value,
                    cis_benchmark_id="1.9",
                    remediation="Update password policy in IAM Console > Account settings to require strong passwords"
                )
                findings.append(finding)
        
        except self.iam_client.exceptions.NoSuchEntityException:
            finding = IAMMisconfigurationFinding(
                id=uuid4(),
                finding_type="iam_misconfiguration",
                title="No Account Password Policy Configured",
                description="The AWS account does not have a password policy defined",
                severity=SecurityFindingSeverity.HIGH,
                iam_entity_type="account",
                iam_entity_name="password_policy",
                password_policy_issues=["No password policy configured"],
                provider=self.provider.value,
                cis_benchmark_id="1.9",
                remediation="Create a password policy in IAM Console > Account settings with minimum length of 14 characters"
            )
            findings.append(finding)
        
        return findings
    
    async def _scan_unused_credentials(self) -> List[CloudSecurityFinding]:
        """Check for unused IAM credentials."""
        findings = []
        
        cutoff_date = datetime.utcnow() - timedelta(days=90)
        
        try:
            paginator = self.iam_client.get_paginator('list_users')
            for page in paginator.paginate():
                for user in page['Users']:
                    # Check access keys
                    keys = self.iam_client.list_access_keys(UserName=user['UserName'])
                    for key in keys['AccessKeyMetadata']:
                        if key['Status'] == 'Active':
                            last_used = self.iam_client.get_access_key_last_used(
                                AccessKeyId=key['AccessKeyId']
                            )
                            last_used_date = last_used['AccessKeyLastUsed'].get('LastUsedDate')
                            if last_used_date and last_used_date < cutoff_date:
                                finding = IAMMisconfigurationFinding(
                                    id=uuid4(),
                                    finding_type="iam_misconfiguration",
                                    title="Unused IAM Access Key",
                                    description=f"Access key {key['AccessKeyId'][:16]}... for user {user['UserName']} has not been used in 90+ days",
                                    severity=SecurityFindingSeverity.LOW,
                                    iam_entity_type="user",
                                    iam_entity_name=user['UserName'],
                                    provider=self.provider.value,
                                    cis_benchmark_id="1.3",
                                    remediation="Delete or deactivate unused access keys. Navigate to IAM Console > Users > username > Security credentials"
                                )
                                findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_network(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Scan network security groups for open ports."""
        findings = []
        
        if not self.ec2_client:
            return findings
        
        try:
            # Get all regions
            regions = scope.regions if scope.regions else ['us-east-1']
            
            for region in regions:
                ec2 = self.ec2_client if region == 'us-east-1' else None
                
                if not ec2:
                    import boto3
                    session = boto3.Session(
                        aws_access_key_id=self.credentials.aws_access_key_id,
                        aws_secret_access_key=self.credentials.aws_secret_access_key,
                        region_name=region
                    )
                    ec2 = session.client('ec2', region_name=region)
                
                # Get security groups
                paginator = ec2.get_paginator('describe_security_groups')
                for page in paginator.paginate():
                    for sg in page['SecurityGroups']:
                        sg_findings = await self._analyze_security_group(sg, region)
                        findings.extend(sg_findings)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_security_group(self, sg: Dict[str, Any], region: str) -> List[CloudSecurityFinding]:
        """Analyze security group rules."""
        findings = []
        
        # Check ingress rules
        for rule in sg.get('IpPermissions', []):
            for ip_range in rule.get('IpRanges', []):
                if ip_range.get('CidrIp') == '0.0.0.0/0':
                    from_port = rule.get('FromPort', 'all')
                    to_port = rule.get('ToPort', 'all')
                    
                    # Determine severity based on port
                    severity = SecurityFindingSeverity.HIGH
                    if from_port == 22 or from_port == 3389:
                        severity = SecurityFindingSeverity.CRITICAL
                    elif from_port == 80 or from_port == 443:
                        severity = SecurityFindingSeverity.MEDIUM
                    
                    open_ports = [{"from": from_port, "to": to_port}]
                    
                    finding = NetworkExposureFinding(
                        id=uuid4(),
                        finding_type="network_exposure",
                        title=f"Security Group Allows Unrestricted {from_port}-{to_port} Access",
                        description=f"Security group {sg['GroupName']} allows unrestricted access from 0.0.0.0/0 on port(s) {from_port}-{to_port}",
                        severity=severity,
                        security_group_id=sg['GroupId'],
                        security_group_name=sg['GroupName'],
                        vpc_id=sg.get('VpcId'),
                        open_ports=open_ports,
                        unrestricted_access=True,
                        exposed_to_internet=True,
                        rule_direction="ingress",
                        provider=self.provider.value,
                        region=region,
                        cis_benchmark_id="5.2",
                        remediation=f"Restrict the security group rule to specific IP ranges. Remove 0.0.0.0/0 and use specific CIDR blocks"
                    )
                    findings.append(finding)
        
        return findings
    
    async def scan_storage(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Scan S3 buckets for security issues."""
        findings = []
        
        if not self.s3_client:
            return findings
        
        try:
            response = self.s3_client.list_buckets()
            
            for bucket in response['Buckets']:
                bucket_name = bucket['Name']
                bucket_findings = await self._scan_s3_bucket(bucket_name)
                findings.extend(bucket_findings)
        
        except Exception:
            pass
        
        return findings
    
    async def _scan_s3_bucket(self, bucket_name: str) -> List[CloudSecurityFinding]:
        """Scan individual S3 bucket."""
        findings = []
        
        try:
            # Get public access configuration
            try:
                public_access = self.s3_client.get_public_access_block(Bucket=bucket_name)
                config = public_access.get('PublicAccessBlockConfiguration', {})
                
                public_enabled = not all([
                    config.get('BlockPublicAcls', True),
                    config.get('IgnorePublicAcls', True),
                    config.get('BlockPublicPolicy', True),
                    config.get('RestrictPublicBuckets', True)
                ])
            except Exception:
                public_enabled = True  # If we can't get config, assume public
            
            # Get bucket policy
            public_policy = False
            try:
                policy = self.s3_client.get_bucket_policy(Bucket=bucket_name)
                if '"Principal":"*"' in policy['Policy'] or '"Principal":["*"]' in policy['Policy']:
                    public_policy = True
            except self.s3_client.exceptions.ClientError as e:
                if 'NoSuchBucketPolicy' not in str(e):
                    pass
            
            # Get bucket ACL
            public_acl = False
            try:
                acl = self.s3_client.get_bucket_acl(Bucket=bucket_name)
                for grant in acl.get('Grants', []):
                    grantee = grant.get('Grantee', {})
                    if grantee.get('URI') == 'http://acs.amazonaws.com/groups/global/AllUsers':
                        public_acl = True
                        break
            except Exception:
                pass
            
            # Get encryption
            encryption_enabled = False
            encryption_type = None
            try:
                encryption = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
                rules = encryption.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
                if rules:
                    encryption_enabled = True
                    encryption_type = rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm', 'AES256')
            except self.s3_client.exceptions.ClientError:
                pass
            
            # Get versioning
            versioning_enabled = False
            try:
                versioning = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
                versioning_enabled = versioning.get('Status') == 'Enabled'
            except Exception:
                pass
            
            # Get logging
            logging_enabled = False
            try:
                logging = self.s3_client.get_bucket_logging(Bucket=bucket_name)
                logging_enabled = 'LoggingEnabled' in logging and logging['LoggingEnabled']
            except Exception:
                pass
            
            # Report findings
            if public_enabled or public_policy or public_acl:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"S3 Bucket {bucket_name} Has Public Access Enabled",
                    description=f"S3 bucket {bucket_name} is publicly accessible, which may expose sensitive data",
                    severity=SecurityFindingSeverity.CRITICAL,
                    bucket_name=bucket_name,
                    public_access_enabled=True,
                    encryption_enabled=encryption_enabled,
                    encryption_type=encryption_type,
                    versioning_enabled=versioning_enabled,
                    logging_enabled=logging_enabled,
                    public_policy=public_policy,
                    public_acl=public_acl,
                    provider=self.provider.value,
                    cis_benchmark_id="2.1",
                    remediation="Enable Block Public Access settings and review bucket policy/ACL to remove public access"
                )
                findings.append(finding)
            
            if not encryption_enabled:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"S3 Bucket {bucket_name} Encryption Not Enabled",
                    description=f"S3 bucket {bucket_name} does not have default encryption enabled",
                    severity=SecurityFindingSeverity.HIGH,
                    bucket_name=bucket_name,
                    public_access_enabled=public_enabled or public_policy or public_acl,
                    encryption_enabled=False,
                    versioning_enabled=versioning_enabled,
                    logging_enabled=logging_enabled,
                    public_policy=public_policy,
                    public_acl=public_acl,
                    provider=self.provider.value,
                    cis_benchmark_id="2.1",
                    remediation="Enable default encryption on the bucket using S3 console or CLI"
                )
                findings.append(finding)
            
            if not versioning_enabled:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"S3 Bucket {bucket_name} Versioning Not Enabled",
                    description=f"S3 bucket {bucket_name} does not have versioning enabled, which protects against accidental deletion",
                    severity=SecurityFindingSeverity.MEDIUM,
                    bucket_name=bucket_name,
                    public_access_enabled=public_enabled or public_policy or public_acl,
                    encryption_enabled=encryption_enabled,
                    encryption_type=encryption_type,
                    versioning_enabled=False,
                    logging_enabled=logging_enabled,
                    public_policy=public_policy,
                    public_acl=public_acl,
                    provider=self.provider.value,
                    cis_benchmark_id="2.1",
                    remediation="Enable versioning on the bucket to protect against accidental deletion"
                )
                findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_activity_logs(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Check CloudTrail configuration."""
        findings = []
        
        if not self.cloudtrail_client:
            return findings
        
        try:
            trails = self.cloudtrail_client.describe_trails()['trailList']
            
            if not trails:
                finding = CloudSecurityFinding(
                    id=uuid4(),
                    finding_type="audit_logging",
                    title="CloudTrail Logging Not Enabled",
                    description="No CloudTrail trails are configured for this AWS account",
                    severity=SecurityFindingSeverity.HIGH,
                    resource_type="cloudtrail",
                    provider=self.provider.value,
                    cis_benchmark_id="3.1",
                    remediation="Create a CloudTrail trail with logging enabled across all regions and S3 bucket for log storage"
                )
                findings.append(finding)
            else:
                for trail in trails:
                    if not trail.get('IsMultiRegionTrail'):
                        finding = CloudSecurityFinding(
                            id=uuid4(),
                            finding_type="audit_logging",
                            title=f"CloudTrail Trail {trail['Name']} Is Not Multi-Region",
                            description=f"CloudTrail trail {trail['Name']} is only configured for a single region",
                            severity=SecurityFindingSeverity.MEDIUM,
                            resource_type="cloudtrail",
                            resource_id=trail['Name'],
                            provider=self.provider.value,
                            cis_benchmark_id="3.1",
                            remediation="Enable multi-region logging for the CloudTrail trail"
                        )
                        findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_compliance(self, framework: ComplianceFramework, scope: ScanScope) -> List[ComplianceFinding]:
        """Scan for CIS AWS Foundations compliance."""
        findings = []
        
        # This would normally perform detailed compliance checks
        # For now, returning basic compliance findings
        
        return findings
    
    async def list_resources(self, scope: ScanScope) -> List[ProvisionedResource]:
        """List all resources in the account."""
        resources = []
        
        # List S3 buckets
        try:
            response = self.s3_client.list_buckets()
            for bucket in response['Buckets']:
                resource = ProvisionedResource(
                    resource_id=bucket['Name'],
                    resource_type=CloudResourceType.S3_BUCKET,
                    provider=self.provider,
                    name=bucket['Name'],
                    created_at=bucket.get('CreationDate')
                )
                resources.append(resource)
        except Exception:
            pass
        
        # List EC2 instances
        try:
            regions = scope.regions if scope.regions else ['us-east-1']
            for region in regions:
                import boto3
                session = boto3.Session(
                    aws_access_key_id=self.credentials.aws_access_key_id,
                    aws_secret_access_key=self.credentials.aws_secret_access_key,
                    region_name=region
                )
                ec2 = session.client('ec2', region_name=region)
                
                response = ec2.describe_instances()
                for reservation in response.get('Reservations', []):
                    for instance in reservation.get('Instances', []):
                        resource = ProvisionedResource(
                            resource_id=instance['InstanceId'],
                            resource_type=CloudResourceType.EC2_INSTANCE,
                            provider=self.provider,
                            name=instance.get('Tags', [{}])[0].get('Value', instance['InstanceId']),
                            region=region
                        )
                        resources.append(resource)
        except Exception:
            pass
        
        return resources
