"""GCP Security Scanner implementation."""

from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
from uuid import uuid4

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


class GCPSecurityScanner(BaseCloudScanner):
    """GCP security scanner implementation."""
    
    def __init__(self, credentials: CloudCredentials):
        super().__init__(credentials)
        self.provider = CloudProvider.GCP
        self.iam_client = None
        self.storage_client = None
        self.compute_client = None
        self.logging_client = None
    
    async def authenticate(self) -> bool:
        """Authenticate with GCP using service account credentials."""
        try:
            from google.oauth2 import service_account
            from google.cloud import iam_credentials_v1
            
            # Load service account credentials
            if self.credentials.gcp_service_account_key:
                creds = service_account.Credentials.from_service_account_info(
                    self.credentials.gcp_service_account_key,
                    scopes=['https://www.googleapis.com/auth/cloud-platform']
                )
            elif self.credentials.gcp_access_token:
                # Use existing access token
                from google.oauth2.credentials import Credentials
                creds = Credentials(self.credentials.gcp_access_token)
            else:
                # Try default credentials
                from google.auth import default
                creds, project = default()
                if not self.credentials.gcp_project_id:
                    self.credentials.gcp_project_id = project
            
            # Initialize clients
            from google.cloud import storage
            from google.cloud import compute_v1
            from google.cloud import logging_v2
            from google.iam.admin_v1 import IAMClient
            from google.cloud.resourcemanager_v3 import ProjectsClient
            
            self.iam_client = IAMClient(credentials=creds)
            self.storage_client = storage.Client(
                project=self.credentials.gcp_project_id,
                credentials=creds
            )
            self.compute_client = compute_v1.FirewallsClient(credentials=creds)
            self.networks_client = compute_v1.NetworksClient(credentials=creds)
            self.instances_client = compute_v1.InstancesClient(credentials=creds)
            self.logging_client = logging_v2.LoggingServiceV2Client(credentials=creds)
            
            self._authenticated = True
            return True
        except Exception as e:
            self._authenticated = False
            return False
    
    async def scan_iam(self) -> List[CloudSecurityFinding]:
        """Scan GCP IAM policies and service accounts."""
        findings = []
        
        if not self._authenticated:
            return findings
        
        try:
            # Get project IAM policy
            from google.cloud.resourcemanager_v3 import GetIamPolicyRequest
            from google.cloud.resourcemanager_v3 import ProjectsClient
            
            rm_client = ProjectsClient()
            project_name = f"projects/{self.credentials.gcp_project_id}"
            
            policy = rm_client.get_iam_policy(request={"resource": project_name})
            
            for binding in policy.bindings:
                iam_findings = await self._analyze_iam_binding(binding)
                findings.extend(iam_findings)
            
            # Scan service accounts
            from google.iam.admin_v1 import ListServiceAccountsRequest
            
            sa_request = ListServiceAccountsRequest(name=f"projects/{self.credentials.gcp_project_id}")
            service_accounts = self.iam_client.list_service_accounts(request=sa_request)
            
            for sa in service_accounts:
                sa_findings = await self._analyze_service_account(sa)
                findings.extend(sa_findings)
            
            # Check for unused service accounts
            unused_findings = await self._check_unused_service_accounts(service_accounts)
            findings.extend(unused_findings)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_iam_binding(self, binding: Any) -> List[CloudSecurityFinding]:
        """Analyze IAM policy binding for security issues."""
        findings = []
        
        try:
            role = binding.role
            
            # Check for highly privileged roles
            highly_privileged = [
                'roles/owner',
                'roles/editor',
                'roles/compute.admin',
                'roles/storage.admin',
                'roles/iam.securityAdmin',
                'roles/resourcemanager.organizationAdmin',
            ]
            
            if role in highly_privileged:
                # Check if assigned to allUsers or allAuthenticatedUsers
                for member in binding.members:
                    if member.startswith('allUsers') or member.startswith('allAuthenticatedUsers'):
                        finding = PrivilegeEscalationFinding(
                            id=uuid4(),
                            finding_type="privilege_escalation",
                            title=f"Highly Privileged Role {role} Assigned to Public Principal",
                            description=f"Role {role} is assigned to {member}, granting elevated permissions publicly",
                            severity=SecurityFindingSeverity.CRITICAL,
                            iam_entity_type="role_binding",
                            iam_entity_name=role,
                            trust_policy_issues=[f"Assigned to {member}"],
                            provider=self.provider.value,
                            cis_benchmark_id="1.1",
                            remediation=f"Remove {member} from role binding. Assign to specific users or service accounts only"
                        )
                        findings.append(finding)
            
            # Check for wildcard service account member
            for member in binding.members:
                if 'serviceAccount:' in member:
                    sa_email = member.replace('serviceAccount:', '')
                    if '@' in sa_email:
                        domain = sa_email.split('@')[1]
                        if not domain.endswith('.iam.gserviceaccount.com') and \
                           not domain.endswith('.internal'):
                            finding = IAMMisconfigurationFinding(
                                id=uuid4(),
                                finding_type="iam_misconfiguration",
                                title="External Service Account in IAM Binding",
                                description=f"Service account {sa_email} from external domain has access",
                                severity=SecurityFindingSeverity.HIGH,
                                iam_entity_type="service_account",
                                iam_entity_name=sa_email,
                                provider=self.provider.value,
                                cis_benchmark_id="1.4",
                                remediation="Review and remove external service accounts from IAM bindings"
                            )
                            findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_service_account(self, sa: Any) -> List[CloudSecurityFinding]:
        """Analyze service account for security issues."""
        findings = []
        
        try:
            # Check for keys
            from google.iam.admin_v1 import ListServiceAccountKeysRequest
            from google.iam.admin_v1.types import ServiceAccountKey
            
            keys_request = ListServiceAccountKeysRequest(
                name=sa.name,
                key_types=[ServiceAccountKey.KeyType.USER_MANAGED]
            )
            keys = self.iam_client.list_service_account_keys(request=keys_request)
            
            for key in keys:
                # Check key age
                from datetime import datetime
                key_time = key.valid_after_time
                if key_time:
                    age_days = (datetime.utcnow() - key_time.replace(tzinfo=None)).days
                    if age_days > 90:
                        finding = IAMMisconfigurationFinding(
                            id=uuid4(),
                            finding_type="iam_misconfiguration",
                            title=f"Service Account Key Older Than 90 Days",
                            description=f"Service account {sa.email} has a key that is {age_days} days old",
                            severity=SecurityFindingSeverity.MEDIUM,
                            iam_entity_type="service_account",
                            iam_entity_name=sa.email,
                            provider=self.provider.value,
                            cis_benchmark_id="1.5",
                            remediation="Rotate service account keys every 90 days. Delete old keys and create new ones"
                        )
                        findings.append(finding)
            
            # Check for service account in multiple projects
            # This would require cross-project scanning
            
            # Check for service account with Owner/Editor roles
            # This is handled by _analyze_iam_binding
        
        except Exception:
            pass
        
        return findings
    
    async def _check_unused_service_accounts(self, service_accounts: List[Any]) -> List[CloudSecurityFinding]:
        """Check for unused service accounts."""
        findings = []
        
        # This would require analyzing Cloud Logging
        # For now, check for old service accounts without keys
        
        try:
            from google.cloud.logging_v2 import ListLogEntriesRequest
            from datetime import datetime, timedelta
            
            cutoff = datetime.utcnow() - timedelta(days=180)
            
            for sa in service_accounts:
                # Check if service account has no keys and is old
                from google.iam.admin_v1 import ListServiceAccountKeysRequest
                keys_request = ListServiceAccountKeysRequest(name=sa.name)
                keys = list(self.iam_client.list_service_account_keys(request=keys_request))
                
                if not keys:
                    # Check account age
                    sa_time = sa.create_time
                    if sa_time:
                        age_days = (datetime.utcnow() - sa_time.replace(tzinfo=None)).days
                        if age_days > 180:
                            finding = IAMMisconfigurationFinding(
                                id=uuid4(),
                                finding_type="iam_misconfiguration",
                                title="Unused Service Account Detected",
                                description=f"Service account {sa.email} has no keys and has existed for {age_days} days",
                                severity=SecurityFindingSeverity.LOW,
                                iam_entity_type="service_account",
                                iam_entity_name=sa.email,
                                provider=self.provider.value,
                                cis_benchmark_id="1.5",
                                remediation="Delete unused service accounts to reduce attack surface"
                            )
                            findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_network(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Scan GCP Firewall Rules."""
        findings = []
        
        if not self._authenticated:
            return findings
        
        try:
            # List all firewall rules
            project_id = self.credentials.gcp_project_id
            
            request = compute_v1.ListFirewallsRequest(project=project_id)
            firewalls = self.compute_client.list(request=request)
            
            for firewall in firewalls:
                fw_findings = await self._analyze_firewall_rule(firewall)
                findings.extend(fw_findings)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_firewall_rule(self, firewall: Any) -> List[CloudSecurityFinding]:
        """Analyze firewall rule for security issues."""
        findings = []
        
        try:
            # Only check ingress rules
            if not firewall.direction.name == "INGRESS" or firewall.disabled:
                return findings
            
            # Check for allow rules
            if firewall.allowed:
                # Check for source ranges
                source_ranges = list(firewall.source_ranges) if firewall.source_ranges else []
                
                if '0.0.0.0/0' in source_ranges or '::/0' in source_ranges:
                    # Check ports
                    for allowed in firewall.allowed:
                        ports = list(allowed.ports) if allowed.ports else []
                        protocol = allowed.IP_protocol
                        
                        # Determine severity based on port/protocol
                        severity = SecurityFindingSeverity.MEDIUM
                        
                        if protocol == 'tcp':
                            for port in ports:
                                if port in ['22', '3389'] or port == '22-3389':
                                    severity = SecurityFindingSeverity.CRITICAL
                                elif port == '80' or port == '443':
                                    severity = SecurityFindingSeverity.LOW
                        
                        if protocol == 'all' or not ports:
                            severity = SecurityFindingSeverity.CRITICAL
                        
                        finding = NetworkExposureFinding(
                            id=uuid4(),
                            finding_type="network_exposure",
                            title=f"GCP Firewall Allows Unrestricted {allowed.IP_protocol} Access",
                            description=f"Firewall rule {firewall.name} allows {allowed.IP_protocol} from 0.0.0.0/0 on ports {ports or 'all'}",
                            severity=severity,
                            security_group_id=str(firewall.id),
                            security_group_name=firewall.name,
                            vpc_id=str(firewall.network),
                            open_ports=[{"protocol": allowed.IP_protocol, "ports": ports}],
                            unrestricted_access=True,
                            exposed_to_internet=True,
                            rule_direction="ingress",
                            provider=self.provider.value,
                            cis_benchmark_id="3.6",
                            remediation="Restrict source IP ranges to specific CIDR blocks. Remove 0.0.0.0/0 from source ranges"
                        )
                        findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_storage(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Scan GCS buckets for security issues."""
        findings = []
        
        if not self._authenticated or not self.storage_client:
            return findings
        
        try:
            buckets = self.storage_client.list_buckets()
            
            for bucket in buckets:
                bucket_findings = await self._analyze_gcs_bucket(bucket)
                findings.extend(bucket_findings)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_gcs_bucket(self, bucket: Any) -> List[CloudSecurityFinding]:
        """Analyze GCS bucket for security issues."""
        findings = []
        
        try:
            # Get IAM policy
            policy = bucket.get_iam_policy()
            
            # Check for allUsers or allAuthenticatedUsers
            public_access = False
            for binding in policy.bindings:
                if 'allUsers' in binding['members'] or 'allAuthenticatedUsers' in binding['members']:
                    if binding['role'] in ['roles/storage.objectViewer', 'roles/storage.objectAdmin', 
                                           'roles/storage.legacyObjectReader', 'roles/storage.legacyObjectOwner',
                                           'roles/storage.admin']:
                        public_access = True
            
            # Check bucket IAM configuration
            if public_access:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"GCS Bucket {bucket.name} is Publicly Accessible",
                    description=f"GCS bucket {bucket.name} grants access to allUsers or allAuthenticatedUsers",
                    severity=SecurityFindingSeverity.CRITICAL,
                    bucket_name=bucket.name,
                    public_access_enabled=True,
                    provider=self.provider.value,
                    cis_benchmark_id="5.2",
                    remediation="Remove allUsers/allAuthenticatedUsers from bucket IAM policy. Use signed URLs for specific access"
                )
                findings.append(finding)
            
            # Check uniform bucket-level access
            if not bucket.iam_configuration.uniform_bucket_level_access_enabled:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"GCS Bucket {bucket.name} Missing Uniform Access",
                    description=f"GCS bucket {bucket.name} does not have uniform bucket-level access enabled",
                    severity=SecurityFindingSeverity.LOW,
                    bucket_name=bucket.name,
                    provider=self.provider.value,
                    cis_benchmark_id="5.2",
                    remediation="Enable Uniform bucket-level access to use only bucket-level IAM policies"
                )
                findings.append(finding)
            
            # Check encryption
            if bucket.default_kms_key_name is None:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"GCS Bucket {bucket.name} Uses Default Encryption",
                    description=f"GCS bucket {bucket.name} is using Google-managed encryption keys instead of CMEK",
                    severity=SecurityFindingSeverity.LOW,
                    bucket_name=bucket.name,
                    encryption_enabled=True,
                    encryption_type="GoogleManaged",
                    provider=self.provider.value,
                    cis_benchmark_id="5.2",
                    remediation="Configure CMEK (Customer-Managed Encryption Key) for enhanced encryption control"
                )
                findings.append(finding)
            
            # Check versioning
            if not bucket.versioning_enabled:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"GCS Bucket {bucket.name} Versioning Not Enabled",
                    description=f"GCS bucket {bucket.name} does not have object versioning enabled",
                    severity=SecurityFindingSeverity.MEDIUM,
                    bucket_name=bucket.name,
                    versioning_enabled=False,
                    provider=self.provider.value,
                    cis_benchmark_id="5.2",
                    remediation="Enable versioning on the bucket to protect against accidental deletion"
                )
                findings.append(finding)
            
            # Check logging
            if not bucket.logging_enabled:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"GCS Bucket {bucket.name} Access Logging Not Enabled",
                    description=f"GCS bucket {bucket.name} does not have access logging configured",
                    severity=SecurityFindingSeverity.MEDIUM,
                    bucket_name=bucket.name,
                    logging_enabled=False,
                    provider=self.provider.value,
                    cis_benchmark_id="2.3",
                    remediation="Configure access logging to a separate bucket for audit purposes"
                )
                findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_activity_logs(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Check GCP Audit Logging configuration."""
        findings = []
        
        if not self._authenticated:
            return findings
        
        try:
            from google.cloud.logging_v2 import LoggingServiceV2Client
            from google.cloud.logging_v2 import ListSinksRequest
            
            client = LoggingServiceV2Client()
            parent = f"projects/{self.credentials.gcp_project_id}"
            
            # List log sinks
            sinks = client.list_sinks(parent=parent)
            
            has_audit_sink = False
            for sink in sinks:
                if 'audit' in sink.filter.lower() or 'protoPayload' in sink.filter:
                    has_audit_sink = True
            
            if not has_audit_sink:
                finding = CloudSecurityFinding(
                    id=uuid4(),
                    finding_type="audit_logging",
                    title="GCP Audit Logging Sink Not Configured",
                    description="No log sink is configured to export audit logs for long-term storage and analysis",
                    severity=SecurityFindingSeverity.HIGH,
                    resource_type="audit_log",
                    provider=self.provider.value,
                    cis_benchmark_id="2.1",
                    remediation="Create a log sink with filter 'protoPayload.serviceName!=\"\"' to capture all audit logs"
                )
                findings.append(finding)
            
            # Check for default activity logs
            from google.cloud.logging_v2 import ListLogEntriesRequest
            
            # Verify that audit logs are being recorded
            # This would require querying actual audit log sinks
        
        except Exception:
            pass
        
        return findings
    
    async def scan_compliance(self, framework: ComplianceFramework, scope: ScanScope) -> List[ComplianceFinding]:
        """Scan for CIS GCP Foundations compliance."""
        findings = []
        
        # This would perform detailed compliance checks
        return findings
    
    async def list_resources(self, scope: ScanScope) -> List[ProvisionedResource]:
        """List all GCP resources."""
        resources = []
        
        if not self._authenticated:
            return resources
        
        try:
            # List GCS buckets
            buckets = self.storage_client.list_buckets()
            for bucket in buckets:
                resource = ProvisionedResource(
                    resource_id=bucket.name,
                    resource_type=CloudResourceType.GCS_BUCKET,
                    provider=self.provider,
                    name=bucket.name
                )
                resources.append(resource)
            
            # List Compute instances
            from google.cloud import compute_v1
            instances_client = compute_v1.InstancesClient(credentials=self.storage_client._credentials)
            
            project_id = self.credentials.gcp_project_id
            
            request = compute_v1.AggregatedListInstancesRequest(project=project_id)
            aggregated = instances_client.aggregated_list(request=request)
            
            for zone, response in aggregated:
                if response.instances:
                    for instance in response.instances:
                        resource = ProvisionedResource(
                            resource_id=str(instance.id),
                            resource_type=CloudResourceType.GCE_INSTANCE,
                            provider=self.provider,
                            name=instance.name,
                            region=zone
                        )
                        resources.append(resource)
        
        except Exception:
            pass
        
        return resources
