"""Azure Security Scanner implementation."""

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


class AzureSecurityScanner(BaseCloudScanner):
    """Azure security scanner implementation."""
    
    def __init__(self, credentials: CloudCredentials):
        super().__init__(credentials)
        self.provider = CloudProvider.AZURE
        self.credential = None
        self.subscription_client = None
        self.compute_client = None
        self.storage_client = None
        self.network_client = None
        self.authorization_client = None
        self.monitor_client = None
    
    async def authenticate(self) -> bool:
        """Authenticate with Azure using credentials."""
        try:
            from azure.identity import ClientSecretCredential
            from azure.mgmt.subscription import SubscriptionClient
            
            self.credential = ClientSecretCredential(
                tenant_id=self.credentials.azure_tenant_id,
                client_id=self.credentials.azure_client_id,
                client_secret=self.credentials.azure_client_secret
            )
            
            # Test authentication
            self.subscription_client = SubscriptionClient(self.credential)
            subscriptions = list(self.subscription_client.subscriptions.list())
            
            if subscriptions:
                self.credentials.account_id = subscriptions[0].subscription_id
            
            self._authenticated = True
            return True
        except Exception as e:
            self._authenticated = False
            return False
    
    async def _init_clients(self, subscription_id: str = None):
        """Initialize Azure SDK clients."""
        if not self._authenticated:
            return
        
        try:
            from azure.mgmt.compute import ComputeManagementClient
            from azure.mgmt.storage import StorageManagementClient
            from azure.mgmt.network import NetworkManagementClient
            from azure.mgmt.authorization import AuthorizationManagementClient
            from azure.mgmt.monitor import MonitorManagementClient
            
            sub_id = subscription_id or self.credentials.account_id
            
            self.compute_client = ComputeManagementClient(self.credential, sub_id)
            self.storage_client = StorageManagementClient(self.credential, sub_id)
            self.network_client = NetworkManagementClient(self.credential, sub_id)
            self.authorization_client = AuthorizationManagementClient(self.credential, sub_id)
            self.monitor_client = MonitorManagementClient(self.credential, sub_id)
        except Exception:
            pass
    
    async def scan_iam(self) -> List[CloudSecurityFinding]:
        """Scan Azure IAM configurations and role assignments."""
        findings = []
        
        if not self._authenticated:
            return findings
        
        try:
            await self._init_clients()
            
            # Scan role assignments
            role_assignments = self.authorization_client.role_assignments.list()
            for assignment in role_assignments:
                assignment_findings = await self._analyze_role_assignment(assignment)
                findings.extend(assignment_findings)
            
            # Check for custom roles with excessive permissions
            custom_roles = self.authorization_client.role_definitions.list(
                scope=f"/subscriptions/{self.credentials.account_id}",
                filter="type eq 'CustomRole'"
            )
            for role in custom_roles:
                role_findings = await self._analyze_custom_role(role)
                findings.extend(role_findings)
            
            # Check for Service Principals with high privileges
            sp_findings = await self._check_service_principals()
            findings.extend(sp_findings)
            
        except Exception:
            pass
        
        return findings
    
    async def _analyze_role_assignment(self, assignment: Any) -> List[CloudSecurityFinding]:
        """Analyze individual role assignment."""
        findings = []
        
        try:
            # Get role definition
            role_def = self.authorization_client.role_definitions.get_by_id(assignment.role_definition_id)
            
            # Check for owner/contributor on subscription level
            if role_def.role_name in ['Owner', 'Contributor']:
                scope = assignment.scope
                if scope == f"/subscriptions/{self.credentials.account_id}" or scope == "/":
                    finding = PrivilegeEscalationFinding(
                        id=uuid4(),
                        finding_type="privilege_escalation",
                        title=f"High Privilege Role Assigned at Subscription Level: {role_def.role_name}",
                        description=f"Role {role_def.role_name} is assigned at subscription scope, granting broad access across the entire subscription",
                        severity=SecurityFindingSeverity.HIGH,
                        iam_entity_type="role_assignment",
                        iam_entity_name=role_def.role_name,
                        overprivileged_permissions=["*"],
                        escalation_path=["subscription_owner", "subscription_contributor"],
                        provider=self.provider.value,
                        cis_benchmark_id="1.1",
                        remediation="Scope role assignments to specific resource groups or resources instead of subscription level"
                    )
                    findings.append(finding)
            
            # Check for wildcard permissions in custom roles
            for permission in role_def.permissions:
                actions = getattr(permission, 'actions', [])
                if "*" in actions:
                    finding = PrivilegeEscalationFinding(
                        id=uuid4(),
                        finding_type="privilege_escalation",
                        title=f"Custom Role {role_def.role_name} Has Wildcard Permissions",
                        description=f"Custom role {role_def.role_name} grants all actions (*) which violates least privilege",
                        severity=SecurityFindingSeverity.CRITICAL,
                        iam_entity_type="role_definition",
                        iam_entity_name=role_def.role_name,
                        wildcard_permissions=True,
                        overprivileged_permissions=["*"],
                        provider=self.provider.value,
                        cis_benchmark_id="1.1",
                        remediation="Replace wildcard (*) permissions with specific resource provider actions"
                    )
                    findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_custom_role(self, role: Any) -> List[CloudSecurityFinding]:
        """Analyze custom role definition."""
        findings = []
        
        try:
            for permission in role.permissions:
                actions = getattr(permission, 'actions', [])
                not_actions = getattr(permission, 'not_actions', [])
                
                dangerous_actions = [
                    'Microsoft.Authorization/*',
                    'Microsoft.Compute/*/write',
                    'Microsoft.Network/*/write',
                    'Microsoft.Storage/*/write',
                ]
                
                for action in actions:
                    if any(da.endswith('*') and action.startswith(da[:-1]) for da in dangerous_actions):
                        finding = PrivilegeEscalationFinding(
                            id=uuid4(),
                            finding_type="privilege_escalation",
                            title=f"Custom Role {role.role_name} Has Sensitive Permissions",
                            description=f"Custom role grants {action} which can be used for privilege escalation",
                            severity=SecurityFindingSeverity.HIGH,
                            iam_entity_type="role_definition",
                            iam_entity_name=role.role_name,
                            overprivileged_permissions=[action],
                            escalation_path=[action],
                            provider=self.provider.value,
                            remediation="Review and restrict permissions to only required actions"
                        )
                        findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def _check_service_principals(self) -> List[CloudSecurityFinding]:
        """Check Service Principals for security issues."""
        findings = []
        
        # This would check for Service Principals with excessive rights
        # or those without MFA/restricted access
        
        return findings
    
    async def scan_network(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Scan Azure Network Security Groups."""
        findings = []
        
        if not self._authenticated or not self.network_client:
            return findings
        
        try:
            # Get all NSGs
            nsgs = self.network_client.network_security_groups.list_all()
            
            for nsg in nsgs:
                nsg_findings = await self._analyze_nsg(nsg)
                findings.extend(nsg_findings)
                
                # Check for unrestricted security rules
                for rule in nsg.security_rules:
                    rule_findings = await self._analyze_security_rule(rule, nsg)
                    findings.extend(rule_findings)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_nsg(self, nsg: Any) -> List[CloudSecurityFinding]:
        """Analyze Network Security Group configuration."""
        findings = []
        
        # Check if NSG has any default rules that might be overly permissive
        try:
            # Check for rules allowing RDP/SSH from Internet
            for rule in nsg.security_rules:
                if rule.direction == 'Inbound' and rule.source_address_prefix == 'Internet':
                    if rule.destination_port_range in ['22', '3389'] or \
                       (rule.destination_port_range and '-' in rule.destination_port_range and 
                        any(p in ['22', '3389'] for p in rule.destination_port_range.split('-'))):
                        finding = NetworkExposureFinding(
                            id=uuid4(),
                            finding_type="network_exposure",
                            title=f"NSG Allows RDP/SSH from Internet: {nsg.name}",
                            description=f"NSG {nsg.name} has a rule allowing RDP/SSH access from the Internet",
                            severity=SecurityFindingSeverity.CRITICAL,
                            security_group_id=str(nsg.id),
                            security_group_name=nsg.name,
                            unrestricted_access=True,
                            exposed_to_internet=True,
                            rule_direction="ingress",
                            open_ports=[{"port": rule.destination_port_range}],
                            region=nsg.location,
                            provider=self.provider.value,
                            remediation="Restrict source address to specific IP ranges or use Azure Bastion for remote access"
                        )
                        findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_security_rule(self, rule: Any, nsg: Any) -> List[CloudSecurityFinding]:
        """Analyze individual security rule."""
        findings = []
        
        try:
            if rule.direction != 'Inbound' or rule.access != 'Allow':
                return findings
            
            # Check for unrestricted access
            source_prefix = getattr(rule, 'source_address_prefix', '')
            source_prefixes = getattr(rule, 'source_address_prefixes', [])
            
            is_unrestricted = (
                source_prefix == '*' or 
                source_prefix == 'Internet' or
                '*' in source_prefixes or
                '0.0.0.0/0' in (source_prefixes or [])
            )
            
            if not is_unrestricted:
                return findings
            
            # Determine port and severity
            dest_port = getattr(rule, 'destination_port_range', '*')
            severity = SecurityFindingSeverity.MEDIUM
            
            if dest_port == '22' or dest_port == '3389':
                severity = SecurityFindingSeverity.CRITICAL
            elif dest_port == '3389':
                severity = SecurityFindingSeverity.CRITICAL
            elif dest_port == '*':
                severity = SecurityFindingSeverity.CRITICAL
            
            finding = NetworkExposureFinding(
                id=uuid4(),
                finding_type="network_exposure",
                title=f"NSG Rule Allows Unrestricted {dest_port} Access",
                description=f"NSG {nsg.name} rule '{rule.name}' allows unrestricted access from Internet on port {dest_port}",
                severity=severity,
                security_group_id=str(nsg.id),
                security_group_name=nsg.name,
                unrestricted_access=True,
                exposed_to_internet=True,
                rule_direction="ingress",
                open_ports=[{"port": dest_port}],
                region=nsg.location,
                provider=self.provider.value,
                cis_benchmark_id="6.1",
                remediation=f"Restrict source address prefix for rule '{rule.name}'. Use Azure Service Tags or specific CIDR ranges"
            )
            findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_storage(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Scan Azure Storage Accounts."""
        findings = []
        
        if not self._authenticated or not self.storage_client:
            return findings
        
        try:
            storage_accounts = self.storage_client.storage_accounts.list()
            
            for account in storage_accounts:
                account_findings = await self._analyze_storage_account(account)
                findings.extend(account_findings)
        
        except Exception:
            pass
        
        return findings
    
    async def _analyze_storage_account(self, account: Any) -> List[CloudSecurityFinding]:
        """Analyze Storage Account for security issues."""
        findings = []
        
        try:
            # Check public access
            public_enabled = getattr(account, 'allow_blob_public_access', False)
            
            # Check network rules
            network_rules = self.storage_client.storage_accounts.get_properties(
                account.resource_group,
                account.name
            )
            
            default_action = network_rules.network_rule_set.default_action if hasattr(network_rules, 'network_rule_set') else 'Allow'
            
            if public_enabled:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"Storage Account {account.name} Allows Public Blob Access",
                    description=f"Storage account {account.name} has public blob access enabled, allowing anonymous access to containers/blobs",
                    severity=SecurityFindingSeverity.HIGH,
                    bucket_name=account.name,
                    public_access_enabled=True,
                    provider=self.provider.value,
                    cis_benchmark_id="3.7",
                    remediation="Disable public blob access in Storage Account settings. Set 'Allow blob public access' to Disabled"
                )
                findings.append(finding)
            
            if default_action == 'Allow':
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"Storage Account {account.name} Network Rules Allow All Traffic",
                    description=f"Storage account {account.name} default network action is Allow, accepting connections from all networks",
                    severity=SecurityFindingSeverity.MEDIUM,
                    bucket_name=account.name,
                    provider=self.provider.value,
                    cis_benchmark_id="3.8",
                    remediation="Set default network action to Deny and configure specific VNet rules or IP ranges"
                )
                findings.append(finding)
            
            # Check for HTTPS only
            https_only = getattr(account, 'enable_https_traffic_only', False)
            if not https_only:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"Storage Account {account.name} Does Not Enforce HTTPS",
                    description=f"Storage account {account.name} allows HTTP traffic, which is unencrypted",
                    severity=SecurityFindingSeverity.HIGH,
                    bucket_name=account.name,
                    public_access_enabled=public_enabled,
                    encryption_enabled=False,
                    provider=self.provider.value,
                    cis_benchmark_id="3.1",
                    remediation="Enable 'Secure transfer required' in Storage Account configuration"
                )
                findings.append(finding)
            
            # Check for soft delete/blob versioning
            soft_delete = await self._check_blob_soft_delete(account)
            if not soft_delete:
                finding = StorageExposureFinding(
                    id=uuid4(),
                    finding_type="storage_exposure",
                    title=f"Storage Account {account.name} Soft Delete Not Enabled",
                    description=f"Storage account {account.name} does not have soft delete enabled for blob recovery",
                    severity=SecurityFindingSeverity.MEDIUM,
                    bucket_name=account.name,
                    versioning_enabled=False,
                    provider=self.provider.value,
                    cis_benchmark_id="3.9",
                    remediation="Enable soft delete for blob service with retention period of at least 7 days"
                )
                findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def _check_blob_soft_delete(self, account: Any) -> bool:
        """Check if blob soft delete is enabled."""
        try:
            service_props = self.storage_client.blob_services.get_service_properties(
                account.resource_group,
                account.name
            )
            return service_props.delete_retention_policy.enabled if hasattr(service_props, 'delete_retention_policy') else False
        except Exception:
            return False
    
    async def scan_activity_logs(self, scope: ScanScope) -> List[CloudSecurityFinding]:
        """Check Azure Activity Log configuration."""
        findings = []
        
        if not self._authenticated or not self.monitor_client:
            return findings
        
        try:
            # Check for activity log alerts
            from azure.mgmt.monitor import MonitorManagementClient
            
            monitor = MonitorManagementClient(self.credential, self.credentials.account_id)
            
            # Check log profiles
            log_profiles = list(monitor.log_profiles.list())
            
            if not log_profiles:
                finding = CloudSecurityFinding(
                    id=uuid4(),
                    finding_type="audit_logging",
                    title="Azure Activity Log Profile Not Configured",
                    description="No log profiles are configured to collect Activity Log data",
                    severity=SecurityFindingSeverity.HIGH,
                    resource_type="activity_log",
                    provider=self.provider.value,
                    cis_benchmark_id="5.1.1",
                    remediation="Create a Log Profile to export Activity Log to Storage Account or Log Analytics"
                )
                findings.append(finding)
            else:
                for profile in log_profiles:
                    locations = getattr(profile, 'locations', [])
                    if 'global' not in locations:
                        finding = CloudSecurityFinding(
                            id=uuid4(),
                            finding_type="audit_logging",
                            title=f"Log Profile {profile.name} Does Not Cover Global Region",
                            description=f"Log profile {profile.name} is missing the 'global' location which catches global Azure events",
                            severity=SecurityFindingSeverity.MEDIUM,
                            resource_type="activity_log",
                            provider=self.provider.value,
                            cis_benchmark_id="5.1.1",
                            remediation="Add 'global' to the locations list in the log profile"
                        )
                        findings.append(finding)
        
        except Exception:
            pass
        
        return findings
    
    async def scan_compliance(self, framework: ComplianceFramework, scope: ScanScope) -> List[ComplianceFinding]:
        """Scan for CIS Azure Foundations compliance."""
        findings = []
        
        # This would perform detailed compliance checks
        return findings
    
    async def list_resources(self, scope: ScanScope) -> List[ProvisionedResource]:
        """List all Azure resources."""
        resources = []
        
        if not self._authenticated:
            return resources
        
        try:
            await self._init_clients()
            
            # List VMs
            vms = self.compute_client.virtual_machines.list_all()
            for vm in vms:
                resource = ProvisionedResource(
                    resource_id=str(vm.id),
                    resource_type=CloudResourceType.VM_INSTANCE,
                    provider=self.provider,
                    name=vm.name,
                    region=vm.location
                )
                resources.append(resource)
            
            # List Storage Accounts
            storage_accounts = self.storage_client.storage_accounts.list()
            for account in storage_accounts:
                resource = ProvisionedResource(
                    resource_id=str(account.id),
                    resource_type=CloudResourceType.BLOB_CONTAINER,
                    provider=self.provider,
                    name=account.name,
                    region=account.location
                )
                resources.append(resource)
        
        except Exception:
            pass
        
        return resources
