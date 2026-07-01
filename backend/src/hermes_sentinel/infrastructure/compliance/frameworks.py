"""Compliance frameworks with PCI-DSS, ISO27001, SOC2, GDPR, HIPAA, NIST."""

from typing import Dict, List, Any
from dataclasses import dataclass, field


@dataclass
class ControlRequirement:
    """A control requirement definition."""
    id: str
    name: str
    description: str
    category: str
    severity: str  # critical, high, medium, low
    test_procedure: str = ""
    evidence_required: List[str] = field(default_factory=list)
    remediation_guidance: str = ""


@dataclass  
class ComplianceFramework:
    """A compliance framework definition."""
    name: str
    version: str
    description: str
    controls: Dict[str, ControlRequirement]
    
    def get_control(self, control_id: str) -> ControlRequirement:
        """Get control by ID."""
        return self.controls.get(control_id)
    
    def get_controls_by_category(self, category: str) -> List[ControlRequirement]:
        """Get controls in a category."""
        return [c for c in self.controls.values() if c.category == category]


# PCI-DSS v4.0 Framework
PCI_DSS_CONTROLS = {
    "1.1": ControlRequirement(
        id="1.1",
        name="Firewall Configuration Standards",
        description="Establish and implement firewall and router configuration standards",
        category="Network Security",
        severity="critical",
        test_procedure="Review documented standards and validate implementation",
        evidence_required=["firewall_config", "policy_document"],
        remediation_guidance="Document and implement firewall configuration standards"
    ),
    "1.2": ControlRequirement(
        id="1.2",
        name="Network Security Controls",
        description="Build firewall and router configurations that restrict connections",
        category="Network Security", 
        severity="critical",
        test_procedure="Review firewall rules and network diagrams",
        evidence_required=["firewall_rules", "network_diagrams"],
        remediation_guidance="Implement restrictive firewall rules"
    ),
    "1.3": ControlRequirement(
        id="1.3",
        name="DMZ Implementation",
        description="Prohibit direct public access between the Internet and system components in the CDE",
        category="Network Security",
        severity="critical",
        test_procedure="Verify DMZ configuration and network segmentation",
        evidence_required=["network_config", "dmz_architecture"],
        remediation_guidance="Implement proper DMZ with proxy layers"
    ),
    "1.4": ControlRequirement(
        id="1.4",
        name="Personal Firewall Software",
        description="Install personal firewall software on mobile devices",
        category="Network Security",
        severity="high",
        test_procedure="Review mobile device configuration",
        evidence_required=["device_configs", "mdm_logs"],
        remediation_guidance="Deploy and enforce endpoint firewall"
    ),
    "2.1": ControlRequirement(
        id="2.1",
        name="Default Passwords",
        description="Change vendor-supplied defaults and remove/disable unnecessary accounts",
        category="System Security",
        severity="critical",
        test_procedure="Review system configurations for default credentials",
        evidence_required=["system_configs", "password_policies"],
        remediation_guidance="Change all default passwords and disable unused accounts"
    ),
    "2.2": ControlRequirement(
        id="2.2",
        name="Configuration Standards",
        description="Develop configuration standards for all system components",
        category="System Security",
        severity="critical",
        test_procedure="Review configuration standards and system baselines",
        evidence_required=["config_standards", "system_baselines"],
        remediation_guidance="Document and enforce configuration standards"
    ),
    "2.3": ControlRequirement(
        id="2.3",
        name="Encryption Transmission",
        description="Encrypt all non-console administrative access using strong cryptography",
        category="Cryptography",
        severity="critical",
        test_procedure="Review encryption configurations for administrative access",
        evidence_required=["ssl_config", "tls_version"],
        remediation_guidance="Enable TLS 1.2+ for all administrative access"
    ),
    "2.4": ControlRequirement(
        id="2.4",
        name="Shared Hosting",
        description="Maintain an inventory of system components in scope for PCI DSS",
        category="System Security",
        severity="high",
        test_procedure="Review system inventory and documentation",
        evidence_required=[" asset_inventory", "scope_documentation"],
        remediation_guidance="Maintain accurate system inventory"
    ),
    "3.1": ControlRequirement(
        id="3.1",
        name="Data Retention",
        description="Keep cardholder data storage to a minimum",
        category="Data Protection",
        severity="critical",
        test_procedure="Review data retention policies and stored data",
        evidence_required=["retention_policy", "data_inventory"],
        remediation_guidance="Minimize CHD storage and implement retention limits"
    ),
    "3.2": ControlRequirement(
        id="3.2",
        name="Data Encryption",
        description="Do not store sensitive authentication data after authorization",
        category="Data Protection",
        severity="critical",
        test_procedure="Review stored data and verify no SAD remains",
        evidence_required=["data_scan", "storage_audit"],
        remediation_guidance="Remove all SAD from storage"
    ),
    "3.3": ControlRequirement(
        id="3.3",
        name="Display Masking",
        description="Mask PAN when displayed",
        category="Data Protection",
        severity="critical",
        test_procedure="Review display mechanisms and test output",
        evidence_required=["screenshots", "log_samples"],
        remediation_guidance="Implement PAN masking in displays"
    ),
    "3.4": ControlRequirement(
        id="3.4",
        name="PAN Storage",
        description="Render PAN unreadable anywhere it is stored",
        category="Data Protection",
        severity="critical",
        test_procedure="Verify encryption or tokenization of stored PAN",
        evidence_required=["encryption_config", "tokenization_logs"],
        remediation_guidance="Implement strong encryption for PAN storage"
    ),
    "4.1": ControlRequirement(
        id="4.1",
        name="Strong Cryptography",
        description="Use strong cryptography and security protocols",
        category="Cryptography",
        severity="critical",
        test_procedure="Review TLS/SSL configurations and certificates",
        evidence_required=["ssl_scan", "cert_info"],
        remediation_guidance="Enable TLS 1.2+ and disable weak ciphers"
    ),
    "4.2": ControlRequirement(
        id="4.2",
        name="Apply Encryption",
        description="Never send unprotected PAN numbers using end-user messaging technologies",
        category="Cryptography",
        severity="critical",
        test_procedure="Review email and messaging configurations",
        evidence_required=["email_policy", "dlp_logs"],
        remediation_guidance="Block PAN in unencrypted communications"
    ),
    "5.1": ControlRequirement(
        id="5.1",
        name="Anti-Virus",
        description="Deploy anti-virus software on all systems commonly affected by malware",
        category="Malware Protection",
        severity="critical",
        test_procedure="Review anti-virus deployment and configuration",
        evidence_required=["av_config", "scan_logs"],
        remediation_guidance="Deploy AV on all applicable systems"
    ),
    "6.1": ControlRequirement(
        id="6.1",
        name="Vulnerability Management",
        description="Establish a process to identify security vulnerabilities",
        category="Vulnerability Management",
        severity="critical",
        test_procedure="Review vulnerability management process",
        evidence_required=["vm_policy", "scan_reports"],
        remediation_guidance="Implement continuous vulnerability scanning"
    ),
    "6.2": ControlRequirement(
        id="6.2",
        name="Security Patches",
        description="Ensure all system components and software are protected from known vulnerabilities",
        category="Vulnerability Management",
        severity="critical",
        test_procedure="Review patch management and scan for missing patches",
        evidence_required=["patch_logs", "vuln_scan_results"],
        remediation_guidance="Apply critical patches within 30 days"
    ),
    "7.1": ControlRequirement(
        id="7.1",
        name="Access Control",
        description="Limit access to system components to only those individuals whose job requires such access",
        category="Access Control",
        severity="critical",
        test_procedure="Review access control policies and user access lists",
        evidence_required=["access_policies", "user_lists"],
        remediation_guidance="Implement least privilege access controls"
    ),
    "8.1": ControlRequirement(
        id="8.1",
        name="User Identification",
        description="Assign a unique ID to each person with computer access",
        category="Identity Management",
        severity="critical",
        test_procedure="Review user accounts and authentication mechanisms",
        evidence_required=["user_database", "auth_logs"],
        remediation_guidance="Eliminate shared accounts"
    ),
    "8.2": ControlRequirement(
        id="8.2",
        name="Authentication",
        description="Ensure proper user authentication and password management",
        category="Identity Management",
        severity="critical",
        test_procedure="Review password policies and authentication controls",
        evidence_required=["password_policy", "auth_config"],
        remediation_guidance="Implement strong password requirements and MFA"
    ),
    "9.1": ControlRequirement(
        id="9.1",
        name="Physical Access Controls",
        description="Use appropriate facility entry controls to limit and monitor physical access",
        category="Physical Security",
        severity="critical",
        test_procedure="Review physical security controls and access logs",
        evidence_required=["access_logs", "security_cameras"],
        remediation_guidance="Implement physical access controls and monitoring"
    ),
    "10.1": ControlRequirement(
        id="10.1",
        name="Network Access",
        description="Implement audit trails linking all access to system components to individual users",
        category="Monitoring",
        severity="critical",
        test_procedure="Review audit trail configurations and logs",
        evidence_required=["audit_config", "system_logs"],
        remediation_guidance="Enable comprehensive audit logging"
    ),
    "10.2": ControlRequirement(
        id="10.2",
        name="Audit Trail Coverage",
        description="Implement automated audit trails for all system components",
        category="Monitoring",
        severity="critical",
        test_procedure="Verify audit trail coverage for all in-scope systems",
        evidence_required=["audit_scope", "log_samples"],
        remediation_guidance="Ensure all systems have audit logging enabled"
    ),
    "11.1": ControlRequirement(
        id="11.1",
        name="Security Testing",
        description="Implement processes to test security controls and network segmentation",
        category="Security Testing",
        severity="critical",
        test_procedure="Review security testing program and results",
        evidence_required=["test_reports", "segmentation_tests"],
        remediation_guidance="Perform regular security testing"
    ),
    "12.1": ControlRequirement(
        id="12.1",
        name="Security Policy",
        description="Maintain a policy that addresses information security for all personnel",
        category="Governance",
        severity="critical",
        test_procedure="Review security policy and acknowledgment records",
        evidence_required=["security_policy", "acknowledgments"],
        remediation_guidance="Document and communicate security policy"
    ),
}

# ISO 27001:2022 Annex A Controls
ISO27001_CONTROLS = {
    "A.5.1": ControlRequirement(
        id="A.5.1",
        name="Policies for Information Security",
        description="Management should direct, support and commitment to information security",
        category="Organizational Controls",
        severity="high",
        test_procedure="Review security policy and management commitment",
        evidence_required=["security_policy", "management_review_minutes"],
        remediation_guidance="Establish formal security policy with management support"
    ),
    "A.5.2": ControlRequirement(
        id="A.5.2",
        name="Information Security Roles and Responsibilities",
        description="Information security roles and responsibilities should be defined and allocated",
        category="Organizational Controls",
        severity="high",
        test_procedure="Review organizational structure and role definitions",
        evidence_required=["org_chart", "role_descriptions", "responsibility_matrix"],
        remediation_guidance="Define and document information security responsibilities"
    ),
    "A.5.3": ControlRequirement(
        id="A.5.3",
        name="Segregation of Duties",
        description="Conflicting duties should be segregated",
        category="Organizational Controls",
        severity="high",
        test_procedure="Review access rights and role assignments",
        evidence_required=["access_matrix", "role_definitions"],
        remediation_guidance="Implement segregation of duties controls"
    ),
    "A.5.4": ControlRequirement(
        id="A.5.4",
        name="Management Responsibilities",
        description="Management should require all personnel to apply security in accordance with policies",
        category="Organizational Controls",
        severity="high",
        test_procedure="Review management directives and personnel acknowledgment",
        evidence_required=["management_directives", "acknowledgment_forms"],
        remediation_guidance="Establish management accountability for security"
    ),
    "A.5.5": ControlRequirement(
        id="A.5.5",
        name="Contact with Authorities",
        description="Appropriate contacts with relevant authorities should be maintained",
        category="Organizational Controls",
        severity="medium",
        test_procedure="Verify contact mechanisms with authorities exist",
        evidence_required=["contact_list", "correspondence_logs"],
        remediation_guidance="Establish and maintain authority contacts"
    ),
    "A.6.1": ControlRequirement(
        id="A.6.1",
        name="Screening",
        description="Background verification checks on candidates should be carried out",
        category="People Controls",
        severity="high",
        test_procedure="Review screening procedures and records",
        evidence_required=["screening_policy", "verification_records"],
        remediation_guidance="Implement background screening process"
    ),
    "A.6.2": ControlRequirement(
        id="A.6.2",
        name="Terms and Conditions of Employment",
        description="Employment agreements should state security responsibilities",
        category="People Controls",
        severity="high",
        test_procedure="Review employment contracts and agreements",
        evidence_required=["employment_contracts", "security_clauses"],
        remediation_guidance="Include security responsibilities in employment terms"
    ),
    "A.7.1": ControlRequirement(
        id="A.7.1",
        name="Inventory of Assets",
        description="An inventory of assets associated with information should be maintained",
        category="Physical Controls",
        severity="high",
        test_procedure="Verify asset inventory exists and is maintained",
        evidence_required=["asset_register", "inventory_records"],
        remediation_guidance="Create and maintain asset inventory"
    ),
    "A.8.1": ControlRequirement(
        id="A.8.1",
        name="User Endpoint Devices",
        description="Endpoint devices should be registered and authorized",
        category="Technological Controls",
        severity="high",
        test_procedure="Review endpoint device registration and management",
        evidence_required=["device_register", "endpoint_management_logs"],
        remediation_guidance="Implement endpoint device management"
    ),
    "A.8.2": ControlRequirement(
        id="A.8.2",
        name="Privileged Access Rights",
        description="Allocation and use of privileged access rights should be restricted and controlled",
        category="Technological Controls",
        severity="critical",
        test_procedure="Review privileged access assignments and controls",
        evidence_required=["privileged_users_list", "access_approval_records"],
        remediation_guidance="Implement privileged access management (PAM)"
    ),
    "A.8.3": ControlRequirement(
        id="A.8.3",
        name="Restriction of Access Rights",
        description="Access rights should be allocated based on security requirements",
        category="Technological Controls",
        severity="critical",
        test_procedure="Verify access rights follow least privilege principle",
        evidence_required=["access_control_matrix", "role_based_matrix"],
        remediation_guidance="Implement role-based access control with least privilege"
    ),
    "A.8.5": ControlRequirement(
        id="A.8.5",
        name="Secure Authentication",
        description="Secure authentication technologies and procedures should be implemented",
        category="Technological Controls",
        severity="critical",
        test_procedure="Review authentication mechanisms and strength",
        evidence_required=["auth_config", "mfa_enrollment"],
        remediation_guidance="Implement MFA and strong password policies"
    ),
    "A.8.6": ControlRequirement(
        id="A.8.6",
        name="Capacity Management",
        description="Capacity should be planned and monitored",
        category="Technological Controls",
        severity="medium",
        test_procedure="Review capacity planning and monitoring",
        evidence_required=["capacity_plans", "monitoring_dashboards"],
        remediation_guidance="Implement capacity management process"
    ),
    "A.8.11": ControlRequirement(
        id="A.8.11",
        name="Data Masking",
        description="Data masking should be used in accordance with access control policy",
        category="Technological Controls",
        severity="high",
        test_procedure="Verify data masking implementation",
        evidence_required=["masking_policies", "sample_data"],
        remediation_guidance="Implement data masking for sensitive data"
    ),
    "A.8.24": ControlRequirement(
        id="A.8.24",
        name="Use of Secret Authentication Information",
        description="Secret authentication information should be managed securely through its lifecycle",
        category="Technological Controls",
        severity="critical",
        test_procedure="Review secret management and lifecycle",
        evidence_required=["secret_management_policy", "key_rotation_logs"],
        remediation_guidance="Implement enterprise secrets management"
    ),
}

# SOC 2 Trust Services Criteria
SOC2_CONTROLS = {
    "CC6.1": ControlRequirement(
        id="CC6.1",
        name="Logical Access Security",
        description="Logical access security measures are implemented to protect against threats",
        category="Security (CC6)",
        severity="critical",
        test_procedure="Review logical access controls and authentication",
        evidence_required=["access_control_policy", "access_reviews"],
        remediation_guidance="Implement comprehensive logical access controls"
    ),
    "CC6.2": ControlRequirement(
        id="CC6.2",
        name="Access Credentials",
        description="Access credentials are created based on authorization from system asset owners",
        category="Security (CC6)",
        severity="critical",
        test_procedure="Verify access provisioning process",
        evidence_required=["provisioning_records", "approval_workflows"],
        remediation_guidance="Implement formal access provisioning workflow"
    ),
    "CC6.3": ControlRequirement(
        id="CC6.3",
        name="Access Removal",
        description="Access is modified or removed based on authorization from system asset owners",
        category="Security (CC6)",
        severity="critical",
        test_procedure="Review access deprovisioning process",
        evidence_required=["deprovisioning_records", "termination_checklist"],
        remediation_guidance="Implement timely access revocation process"
    ),
    "CC7.1": ControlRequirement(
        id="CC7.1",
        name="System Monitoring",
        description="System components are monitored to detect deviations from security requirements",
        category="Security (CC7)",
        severity="critical",
        test_procedure="Review monitoring systems and alert configurations",
        evidence_required=["monitoring_config", "alert_rules", "incident_logs"],
        remediation_guidance="Implement continuous security monitoring"
    ),
    "CC7.2": ControlRequirement(
        id="CC7.2",
        name="Vulnerability Management",
        description="Vulnerabilities are identified, evaluated, and remediated",
        category="Security (CC7)",
        severity="critical",
        test_procedure="Review vulnerability management program",
        evidence_required=["vuln_scan_reports", "remediation_records"],
        remediation_guidance="Implement vulnerability management lifecycle"
    ),
    "CC8.1": ControlRequirement(
        id="CC8.1",
        name="Change Management",
        description="Changes to infrastructure and software are authorized, tested, and approved",
        category="Security (CC8)",
        severity="high",
        test_procedure="Review change management process and records",
        evidence_required=["change_records", "approval_workflow"],
        remediation_guidance="Implement formal change management process"
    ),
}

# Framework instances
PCI_DSS_FRAMEWORK = ComplianceFramework(
    name="PCI-DSS",
    version="4.0",
    description="Payment Card Industry Data Security Standard v4.0",
    controls=PCI_DSS_CONTROLS
)

ISO27001_FRAMEWORK = ComplianceFramework(
    name="ISO 27001",
    version="2022",
    description="Information Security Management System Standard",
    controls=ISO27001_CONTROLS
)

SOC2_FRAMEWORK = ComplianceFramework(
    name="SOC 2",
    version="2017",
    description="Service Organization Control 2 Trust Services Criteria",
    controls=SOC2_CONTROLS
)

# Registry of all frameworks
FRAMEWORK_REGISTRY = {
    "pci-dss": PCI_DSS_FRAMEWORK,
    "iso27001": ISO27001_FRAMEWORK,
    "soc2": SOC2_FRAMEWORK,
}


def get_framework(name: str) -> ComplianceFramework:
    """Get framework by name."""
    return FRAMEWORK_REGISTRY.get(name.lower())


def list_frameworks() -> List[str]:
    """List available frameworks."""
    return list(FRAMEWORK_REGISTRY.keys())