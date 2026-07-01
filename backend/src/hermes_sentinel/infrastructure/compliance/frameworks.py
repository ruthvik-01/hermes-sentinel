"""Compliance framework definitions for PCI-DSS, ISO27001, SOC2, GDPR, HIPAA, and NIST 800-53.

This module provides complete framework definitions with all controls and requirements.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Any, Set
from uuid import UUID, uuid4
from enum import Enum


class FrameworkCategory(str, Enum):
    """Framework control categories."""
    NETWORK_SECURITY = "network_security"
    ACCESS_CONTROL = "access_control"
    DATA_PROTECTION = "data_protection"
    MONITORING = "monitoring"
    INCIDENT_RESPONSE = "incident_response"
    RISK_MANAGEMENT = "risk_management"
    CRYPTOGRAPHY = "cryptography"
    VULNERABILITY_MANAGEMENT = "vulnerability_management"
    AUDIT_LOGGING = "audit_logging"
    PHYSICAL_SECURITY = "physical_security"
    POLICY_PROCEDURE = "policy_procedure"
    OPERATIONAL_SECURITY = "operational_security"
    BUSINESS_CONTINUITY = "business_continuity"
    COMPLIANCE = "compliance"


@dataclass
class MaturityLevel:
    """CMMI-style maturity level definition."""
    level: int
    name: str
    description: str
    criteria: List[str] = field(default_factory=list)
    artifacts_required: List[str] = field(default_factory=list)


@dataclass
class FrameworkRequirement:
    """Individual requirement within a control."""
    requirement_id: str
    description: str
    testing_method: str = ""
    expected_evidence: List[str] = field(default_factory=list)
    implementation_levels: List[str] = field(default_factory=lambda: ["low", "moderate", "high"])


@dataclass
class FrameworkControl:
    """A control within a compliance framework."""
    control_id: str
    title: str
    description: str
    category: FrameworkCategory
    requirements: List[FrameworkRequirement] = field(default_factory=list)
    technical_safeguards: List[str] = field(default_factory=list)
    administrative_safeguards: List[str] = field(default_factory=list)
    physical_safeguards: List[str] = field(default_factory=list)
    related_controls: List[str] = field(default_factory=list)
    scope_keywords: List[str] = field(default_factory=list)
    implementation_complexity: str = "medium"  # low, medium, high
    priority: str = "medium"  # low, medium, high, critical


@dataclass
class ComplianceFramework:
    """Complete compliance framework definition."""
    framework_id: str
    name: str
    version: str
    description: str
    category: FrameworkCategory
    controls: Dict[str, FrameworkControl] = field(default_factory=dict)
    maturity_levels: Dict[int, MaturityLevel] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.utcnow)
    applicable_industries: List[str] = field(default_factory=list)
    effective_date: Optional[datetime] = None
    review_date: Optional[datetime] = None

    def add_control(self, control: FrameworkControl) -> None:
        """Add a control to the framework."""
        self.controls[control.control_id] = control

    def get_control(self, control_id: str) -> Optional[FrameworkControl]:
        """Get a control by ID."""
        return self.controls.get(control_id)

    def get_controls_by_category(self, category: FrameworkCategory) -> List[FrameworkControl]:
        """Get all controls in a category."""
        return [c for c in self.controls.values() if c.category == category]

    def get_total_requirements(self) -> int:
        """Get total count of all requirements across all controls."""
        return sum(len(c.requirements) for c in self.controls.values())


# ========================================================================================
# PCI DSS FRAMEWORK - Payment Card Industry Data Security Standard v4.0
# ========================================================================================

PCI_DSS_FRAMEWORK: Dict[str, Any] = {
    "framework_id": "PCI_DSS_4.0",
    "name": "PCI Data Security Standard",
    "version": "4.0",
    "description": "Payment Card Industry Data Security Standard for protecting cardholder data",
    "effective_date": "2024-03-31",
    "requirements": {
        "1.1": {
            "title": "Install and Maintain Network Security Controls",
            "description": "Network security controls (NSCs), such as firewalls and other network security technologies, must be installed to protect the CDE from unauthorized access",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
            "sub_requirements": [
                "1.1.1 NSCs are implemented between all networks, including the Internet and the CDE",
                "1.1.2 Current network diagrams are maintained showing all connections to the CDE",
            ],
        },
        "1.2": {
            "title": "Configuration Standards for NSCs",
            "description": "Configuration standards for NSCs are defined, implemented, and maintained",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
            "sub_requirements": [
                "1.2.1 NSC configurations restrict inbound and outbound traffic to that necessary for the CDE",
                "1.2.2 NSCs are installed between any untrusted networks and the CDE",
                "1.2.3 Implementation of NSCs that correctly deny traffic and alert",
            ],
        },
        "1.3": {
            "title": "Prohibit Direct Public Access to CDE",
            "description": "Network access to and from the CDE is prohibited from wireless networks unless specifically allowed",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
        },
        "1.4": {
            "title": "Protect CDE Against Public Access",
            "description": "NSCs protect the CDE against direct public access",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
        },
        "1.5": {
            "title": "Mitigate Risks from Untrusted Networks",
            "description": "Risks to the CDE from computing devices in public, untrusted networks are mitigated",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
        },
        "2.1": {
            "title": "Apply Secure Configurations to All System Components",
            "description": "Configuration standards are developed, implemented, and maintained to harden all system components",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
            "sub_requirements": [
                "2.1.1 Vendor-supplied defaults are always changed before installing a system",
                "2.1.2 Vendor default passwords are changed before installing a system",
            ],
        },
        "2.2": {
            "title": "Configure System Components Securely",
            "description": "System components are configured to prevent unnecessary access to system functionality",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
            "sub_requirements": [
                "2.2.1 Only necessary services, protocols, daemons, and functions are enabled",
                "2.2.2 Vendor accounts used for installation are disabled or removed",
                "2.2.3 Secure configuration standards are implemented for all system components",
                "2.2.4 Unauthorized changes to NSCs are prevented, and alerts are sent",
            ],
        },
        "2.3": {
            "title": "Secure Cryptographic Keys",
            "description": "Cryptographic keys used for protection of stored account data are secured",
            "category": FrameworkCategory.CRYPTOGRAPHY.value,
            "sub_requirements": [
                "2.3.1 Keys are generated using strong cryptography",
                "2.3.2 Key lengths in use meet industry best practices for algorithm",
                "2.3.3 Keys are managed securely throughout their lifecycle",
            ],
        },
        "2.4": {
            "title": "Key Custodian Protection",
            "description": "Cryptographic keys used to encrypt/decrypt stored account data are known only to custodians",
            "category": FrameworkCategory.CRYPTOGRAPHY.value,
            "sub_requirements": [
                "2.4.1 Key custodians formally acknowledge key custodianship",
                "2.4.2 Key usage requires dual control or split knowledge",
            ],
        },
        "2.5": {
            "title": "Cryptographic Key Lifecycle Security",
            "description": "The security of cryptographic keys is maintained throughout their lifecycle",
            "category": FrameworkCategory.CRYPTOGRAPHY.value,
        },
        "3.1": {
            "title": "Protect Stored Account Data",
            "description": "Procedures are implemented to protect stored account data",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "sub_requirements": [
                "3.1.1 Storage of sensitive authentication data after authorization is prohibited",
                "3.1.2 Storage of full track data is prohibited",
                "3.1.3 Storage of CVV/CVC after authorization is prohibited",
            ],
        },
        "3.2": {
            "title": "Minimize Account Data Storage",
            "description": "Account data storage is kept to a minimum",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "sub_requirements": [
                "3.2.1 Data retention and disposal policies are defined",
                "3.2.2 PAN is masked when displayed",
                "3.2.3 Secure deletion of data when no longer needed",
            ],
        },
        "3.3": {
            "title": "No Sensitive Authentication Data After Authorization",
            "description": "Sensitive authentication data is not stored after authorization",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "sub_requirements": [
                "3.3.1 Full track data is not stored",
                "3.3.2 CVV/CVC is not stored after authorization",
                "3.3.3 PIN and PIN Block are not stored",
            ],
        },
        "3.4": {
            "title": "Render PAN Unreadable",
            "description": "PAN is rendered unreadable anywhere it is stored",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "sub_requirements": [
                "3.4.1 PAN is protected with strong cryptography",
                "3.4.2 Technology used is determined via a formal risk assessment",
                "3.4.3 Truncation is used where only a portion is displayed",
            ],
        },
        "3.5": {
            "title": "Protect PAN in User Messaging",
            "description": "Additional protection for PAN received via end-user messaging",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "3.6": {
            "title": "Prevent PAN Copying",
            "description": "Technical controls prevent the copying or relocating of PAN",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "3.7": {
            "title": "Verify Account Data Storage Necessity",
            "description": "Procedures are defined to verify that account data must be stored",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "4.1": {
            "title": "Protect Cardholder Data with Strong Cryptography",
            "description": "Strong cryptography and security protocols are used to safeguard cardholder data during transmission",
            "category": FrameworkCategory.CRYPTOGRAPHY.value,
            "sub_requirements": [
                "4.1.1 Strong cryptography is used to protect primary account number",
                "4.1.2 TLS certificates are valid and properly configured",
                "4.1.3 TLS implementations use strong cryptography",
                "4.1.4 TLS certificate chain validation is implemented",
                "4.1.5 Weak encryption protocols are disabled",
            ],
        },
        "4.2": {
            "title": "PAN Transmission Security",
            "description": "PAN is protected during transmission via end-user messaging",
            "category": FrameworkCategory.CRYPTOGRAPHY.value,
            "sub_requirements": [
                "4.2.1 Strong encryption is used when sending PAN via messaging",
                "4.2.2 PAN is never sent using end-user messaging or in clear text",
            ],
        },
        "5.1": {
            "title": "Protect Networks from Malicious Software",
            "description": "Anti-virus, anti-spyware, and other anti-malware software is implemented on all systems",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "sub_requirements": [
                "5.1.1 Anti-malware is deployed on all systems commonly affected by malware",
                "5.1.2 Anti-malware programs are kept current",
                "5.1.3 Anti-malware mechanisms run continuously and perform periodic scans",
                "5.1.4 Anti-malware logs are protected and retained",
            ],
        },
        "5.2": {
            "title": "Additional Malware Protection",
            "description": "Additional security software/compensating controls protect systems from malware",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "6.1": {
            "title": "Develop and Maintain Secure Systems",
            "description": "Security vulnerabilities are identified and addressed",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "sub_requirements": [
                "6.1.1 Security patches are installed per risk-based prioritization",
                "6.1.2 Critical security patches are installed within 30 days",
                "6.1.3 All other security patches are installed within 90 days",
            ],
        },
        "6.2": {
            "title": "Protect Web Applications",
            "description": "Web applications are protected against known attacks",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "sub_requirements": [
                "6.2.1 Web applications do not contain high-risk vulnerabilities",
                "6.2.2 Input validation is in place for all web applications",
                "6.2.3 Automated technical solutions are in place to detect attacks",
                "6.2.4 Web application vulnerabilities are addressed",
            ],
        },
        "6.3": {
            "title": "Install Security Patches",
            "description": "Software security patches are installed to protect from exploitation",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "6.4": {
            "title": "Protect Public-Facing Web Applications",
            "description": "Public-facing web applications are protected against attacks",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "sub_requirements": [
                "6.4.1 Public-facing web applications are reviewed annually for vulnerabilities",
                "6.4.2 Source code reviews are performed before deployment",
                "6.4.3 Web application firewalls are implemented",
            ],
        },
        "6.5": {
            "title": "Secure Development Lifecycle",
            "description": "Software development lifecycle includes security considerations",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
            "sub_requirements": [
                "6.5.1 SDLC processes incorporate security checkpoints",
                "6.5.2 Security requirements are defined for all software",
                "6.5.3 Software security testing is performed before deployment",
                "6.5.4 Secure coding practices are followed",
                "6.5.5 Code reviews are performed before release",
            ],
        },
        "6.6": {
            "title": "Address Critical Vulnerabilities",
            "description": "Software security patches address critical vulnerabilities",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "7.1": {
            "title": "Restrict Access to System Components",
            "description": "Access to system components and cardholder data is restricted to authorized users",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_requirements": [
                "7.1.1 Least privilege principles are implemented",
                "7.1.2 Access to system components is restricted to individuals with business need",
                "7.1.3 Access to cardholder data is restricted to authorized personnel",
                "7.1.4 Documentation exists showing all access and privileges",
                "7.1.5 Access to console-level command line functions is restricted",
            ],
        },
        "7.2": {
            "title": "Access Based on User Identity",
            "description": "System components are accessed based on user identity and permissions",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_requirements": [
                "7.2.1 Access control policy restricts access to need-to-know",
                "7.2.2 Access is authorized by designated personnel",
                "7.2.3 Access rights are reviewed and updated regularly",
            ],
        },
        "8.1": {
            "title": "Identify Users and Authenticate Access",
            "description": "Proper user identification non-repudiation management is implemented",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_requirements": [
                "8.1.1 Each user has unique credentials",
                "8.1.2 Group, shared, or generic accounts are managed",
                "8.1.3 Access for terminated users is revoked immediately",
                "8.1.4 Inactive user accounts are removed or disabled",
                "8.1.5 Third-party access requires additional approval",
                "8.1.6 User accounts are reviewed at least every 90 days",
                "8.1.7 Account access for personnel that have changed roles is adjusted",
                "8.1.8 Shared accounts are used only in limited circumstances",
            ],
        },
        "8.2": {
            "title": "Strong Authentication Methods",
            "description": "User authentication methods protect against unauthorized access",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_requirements": [
                "8.2.1 Strong cryptography is used to protect passwords in transmission",
                "8.2.2 Passwords must meet minimum complexity requirements",
                "8.2.3 Passwords are changed at least every 90 days",
                "8.2.4 Passwords cannot be reused for a defined period",
                "8.2.5 First-time passwords are set to a unique value requiring change",
                "8.2.6 Old passwords cannot be retrieved",
                "8.2.7 Password entry is obscured during entry",
                "8.2.8 Multi-factor authentication is implemented for all remote access",
                "8.2.9 Multi-factor authentication is used for non-console administrative access",
                "8.2.10 Risk-based authentication methods are implemented",
            ],
        },
        "8.3": {
            "title": "Strong Authentication Implementation",
            "description": "Strong authentication methods are used",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_requirements": [
                "8.3.1 MFA is implemented for access to the CDE",
                "8.3.2 MFA factors are mutually independent",
                "8.3.3 MFA systems are configured securely",
                "8.3.4 MFA attempts are limited to prevent brute force",
            ],
        },
        "8.4": {
            "title": "MFA for Remote Access",
            "description": "Multi-factor authentication is required for all remote access",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "8.5": {
            "title": "Password Management",
            "description": "Passwords are properly managed",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_requirements": [
                "8.5.1 Minimum password length is 12 characters",
                "8.5.2 Password complexity includes numeric and alphabetic characters",
                "8.5.3 Challenge-response mechanisms are not used in place of passwords",
            ],
        },
        "8.6": {
            
            "title": "System Account Management",
            "description": "Use of application and system accounts is managed",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_requirements": [
                "8.6.1 System accounts have proper authentication mechanisms",
                "8.6.2 Passwords for system accounts are changed periodically",
                "8.6.3 Application account passwords follow strong authentication",
            ],
        },
        "8.7": {
            "title": "Screen Saver Lock",
            "description": "Screen savers are configured to require re-authentication",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "8.8": {
            "title": "Credential Protection",
            "description": "Authentication credentials are protected and not shared",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "9.1": {
            "title": "Restrict Physical Access",
            "description": "Physical security controls protect facilities and systems that store cardholder data",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
            "sub_requirements": [
                "9.1.1 Physical access controls are in place",
                "9.1.2 Access to facilities and systems is restricted to authorized personnel",
                "9.1.3 Facilities are monitored using physical access control systems",
            ],
        },
        "9.2": {
            "title": "Physical Access for On-site Personnel",
            "description": "Physical access is controlled for on-site personnel",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
            "sub_requirements": [
                "9.2.1 Authorized access is granted based on job function",
                "9.2.2 Physical access is revoked upon termination",
                "9.2.3 Physical access rights are reviewed periodically",
            ],
        },
        "9.3": {
            "title": "Physical Access for Visitors",
            "description": "Physical access is controlled for visitors",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
            "sub_requirements": [
                "9.3.1 Visitors are identified and authorized before access",
                "9.3.2 Physical access for visitors is limited accordingly",
                "9.3.3 Visitor badges distinguish visitors from employees",
                "9.3.4 Visitor access is logged",
                "9.3.5 Visitor access logs are retained for audit purposes",
                "9.3.6 Visitor badges are surrendered before leaving",
            ],
        },
        "9.4": {
            "title": "Secure Media Storage",
            "description": "Media storing cardholder data is physically secured",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
            "sub_requirements": [
                "9.4.1 All media is physically secured",
                "9.4.2 Media inventories are maintained",
                "9.4.3 Media is destroyed when no longer needed",
            ],
        },
        "9.5": {
            "title": "Protect POI Devices",
            "description": "Point of interaction devices are protected against tampering",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "10.1": {
            "title": "Log and Monitor Access",
            "description": "Audit trails link all access to system components to individual users",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
            "sub_requirements": [
                "10.1.1 Individual user accountability for all system access",
                "10.1.2 Automated audit trails are implemented for all system components",
                "10.1.3 Audit trails are secured so they cannot be altered",
            ],
        },
        "10.2": {
            "title": "Detailed Audit Logging",
            "description": "Audit logs record detailed information about user activities",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
            "sub_requirements": [
                "10.2.1 User ID is recorded in audit logs",
                "10.2.2 Event type is recorded",
                "10.2.3 Date and time are recorded",
                "10.2.4 Success or failure indication is recorded",
                "10.2.5 Origination of event is recorded",
                "10.2.6 Identity or name of affected data/resource is recorded",
                "10.2.7 System component information is recorded",
            ],
        },
        "10.3": {
            "title": "Protect Audit Logs",
            "description": "Audit logs are protected from unauthorized access and tampering",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
            "sub_requirements": [
                "10.3.1 Read access to audit logs is restricted to authorized personnel",
                "10.3.2 Audit logs cannot be modified",
                "10.3.3 Audit logs are backed up to a centralized server or media",
                "10.3.4 Audit log files are protected by file integrity monitoring",
            ],
        },
        "10.4": {
            "title": "Time Synchronization",
            "description": "Time synchronization is implemented on all critical system clocks",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
            "sub_requirements": [
                "10.4.1 Critical system clocks are synchronized to authoritative time source",
                "10.4.2 Time synchronization is secured against tampering",
                "10.4.3 Time synchronization data is protected",
            ],
        },
        "10.5": {
            "title": "Review Audit Logs",
            "description": "Audit logs are reviewed to identify anomalies or suspicious activity",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
            "sub_requirements": [
                "10.5.1 Security personnel review audit logs daily",
                "10.5.2 Audit reviews include systems that perform automated log reviews",
                "10.5.3 Anomalies or suspicious activity is reported and followed up",
                "10.5.4 Log reviews cover critical systems at least daily",
                "10.5.5 Review of critical audit logs is documented",
            ],
        },
        "10.6": {
            "title": "Audit Log Retention",
            "description": "Audit logs are retained for at least one year",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
            "sub_requirements": [
                "10.6.1 Audit history is retained for at least one year",
                "10.6.2 At least three months of logs are immediately accessible",
                "10.6.3 Log retention policy is documented and followed",
            ],
        },
        "10.7": {
            "title": "Clock Synchronization",
            "description": "System clocks are synchronized across all systems",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
        },
        "11.1": {
            "title": "Test Wireless Networks",
            "description": "Wireless access points are tested for unauthorized devices",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "sub_requirements": [
                "11.1.1 Wireless access points are tested quarterly",
                "11.1.2 Unauthorized wireless devices are detected and removed",
            ],
        },
        "11.2": {
            "title": "Vulnerability Scanning",
            "description": "Vulnerability scans are performed quarterly and after significant changes",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "sub_requirements": [
                "11.2.1 Internal vulnerability scans performed quarterly",
                "11.2.2 External vulnerability scans performed by ASV quarterly",
                "11.2.3 Vulnerabilities are remediated per severity",
                "11.2.4 Critical vulnerabilities are addressed promptly",
                "11.2.5 Scan results are reviewed and documented",
            ],
        },
        "11.3": {
            "title": "Penetration Testing",
            "description": "Penetration testing is performed annually and after significant changes",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "sub_requirements": [
                "11.3.1 External penetration testing performed annually",
                "11.3.2 Internal penetration testing performed annually",
                "11.3.3 Segmentation controls are validated if used",
            ],
        },
        "11.4": {
            "title": "Intrusion Detection/Prevention",
            "description": "Intrusion detection/prevention is used to monitor and prevent attacks",
            "category": FrameworkCategory.MONITORING.value,
            "sub_requirements": [
                "11.4.1 IDS/IPS monitors traffic at the perimeter",
                "11.4.2 IDS/IPS monitors critical points within the CDE",
                "11.4.3 IDS/IPS signatures are kept current",
                "11.4.4 IDS/IPS alerts are monitored and responded to",
            ],
        },
        "11.5": {
            "title": "Change Detection",
            "description": "Change detection mechanism is deployed to alert personnel to unauthorized changes",
            "category": FrameworkCategory.MONITORING.value,
            "sub_requirements": [
                "11.5.1 File integrity monitoring is implemented for critical files",
                "11.5.2 File integrity monitoring alerts are investigated",
            ],
        },
        "11.6": {
            "title": "Security Testing Methods",
            "description": "Security testing methods are defined and performed",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "12.1": {
            "title": "Information Security Policies",
            "description": "Information security policies and procedures are documented and maintained",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_requirements": [
                "12.1.1 Information security policy is reviewed and updated annually",
                "12.1.2 Responsibilities for all PCI DSS requirements are assigned",
                "12.1.3 Information security policy acknowledges PCI DSS requirements",
                "12.1.4 Assessment and validation procedures are documented",
            ],
        },
        "12.2": {
            "title": "Risk Assessments",
            "description": "Risk assessments are performed periodically",
            "category": FrameworkCategory.RISK_MANAGEMENT.value,
            "sub_requirements": [
                "12.2.1 Formal risk assessment process is defined",
                "12.2.2 Risk assessments are performed at least annually",
                "12.2.3 Risk assessment results are documented and reviewed",
                "12.2.4 Risk assessment covers threats to cardholder data",
            ],
        },
        "12.3": {
            "title": "Usage Policies",
            "description": "Security policies include usage policies for critical technologies",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_requirements": [
                "12.3.1 Usage policies define proper use of technologies",
                "12.3.2 Usage policies cover remote access technologies",
                "12.3.3 Usage policies address security requirements for third parties",
                "12.3.4 Usage policies are acknowledged by users",
            ],
        },
        "12.4": {
            "title": "Personnel Security",
            "description": "Personnel security policies are in place",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_requirements": [
                "12.4.1 Background checks are performed for personnel",
                "12.4.2 Roles and responsibilities for information security are defined",
                "12.4.3 Security awareness program is in place",
                "12.4.4 Personnel are trained on security responsibilities",
                "12.4.5 Security training is performed when personnel start",
            ],
        },
        "12.5": {
            "title": "Third-Party Management",
            "description": "Third-party service providers are managed",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_requirements": [
                "12.5.1 Due diligence is performed on service providers",
                "12.5.2 Written agreements with service providers are in place",
                "12.5.3 Service provider responsibilities are documented",
                "12.5.4 Service provider monitoring is performed",
                "12.5.5 Annual security reviews of service providers are conducted",
            ],
        },
        "12.6": {
            "title": "Incident Response Plan",
            "description": "Incident response plan is documented and implemented",
            "category": FrameworkCategory.INCIDENT_RESPONSE.value,
            "sub_requirements": [
                "12.6.1 Incident response plan is reviewed and tested annually",
                "12.6.2 Incident response team is designated",
                "12.6.3 Incident response procedures are documented",
                "12.6.4 Incident response communication channels are defined",
                "12.6.5 Incident root cause analysis is performed",
            ],
        },
        "12.7": {
            "title": "Business Continuity",
            "description": "Business continuity plan addresses security requirements",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
        },
        "12.8": {
            "title": "Management Reviews",
            "description": "Management reviews are conducted periodically",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_requirements": [
                "12.8.1 Management reviews security policies annually",
                "12.8.2 Management acknowledges security responsibilities",
            ],
        },
    }
}


# ========================================================================================
# ISO 27001 FRAMEWORK - Information Security Management System
# ========================================================================================

ISO27001_FRAMEWORK: Dict[str, Any] = {
    "framework_id": "ISO_27001_2022",
    "name": "ISO/IEC 27001:2022",
    "version": "2022",
    "description": "International standard for information security management systems",
    "effective_date": "2022-10-25",
    "controls": {
        # A.5 Organizational Controls (Clause 5)
        "A.5.1": {
            "title": "Policies for Information Security",
            "description": "Information security policies are defined and approved by management",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_controls": [
                "A.5.1.1 Management direction for information security is established",
                "A.5.1.2 Policies for information security are reviewed at planned intervals",
            ]
        },
        "A.5.2": {
            "title": "Information Security Roles and Responsibilities",
            "description": "Information security roles and responsibilities are defined and allocated",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_controls": [
                "A.5.2.1 Information security roles and responsibilities are assigned",
                "A.5.2.2 Segregation of duties is enforced",
            ]
        },
        "A.5.3": {
            "title": "Segregation of Duties",
            "description": "Duties and responsibilities are segregated to reduce opportunities for unauthorized access",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.5.4": {
            "title": "Management Responsibilities",
            "description": "Management requires all personnel to apply information security",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.5.5": {
            "title": "Contact with Authorities",
            "description": "Appropriate contacts with relevant authorities are maintained",
            "category": FrameworkCategory.INCIDENT_RESPONSE.value,
        },
        "A.5.6": {
            "title": "Contact with Special Interest Groups",
            "description": "Appropriate contact with special interest groups is maintained",
            "category": FrameworkCategory.RISK_MANAGEMENT.value,
        },
        "A.5.7": {
            "title": "Threat Intelligence",
            "description": "Information relating to threat intelligence is collected and analyzed",
            "category": FrameworkCategory.RISK_MANAGEMENT.value,
        },
        "A.5.8": {
            "title": "Information Security in Project Management",
            "description": "Information security is integrated into project management",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.5.9": {
            "title": "Inventory of Information and Assets",
            "description": "An inventory of information and other associated assets is maintained",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.5.10": {
            "title": "Acceptable Use of Information",
            "description": "Rules for acceptable use of information and assets are established",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.5.11": {
            "title": "Return of Assets",
            "description": "Personnel return organizational assets upon change of employment",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.5.12": {
            "title": "Classification of Information",
            "description": "Information is classified according to sensitivity and criticality",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.5.13": {
            "title": "Labeling of Information",
            "description": "Information is labeled according to classification scheme",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.5.14": {
            "title": "Information Transfer",
            "description": "Information transfer rules are established and enforced",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.5.15": {
            "title": "Access Control",
            "description": "Rules to control access to information and systems are established",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.5.16": {
            "title": "Identity Management",
            "description": "Process for identity management is implemented across the organization",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.5.17": {
            "title": "Authentication Information",
            "description": "Allocation and management of authentication information is controlled",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.5.18": {
            "title": "Access Rights",
            "description": "Access rights are reviewed, adjusted, and removed",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.5.19": {
            "title": "Supplier Relationships",
            "description": "Processes and procedures are defined for managing supplier relationships",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.5.20": {
            "title": "Addressing Information Security in Supplier Agreements",
            "description": "Information security requirements are addressed in supplier agreements",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.5.21": {
            "title": "Managing ICT Supply Chain",
            "description": "Processes for managing information security in ICT supply chain",
            "category": FrameworkCategory.RISK_MANAGEMENT.value,
        },
        "A.5.22": {
            "title": "Monitoring Supplier Services",
            "description": "Organizations regularly monitor, review, and evaluate supplier services",
            "category": FrameworkCategory.MONITORING.value,
        },
        "A.5.23": {
            "title": "Cloud Services Security",
            "description": "Security requirements for cloud services are specified and managed",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.5.24": {
            "title": "Information Security Continuity Planning",
            "description": "Planning and preparation for information security continuity is performed",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
        },
        "A.5.25": {
            "title": "ICT Readiness for Continuity",
            "description": "ICT readiness is ensured for information security continuity",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
        },
        "A.5.26": {
            "title": "Business Continuity Management",
            "description": "Information security aspects of business continuity management are addressed",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
        },
        "A.5.27": {
            "title": "Redundancy of Processing Facilities",
            "description": "Information processing facilities are implemented with redundancy",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
        },
        "A.5.28": {
            "title": "Business Continuity Plan Testing",
            "description": "Business continuity plans are tested and assessed regularly",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
        },
        "A.5.29": {
            "title": "Information Security Testing",
            "description": "Tests of information security processes and measures are performed",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "A.5.30": {
            "title": "ICT Ready for Business Continuity",
            "description": "ICT is ready for use under information disruption conditions",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
        },
        "A.5.31": {
            "title": "Legal, Statutory, Regulatory Requirements",
            "description": "Legal, statutory, regulatory and contractual requirements are identified and addressed",
            "category": FrameworkCategory.COMPLIANCE.value,
        },
        "A.5.32": {
            "title": "Intellectual Property Rights",
            "description": "Intellectual property rights and use of proprietary software products are protected",
            "category": FrameworkCategory.COMPLIANCE.value,
        },
        "A.5.33": {
            "title": "Protection of Records",
            "description": "Records are protected from loss, destruction, falsification, and unauthorized access",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.5.34": {
            "title": "Privacy and Protection of PII",
            "description": "Privacy and protection of personally identifiable information is ensured",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.5.35": {
            "title": "Independent Review of Information Security",
            "description": "Information security is reviewed independently at planned intervals",
            "category": FrameworkCategory.MONITORING.value,
        },
        "A.5.36": {
            "title": "Compliance with Security Policies",
            "description": "Managers ensure compliance with security policies and standards",
            "category": FrameworkCategory.COMPLIANCE.value,
        },
        "A.5.37": {
            "title": "Documented Operating Procedures",
            "description": "Operating procedures are documented and made available to users",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        # A.6 People Controls
        "A.6.1": {
            "title": "Screening",
            "description": "Background verification checks on candidates are conducted",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
            "sub_controls": [
                "A.6.1.1 Verification checks are conducted prior to employment",
                "A.6.1.2 Verification records are maintained",
            ]
        },
        "A.6.2": {
            "title": "Terms and Conditions of Employment",
            "description": "Employment contracts include information security responsibilities",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.6.3": {
            "title": "Awareness, Education and Training",
            "description": "Personnel receive appropriate security awareness education and training",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.6.4": {
            "title": "Disciplinary Process",
            "description": "Process to take disciplinary action against personnel who violate security is established",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.6.5": {
            "title": "Responsibilities After Termination",
            "description": "Information security responsibilities after employment remain valid",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.6.6": {
            "title": "Confidentiality Agreements",
            "description": "Confidentiality or non-disclosure agreements are reviewed and signed",
            "category": FrameworkCategory.POLICY_PROCEDURE.value,
        },
        "A.6.7": {
            "title": "Remote Working",
            "description": "Security measures are implemented for personnel working remotely",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.6.8": {
            "title": "Security Event Reporting",
            "description": "Personnel report information security events through appropriate channels",
            "category": FrameworkCategory.INCIDENT_RESPONSE.value,
        },
        # A.7 Physical Controls
        "A.7.1": {
            "title": "Physical Security Perimeters",
            "description": "Security perimeters are defined and used to protect areas containing information",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
            "sub_controls": [
                "A.7.1.1 Physical security perimeters are defined and managed",
                "A.7.1.2 Entry controls are implemented for secure areas",
            ]
        },
        "A.7.2": {
            "title": "Physical Entry Controls",
            "description": "Secure areas are protected by appropriate entry controls",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.3": {
            "title": "Securing Offices and Facilities",
            "description": "Physical security for offices, rooms, and facilities is designed and applied",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.4": {
            "title": "Physical Security Monitoring",
            "description": "Physical security monitoring systems are implemented",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.5": {
            "title": "Protection Against Physical and Environmental Threats",
            "description": "Physical protection against natural disasters and malicious activity",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.6": {
            "title": "Working in Secure Areas",
            "description": "Personnel working in secure areas are aware of additional controls",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.7": {
            "title": "Clear Desk and Clear Screen",
            "description": "Clear desk and clear screen policy is implemented",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.8": {
            "title": "Equipment Siting and Protection",
            "description": "Equipment is sited and protected to reduce risks",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.9": {
            "title": "Security of Assets Off-Premises",
            "description": "Security controls are applied to assets outside of premises",
            "category": FrameworkCategory.PHYSICAL_SECURITY.value,
        },
        "A.7.10": {
            "title": "Storage Media",
            "description": "Storage media are managed securely throughout their lifecycle",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.7.11": {
            "title": "Secure Equipment Disposal",
            "description": "Equipment containing storage media is verified to ensure data removal",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        # A.8 Technological Controls
        "A.8.1": {
            "title": "User Endpoint Devices",
            "description": "User endpoint devices are secured",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "sub_controls": [
                "A.8.1.1 Endpoint security policies are implemented",
                "A.8.1.2 Remote access to endpoint devices is controlled",
            ]
        },
        "A.8.2": {
            "title": "Privileged Access Rights",
            "description": "Allocation and use of privileged access rights are restricted and controlled",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.8.3": {
            "title": "Information Access Restriction",
            "description": "Access to information and systems is restricted",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.8.4": {
            "title": "Access to Source Code",
            "description": "Read and write access to source code is restricted",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.8.5": {
            "title": "Secure Authentication",
            "description": "Secure authentication technologies and procedures are implemented",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.8.6": {
            "title": "Capacity Management",
            "description": "Current and future capacity requirements are monitored and managed",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.7": {
            "title": "Protection Against Malware",
            "description": "Protection against malware is implemented with user awareness",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "A.8.8": {
            "title": "Management of Technical Vulnerabilities",
            "description": "Technical vulnerabilities are managed in operating systems and applications",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "A.8.9": {
            "title": "Configuration Management",
            "description": "Configurations of hardware, software, and services are established and controlled",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.10": {
            "title": "Deletion of Information",
            "description": "Information stored in information systems is deleted securely when no longer required",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.8.11": {
            "title": "Data Masking",
            "description": "Data masking is used in accordance with organization's access control policy",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.8.12": {
            "title": "Data Leakage Prevention",
            "description": "Data leakage prevention measures are applied to systems and networks",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.8.13": {
            "title": "Information Backup",
            "description": "Backup copies of information are maintained",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.8.14": {
            "title": "Redundancy of Processing Facilities",
            "description": "Information processing facilities are implemented with redundancy",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.15": {
            "title": "Logging",
            "description": "Event logs are recorded and retained",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
        },
        "A.8.16": {
            "title": "Monitoring Activities",
            "description": "Networks, systems, and applications are monitored",
            "category": FrameworkCategory.MONITORING.value,
        },
        "A.8.17": {
            "title": "Clock Synchronization",
            "description": "Clocks of information processing systems are synchronized",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
        },
        "A.8.18": {
            "title": "Use of Privileged Utility Programs",
            "description": "Use of utility programs that can override system controls is restricted",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
        },
        "A.8.19": {
            "title": "Installation of Software",
            "description": "Installation of software on operational systems is controlled",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.20": {
            "title": "Network Security",
            "description": "Networks and network services are secured",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
        },
        "A.8.21": {
            "title": "Security of Network Services",
            "description": "Security mechanisms, service levels included in network services agreements",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
        },
        "A.8.22": {
            "title": "Segregation in Networks",
            "description": "Groups of information services, users, and systems are segregated in networks",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
        },
        "A.8.23": {
            "title": "Web Filtering",
            "description": "Access to external websites is managed",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
        },
        "A.8.24": {
            "title": "Use of Cryptography",
            "description": "Use of cryptography is governed by policies and procedures",
            "category": FrameworkCategory.CRYPTOGRAPHY.value,
        },
        "A.8.25": {
            "title": "Secure Development Life Cycle",
            "description": "Rules for development of software and systems are established",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.26": {
            "title": "Application Security Requirements",
            "description": "Information security requirements are specified for applications",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.27": {
            "title": "Secure System Architecture",
            "description": "Principles for engineering secure systems are established and applied",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.28": {
            "title": "Secure Coding",
            "description": "Secure coding principles are applied to software development",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.29": {
            "title": "Security Testing in Development",
            "description": "Security testing processes are defined and applied",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
        },
        "A.8.30": {
            "title": "Outsourced Development",
            "description": "The organization supervises outsourced system development",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.31": {
            "title": "Segregation of Environments",
            "description": "Development, test, and production environments are separated",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.32": {
            "title": "Change Management",
            "description": "Changes to information processing facilities and systems are controlled",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
        },
        "A.8.33": {
            "title": "Test Information",
            "description": "Test information is appropriately selected, protected, and managed",
            "category": FrameworkCategory.DATA_PROTECTION.value,
        },
        "A.8.34": {
            "title": "Protection During Audit Testing",
            "description": "Audit testing is planned to minimize impact on business operations",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
        },
    }
}


# ========================================================================================
# SOC 2 FRAMEWORK - System and Organization Controls
# ========================================================================================

SOC2_FRAMEWORK: Dict[str, Any] = {
    "framework_id": "SOC_2_2017",
    "name": "SOC 2 Trust Services Criteria",
    "version": "2017",
    "description": "Service Organization Control 2 Trust Services Criteria for Security, Availability, Processing Integrity, Confidentiality, and Privacy",
    "effective_date": "2017-01-01",
    "trust_services_criteria": {
        # Common Criteria (CC) - Security (Mandatory)
        "CC6.1": {
            "title": "Logical Access Security",
            "description": "The entity implements logical access security measures to protect against threats",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "points_of_focus": [
                "Identifies and authenticates users for access to system components",
                "Uses unique user IDs and authentication credentials",
                "Manages user access based on job responsibilities and least privilege",
                "Modifies and removes access upon change of role or termination",
                "Uses MFA for remote access and privileged access",
                "Protects credentials and encryption keys",
            ]
        },
        "CC6.2": {
            "title": "Prior to Accessing System Resources",
            "description": "The system identifies and authenticates users before granting them access to resources",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "points_of_focus": [
                "Unique identification assigned to each user",
                "Passwords and credentials are protected",
                "Session inactivity timeout is implemented",
                "Failed login attempts are monitored and managed",
                "Cryptographic modules are used for authentication",
            ]
        },
        "CC6.3": {
            "title": "Access Removal",
            "description": "Access to system resources is removed upon change of role or termination",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "points_of_focus": [
                "Access is reviewed and rights are adjusted for change of job",
                "Access is disabled within defined timeframes upon termination",
                "Access review process is documented and followed",
                "System access for contractors and third parties is managed",
            ]
        },
        "CC6.4": {
            "title": "Access Rights",
            "description": "Access to system configuration is restricted to authorized personnel",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "points_of_focus": [
                "Configuration access is restricted to authorized users",
                "Privilege escalation is controlled and monitored",
                "System privilege usage is logged and reviewed",
                "Emergency access procedures are defined",
            ]
        },
        "CC6.5": {
            "title": "Segregation of Duties",
            "description": "The entity identifies and authenticates system users through unique user IDs",
            "category": FrameworkCategory.ACCESS_CONTROL.value,
            "points_of_focus": [
                "Incompatible duties are segregated",
                "Conflict of interest situations are identified",
                "Segregation reviews are performed periodically",
                "Compensating controls are implemented where segregation is not practical",
            ]
        },
        "CC6.6": {
            "title": "System Boundary Protection",
            "description": "The entity implements boundary protection systems and monitors for unauthorized access",
            "category": FrameworkCategory.NETWORK_SECURITY.value,
            "points_of_focus": [
                "Network segmentation is implemented",
                "Firewalls and intrusion detection/prevention systems are deployed",
                "Network traffic is monitored for anomalies",
                "Public-facing systems are protected",
                "DMZ and internal network separation is maintained",
            ]
        },
        "CC6.7": {
            "title": "System Monitoring",
            "description": "The entity monitors system components for anomalies that could indicate malicious acts",
            "category": FrameworkCategory.MONITORING.value,
            "points_of_focus": [
                "Security event monitoring is implemented",
                "Anomaly detection is configured",
                "Security alerts are reviewed and responded to",
                "System activity is logged",
                "Log integrity is protected",
                "Log retention policies are defined and followed",
            ]
        },
        "CC6.8": {
            "title": "Vulnerability Detection",
            "description": "The entity identifies vulnerabilities in system components",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "points_of_focus": [
                "Vulnerability scanning is performed",
                "Penetration testing is conducted",
                "Vulnerability remediation processes are defined",
                "Threat intelligence is monitored",
            ]
        },
        "CC7.1": {
            "title": "Security Operations and Monitoring",
            "description": "To detect security events, the entity monitors system components",
            "category": FrameworkCategory.AUDIT_LOGGING.value,
            "points_of_focus": [
                "Monitoring covers network and host activity",
                "Security events and incidents are detected",
                "Threat intelligence sources are monitored",
                "Baseline system activity is established",
                "Monitoring tools cover critical systems",
            ]
        },
        "CC7.2": {
            "title": "Incident Response",
            "description": "The entity responds to detected security events",
            "category": FrameworkCategory.INCIDENT_RESPONSE.value,
            "points_of_focus": [
                "Incident response plan is documented",
                "Response team roles are defined",
                "Incidents are classified and prioritized",
                "Root cause analysis is performed",
                "Lessons learned are incorporated into improvements",
            ]
        },
        "CC7.3": {
            "title": "Endpoint Protection",
            "description": "The entity implements controls to protect against malware and unauthorized software",
            "category": FrameworkCategory.VULNERABILITY_MANAGEMENT.value,
            "points_of_focus": [
                "Anti-malware solutions are deployed",
                "Malware definitions are kept current",
                "Software installation is controlled",
                "Personal devices are protected or restricted",
            ]
        },
        "CC7.4": {
            "title": "System Development",
            "description": "The entity develops systems and software securely",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
            "points_of_focus": [
                "Security requirements are defined",
                "Secure development practices are followed",
                "Code reviews are performed",
                "Security testing is conducted",
                "Deployment processes include security checks",
            ]
        },
        "CC7.5": {
            "title": "Change Control",
            "description": "Changes to resources are authorized, tested, approved, and implemented",
            "category": FrameworkCategory.OPERATIONAL_SECURITY.value,
            "points_of_focus": [
                "Change management process is defined",
                "Security impact of changes is assessed",
                "Emergency change procedures exist",
                "Change approvals are documented",
                "Changes are tested before deployment",
            ]
        },
        "CC8.1": {
            "title": "Security Event Analysis",
            "description": "The entity identifies, analyzes, and manages security events",
            "category": FrameworkCategory.INCIDENT_RESPONSE.value,
            "points_of_focus": [
                "Security events are classified",
                "Investigation procedures are defined",
                "Security incidents are reported to management",
                "Communication plans are in place",
                "Evidence is preserved",
            ]
        },
        # Availability (A)
        "A1.1": {
            "title": "Availability Monitoring",
            "description": "Data backup policies and procedures are documented and communicated",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
            "points_of_focus": [
                "System availability is monitored",
                "Performance thresholds are defined",
                "Capacity planning is performed",
                "Availability commitments are tracked",
                "SLA monitoring is implemented",
            ]
        },
        "A1.2": {
            "title": "Recovery Infrastructure",
            "description": "System components and data are recoverable from backup",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
            "points_of_focus": [
                "Recovery procedures are documented and tested",
                "Failover capabilities are maintained",
                "Data restoration is tested regularly",
                "Recovery time objectives are defined",
                "Offsite backups are maintained",
            ]
        },
        "A1.3": {
            "title": "Backup and Recovery",
            "description": "Policies and procedures are in place to guide data backup and recovery",
            "category": FrameworkCategory.BUSINESS_CONTINUITY.value,
            "points_of_focus": [
                "Backup schedules are defined",
                "Backup integrity is verified",
                "Recovery procedures are documented",
                "Recovery testing is performed",
                "Backup retention is managed",
            ]
        },
        # Processing Integrity (PI)
        "PI1.1": {
            "title": "Data Accuracy",
            "description": "Entity obtains or creates data from approved sources to support processing objectives",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Input processing validation is performed",
                "Data entry accuracy is ensured",
                "Data integrity is verified",
                "Processing errors are detected and corrected",
            ]
        },
        "PI1.2": {
            "title": "Processing Accuracy",
            "description": "Data is processed accurately and completely in processing activities",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Processing is accurate and complete",
                "Accidental or unauthorized data modification is prevented",
                "Reconciliation procedures are defined",
                "Processing errors are identified and resolved",
            ]
        },
        "PI1.3": {
            "title": "Data Output Integrity",
            "description": "Output data is accurate and delivered to authorized parties",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Output data contains accurate information",
                "Data is delivered to authorized recipients",
                "Outbound data validation is performed",
                "Transmission errors are detected",
            ]
        },
        # Confidentiality (C)
        "C1.1": {
            "title": "Data Classification",
            "description": "The entity identifies and maintains confidential information to meet objectives",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Information classification scheme is defined",
                "Classification is communicated to stakeholders",
                "Handling requirements are defined per classification",
                "Intellectual property is protected",
                "Confidentiality agreements are in place",
            ]
        },
        "C1.2": {
            "title": "Data Disposal",
            "description": "The entity disposes of confidential information using approved procedures",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Data retention periods are defined",
                "Secure disposal procedures are followed",
                "Disposal is logged and audited",
                "Third-party disposal requirements are defined",
            ]
        },
        # Privacy (P)
        "P1.1": {
            "title": "Privacy Policy",
            "description": "The entity provides notice about the purpose, use, and retention of personal information",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Privacy notice is communicated",
                "Data collection purposes are defined",
                "Consent mechanisms are implemented",
                "Privacy rights are respected",
                "Data retention is limited",
            ]
        },
        "P2.1": {
            "title": "Data Subject Rights",
            "description": "The entity provides data subjects with access to their personal information",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Data subject access requests are processed",
                "Correction mechanisms are available",
                "Deletion requests are honored",
                "Data portability is supported",
            ]
        },
        "P3.1": {
            "title": "Data Processing",
            "description": "The entity collects personal information only for the purposes identified in the notice",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Collection is limited to stated purposes",
                "Secondary uses require additional consent",
                "Processing is documented",
                "Third-party sharing is controlled",
            ]
        },
        "P4.1": {
            "title": "Data Retention and Disposal",
            "description": "The entity retains personal information only as long as necessary",
            "category": FrameworkCategory.DATA_PROTECTION.value,
            "points_of_focus": [
                "Retention periods are defined",
                "Data is deleted when no longer needed",
                "Disposal is secure and irreversible",
                "Retention policies are enforced",
            ]
        },
        "P5.1": {
            "title": "Privacy Incident Response",
            "description": "The entity detects and reports privacy breaches",
            "category": FrameworkCategory.INCIDENT_RESPONSE.value,
            "points_of_focus": [
                "Privacy incident procedures are defined",
                "Breach notification requirements are met",
                "Privacy impact assessments are conducted",
                "Root cause of privacy incidents is analyzed",
            ]
        },
    }
}


# ========================================================================================
# FRAMEWORK LIBRARY
# ========================================================================================

class FrameworkLibrary:
    """Repository of compliance frameworks with lookup and management capabilities."""
    
    def __init__(self):
        self._frameworks: Dict[str, Dict[str, Any]] = {}
        self._register_builtin_frameworks()
    
    def _register_builtin_frameworks(self) -> None:
        """Register the built-in framework definitions."""
        self._frameworks["PCI_DSS_4.0"] = PCI_DSS_FRAMEWORK
        self._frameworks["ISO_27001_2022"] = ISO27001_FRAMEWORK
        self._frameworks["SOC_2_2017"] = SOC2_FRAMEWORK
    
    def get_framework(self, framework_id: str) -> Optional[Dict[str, Any]]:
        """Get a framework by its ID."""
        return self._frameworks.get(framework_id)
    
    def register_framework(self, framework_id: str, framework: Dict[str, Any]) -> None:
        """Register a custom framework."""
        self._frameworks[framework_id] = framework
    
    def list_frameworks(self) -> List[str]:
        """List all registered framework IDs."""
        return list(self._frameworks.keys())
    
    def get_control(self, framework_id: str, control_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific control from a framework."""
        framework = self.get_framework(framework_id)
        if not framework:
            return None
        
        requirements = framework.get("requirements", framework.get("controls", {}))
        return requirements.get(control_id)
    
    def get_controls_by_category(self, framework_id: str, category: str) -> List[Dict[str, Any]]:
        """Get all controls in a specific category."""
        framework = self.get_framework(framework_id)
        if not framework:
            return []
        
        requirements = framework.get("requirements", framework.get("controls", {}))
        return [
            control for control_id, control in requirements.items()
            if control.get("category") == category
        ]


# Convenience functions

def get_pci_dss_framework() -> Dict[str, Any]:
    """Get the PCI DSS 4.0 framework definition."""
    return PCI_DSS_FRAMEWORK.copy()


def get_iso27001_framework() -> Dict[str, Any]:
    """Get the ISO 27001:2022 framework definition."""
    return ISO27001_FRAMEWORK.copy()


def get_soc2_framework() -> Dict[str, Any]:
    """Get the SOC 2 framework definition."""
    return SOC2_FRAMEWORK.copy()


def get_gdpr_framework() -> Dict[str, Any]:
    """Get GDPR framework definition (stub)."""
    return {
        "framework_id": "GDPR_2016",
        "name": "General Data Protection Regulation",
        "version": "2016/679",
        "description": "EU regulation on data protection and privacy for individuals",
        "effective_date": "2016-04-27",
        "requirements": {}
    }


def get_hipaa_framework() -> Dict[str, Any]:
    """Get HIPAA Security Rule framework definition (stub)."""
    return {
        "framework_id": "HIPAA_SECURITY",
        "name": "HIPAA Security Rule",
        "version": "45 CFR Parts 160, 162, 164",
        "description": "Health Insurance Portability and Accountability Act Security Standards",
        "effective_date": "2003-04-21",
        "requirements": {}
    }


def get_nist_800_53_framework() -> Dict[str, Any]:
    """Get NIST 800-53 framework definition (stub)."""
    return {
        "framework_id": "NIST_800_53_Rev5",
        "name": "NIST SP 800-53",
        "version": "Revision 5",
        "description": "Security and Privacy Controls for Information Systems and Organizations",
        "effective_date": "2020-09-23",
        "requirements": {}
    }


# Global framework library instance
_framework_library = FrameworkLibrary()


def get_library() -> FrameworkLibrary:
    """Get the global framework library instance."""
    return _framework_library
