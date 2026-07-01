"""
Compliance Standards Mappings Module

Maps security findings to industry compliance standards:
- OWASP Top 10
- OWASP ASVS (Application Security Verification Standard)
- CIS Benchmarks (Center for Internet Security)
- NIST CSF (Cybersecurity Framework)

This module provides comprehensive mapping definitions and scoring capabilities.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Set, Any, Tuple
from uuid import UUID, uuid4


class StandardType(str, Enum):
    """Types of compliance standards."""
    OWASP_TOP_10 = "owasp_top_10"
    OWASP_ASVS = "owasp_asvs"
    CIS_BENCHMARKS = "cis_benchmarks"
    NIST_CSF = "nist_csf"


class ComplianceLevel(str, Enum):
    """Compliance levels for ASVS."""
    LEVEL_1 = "level_1"  # Opportunistic
    LEVEL_2 = "level_2"  # Standard
    LEVEL_3 = "level_3"  # Advanced


class NistFunction(str, Enum):
    """NIST CSF Core Functions."""
    IDENTIFY = "identify"
    PROTECT = "protect"
    DETECT = "detect"
    RESPOND = "respond"
    RECOVER = "recover"


class ScoreGrade(str, Enum):
    """Letter grade for compliance scores."""
    A_PLUS = "A+"
    A = "A"
    A_MINUS = "A-"
    B_PLUS = "B+"
    B = "B"
    B_MINUS = "B-"
    C_PLUS = "C+"
    C = "C"
    C_MINUS = "C-"
    D = "D"
    F = "F"


@dataclass
class StandardControl:
    """A control within a compliance standard."""
    control_id: str
    name: str
    description: str
    standard: StandardType
    category: str
    sub_category: Optional[str] = None
    
    # Mapping details
    keywords: List[str] = field(default_factory=list)
    cwe_mappings: List[str] = field(default_factory=list)
    related_controls: List[str] = field(default_factory=list)
    
    # For ASVS
    level_requirements: Dict[ComplianceLevel, bool] = field(default_factory=dict)
    
    # For NIST CSF
    nist_function: Optional[NistFunction] = None
    implementation_tiers: List[int] = field(default_factory=lambda: [1, 2, 3, 4])
    
    # Scoring
    weight: float = 1.0
    critical: bool = False


@dataclass
class StandardDefinition:
    """Definition of a compliance standard."""
    standard_id: str
    name: str
    version: str
    description: str
    standard_type: StandardType
    controls: Dict[str, StandardControl] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def add_control(self, control: StandardControl) -> None:
        """Add a control to the standard."""
        self.controls[control.control_id] = control
    
    def get_control(self, control_id: str) -> Optional[StandardControl]:
        """Get a control by ID."""
        return self.controls.get(control_id)
    
    def get_controls_by_category(self, category: str) -> List[StandardControl]:
        """Get all controls in a category."""
        return [c for c in self.controls.values() if c.category == category]


@dataclass
class FindingMapping:
    """Maps a Finding to a compliance control."""
    mapping_id: UUID = field(default_factory=uuid4)
    finding_id: UUID = field(default_factory=uuid4)
    
    # Target control
    standard: StandardType
    control_id: str
    
    # Mapping strength
    confidence: float = 0.5  # 0.0 - 1.0
    mapping_type: str = "automatic"  # automatic, manual, confirmed
    
    # Metadata
    mapped_at: datetime = field(default_factory=datetime.utcnow)
    mapped_by: Optional[str] = None
    review_status: str = "pending"  # pending, approved, rejected


@dataclass
class ControlScore:
    """Score for an individual control."""
    control_id: str
    standard: StandardType
    weight: float = 1.0
    
    # Status
    compliant: bool = False
    partially_compliant: bool = False
    not_compliant: bool = False
    not_applicable: bool = False
    
    # Metrics
    findings_count: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    
    # Score details
    raw_score: float = 0.0  # 0-100
    weighted_score: float = 0.0  # 0-100
    
    # Remediation
    remediation_priority: int = 0  # 1-10
    estimated_effort: str = "medium"  # low, medium, high


@dataclass
class StandardScore:
    """Compliance score for a standard."""
    standard: StandardType
    standard_name: str
    version: str
    calculated_at: datetime = field(default_factory=datetime.utcnow)
    
    # Overall scores
    overall_score: float = 0.0  # 0-100
    compliance_percentage: float = 0.0  # 0-100
    grade: ScoreGrade = field(default_factory=lambda: ScoreGrade.F)
    
    # Breakdown
    total_controls: int = 0
    compliant_controls: int = 0
    partially_compliant_controls: int = 0
    non_compliant_controls: int = 0
    not_applicable_controls: int = 0
    
    # Category scores
    category_scores: Dict[str, float] = field(default_factory=dict)
    
    # Control details
    control_scores: Dict[str, 'ControlScore'] = field(default_factory=dict)
    
    # Risk metrics
    risk_score: float = 0.0  # 0-100 (higher = more risk)
    critical_gaps: int = 0
    high_gaps: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary representation."""
        return {
            "standard": self.standard.value,
            "standard_name": self.standard_name,
            "version": self.version,
            "overall_score": round(self.overall_score, 2),
            "compliance_percentage": round(self.compliance_percentage, 2),
            "grade": self.grade.value,
            "total_controls": self.total_controls,
            "compliant_controls": self.compliant_controls,
            "partially_compliant_controls": self.partially_compliant_controls,
            "non_compliant_controls": self.non_compliant_controls,
            "not_applicable_controls": self.not_applicable_controls,
            "category_scores": {k: round(v, 2) for k, v in self.category_scores.items()},
            "risk_score": round(self.risk_score, 2),
            "critical_gaps": self.critical_gaps,
            "high_gaps": self.high_gaps,
            "calculated_at": self.calculated_at.isoformat(),
        }


@dataclass
class ComplianceReport:
    """Comprehensive compliance report across all standards."""
    report_id: UUID = field(default_factory=uuid4)
    assessment_id: Optional[UUID] = None
    
    # Scores per standard
    standard_scores: Dict[StandardType, StandardScore] = field(default_factory=dict)
    
    # Overall metrics
    overall_compliance_score: float = 0.0
    overall_grade: ScoreGrade = ScoreGrade.F
    
    # Findings mappings
    total_findings: int = 0
    mapped_findings: int = 0
    unmapped_findings: int = 0
    
    # Generated at
    generated_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary representation."""
        return {
            "report_id": str(self.report_id),
            "assessment_id": str(self.assessment_id) if self.assessment_id else None,
            "overall_compliance_score": round(self.overall_compliance_score, 2),
            "overall_grade": self.overall_grade.value,
            "standard_scores": {
                k.value: v.to_dict() for k, v in self.standard_scores.items()
            },
            "total_findings": self.total_findings,
            "mapped_findings": self.mapped_findings,
            "unmapped_findings": self.unmapped_findings,
            "generated_at": self.generated_at.isoformat(),
        }


# ===============================================================================
# OWASP TOP 10 2021 DEFINITION
# ===============================================================================

def get_owasp_top10_2021() -> StandardDefinition:
    """Get OWASP Top 10 2021 standard definition."""
    standard = StandardDefinition(
        standard_id="OWASP_TOP10_2021",
        name="OWASP Top 10",
        version="2021",
        description="The OWASP Top 10 is a standard awareness document for developers and web application security",
        standard_type=StandardType.OWASP_TOP_10,
    )
    
    # A01:2021 – Broken Access Control
    standard.add_control(StandardControl(
        control_id="A01",
        name="Broken Access Control",
        description="Access control enforces policy such that users cannot act outside of their intended permissions. Failures typically lead to unauthorized information disclosure, modification, or destruction of all data or performing a business function outside the user's limits.",
        standard=StandardType.OWASP_TOP_10,
        category="Access Control",
        keywords=["access control", "authorization", "authentication", "privilege", "session", "csrf", "cors", "insecure direct object reference", "path traversal", "directory traversal"],
        cwe_mappings=["CWE-22", "CWE-284", "CWE-285", "CWE-352", "CWE-639", "CWE-798", "CWE-862", "CWE-863"],
        weight=3.0,
        critical=True,
    ))
    
    # A02:2021 – Cryptographic Failures
    standard.add_control(StandardControl(
        control_id="A02",
        name="Cryptographic Failures",
        description="The first thing is to determine the protection needs of data in transit and at rest. For example, passwords, credit card numbers, health records, personal information, and business secrets require extra protection. This data should be encrypted both in transit (via TLS) and at rest.",
        standard=StandardType.OWASP_TOP_10,
        category="Cryptography",
        keywords=["encryption", "cryptography", "tls", "ssl", "certificate", "hash", "md5", "sha1", "des", "3des", "rc4", "weak cipher", "cleartext", "plaintext"],
        cwe_mappings=["CWE-261", "CWE-296", "CWE-310", "CWE-319", "CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-331", "CWE-335", "CWE-547", "CWE-614", "CWE-798", "CWE-916"],
        weight=3.0,
        critical=True,
    ))
    
    # A03:2021 – Injection
    standard.add_control(StandardControl(
        control_id="A03",
        name="Injection",
        description="An application is vulnerable to attack when user-supplied data is not validated, filtered, or sanitized by the application. This includes SQL injection, command injection, LDAP injection, and other injection attacks.",
        standard=StandardType.OWASP_TOP_10,
        category="Injection",
        keywords=["injection", "sql injection", "sqli", "command injection", "os command", "ldap injection", "xpath injection", "nosql injection", "parameterized query", "prepared statement"],
        cwe_mappings=["CWE-79", "CWE-89", "CWE-564", "CWE-917"],
        weight=3.0,
        critical=True,
    ))
    
    # A04:2021 – Insecure Design
    standard.add_control(StandardControl(
        control_id="A04",
        name="Insecure Design",
        description="Insecure design is a broad category representing different weaknesses, expressed as 'missing or ineffective control design.' An insecure design cannot be fixed by a perfect implementation because by definition, the required security controls were never created in the first place.",
        standard=StandardType.OWASP_TOP_10,
        category="Design",
        keywords=["design flaw", "security by design", "threat modeling", "secure design", "business logic", "race condition", "insecure workflow"],
        cwe_mappings=["CWE-209", "CWE-256", "CWE-441", "CWE-501", "CWE-522", "CWE-697", "CWE-799", "CWE-840", "CWE-841"],
        weight=2.5,
    ))
    
    # A05:2021 – Security Misconfiguration
    standard.add_control(StandardControl(
        control_id="A05",
        name="Security Misconfiguration",
        description="The application might be vulnerable if the application is missing appropriate security hardening across any part of the application stack, or permissions are improperly configured on cloud services.",
        standard=StandardType.OWASP_TOP_10,
        category="Configuration",
        keywords=["misconfiguration", "default credentials", "error handling", "stack trace", "debug mode", "unnecessary features", "directory listing", "security headers", "cors", "csp"],
        cwe_mappings=["CWE-2", "CWE-11", "CWE-13", "CWE-15", "CWE-16", "CWE-260", "CWE-419", "CWE-770", "CWE-776", "CWE-942", "CWE-1004", "CWE-1032", "CWE-1174"],
        weight=2.5,
    ))
    
    # A06:2021 – Vulnerable and Outdated Components
    standard.add_control(StandardControl(
        control_id="A06",
        name="Vulnerable and Outdated Components",
        description="Components, such as libraries, frameworks, and other software modules, run with the same privileges as the application. If a vulnerable component is exploited, such an attack can facilitate serious data loss or server takeover.",
        standard=StandardType.OWASP_TOP_10,
        category="Components",
        keywords=["component", "dependency", "library", "framework", "outdated", "vulnerable", "cve", "version", "patch", "update", "vulnerability"],
        cwe_mappings=["CWE-937", "CWE-1035", "CWE-1104"],
        weight=2.0,
    ))
    
    # A07:2021 – Identification and Authentication Failures
    standard.add_control(StandardControl(
        control_id="A07",
        name="Identification and Authentication Failures",
        description="Confirmation of the user's identity, authentication, and session management is critical to protect against authentication-related attacks. There may be authentication weaknesses if the application permits automated attacks or weak/automatic credentials.",
        standard=StandardType.OWASP_TOP_10,
        category="Authentication",
        keywords=["authentication", "session", "credential", "password", "brute force", "credential stuffing", "weak password", "mfa", "2fa", "session fixation", "session hijacking"],
        cwe_mappings=["CWE-287", "CWE-306", "CWE-307", "CWE-798", "CWE-940", "CWE-1216"],
        weight=2.5,
    ))
    
    # A08:2021 – Software and Data Integrity Failures
    standard.add_control(StandardControl(
        control_id="A08",
        name="Software and Data Integrity Failures",
        description="Software and data integrity failures relate to code and infrastructure that does not protect against integrity violations. An example of this is where an application relies upon plugins, libraries, or modules from untrusted sources, repositories, or CDNs.",
        standard=StandardType.OWASP_TOP_10,
        category="Integrity",
        keywords=["integrity", "serialization", "deserialization", "ssrf", "ci/cd", "pipeline", "dependency", "signature", "verification"],
        cwe_mappings=["CWE-345", "CWE-502", "CWE-565", "CWE-827", "CWE-829"],
        weight=2.0,
    ))
    
    # A09:2021 – Security Logging and Monitoring Failures
    standard.add_control(StandardControl(
        control_id="A09",
        name="Security Logging and Monitoring Failures",
        description="Security logging and monitoring vulnerabilities occur when an application fails to detect, escalate, or alert for active attacks. Without logging and monitoring, breaches cannot be detected.",
        standard=StandardType.OWASP_TOP_10,
        category="Monitoring",
        keywords=["logging", "monitoring", "audit", "alert", "incident response", "detection", "forensics", "log integrity", "log injection"],
        cwe_mappings=["CWE-117", "CWE-223", "CWE-532", "CWE-778", "CWE-1173", "CWE-1174"],
        weight=1.5,
    ))
    
    # A10:2021 – Server-Side Request Forgery (SSRF)
    standard.add_control(StandardControl(
        control_id="A10",
        name="Server-Side Request Forgery (SSRF)",
        description="SSRF flaws occur whenever a web application is fetching a remote resource without validating the user-supplied URL. It allows an attacker to coerce the application to send a crafted request to an unexpected destination.",
        standard=StandardType.OWASP_TOP_10,
        category="Injection",
        keywords=["ssrf", "server-side request forgery", "url validation", "remote resource", "internal network", "cloud metadata"],
        cwe_mappings=["CWE-918"],
        weight=2.5,
        critical=True,
    ))
    
    return standard


# ===============================================================================
# OWASP ASVS DEFINITION (4.0)
# ===============================================================================

def get_owasp_asvs_4_0() -> StandardDefinition:
    """Get OWASP ASVS 4.0 standard definition."""
    standard = StandardDefinition(
        standard_id="OWASP_ASVS_4.0",
        name="OWASP Application Security Verification Standard",
        version="4.0.3",
        description="The OWASP Application Security Verification Standard (ASVS) is a standard for application security verification",
        standard_type=StandardType.OWASP_ASVS,
    )
    
    # V1: Architecture, Design and Threat Modeling
    for i in range(1, 14):
        standard.add_control(StandardControl(
            control_id=f"V1.{i}",
            name=f"Architecture Control V1.{i}",
            description=f"Architecture, design and threat modeling requirement V1.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Architecture",
            keywords=["architecture", "design", "threat model", "trust boundary"],
            level_requirements={
                ComplianceLevel.LEVEL_1: i <= 5,
                ComplianceLevel.LEVEL_2: True,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=1.0,
        ))
    
    # V2: Authentication
    for i in range(1, 31):
        standard.add_control(StandardControl(
            control_id=f"V2.{i}",
            name=f"Authentication Control V2.{i}",
            description=f"Authentication verification requirement V2.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Authentication",
            keywords=["authentication", "password", "mfa", "session", "credential", "login"],
            level_requirements={
                ComplianceLevel.LEVEL_1: i <= 10,
                ComplianceLevel.LEVEL_2: i <= 20,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.0,
        ))
    
    # V3: Session Management
    for i in range(1, 8):
        standard.add_control(StandardControl(
            control_id=f"V3.{i}",
            name=f"Session Management Control V3.{i}",
            description=f"Session management requirement V3.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Session Management",
            keywords=["session", "cookie", "token", "jwt", "timeout", "logout"],
            level_requirements={
                ComplianceLevel.LEVEL_1: i <= 3,
                ComplianceLevel.LEVEL_2: i <= 6,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=1.5,
        ))
    
    # V4: Access Control
    for i in range(1, 4):
        standard.add_control(StandardControl(
            control_id=f"V4.{i}",
            name=f"Access Control V4.{i}",
            description=f"Access control verification requirement V4.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Access Control",
            keywords=["authorization", "access control", "permission", "role", "privilege"],
            level_requirements={
                ComplianceLevel.LEVEL_1: True,
                ComplianceLevel.LEVEL_2: True,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.5,
            critical=True,
        ))
    
    # V5: Validation, Sanitization and Encoding
    for i in range(1, 4):
        standard.add_control(StandardControl(
            control_id=f"V5.{i}",
            name=f"Input Validation Control V5.{i}",
            description=f"Input validation and output encoding requirement V5.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Input Validation",
            keywords=["input validation", "sanitization", "encoding", "output encoding", "injection"],
            level_requirements={
                ComplianceLevel.LEVEL_1: True,
                ComplianceLevel.LEVEL_2: True,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.5,
            critical=True,
        ))
    
    # V6: Stored Cryptography
    for i in range(1, 5):
        standard.add_control(StandardControl(
            control_id=f"V6.{i}",
            name=f"Cryptography Control V6.{i}",
            description=f"Cryptographic controls requirement V6.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Cryptography",
            keywords=["encryption", "hashing", "random", "cryptographic", "cipher", "algorithm"],
            level_requirements={
                ComplianceLevel.LEVEL_1: True,
                ComplianceLevel.LEVEL_2: True,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.0,
        ))
    
    # V7: Error Handling and Logging
    for i in range(1, 5):
        standard.add_control(StandardControl(
            control_id=f"V7.{i}",
            name=f"Error Handling Control V7.{i}",
            description=f"Error handling and logging requirement V7.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Error Handling",
            keywords=["error handling", "logging", "exception", "stack trace", "debug"],
            level_requirements={
                ComplianceLevel.LEVEL_1: True,
                ComplianceLevel.LEVEL_2: True,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=1.5,
        ))
    
    # V8: Data Protection
    for i in range(1, 4):
        standard.add_control(StandardControl(
            control_id=f"V8.{i}",
            name=f"Data Protection Control V8.{i}",
            description=f"Data protection requirement V8.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Data Protection",
            keywords=["data protection", "sensitive data", "pii", "privacy", "classification"],
            level_requirements={
                ComplianceLevel.LEVEL_1: i <= 2,
                ComplianceLevel.LEVEL_2: True,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.0,
        ))
    
    # V9: Communications
    for i in range(1, 3):
        standard.add_control(StandardControl(
            control_id=f"V9.{i}",
            name=f"Communications Security Control V9.{i}",
            description=f"Communications security requirement V9.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Communications",
            keywords=["tls", "ssl", "certificate", "channel", "communication", "mtls"],
            level_requirements={
                ComplianceLevel.LEVEL_1: True,
                ComplianceLevel.LEVEL_2: True,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.0,
        ))
    
    # V10: Malicious Code
    for i in range(1, 4):
        standard.add_control(StandardControl(
            control_id=f"V10.{i}",
            name=f"Malicious Code Control V10.{i}",
            description=f"Malicious code verification requirement V10.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Malicious Code",
            keywords=["malware", "backdoor", "code review", "integrity", "supply chain"],
            level_requirements={
                ComplianceLevel.LEVEL_1: False,
                ComplianceLevel.LEVEL_2: i <= 2,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=1.5,
        ))
    
    # V11: Business Logic
    for i in range(1, 3):
        standard.add_control(StandardControl(
            control_id=f"V11.{i}",
            name=f"Business Logic Control V11.{i}",
            description=f"Business logic verification requirement V11.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Business Logic",
            keywords=["business logic", "workflow", "race condition", "transaction"],
            level_requirements={
                ComplianceLevel.LEVEL_1: False,
                ComplianceLevel.LEVEL_2: i <= 1,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.0,
        ))
    
    # V12: File and Resources
    for i in range(1, 7):
        standard.add_control(StandardControl(
            control_id=f"V12.{i}",
            name=f"File Resources Control V12.{i}",
            description=f"File and resources requirement V12.{i}",
            standard=StandardType.OWASP_ASVS,
            category="File Handling",
            keywords=["file upload", "path traversal", "file extension", "unrestricted upload"],
            level_requirements={
                ComplianceLevel.LEVEL_1: i <= 3,
                ComplianceLevel.LEVEL_2: i <= 5,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=1.5,
        ))
    
    # V13: API and Web Service
    for i in range(1, 5):
        standard.add_control(StandardControl(
            control_id=f"V13.{i}",
            name=f"API Security Control V13.{i}",
            description=f"API and web service security requirement V13.{i}",
            standard=StandardType.OWASP_ASVS,
            category="API Security",
            keywords=["api", "rest", "graphql", "soap", "web service", "json", "xml"],
            level_requirements={
                ComplianceLevel.LEVEL_1: i <= 2,
                ComplianceLevel.LEVEL_2: i <= 3,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=2.0,
        ))
    
    # V14: Configuration
    for i in range(1, 6):
        standard.add_control(StandardControl(
            control_id=f"V14.{i}",
            name=f"Configuration Control V14.{i}",
            description=f"Configuration security requirement V14.{i}",
            standard=StandardType.OWASP_ASVS,
            category="Configuration",
            keywords=["configuration", "secure headers", "csp", "cors", "hsts", "security policy"],
            level_requirements={
                ComplianceLevel.LEVEL_1: i <= 2,
                ComplianceLevel.LEVEL_2: i <= 4,
                ComplianceLevel.LEVEL_3: True,
            },
            weight=1.5,
        ))
    
    return standard


# ===============================================================================
# CIS BENCHMARKS DEFINITION
# ===============================================================================

def get_cis_benchmarks() -> StandardDefinition:
    """Get CIS Benchmarks standard definition."""
    standard = StandardDefinition(
        standard_id="CIS_BENCHMARKS",
        name="CIS Benchmarks",
        version="8.0",
        description="CIS Benchmarks are consensus-developed, security configuration best practices for various technology platforms",
        standard_type=StandardType.CIS_BENCHMARKS,
    )
    
    # Control 1: Inventory and Control of Enterprise Assets
    for i in range(1, 6):
        standard.add_control(StandardControl(
            control_id=f"1.{i}",
            name=f"Asset Inventory Control 1.{i}",
            description=f"Inventory and control of enterprise assets requirement 1.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Asset Management",
            keywords=["inventory", "asset", "hardware", "device", "hardware inventory", "authorized devices"],
            weight=1.0,
        ))
    
    # Control 2: Inventory and Control of Software Assets
    for i in range(1, 5):
        standard.add_control(StandardControl(
            control_id=f"2.{i}",
            name=f"Software Inventory Control 2.{i}",
            description=f"Inventory and control of software assets requirement 2.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Software Inventory",
            keywords=["software inventory", "unauthorized software", "application", "software inventory", "whitelisting"],
            weight=1.5,
        ))
    
    # Control 3: Data Protection
    for i in range(1, 15):
        standard.add_control(StandardControl(
            control_id=f"3.{i}",
            name=f"Data Protection Control 3.{i}",
            description=f"Data protection requirement 3.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Data Protection",
            keywords=["data protection", "sensitive data", "encryption", "data retention", "privacy"],
            weight=2.0,
        ))
    
    # Control 4: Secure Configuration
    for i in range(1, 9):
        standard.add_control(StandardControl(
            control_id=f"4.{i}",
            name=f"Secure Configuration Control 4.{i}",
            description=f"Secure configuration requirement 4.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Configuration Management",
            keywords=["secure configuration", "hardening", "default password", "security configuration"],
            weight=2.0,
        ))
    
    # Control 5: Account Management
    for i in range(1, 7):
        standard.add_control(StandardControl(
            control_id=f"5.{i}",
            name=f"Account Management Control 5.{i}",
            description=f"Account management requirement 5.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Access Control",
            keywords=["account management", "user account", "privileged access", "service account", "privileged account"],
            weight=2.5,
            critical=True,
        ))
    
    # Control 6: Access Control Management
    for i in range(1, 13):
        standard.add_control(StandardControl(
            control_id=f"6.{i}",
            name=f"Access Control Management 6.{i}",
            description=f"Access control management requirement 6.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Access Control",
            keywords=["access control", "least privilege", "need to know", "role-based access", "rbac"],
            weight=2.0,
        ))
    
    # Control 7: Continuous Vulnerability Management
    for i in range(1, 8):
        standard.add_control(StandardControl(
            control_id=f"7.{i}",
            name=f"Vulnerability Management Control 7.{i}",
            description=f"Continuous vulnerability management requirement 7.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Vulnerability Management",
            keywords=["vulnerability", "patch management", "cve", "remediation", "vulnerability scanning"],
            weight=2.5,
            critical=True,
        ))
    
    # Control 8: Audit Log Management
    for i in range(1, 13):
        standard.add_control(StandardControl(
            control_id=f"8.{i}",
            name=f"Audit Log Management Control 8.{i}",
            description=f"Audit log management requirement 8.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Audit Logging",
            keywords=["audit log", "logging", "log collection", "siem", "log integrity", "log retention"],
            weight=1.5,
        ))
    
    # Control 9: Email and Web Browser Protections
    for i in range(1, 5):
        standard.add_control(StandardControl(
            control_id=f"9.{i}",
            name=f"Email Protection Control 9.{i}",
            description=f"Email and web browser protections requirement 9.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Email Security",
            keywords=["email security", "phishing", "web browser", "url filtering", "email filtering"],
            weight=1.5,
        ))
    
    # Control 10: Malware Defenses
    for i in range(1, 7):
        standard.add_control(StandardControl(
            control_id=f"10.{i}",
            name=f"Malware Defense Control 10.{i}",
            description=f"Malware defenses requirement 10.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Malware Defense",
            keywords=["malware", "antivirus", "anti-malware", "endpoint protection", "ransomware"],
            weight=2.0,
        ))
    
    # Control 11: Data Recovery
    for i in range(1, 7):
        standard.add_control(StandardControl(
            control_id=f"11.{i}",
            name=f"Data Recovery Control 11.{i}",
            description=f"Data recovery requirement 11.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Data Recovery",
            keywords=["backup", "recovery", "backup testing", "disaster recovery", "business continuity"],
            weight=2.0,
        ))
    
    # Control 12: Network Infrastructure Management
    for i in range(1, 4):
        standard.add_control(StandardControl(
            control_id=f"12.{i}",
            name=f"Network Infrastructure Control 12.{i}",
            description=f"Network infrastructure management requirement 12.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Network Security",
            keywords=["network", "infrastructure", "network architecture", "segmentation"],
            weight=2.0,
        ))
    
    # Control 13: Network Monitoring and Defense
    for i in range(1, 17):
        standard.add_control(StandardControl(
            control_id=f"13.{i}",
            name=f"Network Defense Control 13.{i}",
            description=f"Network monitoring and defense requirement 13.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Network Defense",
            keywords=["network monitoring", "ids", "ips", "firewall", "network defense", "traffic filtering"],
            weight=2.0,
        ))
    
    # Control 14: Security Awareness and Skills Training
    for i in range(1, 10):
        standard.add_control(StandardControl(
            control_id=f"14.{i}",
            name=f"Security Training Control 14.{i}",
            description=f"Security awareness and skills training requirement 14.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Security Awareness",
            keywords=["training", "awareness", "phishing simulation", "security training"],
            weight=1.0,
        ))
    
    # Control 15: Service Provider Management
    for i in range(1, 7):
        standard.add_control(StandardControl(
            control_id=f"15.{i}",
            name=f"Service Provider Control 15.{i}",
            description=f"Service provider management requirement 15.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Third Party",
            keywords=["third party", "vendor", "service provider", "assessment"],
            weight=1.5,
        ))
    
    # Control 16: Application Software Security
    for i in range(1, 15):
        standard.add_control(StandardControl(
            control_id=f"16.{i}",
            name=f"Application Security Control 16.{i}",
            description=f"Application software security requirement 16.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Application Security",
            keywords=["application security", "sdlc", "secure development", "code review", "waf"],
            weight=2.0,
        ))
    
    # Control 17: Incident Response Management
    for i in range(1, 12):
        standard.add_control(StandardControl(
            control_id=f"17.{i}",
            name=f"Incident Response Control 17.{i}",
            description=f"Incident response management requirement 17.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Incident Response",
            keywords=["incident response", "ir plan", "playbook", "forensics", "breach notification"],
            weight=2.0,
        ))
    
    # Control 18: Penetration Testing
    for i in range(1, 6):
        standard.add_control(StandardControl(
            control_id=f"18.{i}",
            name=f"Penetration Testing Control 18.{i}",
            description=f"Penetration testing requirement 18.{i}",
            standard=StandardType.CIS_BENCHMARKS,
            category="Testing",
            keywords=["penetration testing", "red team", "vulnerability assessment", "security testing"],
            weight=1.5,
        ))
    
    return standard


# ===============================================================================
# NIST CYBERSECURITY FRAMEWORK DEFINITION
# ===============================================================================

def get_nist_csf() -> StandardDefinition:
    """Get NIST Cybersecurity Framework definition."""
    standard = StandardDefinition(
        standard_id="NIST_CSF_1.1",
        name="NIST Cybersecurity Framework",
        version="1.1",
        description="The NIST Cybersecurity Framework provides a policy framework of computer security guidance for how private sector organizations can assess and improve their ability to prevent, detect, and respond to cyber attacks",
        standard_type=StandardType.NIST_CSF,
    )
    
    # IDENTIFY Function
    identify_categories = [
        ("ID.AM", "Asset Management", 5),
        ("ID.BE", "Business Environment", 5),
        ("ID.GV", "Governance", 6),
        ("ID.RA", "Risk Assessment", 6),
        ("ID.RM", "Risk Management Strategy", 3),
        ("ID.SC", "Supply Chain Risk Management", 5),
    ]
    
    for category_prefix, category_name, count in identify_categories:
        for i in range(1, count + 1):
            standard.add_control(StandardControl(
                control_id=f"{category_prefix}-{i}",
                name=f"{category_name} {i}",
                description=f"NIST CSF {category_name} requirement {i}",
                standard=StandardType.NIST_CSF,
                category=category_name,
                nist_function=NistFunction.IDENTIFY,
                keywords=["identify", category_name.lower(), "asset", "risk", "governance"],
                weight=1.0,
            ))
    
    # PROTECT Function
    protect_categories = [
        ("PR.AC", "Identity Management and Access Control", 7),
        ("PR.AT", "Awareness and Training", 5),
        ("PR.DS", "Data Security", 8),
        ("PR.IP", "Information Protection Processes", 12),
        ("PR.MA", "Maintenance", 2),
        ("PR.PT", "Protective Technology", 5),
    ]
    
    for category_prefix, category_name, count in protect_categories:
        for i in range(1, count + 1):
            weight = 2.0 if category_prefix in ["PR.AC", "PR.DS", "PR.IP"] else 1.0
            standard.add_control(StandardControl(
                control_id=f"{category_prefix}-{i}",
                name=f"{category_name} {i}",
                description=f"NIST CSF {category_name} requirement {i}",
                standard=StandardType.NIST_CSF,
                category=category_name,
                nist_function=NistFunction.PROTECT,
                keywords=["protect", category_name.lower(), "access control", "data security", "backup"],
                weight=weight,
                critical=(category_prefix in ["PR.AC", "PR.DS"]),
            ))
    
    # DETECT Function
    detect_categories = [
        ("DE.AE", "Anomalies and Events", 5),
        ("DE.CM", "Security Continuous Monitoring", 7),
        ("DE.DP", "Detection Processes", 5),
    ]
    
    for category_prefix, category_name, count in detect_categories:
        for i in range(1, count + 1):
            standard.add_control(StandardControl(
                control_id=f"{category_prefix}-{i}",
                name=f"{category_name} {i}",
                description=f"NIST CSF {category_name} requirement {i}",
                standard=StandardType.NIST_CSF,
                category=category_name,
                nist_function=NistFunction.DETECT,
                keywords=["detect", "monitor", "anomaly", "event", "detection"],
                weight=1.5,
            ))
    
    # RESPOND Function
    respond_categories = [
        ("RS.AN", "Analysis", 5),
        ("RS.CO", "Communications", 5),
        ("RS.IM", "Improvement", 2),
        ("RS.MI", "Mitigation", 3),
        ("RS.RP", "Response Planning", 2),
    ]
    
    for category_prefix, category_name, count in respond_categories:
        for i in range(1, count + 1):
            standard.add_control(StandardControl(
                control_id=f"{category_prefix}-{i}",
                name=f"{category_name} {i}",
                description=f"NIST CSF {category_name} requirement {i}",
                standard=StandardType.NIST_CSF,
                category=category_name,
                nist_function=NistFunction.RESPOND,
                keywords=["respond", "incident", "response", "mitigation", "communication"],
                weight=1.5,
            ))
    
    # RECOVER Function
    recover_categories = [
        ("RC.RP", "Recovery Planning", 2),
        ("RC.IM", "Improvements", 2),
        ("RC.CO", "Communications", 3),
    ]
    
    for category_prefix, category_name, count in recover_categories:
        for i in range(1, count + 1):
            standard.add_control(StandardControl(
                control_id=f"{category_prefix}-{i}",
                name=f"{category_name} {i}",
                description=f"NIST CSF {category_name} requirement {i}",
                standard=StandardType.NIST_CSF,
                category=category_name,
                nist_function=NistFunction.RECOVER,
                keywords=["recover", "recovery", "business continuity", "bcp", "drp"],
                weight=1.0,
            ))
    
    return standard


# ===============================================================================
# STANDARDS LIBRARY
# ===============================================================================

class StandardsLibrary:
    """Library of all supported compliance standards."""
    
    def __init__(self):
        """Initialize the standards library."""
        self._standards: Dict[StandardType, StandardDefinition] = {}
        self._load_standards()
    
    def _load_standards(self) -> None:
        """Load all standard definitions."""
        self._standards[StandardType.OWASP_TOP_10] = get_owasp_top10_2021()
        self._standards[StandardType.OWASP_ASVS] = get_owasp_asvs_4_0()
        self._standards[StandardType.CIS_BENCHMARKS] = get_cis_benchmarks()
        self._standards[StandardType.NIST_CSF] = get_nist_csf()
    
    def get_standard(self, standard_type: StandardType) -> Optional[StandardDefinition]:
        """Get a standard definition by type."""
        return self._standards.get(standard_type)
    
    def get_all_standards(self) -> Dict[StandardType, StandardDefinition]:
        """Get all standard definitions."""
        return self._standards.copy()
    
    def get_control(self, standard_type: StandardType, control_id: str) -> Optional[StandardControl]:
        """Get a specific control from a standard."""
        standard = self._standards.get(standard_type)
        if standard:
            return standard.get_control(control_id)
        return None
    
    def find_controls_by_keyword(self, keyword: str) -> List[Tuple[StandardType, StandardControl]]:
        """Find controls across all standards by keyword."""
        keyword_lower = keyword.lower()
        results = []
        
        for standard_type, standard in self._standards.items():
            for control in standard.controls.values():
                if any(keyword_lower in kw.lower() for kw in control.keywords):
                    results.append((standard_type, control))
        
        return results


# Global instance
_standards_library = None

def get_standards_library() -> StandardsLibrary:
    """Get the global standards library instance."""
    global _standards_library
    if _standards_library is None:
        _standards_library = StandardsLibrary()
    return _standards_library
