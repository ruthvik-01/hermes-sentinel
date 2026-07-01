"""Compliance Framework entities."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Dict, List, Optional, Set, Any
from uuid import UUID, uuid4


class FrameworkType(str, Enum):
    """Types of compliance frameworks."""
    PCI_DSS = "pci_dss"
    ISO_27001 = "iso27001"
    SOC_2 = "soc2"
    GDPR = "gdpr"
    HIPAA = "hipaa"
    NIST_800_53 = "nist_800_53"
    CUSTOM = "custom"


class ControlCategory(str, Enum):
    """Control categories."""
    ACCESS_CONTROL = "access_control"
    ASSET_MANAGEMENT = "asset_management"
    CRYPTOGRAPHY = "cryptography"
    PHYSICAL_SECURITY = "physical_security"
    OPERATIONS_SECURITY = "operations_securityn"
    COMMUNICATIONS_SECURITY = "communications_security"
    ACQUISITION = "acquisition"
    SUPPLIER_RELATIONSHIPS = "supplier_relationships"
    INCIDENT_MANAGEMENT = "incident_management"
    BUSINESS_CONTINUITY = "business_continuity"
    COMPLIANCE = "compliance"
    AUDIT_LOGGING = "audit_logging"
    DATA_PROTECTION = "data_protection"
    NETWORK_SECURITY = "network_security"
    SYSTEM_INTEGRITY = "system_integrity"


class ControlImplementationLevel(str, Enum):
    """Implementation level of a control."""
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


@dataclass
class MaturityLevel:
    """Maturity level definition for a framework."""
    level: int  # 1-5
    name: str
    description: str
    criteria: List[str] = field(default_factory=list)
    artifacts_required: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level,
            "name": self.name,
            "description": self.description,
            "criteria": self.criteria,
            "artifacts_required": self.artifacts_required,
        }


@dataclass
class ControlRequirement:
    """Specific requirement within a control."""
    requirement_id: str
    description: str
    test_procedure: str = ""
    expected_evidence: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "description": self.description,
            "test_procedure": self.test_procedure,
            "expected_evidence": self.expected_evidence,
            "references": self.references,
        }


@dataclass
class ComplianceControl:
    """
    A compliance control from a framework.
    
    Represents a single security control requirement.
    """
    control_id: str
    title: str
    description: str = ""
    category: ControlCategory = ControlCategory.ACCESS_CONTROL
    framework_type: FrameworkType = FrameworkType.CUSTOM
    
    # Control details
    requirements: List[ControlRequirement] = field(default_factory=list)
    objectives: List[str] = field(default_factory=list)
    implementation_guidance: str = ""
    testing_guidance: str = ""
    
    # Mapping
    related_controls: List[str] = field(default_factory=list)
    mapped_cwes: List[str] = field(default_factory=list)
    mapped_nist_controls: List[str] = field(default_factory=list)
    mapped_owasp: List[str] = field(default_factory=list)
    
    # Implementation levels
    applicable_levels: List[ControlImplementationLevel] = field(default_factory=lambda: [
        ControlImplementationLevel.LOW, ControlImplementationLevel.MODERATE, ControlImplementationLevel.HIGH
    ])
    
    # Evidence
    required_evidence_types: List[str] = field(default_factory=list)
    
    @property
    def full_control_id(self) -> str:
        """Return fully qualified control ID."""
        return f"{self.framework_type.value}.{self.control_id}"
    
    def add_requirement(self, requirement: ControlRequirement) -> None:
        """Add a requirement to this control."""
        self.requirements.append(requirement)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "full_control_id": self.full_control_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "framework_type": self.framework_type.value,
            "requirements": [r.to_dict() for r in self.requirements],
            "objectives": self.objectives,
            "implementation_guidance": self.implementation_guidance,
            "testing_guidance": self.testing_guidance,
            "related_controls": self.related_controls,
            "mapped_cwes": self.mapped_cwes,
            "mapped_nist_controls": self.mapped_nist_controls,
            "mapped_owasp": self.mapped_owasp,
            "applicable_levels": [l.value for l in self.applicable_levels],
            "required_evidence_types": self.required_evidence_types,
        }


@dataclass
class FrameworkVersion:
    """Version information for a framework."""
    version: str
    release_date: datetime
    description: str = ""
    deprecated: bool = False
    superseded_by: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "release_date": self.release_date.isoformat() if isinstance(self.release_date, datetime) else self.release_date,
            "description": self.description,
            "deprecated": self.deprecated,
            "superseded_by": self.superseded_by,
        }


@dataclass
class ComplianceFramework:
    """
    A compliance framework (e.g., PCI-DSS, ISO27001).
    
    Aggregates all controls and maturity levels.
    """
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    framework_type: FrameworkType = FrameworkType.CUSTOM
    version: Optional[str] = None
    
    # Framework metadata
    applicable_to: List[str] = field(default_factory=list)
    certification_period_months: int = 12
    audit_frequency_months: int = 12
    
    # Controls
    controls: Dict[str, ComplianceControl] = field(default_factory=dict)
    
    # Maturity model
    maturity_levels: Dict[int, MaturityLevel] = field(default_factory=dict)
    use_maturity_model: bool = False
    
    # Version history
    versions: List[FrameworkVersion] = field(default_factory=list)
    
    # Lifecycle
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    is_active: bool = True
    
    # Metadata
    tags: Set[str] = field(default_factory=set)
    custom_fields: Dict[str, Any] = field(default_factory=dict)
    
    def add_control(self, control: ComplianceControl) -> None:
        """Add a control to the framework."""
        control.framework_type = self.framework_type
        self.controls[control.control_id] = control
        self.updated_at = datetime.utcnow()
    
    def get_control(self, control_id: str) -> Optional[ComplianceControl]:
        """Get a control by ID."""
        return self.controls.get(control_id)
    
    def get_controls_by_category(self, category: ControlCategory) -> List[ComplianceControl]:
        """Get controls by category."""
        return [c for c in self.controls.values() if c.category == category]
    
    def add_maturity_level(self, level: MaturityLevel) -> None:
        """Add a maturity level."""
        self.maturity_levels[level.level] = level
    
    def get_maturity_level(self, level: int) -> Optional[MaturityLevel]:
        """Get maturity level by number."""
        return self.maturity_levels.get(level)
    
    def get_control_count(self) -> int:
        """Get total control count."""
        return len(self.controls)
    
    def get_requirement_count(self) -> int:
        """Get total requirement count across all controls."""
        return sum(len(c.requirements) for c in self.controls.values())
    
    def get_category_distribution(self) -> Dict[str, int]:
        """Get distribution of controls by category."""
        distribution = {}
        for control in self.controls.values():
            cat = control.category.value
            distribution[cat] = distribution.get(cat, 0) + 1
        return distribution
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "framework_type": self.framework_type.value,
            "version": self.version,
            "applicable_to": self.applicable_to,
            "certification_period_months": self.certification_period_months,
            "audit_frequency_months": self.audit_frequency_months,
            "control_count": self.get_control_count(),
            "requirement_count": self.get_requirement_count(),
            "category_distribution": self.get_category_distribution(),
            "use_maturity_model": self.use_maturity_model,
            "maturity_levels": {str(k): v.to_dict() for k, v in self.maturity_levels.items()},
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            "updated_at": self.updated_at.isoformat() if isinstance(self.updated_at, datetime) else self.updated_at,
            "is_active": self.is_active,
            "tags": list(self.tags),
        }
