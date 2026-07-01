"""Control entity with requirements and compliance level tracking."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Dict, List, Optional, Set, Any
from uuid import UUID, uuid4


class ControlStatus(str, Enum):
    """Status of a control implementation."""
    NOT_IMPLEMENTED = "not_implemented"
    PARTIALLY_IMPLEMENTED = "partially_implemented"
    FULLY_IMPLEMENTED = "fully_implemented"
    EXCEEDS_REQUIREMENTS = "exceeds_requirements"
    NOT_APPLICABLE = "not_applicable"
    PENDING_REVIEW = "pending_review"


class ControlType(str, Enum):
    """Type of control."""
    PREVENTIVE = "preventive"
    DETECTIVE = "detective"
    CORRECTIVE = "corrective"
    COMPENSATING = "compensating"
    DETERRENT = "deterrent"
    RECOVERY = "recovery"
    PHYSICAL = "physical"
    TECHNICAL = "technical"
    ADMINISTRATIVE = "administrative"


class ImplementationComplexity(str, Enum):
    """Complexity of implementing a control."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    VERY_HIGH = "very_high"


class ControlLifecycle(str, Enum):
    """Lifecycle status of a control."""
    DRAFT = "draft"
    ACTIVE = "active"
    UNDER_REVIEW = "under_review"
    UPDATED = "updated"
    DEPRECATED = "deprecated"
    RETIRED = "retired"


@dataclass
class ControlImplementation:
    """Represents an implementation of a control by an entity."""
    implementation_id: UUID = field(default_factory=uuid4)
    control_id: str = ""
    entity_id: str = ""  # Organization, team, app, etc.
    entity_type: str = "organization"  # organization, team, application, etc.
    
    # Implementation status
    status: ControlStatus = ControlStatus.NOT_IMPLEMENTED
    implementation_level: int = 0  # 0-100 percentage
    
    # Technical details
    implemented_by: Optional[str] = None
    implementation_date: Optional[datetime] = None
    implementation_notes: str = ""
    
    # Evidence
    evidence_ids: List[UUID] = field(default_factory=list)
    evidence_summary: str = ""
    
    # Review
    last_reviewed: Optional[datetime] = None
    reviewed_by: Optional[str] = None
    review_notes: str = ""
    
    # Remediation tracking
    remediation_required: bool = False
    remediation_plan: str = ""
    planned_remediation_date: Optional[datetime] = None
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    def update_status(self, new_status: ControlStatus, notes: str = "") -> None:
        """Update implementation status."""
        self.status = new_status
        self.implementation_notes = notes
        self.updated_at = datetime.utcnow()
        
    def update_implementation_level(self, level: int) -> None:
        """Update implementation percentage."""
        self.implementation_level = max(0, min(level, 100))
        self.updated_at = datetime.utcnow()
        
        # Auto-update status based on level
        if self.implementation_level == 0:
            self.status = ControlStatus.NOT_IMPLEMENTED
        elif self.implementation_level < 100:
            self.status = ControlStatus.PARTIALLY_IMPLEMENTED
        elif self.implementation_level == 100:
            self.status = ControlStatus.FULLY_IMPLEMENTED
    
    def add_evidence(self, evidence_id: UUID) -> None:
        """Add evidence reference."""
        if evidence_id not in self.evidence_ids:
            self.evidence_ids.append(evidence_id)
    
    def complete_review(self, reviewer: str, notes: str = "") -> None:
        """Mark control as reviewed."""
        self.last_reviewed = datetime.utcnow()
        self.reviewed_by = reviewer
        self.review_notes = notes
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "implementation_id": str(self.implementation_id),
            "control_id": self.control_id,
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "status": self.status.value,
            "implementation_level": self.implementation_level,
            "implemented_by": self.implemented_by,
            "implementation_date": self.implementation_date.isoformat() if self.implementation_date else None,
            "implementation_notes": self.implementation_notes,
            "evidence_ids": [str(e) for e in self.evidence_ids],
            "evidence_summary": self.evidence_summary,
            "last_reviewed": self.last_reviewed.isoformat() if self.last_reviewed else None,
            "reviewed_by": self.reviewed_by,
            "review_notes": self.review_notes,
            "remediation_required": self.remediation_required,
            "remediation_plan": self.remediation_plan,
            "planned_remediation_date": self.planned_remediation_date.isoformat() if self.planned_remediation_date else None,
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            "updated_at": self.updated_at.isoformat() if isinstance(self.updated_at, datetime) else self.updated_at,
        }


@dataclass
class ControlRequirement:
    """Specific requirement within a control."""
    requirement_id: str
    description: str
    mandatory: bool = True
    test_procedure: str = ""
    expected_evidence: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    acceptable_alternatives: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "description": self.description,
            "mandatory": self.mandatory,
            "test_procedure": self.test_procedure,
            "expected_evidence": self.expected_evidence,
            "references": self.references,
            "acceptable_alternatives": self.acceptable_alternatives,
        }


@dataclass
class ComplianceControl:
    """
    A compliance control with requirements.
    
    Represents a single security control requirement with full lifecycle tracking.
    """
    control_id: str
    title: str
    description: str = ""
    
    # Classification
    control_type: ControlType = ControlType.TECHNICAL
    control_category: str = ""  # e.g., "access_control", "cryptography"
    framework_id: str = ""
    
    # Requirements
    requirements: List[ControlRequirement] = field(default_factory=list)
    objectives: List[str] = field(default_factory=list)
    
    # Implementation guidance
    implementation_guidance: str = ""
    implementation_complexity: ImplementationComplexity = ImplementationComplexity.MEDIUM
    estimated_implementation_effort: str = ""  # days or story points
    estimated_cost: Optional[float] = None
    
    # Testing
    testing_guidance: str = ""
    automated_testing_possible: bool = True
    
    # Mappings
    related_controls: List[str] = field(default_factory=list)
    mapped_cwes: List[str] = field(default_factory=list)
    mapped_nist_controls: List[str] = field(default_factory=list)
    mapped_owasp: List[str] = field(default_factory=list)
    
    # Evidence
    required_evidence_types: List[str] = field(default_factory=list)
    
    # Lifecycle
    lifecycle_status: ControlLifecycle = ControlLifecycle.ACTIVE
    version: str = "1.0"
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    # Metadata
    tags: Set[str] = field(default_factory=set)
    priority: int = 0  # 0-10, higher = more critical
    
    def add_requirement(self, requirement: ControlRequirement) -> None:
        """Add a requirement to this control."""
        self.requirements.append(requirement)
    
    def add_related_control(self, control_id: str) -> None:
        """Add a related control reference."""
        if control_id not in self.related_controls:
            self.related_controls.append(control_id)
    
    def add_tag(self, tag: str) -> None:
        """Add a tag to this control."""
        self.tags.add(tag)
    
    def get_mandatory_requirements(self) -> List[ControlRequirement]:
        """Get all mandatory requirements."""
        return [r for r in self.requirements if r.mandatory]
    
    def get_optional_requirements(self) -> List[ControlRequirement]:
        """Get all optional requirements."""
        return [r for r in self.requirements if not r.mandatory]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "description": self.description,
            "control_type": self.control_type.value,
            "control_category": self.control_category,
            "framework_id": self.framework_id,
            "requirements_count": len(self.requirements),
            "requirements": [r.to_dict() for r in self.requirements],
            "objectives": self.objectives,
            "implementation_guidance": self.implementation_guidance,
            "implementation_complexity": self.implementation_complexity.value,
            "estimated_implementation_effort": self.estimated_implementation_effort,
            "estimated_cost": self.estimated_cost,
            "testing_guidance": self.testing_guidance,
            "automated_testing_possible": self.automated_testing_possible,
            "related_controls": self.related_controls,
            "mapped_cwes": self.mapped_cwes,
            "mapped_nist_controls": self.mapped_nist_controls,
            "mapped_owasp": self.mapped_owasp,
            "required_evidence_types": self.required_evidence_types,
            "lifecycle_status": self.lifecycle_status.value,
            "version": self.version,
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            "updated_at": self.updated_at.isoformat() if isinstance(self.updated_at, datetime) else self.updated_at,
            "tags": list(self.tags),
            "priority": self.priority,
        }


@dataclass
class ControlLevel:
    """Represents a compliance level tier for controls."""
    level: int  # 1, 2, 3, etc.
    name: str
    description: str
    required_controls: List[str] = field(default_factory=list)
    
    def add_control(self, control_id: str) -> None:
        """Add a control to this level."""
        if control_id not in self.required_controls:
            self.required_controls.append(control_id)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level,
            "name": self.name,
            "description": self.description,
            "required_controls": self.required_controls,
            "control_count": len(self.required_controls),
        }


@dataclass
class ControlRepository:
    """Repository for managing compliance controls."""
    controls: Dict[str, ComplianceControl] = field(default_factory=dict)
    implementations: Dict[UUID, ControlImplementation] = field(default_factory=dict)
    levels: Dict[int, ControlLevel] = field(default_factory=dict)
    
    # Indexes
    by_framework: Dict[str, Set[str]] = field(default_factory=dict)
    by_category: Dict[str, Set[str]] = field(default_factory=dict)
    by_entity: Dict[str, Set[UUID]] = field(default_factory=dict)
    
    def add_control(self, control: ComplianceControl) -> None:
        """Add a control to the repository."""
        self.controls[control.control_id] = control
        
        # Update indexes
        if control.framework_id:
            if control.framework_id not in self.by_framework:
                self.by_framework[control.framework_id] = set()
            self.by_framework[control.framework_id].add(control.control_id)
        
        if control.control_category:
            if control.control_category not in self.by_category:
                self.by_category[control.control_category] = set()
            self.by_category[control.control_category].add(control.control_id)
    
    def get_control(self, control_id: str) -> Optional[ComplianceControl]:
        """Get a control by ID."""
        return self.controls.get(control_id)
    
    def get_controls_by_framework(self, framework_id: str) -> List[ComplianceControl]:
        """Get all controls for a framework."""
        control_ids = self.by_framework.get(framework_id, set())
        return [self.controls[cid] for cid in control_ids if cid in self.controls]
    
    def get_controls_by_category(self, category: str) -> List[ComplianceControl]:
        """Get all controls in a category."""
        control_ids = self.by_category.get(category, set())
        return [self.controls[cid] for cid in control_ids if cid in self.controls]
    
    def add_implementation(self, implementation: ControlImplementation) -> None:
        """Add an implementation record."""
        self.implementations[implementation.implementation_id] = implementation
        
        # Update entity index
        if implementation.entity_id:
            if implementation.entity_id not in self.by_entity:
                self.by_entity[implementation.entity_id] = set()
            self.by_entity[implementation.entity_id].add(implementation.implementation_id)
    
    def get_implementations_for_control(self, control_id: str) -> List[ControlImplementation]:
        """Get all implementations of a control."""
        return [impl for impl in self.implementations.values() if impl.control_id == control_id]
    
    def get_implementations_for_entity(self, entity_id: str) -> List[ControlImplementation]:
        """Get all implementations for an entity."""
        impl_ids = self.by_entity.get(entity_id, set())
        return [self.implementations[iid] for iid in impl_ids if iid in self.implementations]
    
    def get_compliance_level(self, entity_id: str, level: int) -> float:
        """Calculate compliance percentage for a specific level."""
        control_level = self.levels.get(level)
        if not control_level:
            return 0.0
        
        implementations = self.get_implementations_for_entity(entity_id)
        implemented = 0
        
        for impl in implementations:
            if impl.control_id in control_level.required_controls and impl.status in [
                ControlStatus.FULLY_IMPLEMENTED, ControlStatus.EXCEEDS_REQUIREMENTS
            ]:
                implemented += 1
        
        return (implemented / len(control_level.required_controls) * 100) if control_level.required_controls else 0.0
    
    def add_level(self, level: ControlLevel) -> None:
        """Add a compliance level."""
        self.levels[level.level] = level
    
    def search_controls(self, query: str) -> List[ComplianceControl]:
        """Search controls by title, description, or ID."""
        results = []
        query_lower = query.lower()
        
        for control in self.controls.values():
            if (query_lower in control.control_id.lower() or
                query_lower in control.title.lower() or
                query_lower in control.description.lower()):
                results.append(control)
        
        return results
