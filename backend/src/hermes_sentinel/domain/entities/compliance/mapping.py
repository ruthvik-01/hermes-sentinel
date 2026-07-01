"""Control mapping entities."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any, Set
from uuid import UUID, uuid4


class MappingType(str, Enum):
    """Type of control mapping."""
    DIRECT = "direct"
    INDIRECT = "indirect"
    PARTIAL = "partial"
    SUPPLEMENTAL = "supplemental"


class FindingRelevance(str, Enum):
    """Relevance of a finding to a control."""
    DIRECT_HIT = "direct_hit"
    RELATED = "related"
    POTENTIALLY_RELEVANT = "potentially_relevant"
    NOT_RELEVANT = "not_relevant"


@dataclass
class ControlMapping:
    """
    Maps a control to external references.
    
    Maps to other frameworks, standards, CWEs, etc.
    """
    id: UUID = field(default_factory=uuid4)
    control_id: str = ""
    source_framework: str = ""
    
    # Target mapping
    target_framework: str = ""
    target_control_id: str = ""
    target_control_name: str = ""
    
    mapping_type: MappingType = MappingType.DIRECT
    
    # Mapping details
    description: str = ""
    mapping_rationale: str = ""
    confidence: float = 1.0  # 0-1
    
    # Automation
    auto_mapped: bool = False
    mapping_algorithm: str = ""
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    created_by: Optional[str] = None
    reviewed_by: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "control_id": self.control_id,
            "source_framework": self.source_framework,
            "target_framework": self.target_framework,
            "target_control_id": self.target_control_id,
            "target_control_name": self.target_control_name,
            "mapping_type": self.mapping_type.value,
            "description": self.description,
            "mapping_rationale": self.mapping_rationale,
            "confidence": self.confidence,
            "auto_mapped": self.auto_mapped,
            "mapping_algorithm": self.mapping_algorithm,
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            "updated_at": self.updated_at.isoformat() if isinstance(self.updated_at, datetime) else self.updated_at,
        }


@dataclass
class FindingMapping:
    """
    Maps a security finding to compliance controls.
    
    Used for automatic gap identification.
    """
    id: UUID = field(default_factory=uuid4)
    finding_id: UUID = field(default_factory=uuid4)
    finding_title: str = ""
    
    # Control reference
    framework_id: UUID = field(default_factory=uuid4)
    framework_name: str = ""
    control_id: str = ""
    requirement_id: Optional[str] = None
    
    # Mapping details
    relevance: FindingRelevance = FindingRelevance.RELATED
    relevance_score: float = 0.5  # 0-1
    
    # Automated mapping
    auto_mapped: bool = True
    mapping_rules_applied: List[str] = field(default_factory=list)
    
    # CWE/OWASP matching
    cwe_ids: List[str] = field(default_factory=list)
    owasp_categories: List[str] = field(default_factory=list)
    
    # Status
    confirmed: bool = False
    confirmed_by: Optional[str] = None
    confirmed_at: Optional[datetime] = None
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "finding_id": str(self.finding_id),
            "finding_title": self.finding_title,
            "framework_id": str(self.framework_id),
            "framework_name": self.framework_name,
            "control_id": self.control_id,
            "requirement_id": self.requirement_id,
            "relevance": self.relevance.value,
            "relevance_score": self.relevance_score,
            "auto_mapped": self.auto_mapped,
            "mapping_rules_applied": self.mapping_rules_applied,
            "cwe_ids": self.cwe_ids,
            "owasp_categories": self.owasp_categories,
            "confirmed": self.confirmed,
            "confirmed_by": self.confirmed_by,
            "confirmed_at": self.confirmed_at.isoformat() if self.confirmed_at else None,
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
        }


@dataclass
class ControlMappingRepository:
    """Repository for managing control mappings."""
    mappings: Dict[UUID, ControlMapping] = field(default_factory=dict)
    finding_mappings: Dict[UUID, FindingMapping] = field(default_factory=dict)
    
    # Indexes
    by_control: Dict[str, Set[UUID]] = field(default_factory=dict)
    by_framework: Dict[str, Set[UUID]] = field(default_factory=dict)
    by_finding: Dict[UUID, Set[UUID]] = field(default_factory=dict)
    
    def add_mapping(self, mapping: ControlMapping) -> None:
        """Add a control mapping."""
        self.mappings[mapping.id] = mapping
        
        # Update indexes
        key = f"{mapping.source_framework}:{mapping.control_id}"
        if key not in self.by_control:
            self.by_control[key] = set()
        self.by_control[key].add(mapping.id)
        
        if mapping.target_framework not in self.by_framework:
            self.by_framework[mapping.target_framework] = set()
        self.by_framework[mapping.target_framework].add(mapping.id)
    
    def get_mappings_for_control(self, framework: str, control_id: str) -> List[ControlMapping]:
        """Get all mappings for a control."""
        key = f"{framework}:{control_id}"
        mapping_ids = self.by_control.get(key, set())
        return [self.mappings[mid] for mid in mapping_ids]
    
    def get_mappings_to_framework(self, framework: str) -> List[ControlMapping]:
        """Get all mappings to a target framework."""
        mapping_ids = self.by_framework.get(framework, set())
        return [self.mappings[mid] for mid in mapping_ids]
    
    def add_finding_mapping(self, mapping: FindingMapping) -> None:
        """Add a finding mapping."""
        self.finding_mappings[mapping.id] = mapping
        
        # Update index
        if mapping.finding_id not in self.by_finding:
            self.by_finding[mapping.finding_id] = set()
        self.by_finding[mapping.finding_id].add(mapping.id)
    
    def get_mappings_for_finding(self, finding_id: UUID) -> List[FindingMapping]:
        """Get all control mappings for a finding."""
        mapping_ids = self.by_finding.get(finding_id, set())
        return [self.finding_mappings[mid] for mid in mapping_ids]
    
    def get_unconfirmed_mappings(self) -> List[FindingMapping]:
        """Get all unconfirmed finding mappings."""
        return [m for m in self.finding_mappings.values() if not m.confirmed]
