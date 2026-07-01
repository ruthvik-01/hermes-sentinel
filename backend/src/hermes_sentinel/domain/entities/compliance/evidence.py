"""Compliance evidence entities."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any, Set
from uuid import UUID, uuid4


class EvidenceType(str, Enum):
    """Types of compliance evidence."""
    POLICY_DOCUMENT = "policy_document"
    CONFIGURATION = "configuration"
    SCAN_RESULTS = "scan_results"
    AUDIT_LOGS = "audit_logs"
    SCREENSHOT = "screenshot"
    INTERVIEW_NOTES = "interview_notes"
    SYSTEM_OUTPUT = "system_output"
    REVIEW_RECORD = "review_record"
    TRAINING_RECORD = "training_record"
    PROCEDURE_DOCUMENT = "procedure_document"
    ASSESSMENT_REPORT = "assessment_report"
    VULNERABILITY_SCAN = "vulnerability_scan"
    PENETRATION_TEST = "penetration_test"
    COMPLIANCE_REPORT = "compliance_report"


class EvidenceStatus(str, Enum):
    """Status of evidence."""
    PENDING = "pending"
    VALID = "valid"
    EXPIRED = "expired"
    SUPERCEDED = "superceded"
    INVALID = "invalid"


@dataclass
class EvidenceAttachment:
    """Attachment to compliance evidence."""
    id: UUID = field(default_factory=uuid4)
    filename: str = ""
    file_path: str = ""
    file_size: int = 0
    mime_type: str = ""
    checksum: str = ""
    uploaded_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "filename": self.filename,
            "file_size": self.file_size,
            "mime_type": self.mime_type,
            "uploaded_at": self.uploaded_at.isoformat() if isinstance(self.uploaded_at, datetime) else self.uploaded_at,
        }


@dataclass
class ComplianceEvidence:
    """
    Evidence supporting compliance for a control.
    
    Can be automated (scans) or manual (policies, procedures).
    """
    id: UUID = field(default_factory=uuid4)
    control_id: str = ""
    control_assessment_id: Optional[UUID] = None
    framework_id: Optional[UUID] = None
    
    # Evidence details
    evidence_type: EvidenceType = EvidenceType.SCAN_RESULTS
    title: str = ""
    description: str = ""
    
    # Content
    content: str = ""  # Text content or JSON serialized
    content_format: str = "text"  # text, json, markdown
    
    # Attachments
    attachments: List[EvidenceAttachment] = field(default_factory=list)
    
    # Source
    source_system: str = ""  # e.g., "nmap", "zap", "manual"
    source_reference: str = ""  # e.g., scan ID, document ID
    collected_by: str = ""
    
    # Timestamps
    collected_at: datetime = field(default_factory=datetime.utcnow)
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    
    # Status
    status: EvidenceStatus = EvidenceStatus.VALID
    
    # Automation
    auto_collected: bool = True
    collection_method: str = ""  # e.g., "api", "file_upload", "integration"
    
    # Metadata
    tags: Set[str] = field(default_factory=set)
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def is_valid(self) -> bool:
        """Check if evidence is currently valid."""
        if self.status != EvidenceStatus.VALID:
            return False
        
        now = datetime.utcnow()
        if self.valid_from and now < self.valid_from:
            return False
        if self.valid_until and now > self.valid_until:
            return False
        return True
    
    def add_attachment(self, attachment: EvidenceAttachment) -> None:
        """Add an attachment to this evidence."""
        self.attachments.append(attachment)
    
    def add_tag(self, tag: str) -> None:
        """Add a tag to this evidence."""
        self.tags.add(tag)
    
    def expire(self) -> None:
        """Mark evidence as expired."""
        self.status = EvidenceStatus.EXPIRED
        self.valid_until = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "control_id": self.control_id,
            "control_assessment_id": str(self.control_assessment_id) if self.control_assessment_id else None,
            "framework_id": str(self.framework_id) if self.framework_id else None,
            "evidence_type": self.evidence_type.value,
            "title": self.title,
            "description": self.description,
            "content": self.content,
            "content_format": self.content_format,
            "attachments": [a.to_dict() for a in self.attachments],
            "source_system": self.source_system,
            "source_reference": self.source_reference,
            "collected_by": self.collected_by,
            "collected_at": self.collected_at.isoformat() if isinstance(self.collected_at, datetime) else self.collected_at,
            "valid_from": self.valid_from.isoformat() if self.valid_from else None,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "status": self.status.value,
            "is_currently_valid": self.is_valid(),
            "auto_collected": self.auto_collected,
            "collection_method": self.collection_method,
            "tags": list(self.tags),
            "metadata": self.metadata,
        }


@dataclass
class EvidenceCollection:
    """Collection of evidence for compliance."""
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    
    # Scope
    framework_id: Optional[UUID] = None
    assessment_id: Optional[UUID] = None
    
    # Evidence items
    evidence_items: List[ComplianceEvidence] = field(default_factory=list)
    
    # Statistics
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    def add_evidence(self, evidence: ComplianceEvidence) -> None:
        """Add evidence to the collection."""
        self.evidence_items.append(evidence)
        self.updated_at = datetime.utcnow()
    
    def get_evidence_by_control(self, control_id: str) -> List[ComplianceEvidence]:
        """Get all evidence for a specific control."""
        return [e for e in self.evidence_items if e.control_id == control_id]
    
    def get_evidence_by_type(self, evidence_type: EvidenceType) -> List[ComplianceEvidence]:
        """Get all evidence of a specific type."""
        return [e for e in self.evidence_items if e.evidence_type == evidence_type]
    
    def get_valid_evidence(self) -> List[ComplianceEvidence]:
        """Get all currently valid evidence."""
        return [e for e in self.evidence_items if e.is_valid()]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "framework_id": str(self.framework_id) if self.framework_id else None,
            "assessment_id": str(self.assessment_id) if self.assessment_id else None,
            "evidence_count": len(self.evidence_items),
            "valid_evidence_count": len(self.get_valid_evidence()),
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            "updated_at": self.updated_at.isoformat() if isinstance(self.updated_at, datetime) else self.updated_at,
        }
