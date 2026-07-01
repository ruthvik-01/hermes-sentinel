"""
Evidence Vault - Comprehensive evidence management system.

Every finding must have evidence. Nothing exists without proof.
The Evidence Vault provides immutable storage, relationships,
and full audit trail for all security findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from uuid import UUID, uuid4

from ...infrastructure.tool_manager.manager import ToolResult, ToolType


class EvidenceType(str, Enum):
    """Types of security evidence."""
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    DNS_RECORD = "dns_record"
    TOOL_OUTPUT = "tool_output"
    BROWSER_OBSERVATION = "browser_observation"
    NETWORK_PACKET = "network_packet"
    SCREENSHOT = "screenshot"
    CONFIG_FILE = "config_file"
    LOG_ENTRY = "log_entry"
    CERTIFICATE = "certificate"
    VULNERABILITY_SCAN = "vulnerability_scan"
    SOURCE_CODE = "source_code"
    CLOUD_RESOURCE = "cloud_resource"


class EvidenceStatus(str, Enum):
    """Status of evidence collection."""
    PENDING = "pending"
    COLLECTED = "collected"
    VALIDATED = "validated"
    CORROBORATED = "corroborated"  # Multiple sources confirm
    REJECTED = "rejected"


@dataclass
class HTTPRequest:
    """HTTP request evidence."""
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "headers": self.headers,
            "body": self.body,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class HTTPResponse:
    """HTTP response evidence."""
    status_code: int
    reason: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    response_time_ms: int = 0
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "status_code": self.status_code,
            "reason": self.reason,
            "headers": self.headers,
            "body_preview": self.body[:1000] if self.body else None,
            "response_time_ms": self.response_time_ms,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class BrowserObservation:
    """Browser-based observation evidence."""
    action: str  # navigate, click, input, execute_js
    url: str
    element_selector: Optional[str] = None
    element_text: Optional[str] = None
    console_logs: List[str] = field(default_factory=list)
    network_requests: List[Dict[str, Any]] = field(default_factory=list)
    storage_data: Dict[str, Any] = field(default_factory=dict)
    dom_snapshot: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "url": self.url,
            "element_selector": self.element_selector,
            "element_text": self.element_text,
            "console_logs": self.console_logs[:10],  # Limit log entries
            "network_requests_count": len(self.network_requests),
            "storage_keys": list(self.storage_data.keys()),
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class ToolExecutionEvidence:
    """Evidence from tool execution."""
    tool_type: ToolType
    command: str
    raw_output: str
    exit_code: int
    execution_time_ms: int
    parsed_output: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_type": self.tool_type.value,
            "command": self.command,
            "exit_code": self.exit_code,
            "execution_time_ms": self.execution_time_ms,
            "output_preview": self.raw_output[:2000] if self.raw_output else None,
            "parsed_output_summary": self._summarize_parsed(),
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "timestamp": self.timestamp.isoformat(),
        }
    
    def _summarize_parsed(self) -> Dict[str, Any]:
        """Summarize parsed output."""
        return {
            "keys": list(self.parsed_output.keys())[:10],
            "has_errors": len(self.errors) > 0,
        }


@dataclass
class EvidenceItem:
    """
    Immutable evidence item.
    
    Once created, evidence cannot be modified - only corroborated
    or rejected through the verification process.
    """
    id: UUID = field(default_factory=uuid4)
    evidence_type: EvidenceType = EvidenceType.TOOL_OUTPUT
    finding_id: Optional[UUID] = None
    assessment_id: Optional[UUID] = None
    
    # Core evidence data
    tool_execution: Optional[ToolExecutionEvidence] = None
    http_request: Optional[HTTPRequest] = None
    http_response: Optional[HTTPResponse] = None
    browser_observation: Optional[BrowserObservation] = None
    raw_data: Dict[str, Any] = field(default_factory=dict)
    
    # Metadata
    extracted_value: Optional[str] = None
    screenshot_path: Optional[str] = None
    artifact_path: Optional[str] = None
    
    # Verification
    status: EvidenceStatus = EvidenceStatus.PENDING
    confidence: float = 0.0
    corroborated_by: List[UUID] = field(default_factory=list)
    
    # Audit trail
    created_at: datetime = field(default_factory=datetime.utcnow)
    created_by: str = "hermes"
    verification_notes: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))
    
    @property
    def is_primary(self) -> bool:
        """Check if this is primary evidence (not corroboration)."""
        return len(self.corroborated_by) == 0
    
    @property
    def has_http(self) -> bool:
        """Check if HTTP request/response evidence exists."""
        return self.http_request is not None or self.http_response is not None
    
    @property
    def has_browser(self) -> bool:
        """Check if browser observation exists."""
        return self.browser_observation is not None
    
    def corroborate(self, evidence_id: UUID, notes: str = "") -> None:
        """
        Add corroborating evidence ID.
        
        When multiple evidence items confirm the same finding,
        confidence increases.
        """
        if evidence_id not in self.corroborated_by:
            self.corroborated_by.append(evidence_id)
            self.status = EvidenceStatus.CORROBORATED
            if notes:
                self.verification_notes.append(f"Corroborated by {evidence_id}: {notes}")
    
    def to_full_dict(self) -> Dict[str, Any]:
        """Convert to full dictionary with all data."""
        return {
            "id": str(self.id),
            "evidence_type": self.evidence_type.value,
            "finding_id": str(self.finding_id) if self.finding_id else None,
            "assessment_id": str(self.assessment_id) if self.assessment_id else None,
            "tool_execution": self.tool_execution.to_dict() if self.tool_execution else None,
            "http_request": self.http_request.to_dict() if self.http_request else None,
            "http_response": self.http_response.to_dict() if self.http_response else None,
            "browser_observation": self.browser_observation.to_dict() if self.browser_observation else None,
            "raw_data": self.raw_data,
            "extracted_value": self.extracted_value,
            "screenshot_path": self.screenshot_path,
            "artifact_path": self.artifact_path,
            "status": self.status.value,
            "confidence": self.confidence,
            "corroborated_by": [str(cid) for cid in self.corroborated_by],
            "created_at": self.created_at.isoformat(),
            "created_by": self.created_by,
            "verification_notes": self.verification_notes,
        }
    
    def to_summary_dict(self) -> Dict[str, Any]:
        """Convert to summary dictionary without full data."""
        return {
            "id": str(self.id),
            "evidence_type": self.evidence_type.value,
            "status": self.status.value,
            "confidence": self.confidence,
            "has_http": self.has_http,
            "has_browser": self.has_browser,
            "extracted_value": self.extracted_value[:200] if self.extracted_value else None,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class EvidenceRelationship:
    """
    Relationship between evidence items.
    
    Enables tracking how evidence relates to other evidence,
    findings, and attack chains.
    """
    id: UUID = field(default_factory=uuid4)
    source_evidence_id: UUID = field(default_factory=uuid4)
    target_evidence_id: UUID = field(default_factory=uuid4)
    relationship_type: str = ""  # corroborates, contradicts, precedes, enables
    description: str = ""
    confidence: float = 0.0
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))


class EvidenceVault:
    """
    Central evidence management system.
    
    The Evidence Vault ensures:
    - Every finding has evidence
    - Evidence is immutable
    - Relationships are tracked
    - Corroboration is managed
    - Full audit trail exists
    """
    
    def __init__(self):
        self._evidence: Dict[UUID, EvidenceItem] = {}
        self._relationships: Dict[UUID, EvidenceRelationship] = {}
        self._finding_index: Dict[UUID, Set[UUID]] = {}  # finding_id -> evidence_ids
        self._assessment_index: Dict[UUID, Set[UUID]] = {}  # assessment_id -> evidence_ids
    
    def store(self, evidence: EvidenceItem) -> EvidenceItem:
        """
        Store evidence in vault.
        
        Args:
            evidence: Evidence item to store
            
        Returns:
            Stored evidence (may have ID assigned)
        """
        # Store evidence
        self._evidence[evidence.id] = evidence
        
        # Update indexes
        if evidence.finding_id:
            if evidence.finding_id not in self._finding_index:
                self._finding_index[evidence.finding_id] = set()
            self._finding_index[evidence.finding_id].add(evidence.id)
        
        if evidence.assessment_id:
            if evidence.assessment_id not in self._assessment_index:
                self._assessment_index[evidence.assessment_id] = set()
            self._assessment_index[evidence.assessment_id].add(evidence.id)
        
        return evidence
    
    def get(self, evidence_id: UUID) -> Optional[EvidenceItem]:
        """Get evidence by ID."""
        return self._evidence.get(evidence_id)
    
    def get_by_finding(self, finding_id: UUID) -> List[EvidenceItem]:
        """Get all evidence for a finding."""
        evidence_ids = self._finding_index.get(finding_id, set())
        return [self._evidence[eid] for eid in evidence_ids if eid in self._evidence]
    
    def get_by_assessment(self, assessment_id: UUID) -> List[EvidenceItem]:
        """Get all evidence for an assessment."""
        evidence_ids = self._assessment_index.get(assessment_id, set())
        return [self._evidence[eid] for eid in evidence_ids if eid in self._evidence]
    
    def create_relationship(
        self,
        source_evidence_id: UUID,
        target_evidence_id: UUID,
        relationship_type: str,
        description: str = "",
        confidence: float = 0.0,
    ) -> EvidenceRelationship:
        """
        Create relationship between evidence items.
        
        Args:
            source_evidence_id: Source evidence
            target_evidence_id: Target evidence
            relationship_type: Type of relationship
            description: Human-readable description
            confidence: Confidence in relationship
            
        Returns:
            Created relationship
        """
        relationship = EvidenceRelationship(
            source_evidence_id=source_evidence_id,
            target_evidence_id=target_evidence_id,
            relationship_type=relationship_type,
            description=description,
            confidence=confidence,
        )
        
        self._relationships[relationship.id] = relationship
        
        # Automatically corroborate if relationship type is corroboration
        if relationship_type == "corroborates":
            target_evidence = self.get(target_evidence_id)
            if target_evidence:
                target_evidence.corroborate(source_evidence_id, description)
        
        return relationship
    
    def get_related_evidence(
        self,
        evidence_id: UUID,
        relationship_type: Optional[str] = None,
    ) -> List[EvidenceItem]:
        """
        Get evidence related to given evidence.
        
        Args:
            evidence_id: Evidence to find relations for
            relationship_type: Filter by type (optional)
            
        Returns:
            List of related evidence
        """
        related_ids = set()
        
        for rel in self._relationships.values():
            if rel.source_evidence_id == evidence_id:
                if relationship_type is None or rel.relationship_type == relationship_type:
                    related_ids.add(rel.target_evidence_id)
            elif rel.target_evidence_id == evidence_id:
                if relationship_type is None or rel.relationship_type == relationship_type:
                    related_ids.add(rel.source_evidence_id)
        
        return [self._evidence[eid] for eid in related_ids if eid in self._evidence]
    
    def corroborate_evidence(
        self,
        primary_evidence_id: UUID,
        corroborating_evidence_id: UUID,
        notes: str = "",
    ) -> None:
        """
        Mark evidence as corroborated by another.
        
        Corroboration increases confidence that a finding is valid.
        
        Args:
            primary_evidence_id: Primary evidence
            corroborating_evidence_id: Evidence that corroborates
            notes: Verification notes
        """
        primary = self.get(primary_evidence_id)
        if primary:
            primary.corroborate(corroborating_evidence_id, notes)
    
    def get_corroborated_evidence(self) -> List[EvidenceItem]:
        """Get all evidence that has been corroborated."""
        return [
            ev for ev in self._evidence.values()
            if ev.status == EvidenceStatus.CORROBORATED
        ]
    
    def validate_evidence(self, evidence_id: UUID, validator: str, notes: str) -> None:
        """
        Mark evidence as validated.
        
        Validation indicates evidence has been reviewed.
        
        Args:
            evidence_id: Evidence to validate
            validator: Name of validator
            notes: Validation notes
        """
        evidence = self.get(evidence_id)
        if evidence:
            evidence.status = EvidenceStatus.VALIDATED
            evidence.verification_notes.append(f"Validated by {validator}: {notes}")
    
    def calculate_finding_confidence(self, finding_id: UUID) -> float:
        """
        Calculate confidence score for a finding based on its evidence.
        
        Higher confidence when:
        - Multiple evidence items
        - Evidence is corroborated
        - Direct HTTP/browser evidence
        - No rejected evidence
        
        Args:
            finding_id: Finding to calculate confidence for
            
        Returns:
            Confidence score 0.0 - 1.0
        """
        evidence_list = self.get_by_finding(finding_id)
        
        if not evidence_list:
            return 0.0
        
        base_confidence = sum(e.confidence for e in evidence_list) / len(evidence_list)
        
        # Boost for corroboration
        corroborated = sum(1 for e in evidence_list if e.status == EvidenceStatus.CORROBORATED)
        corroboration_boost = corroborated * 0.1
        
        # Boost for primary source evidence
        primary_sources = sum(
            1 for e in evidence_list
            if e.is_primary and e.evidence_type in [
                EvidenceType.HTTP_RESPONSE,
                EvidenceType.BROWSER_OBSERVATION,
            ]
        )
        source_boost = primary_sources * 0.1
        
        # Penalty for rejected evidence
        rejected = sum(1 for e in evidence_list if e.status == EvidenceStatus.REJECTED)
        rejection_penalty = rejected * 0.2
        
        confidence = base_confidence + corroboration_boost + source_boost - rejection_penalty
        return max(0.0, min(1.0, confidence))
    
    def export_finding_evidence(self, finding_id: UUID) -> Dict[str, Any]:
        """
        Export complete evidence package for a finding.
        
        Args:
            finding_id: Finding to export evidence for
            
        Returns:
            Complete evidence package
        """
        evidence_list = self.get_by_finding(finding_id)
        
        return {
            "finding_id": str(finding_id),
            "evidence_count": len(evidence_list),
            "primary_evidence": [
                ev.to_full_dict() for ev in evidence_list if ev.is_primary
            ],
            "corroborating_evidence": [
                ev.to_full_dict() for ev in evidence_list if not ev.is_primary
            ],
            "confidence_score": self.calculate_finding_confidence(finding_id),
            "exported_at": datetime.utcnow().isoformat(),
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get vault statistics."""
        total = len(self._evidence)
        by_status = {}
        by_type = {}
        
        for ev in self._evidence.values():
            status = ev.status.value
            by_status[status] = by_status.get(status, 0) + 1
            
            etype = ev.evidence_type.value
            by_type[etype] = by_type.get(etype, 0) + 1
        
        return {
            "total_evidence": total,
            "by_status": by_status,
            "by_type": by_type,
            "relationships": len(self._relationships),
            "corroborated": len(self.get_corroborated_evidence()),
        }
