"""Compliance Assessment entities."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any
from uuid import UUID, uuid4

from hermes_sentinel.domain.entities.risk.risk_entity import Risk
from hermes_sentinel.domain.entities.assessment import Finding


class ComplianceStatus(str, Enum):
    """Compliance status for controls."""
    NOT_ASSESSED = "not_assessed"
    COMPLIANT = "compliant"
    PARTIALLY_COMPLIANT = "partially_compliant"
    NON_COMPLIANT = "non_compliant"
    NOT_APPLICABLE = "not_applicable"
    EXCEPTION_GRANTED = "exception_granted"


class GapSeverity(str, Enum):
    """Severity of compliance gaps."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ControlAssessment:
    """
    Assessment of a single control.
    
    Tracks implementation status and evidence.
    """
    assessment_id: UUID
    control_id: str
    framework_id: UUID
    
    # Status
    status: ComplianceStatus = ComplianceStatus.NOT_ASSESSED
    previous_status: Optional[ComplianceStatus] = None
    
    # Maturity
    maturity_level: int = 0  # 0-5
    target_maturity_level: int = 3
    
    # Evidence
    evidence_ids: List[UUID] = field(default_factory=list)
    evidence_summary: str = ""
    
    # Justification
    implementation_notes: str = ""
    remediation_plan: str = ""
    exception_justification: str = ""
    
    # Scoring
    effectiveness_score: float = 0.0  # 0-100
    implementation_score: float = 0.0  # 0-100
    
    # Timestamps
    assessed_at: Optional[datetime] = None
    assessed_by: Optional[str] = None
    remediation_due_date: Optional[datetime] = None
    last_evidence_date: Optional[datetime] = None
    
    # Finding linkage
    related_finding_ids: List[UUID] = field(default_factory=list)
    related_risk_ids: List[UUID] = field(default_factory=list)
    
    def update_status(self, new_status: ComplianceStatus, notes: str = "") -> None:
        """Update control status."""
        self.previous_status = self.status
        self.status = new_status
        self.implementation_notes = notes
        self.assessed_at = datetime.utcnow()
    
    def add_evidence(self, evidence_id: UUID) -> None:
        """Add evidence to this assessment."""
        if evidence_id not in self.evidence_ids:
            self.evidence_ids.append(evidence_id)
            self.last_evidence_date = datetime.utcnow()
    
    def add_finding(self, finding_id: UUID) -> None:
        """Link a finding to this control."""
        if finding_id not in self.related_finding_ids:
            self.related_finding_ids.append(finding_id)
    
    def add_risk(self, risk_id: UUID) -> None:
        """Link a risk to this control."""
        if risk_id not in self.related_risk_ids:
            self.related_risk_ids.append(risk_id)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "assessment_id": str(self.assessment_id),
            "control_id": self.control_id,
            "framework_id": str(self.framework_id),
            "status": self.status.value,
            "previous_status": self.previous_status.value if self.previous_status else None,
            "maturity_level": self.maturity_level,
            "target_maturity_level": self.target_maturity_level,
            "evidence_ids": [str(e) for e in self.evidence_ids],
            "evidence_summary": self.evidence_summary,
            "implementation_notes": self.implementation_notes,
            "remediation_plan": self.remediation_plan,
            "effectiveness_score": self.effectiveness_score,
            "implementation_score": self.implementation_score,
            "assessed_at": self.assessed_at.isoformat() if self.assessed_at else None,
            "assessed_by": self.assessed_by,
            "remediation_due_date": self.remediation_due_date.isoformat() if self.remediation_due_date else None,
            "related_finding_ids": [str(f) for f in self.related_finding_ids],
            "related_risk_ids": [str(r) for r in self.related_risk_ids],
        }


@dataclass
class GapFinding:
    """
    A compliance gap finding.
    
    Links a security finding or risk to a compliance requirement.
    """
    id: UUID = field(default_factory=uuid4)
    control_assessment_id: Optional[UUID] = None
    control_id: str = ""
    framework_id: Optional[UUID] = None
    
    # Gap details
    title: str = ""
    description: str = ""
    requirement_id: str = ""
    requirement_description: str = ""
    gap_type: str = "control_deficiency"  # control_deficiency, policy_gap, implementation_gap
    
    # Severity
    severity: GapSeverity = GapSeverity.MEDIUM
    likelihood: float = 0.5
    business_impact: float = 0.5
    
    # Calculated score
    gap_score: float = 0.0  # 0-100, higher = worse
    
    # References
    security_finding_id: Optional[UUID] = None
    security_finding_title: str = ""
    risk_id: Optional[UUID] = None
    risk_title: str = ""
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    
    # Remediation
    remediation_priority: int = 0
    suggested_remediation: str = ""
    estimated_effort: str = "medium"  # low, medium, high
    estimated_cost: Optional[float] = None
    
    # Status
    status: str = "open"  # open, in_progress, remediated, accepted
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None
    
    def calculate_gap_score(self) -> float:
        """Calculate gap score based on severity and impact."""
        severity_weights = {
            GapSeverity.CRITICAL: 100,
            GapSeverity.HIGH: 75,
            GapSeverity.MEDIUM: 50,
            GapSeverity.LOW: 25,
            GapSeverity.INFO: 10,
        }
        
        base_score = severity_weights.get(self.severity, 50)
        impact_multiplier = 1.0 + (self.business_impact * 0.5)
        likelihood_multiplier = 1.0 + (self.likelihood * 0.3)
        
        self.gap_score = min(base_score * impact_multiplier * likelihood_multiplier, 100.0)
        return self.gap_score
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "control_assessment_id": str(self.control_assessment_id) if self.control_assessment_id else None,
            "control_id": self.control_id,
            "framework_id": str(self.framework_id) if self.framework_id else None,
            "title": self.title,
            "description": self.description,
            "requirement_id": self.requirement_id,
            "requirement_description": self.requirement_description,
            "gap_type": self.gap_type,
            "severity": self.severity.value,
            "likelihood": self.likelihood,
            "business_impact": self.business_impact,
            "gap_score": self.gap_score,
            "security_finding_id": str(self.security_finding_id) if self.security_finding_id else None,
            "security_finding_title": self.security_finding_title,
            "risk_id": str(self.risk_id) if self.risk_id else None,
            "risk_title": self.risk_title,
            "cwe_id": self.cwe_id,
            "owasp_category": self.owasp_category,
            "remediation_priority": self.remediation_priority,
            "suggested_remediation": self.suggested_remediation,
            "estimated_effort": self.estimated_effort,
            "estimated_cost": self.estimated_cost,
            "status": self.status,
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            "updated_at": self.updated_at.isoformat() if isinstance(self.updated_at, datetime) else self.updated_at,
        }


@dataclass
class ComplianceAssessment:
    """
    A compliance assessment against a framework.
    
    Contains assessments of all controls in the framework.
    """
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    
    # Framework reference
    framework_id: UUID = field(default_factory=uuid4)
    framework_name: str = ""
    
    # Scope
    scope_description: str = ""
    included_controls: Optional[List[str]] = None  # None = all controls
    excluded_controls: List[str] = field(default_factory=list)
    
    # Assessment details
    control_assessments: Dict[str, ControlAssessment] = field(default_factory=dict)
    gap_findings: List[GapFinding] = field(default_factory=list)
    
    # Status
    status: str = "draft"  # draft, in_progress, completed, archived
    
    # Scoring
    overall_compliance_score: float = 0.0
    maturity_score: float = 0.0
    implementation_coverage: float = 0.0
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    due_date: Optional[datetime] = None
    
    # Assignments
    assessor: Optional[str] = None
    reviewer: Optional[str] = None
    
    # Evidence
    evidence_collection_enabled: bool = True
    
    def add_control_assessment(self, assessment: ControlAssessment) -> None:
        """Add a control assessment."""
        self.control_assessments[assessment.control_id] = assessment
        self.updated_at = datetime.utcnow()
    
    def get_control_assessment(self, control_id: str) -> Optional[ControlAssessment]:
        """Get control assessment by control ID."""
        return self.control_assessments.get(control_id)
    
    def add_gap_finding(self, gap: GapFinding) -> None:
        """Add a gap finding to the assessment."""
        self.gap_findings.append(gap)
        self.updated_at = datetime.utcnow()
    
    def get_gaps_by_control(self, control_id: str) -> List[GapFinding]:
        """Get gap findings for a specific control."""
        return [g for g in self.gap_findings if g.control_id == control_id]
    
    def get_gaps_by_severity(self, severity: GapSeverity) -> List[GapFinding]:
        """Get gap findings by severity."""
        return [g for g in self.gap_findings if g.severity == severity]
    
    def calculate_compliance_score(self) -> float:
        """
        Calculate overall compliance score.
        
        Based on the percentage of controls that are compliant.
        """
        if not self.control_assessments:
            return 0.0
        
        total_weight = 0
        compliant_weight = 0
        
        for control_id, assessment in self.control_assessments.items():
            # Critical controls have higher weight
            weight = 1.0
            
            if assessment.status == ComplianceStatus.COMPLIANT:
                compliant_weight += weight
            elif assessment.status == ComplianceStatus.PARTIALLY_COMPLIANT:
                compliant_weight += weight * 0.5
            elif assessment.status == ComplianceStatus.NOT_APPLICABLE:
                # N/A controls don't count against the score
                continue
            
            total_weight += weight
        
        self.overall_compliance_score = (compliant_weight / total_weight * 100) if total_weight > 0 else 0.0
        return self.overall_compliance_score
    
    def calculate_maturity_score(self) -> float:
        """
        Calculate maturity score across all controls.
        """
        if not self.control_assessments:
            return 0.0
        
        total_maturity = sum(a.maturity_level for a in self.control_assessments.values())
        max_maturity = len(self.control_assessments) * 5  # Max is 5 per control
        
        self.maturity_score = (total_maturity / max_maturity * 100) if max_maturity > 0 else 0.0
        return self.maturity_score
    
    def get_status_summary(self) -> Dict[str, Any]:
        """Get summary of control statuses."""
        status_counts = {}
        for assessment in self.control_assessments.values():
            status = assessment.status.value
            status_counts[status] = status_counts.get(status, 0) + 1
        
        status_breakdown = {s.value: status_counts.get(s.value, 0) for s in ComplianceStatus}
        
        gap_by_severity = {}
        for gap in self.gap_findings:
            sev = gap.severity.value
            gap_by_severity[sev] = gap_by_severity.get(sev, 0) + 1
        
        return {
            "total_controls": len(self.control_assessments),
            "status_breakdown": status_breakdown,
            "gap_count": len(self.gap_findings),
            "gap_by_severity": gap_by_severity,
            "compliant_percentage": status_breakdown.get(ComplianceStatus.COMPLIANT.value, 0) / len(self.control_assessments) * 100 if self.control_assessments else 0,
        }
    
    def to_dict(self) -> Dict[str, Any]:
        summary = self.get_status_summary()
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "framework_id": str(self.framework_id),
            "framework_name": self.framework_name,
            "scope_description": self.scope_description,
            "status": self.status,
            "overall_compliance_score": self.calculate_compliance_score(),
            "maturity_score": self.calculate_maturity_score(),
            "implementation_coverage": self.implementation_coverage,
            "summary": summary,
            "control_count": len(self.control_assessments),
            "gap_count": len(self.gap_findings),
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            "updated_at": self.updated_at.isoformat() if isinstance(self.updated_at, datetime) else self.updated_at,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "due_date": self.due_date.isoformat() if self.due_date else None,
            "assessor": self.assessor,
            "reviewer": self.reviewer,
        }
