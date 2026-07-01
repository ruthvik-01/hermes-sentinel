"""Compliance report entities."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any
from uuid import UUID, uuid4


class ReportType(str, Enum):
    """Types of compliance reports."""
    EXECUTIVE_SUMMARY = "executive_summary"
    DETAILED_ASSESSMENT = "detailed_assessment"
    GAP_ANALYSIS = "gap_analysis"
    CONTROL_MATRIX = "control_matrix"
    REMEDIATION_PLAN = "remediation_plan"
    EVIDENCE_SUMMARY = "evidence_summary"
    MATURITY_ASSESSMENT = "maturity_assessment"
    AUDIT_READY = "audit_ready"
    CUSTOM = "custom"


class ReportFormat(str, Enum):
    """Report output formats."""
    PDF = "pdf"
    DOCX = "docx"
    XLSX = "xlsx"
    HTML = "html"
    JSON = "json"
    MARKDOWN = "markdown"


@dataclass
class ComplianceScore:
    """
    Compliance scoring details.
    
    Provides breakdown of compliance metrics.
    """
    overall_score: float = 0.0  # 0-100
    implementation_score: float = 0.0  # 0-100
    effectiveness_score: float = 0.0  # 0-100
    maturity_score: float = 0.0  # 0-100
    
    # Category breakdown
    category_scores: Dict[str, float] = field(default_factory=dict)
    
    # Compliance level
    compliance_level: str = "initial"
    
    # Trends
    score_change_30d: float = 0.0
    score_change_90d: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_score": round(self.overall_score, 2),
            "implementation_score": round(self.implementation_score, 2),
            "effectiveness_score": round(self.effectiveness_score, 2),
            "maturity_score": round(self.maturity_score, 2),
            "category_scores": {k: round(v, 2) for k, v in self.category_scores.items()},
            "compliance_level": self.compliance_level,
            "score_change_30d": round(self.score_change_30d, 2),
            "score_change_90d": round(self.score_change_90d, 2),
        }


@dataclass
class ControlSummary:
    """Summary of a control for reporting."""
    control_id: str = ""
    control_name: str = ""
    control_category: str = ""
    
    status: str = ""
    maturity_level: int = 0
    evidence_count: int = 0
    
    findings_count: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    
    gap_severity: Optional[str] = None
    gap_description: str = ""
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "control_name": self.control_name,
            "control_category": self.control_category,
            "status": self.status,
            "maturity_level": self.maturity_level,
            "evidence_count": self.evidence_count,
            "findings_count": self.findings_count,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
            "gap_severity": self.gap_severity,
            "gap_description": self.gap_description,
        }


@dataclass
class GapSummary:
    """Summary of gaps for reporting."""
    total_gaps: int = 0
    critical_gaps: int = 0
    high_gaps: int = 0
    medium_gaps: int = 0
    low_gaps: int = 0
    
    # Category breakdown
    gaps_by_category: Dict[str, int] = field(default_factory=dict)
    gaps_by_control: Dict[str, int] = field(default_factory=dict)
    
    # Remediation
    open_gaps: int = 0
    in_progress_gaps: int = 0
    remediated_gaps: int = 0
    accepted_gaps: int = 0
    
    # Estimated effort
    total_remediation_effort: str = ""
    estimated_completion_date: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_gaps": self.total_gaps,
            "critical_gaps": self.critical_gaps,
            "high_gaps": self.high_gaps,
            "medium_gaps": self.medium_gaps,
            "low_gaps": self.low_gaps,
            "gaps_by_category": self.gaps_by_category,
            "gaps_by_control": self.gaps_by_control,
            "open_gaps": self.open_gaps,
            "in_progress_gaps": self.in_progress_gaps,
            "remediated_gaps": self.remediated_gaps,
            "accepted_gaps": self.accepted_gaps,
            "total_remediation_effort": self.total_remediation_effort,
            "estimated_completion_date": self.estimated_completion_date.isoformat() if self.estimated_completion_date else None,
        }


@dataclass
class ReportSection:
    """A section in a compliance report."""
    title: str = ""
    content: str = ""
    order: int = 0
    include_in_toc: bool = True
    
    # Optional data
    table_data: List[Dict] = field(default_factory=list)
    chart_data: Optional[Dict] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "order": self.order,
            "include_in_toc": self.include_in_toc,
            "content_length": len(self.content),
            "has_table": len(self.table_data) > 0,
            "has_chart": self.chart_data is not None,
        }


@dataclass
class ComplianceReport:
    """
    A compliance assessment report.
    
    Generated from assessment results.
    """
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    report_type: ReportType = ReportType.DETAILED_ASSESSMENT
    
    # Framework reference
    framework_id: UUID = field(default_factory=uuid4)
    framework_name: str = ""
    
    # Assessment reference
    assessment_id: UUID = field(default_factory=uuid4)
    assessment_name: str = ""
    
    # Report content
    executive_summary: str = ""
    sections: List[ReportSection] = field(default_factory=list)
    
    # Scores
    scores: ComplianceScore = field(default_factory=ComplianceScore)
    
    # Summaries
    control_summaries: List[ControlSummary] = field(default_factory=list)
    gap_summary: GapSummary = field(default_factory=GapSummary)
    
    # Statistics
    total_controls: int = 0
    compliant_controls: int = 0
    partial_controls: int = 0
    non_compliant_controls: int = 0
    not_applicable_controls: int = 0
    
    # Report metadata
    generated_by: str = ""
    generated_at: datetime = field(default_factory=datetime.utcnow)
    
    # Output
    formats_available: List[ReportFormat] = field(default_factory=list)
    file_paths: Dict[ReportFormat, str] = field(default_factory=dict)
    
    # Distribution
    distributed_to: List[str] = field(default_factory=list)
    
    def add_section(self, section: ReportSection) -> None:
        """Add a section to the report."""
        self.sections.append(section)
        self.sections.sort(key=lambda s: s.order)
    
    def calculate_compliance_percentage(self) -> float:
        """Calculate compliance percentage."""
        applicable = self.total_controls - self.not_applicable_controls
        if applicable == 0:
            return 0.0
        return (self.compliant_controls / applicable) * 100
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "report_type": self.report_type.value,
            "framework_id": str(self.framework_id),
            "framework_name": self.framework_name,
            "assessment_id": str(self.assessment_id),
            "assessment_name": self.assessment_name,
            "executive_summary": self.executive_summary,
            "sections_count": len(self.sections),
            "scores": self.scores.to_dict(),
            "gap_summary": self.gap_summary.to_dict(),
            "total_controls": self.total_controls,
            "compliant_controls": self.compliant_controls,
            "partial_controls": self.partial_controls,
            "non_compliant_controls": self.non_compliant_controls,
            "not_applicable_controls": self.not_applicable_controls,
            "compliance_percentage": round(self.calculate_compliance_percentage(), 2),
            "generated_by": self.generated_by,
            "generated_at": self.generated_at.isoformat() if isinstance(self.generated_at, datetime) else self.generated_at,
            "formats_available": [f.value for f in self.formats_available],
        }
