"""
Report Models - Data classes for report generation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from uuid import UUID, uuid4


class ReportType(str, Enum):
    """Types of reports available."""
    EXECUTIVE = "executive"
    TECHNICAL = "technical"
    EVIDENCE = "evidence"
    CLOUD_ARCHITECTURE = "cloud_architecture"
    ENGINEERING_ACTION_PLAN = "engineering_action_plan"
    COMPLIANCE = "compliance"
    RISK_REGISTER = "risk_register"


class ReportFormat(str, Enum):
    """Available export formats."""
    PDF = "pdf"
    HTML = "html"
    JSON = "json"


@dataclass
class BrandingConfig:
    """Custom branding configuration for reports."""
    company_name: str = "Hermes Sentinel Security"
    logo_path: Optional[str] = None
    logo_data: Optional[str] = None  # Base64 encoded logo
    primary_color: str = "#1E40AF"  # Blue
    secondary_color: str = "#64748B"  # Slate
    accent_color: str = "#10B981"  # Green
    warning_color: str = "#F59E0B"  # Amber
    danger_color: str = "#DC2626"  # Red
    success_color: str = "#10B981"  # Green
    header_text: Optional[str] = None
    footer_text: str = "© {year} Confidential Security Assessment Report"
    disclaimer: str = (
        "This report contains confidential security information. Authorized recipients only."
    )
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "company_name": self.company_name,
            "logo_path": self.logo_path,
            "logo_data": self.logo_data,
            "primary_color": self.primary_color,
            "secondary_color": self.secondary_color,
            "accent_color": self.accent_color,
            "warning_color": self.warning_color,
            "danger_color": self.danger_color,
            "success_color": self.success_color,
            "header_text": self.header_text,
            "footer_text": self.footer_text.format(year=datetime.utcnow().year),
            "disclaimer": self.disclaimer,
        }


@dataclass
class ReportSection:
    """Individual report section configuration."""
    section_type: str
    title: str
    enabled: bool = True
    order: int = 0
    include_evidence: bool = True
    include_screenshots: bool = True
    custom_content: Optional[str] = None
    max_items: Optional[int] = None


@dataclass
class CloudResource:
    """Cloud resource data for architecture reports."""
    resource_type: str
    resource_id: str
    name: str
    region: str
    service: str
    configuration: Dict[str, Any] = field(default_factory=dict)
    security_groups: List[str] = field(default_factory=list)
    tags: Dict[str, str] = field(default_factory=dict)
    risk_level: str = "low"
    findings: List[Dict[str, Any]] = field(default_factory=list)
    compliance_status: Dict[str, str] = field(default_factory=dict)


@dataclass
class NetworkSegment:
    """Network segment for architecture diagrams."""
    segment_id: str
    name: str
    cidr: str
    type: str  # public, private, isolated
    resources: List[CloudResource] = field(default_factory=list)
    route_tables: List[str] = field(default_factory=list)
    network_acls: List[str] = field(default_factory=list)


@dataclass
class ReportConfig:
    """Configuration for report generation."""
    report_type: ReportType = ReportType.TECHNICAL
    title: Optional[str] = None
    subtitle: Optional[str] = None
    do_score_obfuscation: bool = False
    branding: BrandingConfig = field(default_factory=BrandingConfig)
    sections: List[ReportSection] = field(default_factory=list)
    include_appendices: bool = True
    language: str = "en"
    classification_level: str = "confidential"
    
    def __post_init__(self):
        if not self.sections:
            self.sections = self._get_default_sections()
    
    def _get_default_sections(self) -> List[ReportSection]:
        """Get default sections based on report type."""
        sections_map = {
            ReportType.EXECUTIVE: [
                ReportSection("executive_summary", "Executive Summary", order=1, include_evidence=False),
                ReportSection("risk_overview", "Risk Overview", order=2, include_evidence=False),
                ReportSection("key_findings", "Key Findings", order=3, max_items=10),
                ReportSection("recommendations", "Recommendations", order=4, include_evidence=False),
                ReportSection("next_steps", "Next Steps", order=5, include_evidence=False),
            ],
            ReportType.TECHNICAL: [
                ReportSection("executive_summary", "Summary", order=1),
                ReportSection("methodology", "Methodology", order=2, include_evidence=False),
                ReportSection("findings", "Detailed Findings", order=3, include_evidence=True),
                ReportSection("risks", "Risk Analysis", order=4, include_evidence=False),
                ReportSection("evidence", "Evidence Documentation", order=5, include_evidence=True),
                ReportSection("recommendations", "Remediation Recommendations", order=6),
            ],
            ReportType.EVIDENCE: [
                ReportSection("evidence_summary", "Evidence Summary", order=1),
                ReportSection("evidence_details", "Detailed Evidence", order=2, include_evidence=True),
                ReportSection("screenshots", "Screenshots", order=3, include_screenshots=True),
                ReportSection("raw_data", "Raw Data", order=4),
                ReportSection("chain_of_custody", "Chain of Custody", order=5),
            ],
            ReportType.CLOUD_ARCHITECTURE: [
                ReportSection("architecture_overview", "Architecture Overview", order=1),
                ReportSection("network_topology", "Network Topology", order=2),
                ReportSection("security_groups", "Security Groups", order=3),
                ReportSection("iam_analysis", "IAM Analysis", order=4),
                ReportSection("compliance_mapping", "Compliance Mapping", order=5),
                ReportSection("risk_assessment", "Risk Assessment", order=6),
            ],
            ReportType.ENGINEERING_ACTION_PLAN: [
                ReportSection("plan_summary", "Plan Summary", order=1),
                ReportSection("stories", "Engineering Stories", order=2),
                ReportSection("dependencies", "Dependency Graph", order=3),
                ReportSection("timeline", "Timeline", order=4),
                ReportSection("resource_allocation", "Resource Allocation", order=5),
                ReportSection("validation_criteria", "Validation Criteria", order=6),
            ],
        }
        return sections_map.get(self.report_type, [])


@dataclass
class GeneratedReport:
    """Generated report result."""
    id: UUID = field(default_factory=uuid4)
    assessment_id: Optional[UUID] = None
    report_type: ReportType = ReportType.TECHNICAL
    format: ReportFormat = ReportFormat.PDF
    title: str = ""
    content: Union[str, bytes] = field(default_factory=str)
    metadata: Dict[str, Any] = field(default_factory=dict)
    file_path: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    file_size_bytes: int = 0
    generated_by: str = ""
    
    @property
    def is_binary(self) -> bool:
        """Check if report content is binary."""
        return isinstance(self.content, bytes)
    
    def get_download_filename(self) -> str:
        """Get filename for download."""
        timestamp = self.created_at.strftime("%Y%m%d_%H%M%S")
        safe_title = self.title.replace(" ", "_").lower()[:50]
        return f"{safe_title}_{timestamp}.{self.format.value}"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "id": str(self.id),
            "assessment_id": str(self.assessment_id) if self.assessment_id else None,
            "report_type": self.report_type.value,
            "format": self.format.value,
            "title": self.title,
            "metadata": self.metadata,
            "file_path": self.file_path,
            "created_at": self.created_at.isoformat(),
            "file_size_bytes": self.file_size_bytes,
            "generated_by": self.generated_by,
            "download_filename": self.get_download_filename(),
        }
