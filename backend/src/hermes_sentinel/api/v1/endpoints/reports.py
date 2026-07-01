"""
Reports API Endpoints - Report generation and management.

Provides endpoints for:
- Generating reports in multiple formats
- Downloading reports
- Managing report templates
- Report builder operations
"""

from datetime import datetime
from typing import List, Optional
from uuid import UUID
import json
import base64
from io import BytesIO

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    status,
    UploadFile,
    File,
)
from fastapi.responses import StreamingResponse, JSONResponse
from pydantic import BaseModel, Field

from ...domain.entities.assessment import (
    Assessment,
    AssessmentType,
    Finding,
    SeverityLevel,
    Team,
)
from ...infrastructure.reporting.report_generator import (
    ReportGenerator,
    ReportConfig,
    ReportType,
    ReportFormat,
    BrandingConfig,
    GeneratedReport,
    ReportSection,
)

router = APIRouter()


# Request/Response Schemas
class ReportSectionConfig(BaseModel):
    """Configuration for a report section."""
    section_type: str = Field(..., description="Type of section (findings, risks, etc.)")
    title: str = Field(..., description="Section title")
    enabled: bool = Field(default=True, description="Whether section is included")
    order: int = Field(default=0, description="Section order in report")
    include_evidence: bool = Field(default=True, description="Include evidence in section")
    include_screenshots: bool = Field(default=True, description="Include screenshots")
    custom_content: Optional[str] = Field(default=None, description="Custom content HTML/markdown")
    max_items: Optional[int] = Field(default=None, description="Max items to include")


class BrandingConfigRequest(BaseModel):
    """Custom branding configuration."""
    company_name: str = Field(default="Hermes Sentinel Security")
    primary_color: str = Field(default="#1E40AF")
    secondary_color: str = Field(default="#64748B")
    accent_color: str = Field(default="#10B981")
    header_text: Optional[str] = Field(default=None)
    footer_text: str = Field(default="© {year} Confidential Security Assessment Report")
    disclaimer: str = Field(
        default="This report contains confidential security information. Authorized recipients only."
    )


class ReportGenerationRequest(BaseModel):
    """Request to generate a report."""
    report_type: ReportType = Field(default=ReportType.TECHNICAL)
    format: ReportFormat = Field(default=ReportFormat.PDF)
    title: Optional[str] = Field(default=None, description="Report title")
    subtitle: Optional[str] = Field(default=None)
    include_evidence: bool = Field(default=True)
    include_screenshots: bool = Field(default=True)
    do_score_obfuscation: bool = Field(default=False, description="Hide specific scores for executives")
    classification_level: str = Field(default="confidential", pattern="^(public|internal|confidential|secret)$")
    language: str = Field(default="en")
    branding: Optional[BrandingConfigRequest] = Field(default=None)
    sections: Optional[List[ReportSectionConfig]] = Field(default=None)


class ReportGenerationResponse(BaseModel):
    """Response from report generation."""
    report_id: str
    report_type: ReportType
    format: ReportFormat
    title: str
    file_size_bytes: int
    created_at: datetime
    download_url: str


class ReportTemplateInfo(BaseModel):
    """Report template information."""
    id: str
    name: str
    description: str
    report_type: ReportType
    default_sections: List[ReportSectionConfig]
    preview_image_url: Optional[str] = None


class ReportListItem(BaseModel):
    """Report list item."""
    id: str
    assessment_id: str
    report_type: ReportType
    format: ReportFormat
    title: str
    file_size_bytes: int
    created_at: datetime
    created_by: str


class RiskRegisterExportRequest(BaseModel):
    """Request to export risk register."""
    format: ReportFormat = Field(default=ReportFormat.PDF)
    include_mitigated: bool = Field(default=False)
    include_closed: bool = Field(default=False)
    group_by: Optional[str] = Field(default=None, description="Group by severity, category, status")


class ExecutiveSummaryResponse(BaseModel):
    """Executive summary response."""
    assessment_id: str
    generated_at: datetime
    overall_risk: str
    risk_description: str
    security_score: int
    findings_summary: dict
    key_takeaways: List[str]
    ai_insights: Optional[dict] = None
    ai_insight_html: Optional[str] = None


# In-memory storage for generated reports (replace with database in production)
_generated_reports: List[GeneratedReport] = []


def _get_report_generator() -> ReportGenerator:
    """Get report generator instance."""
    # TODO: Inject AI service when available
    return ReportGenerator(ai_service=None)


def _build_report_config(request: ReportGenerationRequest) -> ReportConfig:
    """Build ReportConfig from request."""
    branding = BrandingConfig()
    if request.branding:
        branding = BrandingConfig(
            company_name=request.branding.company_name,
            primary_color=request.branding.primary_color,
            secondary_color=request.branding.secondary_color,
            accent_color=request.branding.accent_color,
            header_text=request.branding.header_text,
            footer_text=request.branding.footer_text,
            disclaimer=request.branding.disclaimer,
        )
    
    sections = []
    if request.sections:
        sections = [
            ReportSection(
                section_type=s.section_type,
                title=s.title,
                enabled=s.enabled,
                order=s.order,
                include_evidence=s.include_evidence,
                include_screenshots=s.include_screenshots,
                custom_content=s.custom_content,
                max_items=s.max_items,
            )
            for s in request.sections
        ]
    
    return ReportConfig(
        report_type=request.report_type,
        title=request.title,
        subtitle=request.subtitle,
        do_score_obfuscation=request.do_score_obfuscation,
        branding=branding,
        sections=sections,
        include_appendices=True,
        language=request.language,
        classification_level=request.classification_level,
    )


@router.post(
    "/assessments/{assessment_id}/generate",
    response_model=ReportGenerationResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def generate_report(
    assessment_id: UUID,
    request: ReportGenerationRequest,
    current_user: str = "current_user",  # TODO: Get from auth
):
    """
    Generate a report for an assessment.
    
    Supports multiple formats: PDF, HTML, DOCX, Markdown, JSON
    """
    # Mock assessment for demonstration
    assessment = Assessment(
        target="https://example.com",
        assessment_types=[AssessmentType.WEB_SECURITY, AssessmentType.API_SECURITY],
        created_by=current_user,
        name="Demo Assessment",
    )
    
    # Add mock findings
    assessment.add_finding(
        Finding(
            assessment_id=assessment.id,
            title="SQL Injection Vulnerability",
            description="A SQL injection vulnerability was found in the login endpoint...",
            severity=SeverityLevel.CRITICAL,
            confidence=0.95,
            affected_team=Team.BACKEND,
            finding_type="injection",
            cwe_id="CWE-89",
        )
    )
    
    assessment.add_finding(
        Finding(
            assessment_id=assessment.id,
            title="Missing Security Headers",
            description="Several HTTP security headers are missing...",
            severity=SeverityLevel.MEDIUM,
            confidence=0.85,
            affected_team=Team.API,
            finding_type="configuration",
            cwe_id="CWE-693",
        )
    )
    
    # Generate report
    generator = _get_report_generator()
    config = _build_report_config(request)
    
    report = await generator.generate_report(
        assessment=assessment,
        config=config,
        format=request.format,
        generated_by=current_user,
    )
    
    # Store report (in production, save to database/blob storage)
    _generated_reports.append(report)
    
    return ReportGenerationResponse(
        report_id=str(report.id),
        report_type=report.report_type,
        format=report.format,
        title=report.title,
        file_size_bytes=report.file_size_bytes,
        created_at=report.created_at,
        download_url=f"/api/v1/reports/{report.id}/download",
    )


@router.get("/{report_id}/download")
async def download_report(
    report_id: UUID,
    current_user: str = "current_user",
):
    """Download a generated report."""
    report = next((r for r in _generated_reports if r.id == report_id), None)
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )
    
    filename = report.get_download_filename()
    content_type_map = {
        ReportFormat.PDF: "application/pdf",
        ReportFormat.HTML: "text/html",
        ReportFormat.DOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ReportFormat.MARKDOWN: "text/markdown",
        ReportFormat.JSON: "application/json",
    }
    
    content = report.content
    if isinstance(content, str):
        content = content.encode('utf-8')
    
    return StreamingResponse(
        BytesIO(content),
        media_type=content_type_map.get(report.format, "application/octet-stream"),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post(
    "/assessments/{assessment_id}/executive-summary",
    response_model=ExecutiveSummaryResponse,
)
async def get_executive_summary(
    assessment_id: UUID,
    include_ai: bool = Query(default=False, description="Include AI-powered insights"),
    current_user: str = "current_user",
):
    """Get executive summary for an assessment."""
    # Mock assessment
    assessment = Assessment(
        target="https://example.com",
        assessment_types=[AssessmentType.WEB_SECURITY],
        created_by=current_user,
        name="Demo Assessment",
    )
    
    assessment.add_finding(
        Finding(
            assessment_id=assessment.id,
            title="Critical Vulnerability",
            description="Description...",
            severity=SeverityLevel.CRITICAL,
            confidence=0.95,
            affected_team=Team.BACKEND,
            finding_type="injection",
        )
    )
    
    generator = _get_report_generator()
    
    report = await generator.generate_executive_summary(
        assessment=assessment,
        format=ReportFormat.JSON,
    )
    
    # Parse the generated content to extract summary
    try:
        data = json.loads(report.content) if isinstance(report.content, str) else {}
    except:
        data = {}
    
    exec_summary = None
    for section in data.get("sections", []):
        if section.get("type") == "executive_summary":
            exec_summary = section.get("content", {})
            break
    
    if not exec_summary:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to generate executive summary",
        )
    
    ai_insights = data.get("ai_insights", {}) if include_ai else None
    
    return ExecutiveSummaryResponse(
        assessment_id=str(assessment_id),
        generated_at=report.created_at,
        overall_risk=exec_summary.get("overall_risk", "Unknown"),
        risk_description=exec_summary.get("risk_description", ""),
        security_score=exec_summary.get("security_score", 0),
        findings_summary=exec_summary.get("findings_summary", {}),
        key_takeaways=exec_summary.get("key_takeaways", []),
        ai_insights=ai_insights,
        ai_insight_html=ai_insights.get("executive_summary") if ai_insights else None,
    )


@router.post("/assessments/{assessment_id}/risk-register")
async def export_risk_register(
    assessment_id: UUID,
    request: RiskRegisterExportRequest,
    current_user: str = "current_user",
):
    """Export risk register for an assessment."""
    # Generate risk register report
    assessment = Assessment(
        target="https://example.com",
        assessment_types=[AssessmentType.RISK_ASSESSMENT],
        created_by=current_user,
    )
    
    generator = _get_report_generator()
    config = ReportConfig(
        report_type=ReportType.RISK_REGISTER,
        title=f"Risk Register - {assessment.name}",
    )
    
    report = await generator.generate_report(
        assessment=assessment,
        config=config,
        format=request.format,
        generated_by=current_user,
    )
    
    filename = report.get_download_filename()
    content_type = {
        ReportFormat.PDF: "application/pdf",
        ReportFormat.HTML: "text/html",
        ReportFormat.DOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ReportFormat.JSON: "application/json",
    }.get(request.format, "application/octet-stream")
    
    content = report.content
    if isinstance(content, str):
        content = content.encode('utf-8')
    
    return StreamingResponse(
        BytesIO(content),
        media_type=content_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/assessments/{assessment_id}/list", response_model=List[ReportListItem])
async def list_assessment_reports(
    assessment_id: UUID,
    current_user: str = "current_user",
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=1000),
):
    """List all reports for an assessment."""
    reports = [
        r for r in _generated_reports
        if r.assessment_id == assessment_id
    ][skip:skip + limit]
    
    return [
        ReportListItem(
            id=str(r.id),
            assessment_id=str(r.assessment_id) if r.assessment_id else "",
            report_type=r.report_type,
            format=r.format,
            title=r.title,
            file_size_bytes=r.file_size_bytes,
            created_at=r.created_at,
            created_by=r.generated_by,
        )
        for r in reports
    ]


@router.get("/templates", response_model=List[ReportTemplateInfo])
async def list_report_templates(
    report_type: Optional[ReportType] = None,
):
    """List available report templates."""
    templates = [
        ReportTemplateInfo(
            id="executive-default",
            name="Executive Summary",
            description="High-level overview for executives and stakeholders",
            report_type=ReportType.EXECUTIVE,
            default_sections=[
                ReportSectionConfig(
                    section_type="executive_summary",
                    title="Executive Summary",
                    enabled=True,
                    order=1,
                    include_evidence=False,
                ),
                ReportSectionConfig(
                    section_type="risk_overview",
                    title="Risk Overview",
                    enabled=True,
                    order=2,
                    include_evidence=False,
                ),
                ReportSectionConfig(
                    section_type="key_findings",
                    title="Key Findings",
                    enabled=True,
                    order=3,
                    include_evidence=True,
                    max_items=10,
                ),
            ],
        ),
        ReportTemplateInfo(
            id="technical-default",
            name="Technical Report",
            description="Detailed technical findings for security teams",
            report_type=ReportType.TECHNICAL,
            default_sections=[
                ReportSectionConfig(
                    section_type="executive_summary",
                    title="Summary",
                    enabled=True,
                    order=1,
                ),
                ReportSectionConfig(
                    section_type="methodology",
                    title="Methodology",
                    enabled=True,
                    order=2,
                ),
                ReportSectionConfig(
                    section_type="findings",
                    title="Detailed Findings",
                    enabled=True,
                    order=3,
                    include_evidence=True,
                    include_screenshots=True,
                ),
                ReportSectionConfig(
                    section_type="recommendations",
                    title="Remediation Recommendations",
                    enabled=True,
                    order=4,
                ),
            ],
        ),
        ReportTemplateInfo(
            id="risk-register",
            name="Risk Register",
            description="Comprehensive risk register with treatment plans",
            report_type=ReportType.RISK_REGISTER,
            default_sections=[
                ReportSectionConfig(
                    section_type="risk_summary",
                    title="Risk Summary",
                    enabled=True,
                    order=1,
                ),
                ReportSectionConfig(
                    section_type="risk_matrix",
                    title="Risk Matrix",
                    enabled=True,
                    order=2,
                ),
                ReportSectionConfig(
                    section_type="risk_details",
                    title="Detailed Risk Register",
                    enabled=True,
                    order=3,
                ),
            ],
        ),
        ReportTemplateInfo(
            id="compliance-sox",
            name="SOX Compliance Report",
            description="Sarbanes-Oxley compliance assessment report",
            report_type=ReportType.COMPLIANCE,
            default_sections=[
                ReportSectionConfig(
                    section_type="executive_summary",
                    title="Executive Summary",
                    enabled=True,
                    order=1,
                ),
                ReportSectionConfig(
                    section_type="compliance_summary",
                    title="Compliance Summary",
                    enabled=True,
                    order=2,
                ),
            ],
        ),
    ]
    
    if report_type:
        templates = [t for t in templates if t.report_type == report_type]
    
    return templates


@router.post("/assessments/{assessment_id}/preview")
async def preview_report(
    assessment_id: UUID,
    request: ReportGenerationRequest,
    current_user: str = "current_user",
):
    """
    Generate a preview of a report.
    
    Returns HTML preview that can be displayed in the browser.
    """
    assessment = Assessment(
        target="https://example.com",
        assessment_types=[AssessmentType.WEB_SECURITY],
        created_by=current_user,
        name="Demo Assessment",
    )
    
    generator = _get_report_generator()
    config = _build_report_config(request)
    
    report = await generator.generate_report(
        assessment=assessment,
        config=config,
        format=ReportFormat.HTML,
        generated_by=current_user,
    )
    
    html_content = report.content if isinstance(report.content, str) else report.content.decode('utf-8')
    
    return HTMLResponse(content=html_content)


@router.post("/branding/validate-logo")
async def validate_logo(
    file: UploadFile = File(...),
    max_size_mb: float = Query(default=2.0, description="Maximum file size in MB"),
):
    """Validate and process a logo for report branding."""
    # Check file type
    allowed_types = ["image/png", "image/jpeg", "image/svg+xml"]
    if file.content_type not in allowed_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file type. Allowed: {', '.join(allowed_types)}",
        )
    
    # Read and check size
    content = await file.read()
    max_size_bytes = max_size_mb * 1024 * 1024
    
    if len(content) > max_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File too large. Maximum size: {max_size_mb}MB",
        )
    
    # Convert to base64 for embedding
    logo_data = base64.b64encode(content).decode('utf-8')
    
    return JSONResponse(content={
        "valid": True,
        "logo_data": logo_data,
        "logo_format": file.content_type.split('/')[-1],
        "size_bytes": len(content),
    })


@router.delete("/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_report(
    report_id: UUID,
    current_user: str = "current_user",
):
    """Delete a generated report."""
    global _generated_reports
    
    report = next((r for r in _generated_reports if r.id == report_id), None)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )
    
    # In production, also delete from blob storage
    _generated_reports = [r for r in _generated_reports if r.id != report_id]
    
    return None


# Fix missing import
from fastapi.responses import HTMLResponse
