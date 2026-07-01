"""Compliance API endpoints for Hermes Sentinel.

Provides endpoints for compliance assessments, framework management,
and gap analysis across security and compliance domains.
"""

from typing import List, Optional, Dict, Any
from uuid import UUID
from datetime import datetime, timedelta
from enum import Enum

from fastapi import APIRouter, Depends, HTTPException, Query, status, BackgroundTasks
from pydantic import BaseModel, Field

from hermes_sentinel.domain.entities.compliance.assessment import (
    ComplianceAssessment, ControlAssessment, GapFinding, ComplianceStatus, GapSeverity
)
from hermes_sentinel.domain.entities.compliance.framework import (
    ComplianceFramework, FrameworkType, ComplianceControl, ControlCategory
)


router = APIRouter(prefix="/compliance", tags=["compliance"])


class AssessmentStatus(str, Enum):
    """Assessment lifecycle status."""
    DRAFT = "draft"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    ARCHIVED = "archived"


# ============================================================================
# Request/Response Models
# ============================================================================

class CreateAssessmentRequest(BaseModel):
    """Request to create a new compliance assessment."""
    name: str = Field(..., min_length=1, max_length=255, description="Assessment name")
    description: str = Field("", description="Assessment description")
    framework_id: str = Field(..., description="Framework ID to assess against")
    scope_description: str = Field("", description="Scope of the assessment")
    included_controls: Optional[List[str]] = Field(None, description="Specific controls to include")
    excluded_controls: List[str] = Field(default_factory=list, description="Controls to exclude")
    due_date: Optional[str] = Field(None, description="Assessment due date (ISO format)")
    assessor: Optional[str] = Field(None, description="Assigned assessor")


class AssessmentResponse(BaseModel):
    """Compliance assessment response."""
    id: str
    name: str
    description: str
    framework_id: str
    framework_name: str
    scope_description: str
    status: str
    overall_compliance_score: float
    maturity_score: float
    implementation_coverage: float
    control_count: int
    gap_count: int
    created_at: str
    updated_at: str
    started_at: Optional[str]
    completed_at: Optional[str]
    due_date: Optional[str]
    assessor: Optional[str]
    reviewer: Optional[str]


class AssessmentDetailResponse(BaseModel):
    """Detailed assessment response with summary."""
    id: str
    name: str
    description: str
    framework_id: str
    framework_name: str
    scope_description: str
    status: str
    overall_compliance_score: float
    maturity_score: float
    implementation_coverage: float
    summary: Dict[str, Any]
    control_count: int
    gap_count: int
    created_at: str
    updated_at: str
    started_at: Optional[str]
    completed_at: Optional[str]
    due_date: Optional[str]
    assessor: Optional[str]
    reviewer: Optional[str]


class ControlAssessmentResponse(BaseModel):
    """Control assessment response."""
    assessment_id: str
    control_id: str
    framework_id: str
    status: str
    previous_status: Optional[str]
    maturity_level: int
    target_maturity_level: int
    evidence_summary: str
    implementation_notes: str
    remediation_plan: str
    effectiveness_score: float
    implementation_score: float
    assessed_at: Optional[str]
    assessed_by: Optional[str]
    remediation_due_date: Optional[str]


class GapFindingResponse(BaseModel):
    """Gap finding response."""
    id: str
    control_assessment_id: Optional[str]
    control_id: str
    framework_id: Optional[str]
    title: str
    description: str
    requirement_id: str
    requirement_description: str
    gap_type: str
    severity: str
    likelihood: float
    business_impact: float
    gap_score: float
    security_finding_id: Optional[str]
    security_finding_title: str
    risk_id: Optional[str]
    risk_title: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    remediation_priority: int
    suggested_remediation: str
    estimated_effort: str
    estimated_cost: Optional[float]
    status: str
    created_at: str
    updated_at: str


class FrameworkResponse(BaseModel):
    """Compliance framework response."""
    id: str
    name: str
    description: str
    framework_type: str
    version: Optional[str]
    applicable_to: List[str]
    certification_period_months: int
    audit_frequency_months: int
    control_count: int
    requirement_count: int
    category_distribution: Dict[str, int]
    use_maturity_model: bool
    created_at: str
    updated_at: str
    is_active: bool
    tags: List[str]


class FrameworkListResponse(BaseModel):
    """Paginated list of frameworks."""
    total: int
    limit: int
    offset: int
    frameworks: List[FrameworkResponse]


class GapAnalysisResponse(BaseModel):
    """Gap analysis response."""
    assessment_id: str
    total_gaps: int
    by_severity: Dict[str, int]
    by_gap_type: Dict[str, int]
    by_status: Dict[str, int]
    total_remediation_cost: Optional[float]
    estimated_remediation_days: int
    critical_gaps: List[GapFindingResponse]
    gaps: List[GapFindingResponse]


class UpdateAssessmentRequest(BaseModel):
    """Request to update an assessment."""
    name: Optional[str] = None
    description: Optional[str] = None
    status: Optional[AssessmentStatus] = None
    assessor: Optional[str] = None
    reviewer: Optional[str] = None


class UpdateControlAssessmentRequest(BaseModel):
    """Request to update a control assessment."""
    status: Optional[ComplianceStatus] = None
    maturity_level: Optional[int] = Field(None, ge=0, le=5)
    evidence_summary: Optional[str] = None
    implementation_notes: Optional[str] = None
    remediation_plan: Optional[str] = None
    assessed_by: Optional[str] = None


class CreateGapFindingRequest(BaseModel):
    """Request to create a gap finding."""
    control_id: str
    title: str
    description: str
    requirement_id: str
    requirement_description: str
    gap_type: str = "control_deficiency"
    severity: GapSeverity = GapSeverity.MEDIUM
    likelihood: float = Field(0.5, ge=0.0, le=1.0)
    business_impact: float = Field(0.5, ge=0.0, le=1.0)
    security_finding_id: Optional[str] = None
    security_finding_title: str = ""
    risk_id: Optional[str] = None
    risk_title: str = ""
    suggested_remediation: str = ""
    estimated_effort: str = "medium"
    estimated_cost: Optional[float] = None


# ============================================================================
# In-Memory Storage (Replace with database in production)
# ============================================================================

assessments: Dict[str, ComplianceAssessment] = {}
frameworks: Dict[str, ComplianceFramework] = {}
control_assessments: Dict[str, ControlAssessment] = {}
gap_findings: Dict[str, GapFinding] = {}

# Initialize with some sample frameworks
def init_sample_frameworks():
    """Initialize sample compliance frameworks."""
    if not frameworks:
        # CIS AWS Foundations
        cis_aws = ComplianceFramework(
            id=UUID("12345678-1234-1234-1234-123456789abc"),
            name="CIS AWS Foundations Benchmark",
            description="Center for Internet Security AWS Foundations Benchmark v1.5",
            framework_type=FrameworkType.NIST_800_53,
            version="v1.5.0",
            applicable_to=["aws"],
            certification_period_months=12,
            audit_frequency_months=6
        )
        frameworks[str(cis_aws.id)] = cis_aws
        
        # SOC 2
        soc2 = ComplianceFramework(
            id=UUID("22345678-1234-1234-1234-123456789abc"),
            name="SOC 2 Type II",
            description="Service Organization Control 2 Trust Services Criteria",
            framework_type=FrameworkType.SOC_2,
            version="2017",
            applicable_to=["all"],
            certification_period_months=12,
            audit_frequency_months=12
        )
        frameworks[str(soc2.id)] = soc2
        
        # ISO 27001
        iso27001 = ComplianceFramework(
            id=UUID("32345678-1234-1234-1234-123456789abc"),
            name="ISO/IEC 27001:2022",
            description="Information Security Management System Standard",
            framework_type=FrameworkType.ISO_27001,
            version="2022",
            applicable_to=["all"],
            certification_period_months=36,
            audit_frequency_months=12
        )
        frameworks[str(iso27001.id)] = iso27001
        
        # PCI DSS
        pci_dss = ComplianceFramework(
            id=UUID("42345678-1234-1234-1234-123456789abc"),
            name="PCI DSS",
            description="Payment Card Industry Data Security Standard v4.0",
            framework_type=FrameworkType.PCI_DSS,
            version="4.0",
            applicable_to=["payment_processing"],
            certification_period_months=12,
            audit_frequency_months=12
        )
        frameworks[str(pci_dss.id)] = pci_dss


# Initialize sample data
init_sample_frameworks()


# ============================================================================
# Helper Functions
# ============================================================================

def assessment_to_response(assessment: ComplianceAssessment) -> AssessmentResponse:
    """Convert assessment to response model."""
    return AssessmentResponse(
        id=str(assessment.id),
        name=assessment.name,
        description=assessment.description,
        framework_id=str(assessment.framework_id),
        framework_name=assessment.framework_name,
        scope_description=assessment.scope_description,
        status=assessment.status,
        overall_compliance_score=assessment.overall_compliance_score,
        maturity_score=assessment.maturity_score,
        implementation_coverage=assessment.implementation_coverage,
        control_count=len(assessment.control_assessments),
        gap_count=len(assessment.gap_findings),
        created_at=assessment.created_at.isoformat() if isinstance(assessment.created_at, datetime) else str(assessment.created_at),
        updated_at=assessment.updated_at.isoformat() if isinstance(assessment.updated_at, datetime) else str(assessment.updated_at),
        started_at=assessment.started_at.isoformat() if assessment.started_at else None,
        completed_at=assessment.completed_at.isoformat() if assessment.completed_at else None,
        due_date=assessment.due_date.isoformat() if assessment.due_date else None,
        assessor=assessment.assessor,
        reviewer=assessment.reviewer
    )


def assessment_to_detail_response(assessment: ComplianceAssessment) -> AssessmentDetailResponse:
    """Convert assessment to detailed response model."""
    return AssessmentDetailResponse(
        id=str(assessment.id),
        name=assessment.name,
        description=assessment.description,
        framework_id=str(assessment.framework_id),
        framework_name=assessment.framework_name,
        scope_description=assessment.scope_description,
        status=assessment.status,
        overall_compliance_score=assessment.calculate_compliance_score(),
        maturity_score=assessment.calculate_maturity_score(),
        implementation_coverage=assessment.implementation_coverage,
        summary=assessment.get_status_summary(),
        control_count=len(assessment.control_assessments),
        gap_count=len(assessment.gap_findings),
        created_at=assessment.created_at.isoformat() if isinstance(assessment.created_at, datetime) else str(assessment.created_at),
        updated_at=assessment.updated_at.isoformat() if isinstance(assessment.updated_at, datetime) else str(assessment.updated_at),
        started_at=assessment.started_at.isoformat() if assessment.started_at else None,
        completed_at=assessment.completed_at.isoformat() if assessment.completed_at else None,
        due_date=assessment.due_date.isoformat() if assessment.due_date else None,
        assessor=assessment.assessor,
        reviewer=assessment.reviewer
    )


def framework_to_response(framework: ComplianceFramework) -> FrameworkResponse:
    """Convert framework to response model."""
    return FrameworkResponse(
        id=str(framework.id),
        name=framework.name,
        description=framework.description,
        framework_type=framework.framework_type.value,
        version=framework.version,
        applicable_to=list(framework.applicable_to),
        certification_period_months=framework.certification_period_months,
        audit_frequency_months=framework.audit_frequency_months,
        control_count=framework.get_control_count(),
        requirement_count=framework.get_requirement_count(),
        category_distribution=framework.get_category_distribution(),
        use_maturity_model=framework.use_maturity_model,
        created_at=framework.created_at.isoformat() if isinstance(framework.created_at, datetime) else str(framework.created_at),
        updated_at=framework.updated_at.isoformat() if isinstance(framework.updated_at, datetime) else str(framework.updated_at),
        is_active=framework.is_active,
        tags=list(framework.tags)
    )


def gap_to_response(gap: GapFinding) -> GapFindingResponse:
    """Convert gap finding to response model."""
    return GapFindingResponse(
        id=str(gap.id),
        control_assessment_id=str(gap.control_assessment_id) if gap.control_assessment_id else None,
        control_id=gap.control_id,
        framework_id=str(gap.framework_id) if gap.framework_id else None,
        title=gap.title,
        description=gap.description,
        requirement_id=gap.requirement_id,
        requirement_description=gap.requirement_description,
        gap_type=gap.gap_type,
        severity=gap.severity.value,
        likelihood=gap.likelihood,
        business_impact=gap.business_impact,
        gap_score=gap.gap_score,
        security_finding_id=str(gap.security_finding_id) if gap.security_finding_id else None,
        security_finding_title=gap.security_finding_title,
        risk_id=str(gap.risk_id) if gap.risk_id else None,
        risk_title=gap.risk_title,
        cwe_id=gap.cwe_id,
        owasp_category=gap.owasp_category,
        remediation_priority=gap.remediation_priority,
        suggested_remediation=gap.suggested_remediation,
        estimated_effort=gap.estimated_effort,
        estimated_cost=gap.estimated_cost,
        status=gap.status,
        created_at=gap.created_at.isoformat() if isinstance(gap.created_at, datetime) else str(gap.created_at),
        updated_at=gap.updated_at.isoformat() if isinstance(gap.updated_at, datetime) else str(gap.updated_at)
    )


# ============================================================================
# API Endpoints
# ============================================================================

@router.post("/assessments", response_model=AssessmentResponse, status_code=status.HTTP_201_CREATED)
async def create_assessment(request: CreateAssessmentRequest):
    """
    Create a new compliance assessment.
    
    Creates an assessment against a specified compliance framework.
    The assessment can be scoped to specific controls if needed.
    
    Returns the created assessment with initial status.
    """
    # Validate framework exists
    framework = frameworks.get(request.framework_id)
    if not framework:
        raise HTTPException(status_code=404, detail="Framework not found")
    
    # Create assessment
    assessment = ComplianceAssessment(
        name=request.name,
        description=request.description,
        framework_id=UUID(request.framework_id),
        framework_name=framework.name,
        scope_description=request.scope_description,
        included_controls=request.included_controls,
        excluded_controls=request.excluded_controls,
        assessor=request.assessor
    )
    
    if request.due_date:
        assessment.due_date = datetime.fromisoformat(request.due_date)
    
    # Initialize control assessments based on framework
    for control_id, control in framework.controls.items():
        if request.included_controls and control_id not in request.included_controls:
            continue
        if control_id in request.excluded_controls:
            continue
        
        ctrl_assessment = ControlAssessment(
            assessment_id=assessment.id,
            control_id=control_id,
            framework_id=assessment.framework_id
        )
        assessment.add_control_assessment(ctrl_assessment)
        control_assessments[str(ctrl_assessment.assessment_id) + control_id] = ctrl_assessment
    
    assessments[str(assessment.id)] = assessment
    
    return assessment_to_response(assessment)


@router.get("/assessments/{assessment_id}", response_model=AssessmentDetailResponse)
async def get_assessment(assessment_id: str):
    """
    Get detailed information about a compliance assessment.
    
    Returns assessment details including status summary, control counts,
    and compliance scores.
    """
    assessment = assessments.get(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    
    return assessment_to_detail_response(assessment)


@router.get("/assessments", response_model=List[AssessmentResponse])
async def list_assessments(
    framework_id: Optional[str] = None,
    status: Optional[AssessmentStatus] = None,
    assessor: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0)
):
    """
    List compliance assessments with optional filtering.
    
    Supports filtering by framework, status, and assessor.
    """
    filtered = list(assessments.values())
    
    if framework_id:
        filtered = [a for a in filtered if str(a.framework_id) == framework_id]
    
    if status:
        filtered = [a for a in filtered if a.status == status.value]
    
    if assessor:
        filtered = [a for a in filtered if a.assessor == assessor]
    
    # Apply pagination
    paginated = filtered[offset:offset + limit]
    
    return [assessment_to_response(a) for a in paginated]


@router.patch("/assessments/{assessment_id}", response_model=AssessmentResponse)
async def update_assessment(
    assessment_id: str,
    request: UpdateAssessmentRequest
):
    """
    Update an assessment's metadata or status.
    
    Used to mark assessments as started, completed, or archived,
    and to update assignee information.
    """
    assessment = assessments.get(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    
    if request.name:
        assessment.name = request.name
    
    if request.description:
        assessment.description = request.description
    
    if request.status:
        assessment.status = request.status.value
        
        if request.status == AssessmentStatus.IN_PROGRESS and not assessment.started_at:
            assessment.started_at = datetime.utcnow()
        
        if request.status == AssessmentStatus.COMPLETED and not assessment.completed_at:
            assessment.completed_at = datetime.utcnow()
            assessment.calculate_compliance_score()
            assessment.calculate_maturity_score()
    
    if request.assessor:
        assessment.assessor = request.assessor
    
    if request.reviewer:
        assessment.reviewer = request.reviewer
    
    assessment.updated_at = datetime.utcnow()
    
    return assessment_to_response(assessment)


@router.get("/frameworks", response_model=FrameworkListResponse)
async def list_frameworks(
    framework_type: Optional[FrameworkType] = None,
    is_active: Optional[bool] = True,
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0)
):
    """
    List available compliance frameworks.
    
    Returns supported compliance frameworks like CIS, SOC 2, ISO 27001, PCI DSS.
    Can filter by framework type and active status.
    """
    filtered = list(frameworks.values())
    
    if framework_type:
        filtered = [f for f in filtered if f.framework_type == framework_type]
    
    if is_active is not None:
        filtered = [f for f in filtered if f.is_active == is_active]
    
    # Apply pagination
    total = len(filtered)
    paginated = filtered[offset:offset + limit]
    
    return FrameworkListResponse(
        total=total,
        limit=limit,
        offset=offset,
        frameworks=[framework_to_response(f) for f in paginated]
    )


@router.get("/frameworks/{framework_id}", response_model=FrameworkResponse)
async def get_framework(framework_id: str):
    """
    Get details about a specific compliance framework.
    
    Returns framework metadata, control counts, and category distribution.
    """
    framework = frameworks.get(framework_id)
    if not framework:
        raise HTTPException(status_code=404, detail="Framework not found")
    
    return framework_to_response(framework)


@router.get("/frameworks/{framework_id}/controls")
async def get_framework_controls(
    framework_id: str,
    category: Optional[ControlCategory] = None,
    limit: int = Query(100, ge=1, le=1000)
):
    """
    Get controls for a compliance framework.
    
    Returns all controls in the framework, optionally filtered by category.
    """
    framework = frameworks.get(framework_id)
    if not framework:
        raise HTTPException(status_code=404, detail="Framework not found")
    
    controls = list(framework.controls.values())
    
    if category:
        controls = [c for c in controls if c.category == category]
    
    return {
        "framework_id": framework_id,
        "total_controls": len(controls),
        "controls": [c.to_dict() for c in controls[:limit]]
    }


@router.get("/assessments/{assessment_id}/gaps", response_model=GapAnalysisResponse)
async def get_gap_analysis(
    assessment_id: str,
    severity: Optional[GapSeverity] = None,
    status: Optional[str] = None
):
    """
    Get gap analysis for a compliance assessment.
    
    Returns detailed gap analysis including:
    - Total gaps and distribution by severity
    - Gap types (control deficiency, policy gap, implementation gap)
    - Critical gaps requiring immediate attention
    - Estimated remediation effort and cost
    
    The gap analysis helps prioritize remediation activities.
    """
    assessment = assessments.get(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    
    # Get gaps
    gaps = assessment.gap_findings
    
    if severity:
        gaps = [g for g in gaps if g.severity == severity]
    
    if status:
        gaps = [g for g in gaps if g.status == status]
    
    # Calculate statistics
    by_severity: Dict[str, int] = {}
    by_gap_type: Dict[str, int] = {}
    by_status: Dict[str, int] = {}
    total_cost = 0.0
    total_days = 0
    
    effort_days = {"low": 5, "medium": 15, "high": 45}
    
    for gap in gaps:
        sev = gap.severity.value
        by_severity[sev] = by_severity.get(sev, 0) + 1
        
        by_gap_type[gap.gap_type] = by_gap_type.get(gap.gap_type, 0) + 1
        
        by_status[gap.status] = by_status.get(gap.status, 0) + 1
        
        if gap.estimated_cost:
            total_cost += gap.estimated_cost
        
        total_days += effort_days.get(gap.estimated_effort, 15)
    
    # Sort by severity for critical gaps
    severity_order = [GapSeverity.CRITICAL, GapSeverity.HIGH, GapSeverity.MEDIUM, GapSeverity.LOW, GapSeverity.INFO]
    sorted_gaps = sorted(gaps, key=lambda g: severity_order.index(g.severity))
    critical_gaps = [g for g in sorted_gaps if g.severity in [GapSeverity.CRITICAL, GapSeverity.HIGH]]
    
    return GapAnalysisResponse(
        assessment_id=assessment_id,
        total_gaps=len(gaps),
        by_severity=by_severity,
        by_gap_type=by_gap_type,
        by_status=by_status,
        total_remediation_cost=total_cost if total_cost > 0 else None,
        estimated_remediation_days=total_days,
        critical_gaps=[gap_to_response(g) for g in critical_gaps[:10]],
        gaps=[gap_to_response(g) for g in sorted_gaps]
    )


@router.post("/assessments/{assessment_id}/gaps", response_model=GapFindingResponse, status_code=status.HTTP_201_CREATED)
async def create_gap_finding(
    assessment_id: str,
    request: CreateGapFindingRequest
):
    """
    Create a new gap finding for an assessment.
    
    Used to document compliance gaps discovered during assessment.
    Links to related security findings or risks if applicable.
    """
    assessment = assessments.get(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    
    gap = GapFinding(
        control_id=request.control_id,
        title=request.title,
        description=request.description,
        requirement_id=request.requirement_id,
        requirement_description=request.requirement_description,
        gap_type=request.gap_type,
        severity=request.severity,
        likelihood=request.likelihood,
        business_impact=request.business_impact,
        security_finding_title=request.security_finding_title,
        risk_title=request.risk_title,
        suggested_remediation=request.suggested_remediation,
        estimated_effort=request.estimated_effort,
        estimated_cost=request.estimated_cost
    )
    
    if request.security_finding_id:
        gap.security_finding_id = UUID(request.security_finding_id)
    
    if request.risk_id:
        gap.risk_id = UUID(request.risk_id)
    
    gap.calculate_gap_score()
    
    # Store and add to assessment
    gap_findings[str(gap.id)] = gap
    assessment.add_gap_finding(gap)
    
    return gap_to_response(gap)


@router.get("/assessments/{assessment_id}/controls/{control_id}", response_model=ControlAssessmentResponse)
async def get_control_assessment(assessment_id: str, control_id: str):
    """
    Get assessment details for a specific control.
    
    Returns the control assessment status, evidence, and maturity level.
    """
    assessment = assessments.get(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    
    ctrl_assessment = assessment.get_control_assessment(control_id)
    if not ctrl_assessment:
        raise HTTPException(status_code=404, detail="Control assessment not found")
    
    return ControlAssessmentResponse(
        assessment_id=str(ctrl_assessment.assessment_id),
        control_id=ctrl_assessment.control_id,
        framework_id=str(ctrl_assessment.framework_id),
        status=ctrl_assessment.status.value,
        previous_status=ctrl_assessment.previous_status.value if ctrl_assessment.previous_status else None,
        maturity_level=ctrl_assessment.maturity_level,
        target_maturity_level=ctrl_assessment.target_maturity_level,
        evidence_summary=ctrl_assessment.evidence_summary,
        implementation_notes=ctrl_assessment.implementation_notes,
        remediation_plan=ctrl_assessment.remediation_plan,
        effectiveness_score=ctrl_assessment.effectiveness_score,
        implementation_score=ctrl_assessment.implementation_score,
        assessed_at=ctrl_assessment.assessed_at.isoformat() if ctrl_assessment.assessed_at else None,
        assessed_by=ctrl_assessment.assessed_by,
        remediation_due_date=ctrl_assessment.remediation_due_date.isoformat() if ctrl_assessment.remediation_due_date else None
    )


@router.patch("/assessments/{assessment_id}/controls/{control_id}", response_model=ControlAssessmentResponse)
async def update_control_assessment(
    assessment_id: str,
    control_id: str,
    request: UpdateControlAssessmentRequest
):
    """
    Update a control assessment.
    
    Used to record assessment results, update evidence, and set maturity levels.
    """
    assessment = assessments.get(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    
    ctrl_assessment = assessment.get_control_assessment(control_id)
    if not ctrl_assessment:
        raise HTTPException(status_code=404, detail="Control assessment not found")
    
    if request.status:
        ctrl_assessment.update_status(request.status)
    
    if request.maturity_level is not None:
        ctrl_assessment.maturity_level = request.maturity_level
    
    if request.evidence_summary:
        ctrl_assessment.evidence_summary = request.evidence_summary
    
    if request.implementation_notes:
        ctrl_assessment.implementation_notes = request.implementation_notes
    
    if request.remediation_plan:
        ctrl_assessment.remediation_plan = request.remediation_plan
    
    if request.assessed_by:
        ctrl_assessment.assessed_by = request.assessed_by
        ctrl_assessment.assessed_at = datetime.utcnow()
    
    return ControlAssessmentResponse(
        assessment_id=str(ctrl_assessment.assessment_id),
        control_id=ctrl_assessment.control_id,
        framework_id=str(ctrl_assessment.framework_id),
        status=ctrl_assessment.status.value,
        previous_status=ctrl_assessment.previous_status.value if ctrl_assessment.previous_status else None,
        maturity_level=ctrl_assessment.maturity_level,
        target_maturity_level=ctrl_assessment.target_maturity_level,
        evidence_summary=ctrl_assessment.evidence_summary,
        implementation_notes=ctrl_assessment.implementation_notes,
        remediation_plan=ctrl_assessment.remediation_plan,
        effectiveness_score=ctrl_assessment.effectiveness_score,
        implementation_score=ctrl_assessment.implementation_score,
        assessed_at=ctrl_assessment.assessed_at.isoformat() if ctrl_assessment.assessed_at else None,
        assessed_by=ctrl_assessment.assessed_by,
        remediation_due_date=ctrl_assessment.remediation_due_date.isoformat() if ctrl_assessment.remediation_due_date else None
    )


@router.delete("/assessments/{assessment_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_assessment(assessment_id: str):
    """
    Delete a compliance assessment.
    
    Removes the assessment and all associated control assessments and gaps.
    """
    assessment = assessments.get(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    
    # Remove associated gaps
    for gap in assessment.gap_findings:
        gap_findings.pop(str(gap.id), None)
    
    # Remove assessment
    del assessments[assessment_id]
    
    return None
