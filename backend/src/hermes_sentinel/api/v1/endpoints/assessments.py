"""
Assessment Endpoints - CRUD and orchestration.
"""

from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from datetime import datetime

router = APIRouter()


# Request/Response Schemas
class CreateAssessmentRequest(BaseModel):
    target: str = Field(..., description="Target URL to assess")
    name: str | None = Field(None, description="Assessment name")
    assessment_types: List[str] = Field(
        default=["web_security"],
        description="Types of assessments to run",
    )


class AssessmentResponse(BaseModel):
    id: str
    target: str
    name: str
    status: str
    security_score: int
    findings_count: int
    progress: int
    started_at: str | None
    completed_at: str | None
    created_at: str


class TeamStatusResponse(BaseModel):
    team: str
    status: str
    progress: int
    checks_completed: int
    checks_total: int


class LiveScanResponse(BaseModel):
    assessment_id: str
    status: str
    current_tool: str | None
    teams: List[TeamStatusResponse]
    checks_completed: int
    checks_total: int
    estimated_time_remaining: int | None


# Mock responses for now - will implement with real use cases
ASSESSMENTS = {}


@router.post("/", response_model=AssessmentResponse, status_code=status.HTTP_201_CREATED)
async def create_assessment(request: CreateAssessmentRequest):
    """Create a new security assessment."""
    from uuid import uuid4
    from datetime import datetime

    assessment_id = str(uuid4())
    assessment = AssessmentResponse(
        id=assessment_id,
        target=request.target,
        name=request.name or f"Assessment of {request.target}",
        status="created",
        security_score=100,
        findings_count=0,
        progress=0,
        started_at=None,
        completed_at=None,
        created_at=datetime.utcnow().isoformat(),
    )
    ASSESSMENTS[assessment_id] = assessment
    return assessment


@router.get("/", response_model=List[AssessmentResponse])
async def list_assessments(skip: int = 0, limit: int = 100):
    """List all assessments."""
    return list(ASSESSMENTS.values())[skip : skip + limit]


@router.get("/{assessment_id}", response_model=AssessmentResponse)
async def get_assessment(assessment_id: UUID):
    """Get assessment by ID."""
    assessment = ASSESSMENTS.get(str(assessment_id))
    if not assessment:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found",
        )
    return assessment


@router.post("/{assessment_id}/start")
async def start_assessment(assessment_id: UUID):
    """Start an assessment."""
    assessment = ASSESSMENTS.get(str(assessment_id))
    if not assessment:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found",
        )
    assessment.status = "planning"
    assessment.started_at = datetime.utcnow().isoformat()
    return {"status": "started", "assessment_id": str(assessment_id)}


@router.get("/{assessment_id}/live", response_model=LiveScanResponse)
async def get_live_scan(assessment_id: UUID):
    """Get live scan status."""
    assessment = ASSESSMENTS.get(str(assessment_id))
    if not assessment:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found",
        )

    return LiveScanResponse(
        assessment_id=str(assessment_id),
        status=assessment.status,
        current_tool=None,
        teams=[
            TeamStatusResponse(team="discovery", status="running", progress=50, checks_completed=5, checks_total=10),
            TeamStatusResponse(team="frontend", status="waiting", progress=0, checks_completed=0, checks_total=8),
            TeamStatusResponse(team="backend", status="waiting", progress=0, checks_completed=0, checks_total=12),
        ],
        checks_completed=5,
        checks_total=30,
        estimated_time_remaining=1800,
    )


@router.delete("/{assessment_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_assessment(assessment_id: UUID):
    """Delete an assessment."""
    if str(assessment_id) not in ASSESSMENTS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found",
        )
    del ASSESSMENTS[str(assessment_id)]
    return None


@router.get("/{assessment_id}/report")
async def generate_report(assessment_id: UUID):
    """Generate assessment report."""
    return {
        "assessment_id": str(assessment_id),
        "report_type": "executive",
        "status": "generated",
        "url": f"/api/v1/assessments/{assessment_id}/report/download",
    }
