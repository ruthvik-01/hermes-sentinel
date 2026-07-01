"""Risk Intelligence API endpoints for Hermes Sentinel."""

from typing import List, Optional
from uuid import UUID
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from hermes_sentinel.domain.entities.risk.risk_entity import Risk, RiskRegister, RiskStatus
from hermes_sentinel.domain.value_objects.risk.risk_level import RiskLevel, RiskSeverity
from hermes_sentinel.domain.value_objects.risk.risk_category import RiskCategory
from hermes_sentinel.domain.value_objects.risk.cvss_scoring import CVSSVector, EPSSScore
from hermes_sentinel.infrastructure.risk.risk_assessment_service import RiskAssessmentService
from hermes_sentinel.infrastructure.risk.risk_intelligence_engine import RiskIntelligenceEngine, ThreatFeedAggregator


router = APIRouter(prefix="/risk", tags=["risk"])

# Pydantic models for API
class RiskCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)
    description: str = ""
    category: RiskCategory = RiskCategory.SECURITY_MISCONFIGURATION
    cvss_vector: Optional[str] = None
    asset_id: Optional[str] = None
    likelihood: float = Field(default=0.5, ge=0.0, le=1.0)
    business_impact: float = Field(default=0.5, ge=0.0, le=1.0)
    remediation_effort: str = "medium"


class RiskResponse(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    score: float
    category: str
    status: str
    cvss_score: Optional[float] = None
    priority_score: float
    remediation_effort: str
    created_at: str


class RiskRegisterResponse(BaseModel):
    id: str
    name: str
    description: str
    total_risks: int
    critical_count: int
    high_count: int


class CVSSCalculateRequest(BaseModel):
    vector: str = Field(..., description="CVSS v3.1 vector string")


class CVSSCalculateResponse(BaseModel):
    vector: str
    base_score: float
    severity: str
    attack_vector: str
    attack_complexity: str
    privileges_required: str
    user_interaction: str
    scope: str
    confidentiality_impact: str
    integrity_impact: str
    availability_impact: str


class RiskHeatmapResponse(BaseModel):
    matrix: List[List[List[str]]]
    labels: dict


class PortfolioRiskResponse(BaseModel):
    portfolio_risk_score: float
    risk_level: str
    total_open_risks: int
    severity_distribution: dict
    critical_risk_count: int
    high_risk_count: int
    risk_velocity_30d: int


class EnrichVulnerabilityRequest(BaseModel):
    cve_ids: List[str] = Field(..., min_items=1, max_items=100)


# In-memory storage for demo (replace with database)
risk_registers: dict = {}
risks: dict = {}


@router.post("/registers", response_model=RiskRegisterResponse, status_code=status.HTTP_201_CREATED)
async def create_risk_register(
    name: str,
    description: str = "",
    assessment_id: Optional[str] = None
):
    """Create a new risk register."""
    from uuid import uuid4
    
    register = RiskRegister(name=name, description=description)
    if assessment_id:
        register.assessment_id = UUID(assessment_id)
    
    risk_registers[str(register.id)] = register
    
    return RiskRegisterResponse(
        id=str(register.id),
        name=register.name,
        description=register.description,
        total_risks=0,
        critical_count=0,
        high_count=0
    )


@router.get("/registers/{register_id}", response_model=dict)
async def get_risk_register(register_id: str):
    """Get risk register details with statistics."""
    register = risk_registers.get(register_id)
    if not register:
        raise HTTPException(status_code=404, detail="Risk register not found")
    
    summary = register.get_risk_summary()
    return {
        "id": str(register.id),
        "name": register.name,
        "description": register.description,
        "summary": summary
    }


@router.post("/registers/{register_id}/risks", response_model=RiskResponse, status_code=status.HTTP_201_CREATED)
async def create_risk(register_id: str, request: RiskCreateRequest):
    """Add a risk to a risk register."""
    register = risk_registers.get(register_id)
    if not register:
        raise HTTPException(status_code=404, detail="Risk register not found")
    
    risk = Risk(
        title=request.title,
        description=request.description,
        category=request.category,
        likelihood=request.likelihood,
        business_impact=request.business_impact,
        remediation_effort=request.remediation_effort
    )
    
    if request.asset_id:
        risk.asset_id = UUID(request.asset_id)
    
    # Parse CVSS vector if provided
    if request.cvss_vector:
        try:
            cvss = CVSSVector.from_string(request.cvss_vector)
            risk.update_cvss(cvss)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid CVSS vector: {e}")
    
    register.add_risk(risk)
    risks[str(risk.id)] = risk
    
    return RiskResponse(
        id=str(risk.id),
        title=risk.title,
        description=risk.description,
        severity=risk.level.severity.value,
        score=risk.level.score,
        category=risk.category.value,
        status=risk.status.value,
        cvss_score=risk.cvss_score,
        priority_score=risk.calculate_priority_score(),
        remediation_effort=risk.remediation_effort,
        created_at=risk.created_at.isoformat()
    )


@router.get("/registers/{register_id}/risks", response_model=List[RiskResponse])
async def list_risks(
    register_id: str,
    severity: Optional[RiskSeverity] = None,
    status: Optional[RiskStatus] = None,
    limit: int = Query(100, ge=1, le=1000)
):
    """List risks in a register with optional filtering."""
    register = risk_registers.get(register_id)
    if not register:
        raise HTTPException(status_code=404, detail="Risk register not found")
    
    filtered_risks = register.risks
    
    if severity:
        filtered_risks = [r for r in filtered_risks if r.level.severity == severity]
    
    if status:
        filtered_risks = [r for r in filtered_risks if r.status == status]
    
    return [
        RiskResponse(
            id=str(risk.id),
            title=risk.title,
            description=risk.description,
            severity=risk.level.severity.value,
            score=risk.level.score,
            category=risk.category.value,
            status=risk.status.value,
            cvss_score=risk.cvss_score,
            priority_score=risk.calculate_priority_score(),
            remediation_effort=risk.remediation_effort,
            created_at=risk.created_at.isoformat()
        )
        for risk in filtered_risks[:limit]
    ]


@router.get("/registers/{register_id}/risks/priority", response_model=List[RiskResponse])
async def get_priority_risks(register_id: str, limit: int = Query(10, ge=1, le=100)):
    """Get top priority risks from a register."""
    register = risk_registers.get(register_id)
    if not register:
        raise HTTPException(status_code=404, detail="Risk register not found")
    
    priority_risks = register.get_priority_risks(limit)
    
    return [
        RiskResponse(
            id=str(risk.id),
            title=risk.title,
            description=risk.description,
            severity=risk.level.severity.value,
            score=risk.level.score,
            category=risk.category.value,
            status=risk.status.value,
            cvss_score=risk.cvss_score,
            priority_score=risk.calculate_priority_score(),
            remediation_effort=risk.remediation_effort,
            created_at=risk.created_at.isoformat()
        )
        for risk in priority_risks
    ]


@router.post("/cvss/calculate", response_model=CVSSCalculateResponse)
async def calculate_cvss(request: CVSSCalculateRequest):
    """Calculate CVSS score from vector string."""
    try:
        vector = CVSSVector.from_string(request.vector)
        score = vector.calculate_score()
        severity = RiskLevel.from_cvss(score).severity.value
        
        return CVSSCalculateResponse(
            vector=vector.to_string(),
            base_score=score,
            severity=severity,
            attack_vector=vector.attack_vector.name,
            attack_complexity=vector.attack_complexity.name,
            privileges_required=vector.privileges_required.name,
            user_interaction=vector.user_interaction.name,
            scope=vector.scope.name,
            confidentiality_impact=vector.confidentiality_impact.name,
            integrity_impact=vector.integrity_impact.name,
            availability_impact=vector.availability_impact.name
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid CVSS vector: {e}")


@router.get("/registers/{register_id}/heatmap", response_model=RiskHeatmapResponse)
async def get_risk_heatmap(register_id: str):
    """Get risk heatmap data for visualization."""
    register = risk_registers.get(register_id)
    if not register:
        raise HTTPException(status_code=404, detail="Risk register not found")
    
    service = RiskAssessmentService()
    heatmap_data = service.generate_risk_heatmap(register.get_open_risks())
    
    # Serialize UUIDs to strings for JSON
    matrix = [
        [[str(rid) for rid in cell] for cell in row]
        for row in heatmap_data["matrix"]
    ]
    
    return RiskHeatmapResponse(
        matrix=matrix,
        labels=heatmap_data["labels"]
    )


@router.get("/registers/{register_id}/portfolio", response_model=PortfolioRiskResponse)
async def get_portfolio_risk(register_id: str):
    """Get portfolio-level risk metrics."""
    register = risk_registers.get(register_id)
    if not register:
        raise HTTPException(status_code=404, detail="Risk register not found")
    
    service = RiskAssessmentService()
    portfolio = service.calculate_portfolio_risk(register)
    
    return PortfolioRiskResponse(
        portfolio_risk_score=portfolio["portfolio_risk_score"],
        risk_level=portfolio["risk_level"],
        total_open_risks=portfolio["total_open_risks"],
        severity_distribution=portfolio["severity_distribution"],
        critical_risk_count=portfolio["critical_risk_count"],
        high_risk_count=portfolio["high_risk_count"],
        risk_velocity_30d=portfolio["risk_velocity_30d"]
    )


@router.post("/intelligence/enrich")
async def enrich_vulnerabilities(request: EnrichVulnerabilityRequest):
    """
    Enrich CVEs with CVSS and EPSS data.
    
    Fetches data from NVD and EPSS APIs.
    """
    import asyncio
    
    engine = RiskIntelligenceEngine()
    
    try:
        enriched = await engine.enrich_vulnerability_batch(request.cve_ids)
        
        # Calculate exploitation likelihood for each
        for cve_id, data in enriched.items():
            data["exploit_likelihood"] = engine.calculate_exploit_likelihood(data)
        
        return {
            "enriched": enriched,
            "count": len(enriched),
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to enrich vulnerabilities: {e}")


@router.get("/risks/{risk_id}")
async def get_risk(risk_id: str):
    """Get detailed risk information."""
    risk = risks.get(risk_id)
    if not risk:
        raise HTTPException(status_code=404, detail="Risk not found")
    
    return risk.to_dict()


@router.patch("/risks/{risk_id}/status")
async def update_risk_status(risk_id: str, new_status: RiskStatus):
    """Update risk status."""
    risk = risks.get(risk_id)
    if not risk:
        raise HTTPException(status_code=404, detail="Risk not found")
    
    risk.transition(new_status)
    
    return {
        "id": str(risk.id),
        "status": risk.status.value,
        "updated_at": risk.updated_at.isoformat()
    }