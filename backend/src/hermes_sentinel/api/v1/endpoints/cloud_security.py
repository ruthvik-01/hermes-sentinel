"""Cloud Security API endpoints for Hermes Sentinel.

Provides endpoints for cloud security scanning and findings retrieval.
Supports AWS, Azure, and GCP security assessments.
"""

from typing import List, Optional, Dict, Any
from uuid import UUID
from datetime import datetime
from enum import Enum

from fastapi import APIRouter, Depends, HTTPException, Query, status, BackgroundTasks
from pydantic import BaseModel, Field

from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudCredentials, ScanScope
)
from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus,
    PrivilegeEscalationFinding, NetworkExposureFinding, StorageExposureFinding,
    IAMMisconfigurationFinding
)
from hermes_sentinel.infrastructure.cloud_security.scanner.aws_scanner import AWSSecurityScanner


router = APIRouter(prefix="/cloud", tags=["cloud_security"])


class CloudProviderEnum(str, Enum):
    """Supported cloud providers."""
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"


class ScanStatus(str, Enum):
    """Scan execution status."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


# ============================================================================
# Request/Response Models
# ============================================================================

class CloudScanRequest(BaseModel):
    """Request to start a cloud security scan."""
    provider: CloudProviderEnum = Field(..., description="Cloud provider to scan")
    account_id: Optional[str] = Field(None, description="Target account/subscription ID")
    regions: List[str] = Field(default_factory=list, description="Regions to scan (empty = all)")
    scan_iam: bool = Field(True, description="Scan IAM configurations")
    scan_network: bool = Field(True, description="Scan network security groups")
    scan_storage: bool = Field(True, description="Scan storage resources")
    scan_activity_logs: bool = Field(False, description="Scan activity logs")
    credentials: Optional[Dict[str, str]] = Field(None, description="Cloud credentials (or use stored)")


class CloudScanResponse(BaseModel):
    """Response from starting a cloud scan."""
    scan_id: str
    status: ScanStatus
    provider: str
    started_at: str
    message: str
    estimated_duration_seconds: int = 300


class ScanStatusResponse(BaseModel):
    """Current status of a scan."""
    scan_id: str
    status: ScanStatus
    provider: str
    started_at: str
    completed_at: Optional[str] = None
    progress_percent: int = 0
    current_stage: str = "initializing"
    resources_scanned: int = 0
    findings_count: int = 0
    errors: List[str] = Field(default_factory=list)


class FindingResponse(BaseModel):
    """Cloud security finding response."""
    id: str
    finding_id: Optional[str]
    finding_type: str
    title: str
    description: str
    severity: str
    status: str
    provider: str
    region: Optional[str]
    resource_id: Optional[str]
    resource_type: Optional[str]
    cis_benchmark_id: Optional[str]
    remediation: Optional[str]
    risk_score: float
    created_at: str
    updated_at: str


class FindingDetailResponse(BaseModel):
    """Detailed finding response with full evidence."""
    id: str
    finding_id: Optional[str]
    finding_type: str
    title: str
    description: str
    severity: str
    status: str
    provider: str
    region: Optional[str]
    resource_id: Optional[str]
    resource_type: Optional[str]
    cis_benchmark_id: Optional[str]
    cis_control: Optional[str]
    cis_description: Optional[str]
    evidence: Dict[str, Any]
    remediation: Optional[str]
    references: List[str]
    risk_score: float
    exploitability_score: float
    impact_score: float
    compliance_frameworks: List[str]
    created_at: str
    updated_at: str
    resolved_at: Optional[str]


class FindingListResponse(BaseModel):
    """Paginated list of findings."""
    total: int
    limit: int
    offset: int
    findings: List[FindingResponse]


class SeveritySummary(BaseModel):
    """Severity count summary."""
    critical: int
    high: int
    medium: int
    low: int
    info: int


class FindingSummaryResponse(BaseModel):
    """Summary of findings across all scans."""
    total_findings: int
    by_severity: SeveritySummary
    by_provider: Dict[str, int]
    by_status: Dict[str, int]
    by_type: Dict[str, int]


class UpdateFindingRequest(BaseModel):
    """Request to update a finding."""
    status: Optional[SecurityFindingStatus] = None
    notes: Optional[str] = None


# ============================================================================
# In-Memory Storage (Replace with database in production)
# ============================================================================

# Active scans storage
active_scans: Dict[str, Dict[str, Any]] = {}

# Findings storage  
findings_store: Dict[str, CloudSecurityFinding] = {}

# Scan results storage
scan_results: Dict[str, Dict[str, Any]] = {}


# ============================================================================
# Helper Functions
# ============================================================================

def create_mock_findings(scan_id: str, provider: str) -> List[CloudSecurityFinding]:
    """Create mock findings for demo purposes."""
    mock_findings = []
    
    # IAM Finding
    iam_finding = IAMMisconfigurationFinding(
        id=UUID(int=(hash(scan_id + "iam") % (2**128))),
        finding_type="iam_misconfiguration",
        title="MFA Not Enabled for Root Account",
        description=f"The root account in {provider} does not have MFA enabled",
        severity=SecurityFindingSeverity.CRITICAL,
        iam_entity_type="user",
        iam_entity_name="root",
        missing_mfa=True,
        provider=provider,
        remediation="Enable MFA for the root account in IAM console",
        cis_benchmark_id="1.10"
    )
    mock_findings.append(iam_finding)
    
    # Network Finding  
    network_finding = NetworkExposureFinding(
        id=UUID(int=(hash(scan_id + "network") % (2**128))),
        finding_type="network_exposure",
        title="Security Group Allows SSH from Internet",
        description="Security group allows unrestricted SSH access from 0.0.0.0/0",
        severity=SecurityFindingSeverity.HIGH,
        security_group_id="sg-12345678",
        security_group_name="default",
        vpc_id="vpc-12345678",
        open_ports=[{"from": 22, "to": 22}],
        unrestricted_access=True,
        exposed_to_internet=True,
        rule_direction="ingress",
        provider=provider,
        region="us-east-1",
        cis_benchmark_id="5.2",
        remediation="Restrict SSH access to specific IP ranges"
    )
    mock_findings.append(network_finding)
    
    # Storage Finding
    storage_finding = StorageExposureFinding(
        id=UUID(int=(hash(scan_id + "storage") % (2**128))),
        finding_type="storage_exposure",
        title="S3 Bucket Publicly Accessible",
        description="S3 bucket allows public read access",
        severity=SecurityFindingSeverity.CRITICAL,
        bucket_name="demo-bucket",
        public_access_enabled=True,
        encryption_enabled=False,
        versioning_enabled=False,
        logging_enabled=False,
        public_policy=True,
        public_acl=True,
        provider=provider,
        cis_benchmark_id="2.1.1",
        remediation="Disable public access and enable bucket policies"
    )
    mock_findings.append(storage_finding)
    
    return mock_findings


def finding_to_response(finding: CloudSecurityFinding) -> FindingResponse:
    """Convert a finding to response model."""
    return FindingResponse(
        id=str(finding.id),
        finding_id=finding.finding_id,
        finding_type=finding.finding_type,
        title=finding.title,
        description=finding.description,
        severity=finding.severity.value,
        status=finding.status.value,
        provider=finding.provider,
        region=finding.region,
        resource_id=finding.resource_id,
        resource_type=finding.resource_type,
        cis_benchmark_id=finding.cis_benchmark_id,
        remediation=finding.remediation,
        risk_score=finding.risk_score,
        created_at=finding.created_at.isoformat() if isinstance(finding.created_at, datetime) else str(finding.created_at),
        updated_at=finding.updated_at.isoformat() if isinstance(finding.updated_at, datetime) else str(finding.updated_at)
    )


def finding_to_detail_response(finding: CloudSecurityFinding) -> FindingDetailResponse:
    """Convert a finding to detailed response model."""
    return FindingDetailResponse(
        id=str(finding.id),
        finding_id=finding.finding_id,
        finding_type=finding.finding_type,
        title=finding.title,
        description=finding.description,
        severity=finding.severity.value,
        status=finding.status.value,
        provider=finding.provider,
        region=finding.region,
        resource_id=finding.resource_id,
        resource_type=finding.resource_type,
        cis_benchmark_id=finding.cis_benchmark_id,
        cis_control=finding.cis_control,
        cis_description=finding.cis_description,
        evidence=finding.evidence,
        remediation=finding.remediation,
        references=finding.references,
        risk_score=finding.risk_score,
        exploitability_score=finding.exploitability_score,
        impact_score=finding.impact_score,
        compliance_frameworks=finding.compliance_frameworks,
        created_at=finding.created_at.isoformat() if isinstance(finding.created_at, datetime) else str(finding.created_at),
        updated_at=finding.updated_at.isoformat() if isinstance(finding.updated_at, datetime) else str(finding.updated_at),
        resolved_at=finding.resolved_at.isoformat() if finding.resolved_at else None
    )


async def execute_scan_task(scan_id: str, request: CloudScanRequest):
    """Background task to execute cloud scan."""
    scan_data = active_scans.get(scan_id)
    if not scan_data:
        return
    
    scan_data["status"] = ScanStatus.RUNNING
    scan_data["current_stage"] = "authenticating"
    
    # Simulate scan stages
    import asyncio
    stages = [
        ("scanning_iam", 30),
        ("scanning_network", 50),
        ("scanning_storage", 70),
        ("analyzing_findings", 90),
        ("completed", 100)
    ]
    
    for stage, progress in stages:
        await asyncio.sleep(1)  # Simulate work
        scan_data["current_stage"] = stage
        scan_data["progress_percent"] = progress
    
    # Generate mock findings
    mock_findings = create_mock_findings(scan_id, request.provider.value)
    
    # Store findings
    for finding in mock_findings:
        findings_store[str(finding.id)] = finding
        scan_data["findings"].append(str(finding.id))
    
    scan_data["resources_scanned"] = 150  # Mock count
    scan_data["status"] = ScanStatus.COMPLETED
    scan_data["completed_at"] = datetime.utcnow().isoformat()


# ============================================================================
# API Endpoints
# ============================================================================

@router.post("/scan", response_model=CloudScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def start_cloud_scan(
    request: CloudScanRequest,
    background_tasks: BackgroundTasks
):
    """
    Start a cloud security scan.
    
    Initiates a comprehensive security scan of the specified cloud provider.
    The scan runs asynchronously and findings can be retrieved via the /findings endpoint.
    
    Returns a scan ID that can be used to check status and retrieve results.
    """
    scan_id = str(UUID(int=hash(f"{request.provider.value}{datetime.utcnow().isoformat()}") % (2**128)))
    
    # Initialize scan record
    active_scans[scan_id] = {
        "scan_id": scan_id,
        "status": ScanStatus.PENDING,
        "provider": request.provider.value,
        "started_at": datetime.utcnow().isoformat(),
        "completed_at": None,
        "progress_percent": 0,
        "current_stage": "initializing",
        "resources_scanned": 0,
        "findings": [],
        "errors": [],
        "request": request
    }
    
    # Start background scan
    background_tasks.add_task(execute_scan_task, scan_id, request)
    
    return CloudScanResponse(
        scan_id=scan_id,
        status=ScanStatus.PENDING,
        provider=request.provider.value,
        started_at=active_scans[scan_id]["started_at"],
        message=f"Cloud security scan initiated for {request.provider.value}",
        estimated_duration_seconds=300
    )


@router.get("/scan/{scan_id}/status", response_model=ScanStatusResponse)
async def get_scan_status(scan_id: str):
    """
    Get the status of a cloud security scan.
    
    Returns current progress, stage, and any errors encountered.
    """
    scan_data = active_scans.get(scan_id)
    if not scan_data:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return ScanStatusResponse(
        scan_id=scan_data["scan_id"],
        status=scan_data["status"],
        provider=scan_data["provider"],
        started_at=scan_data["started_at"],
        completed_at=scan_data.get("completed_at"),
        progress_percent=scan_data["progress_percent"],
        current_stage=scan_data["current_stage"],
        resources_scanned=scan_data["resources_scanned"],
        findings_count=len(scan_data["findings"]),
        errors=scan_data["errors"]
    )


@router.get("/findings", response_model=FindingListResponse)
async def list_findings(
    provider: Optional[CloudProviderEnum] = None,
    severity: Optional[SecurityFindingSeverity] = None,
    status: Optional[SecurityFindingStatus] = SecurityFindingStatus.OPEN,
    finding_type: Optional[str] = None,
    resource_type: Optional[str] = None,
    region: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0)
):
    """
    List cloud security findings with optional filtering.
    
    Returns paginated list of findings from all scans.
    Supports filtering by provider, severity, status, type, and region.
    """
    # Filter findings
    filtered = list(findings_store.values())
    
    if provider:
        filtered = [f for f in filtered if f.provider == provider.value]
    
    if severity:
        filtered = [f for f in filtered if f.severity == severity]
    
    if status:
        filtered = [f for f in filtered if f.status == status]
    
    if finding_type:
        filtered = [f for f in filtered if f.finding_type == finding_type]
    
    if resource_type:
        filtered = [f for f in filtered if f.resource_type == resource_type]
    
    if region:
        filtered = [f for f in filtered if f.region == region]
    
    # Apply pagination
    total = len(filtered)
    paginated = filtered[offset:offset + limit]
    
    return FindingListResponse(
        total=total,
        limit=limit,
        offset=offset,
        findings=[finding_to_response(f) for f in paginated]
    )


@router.get("/findings/{finding_id}", response_model=FindingDetailResponse)
async def get_finding_detail(finding_id: str):
    """
    Get detailed information about a specific finding.
    
    Returns full finding details including evidence, remediation guidance,
    and compliance framework mappings.
    """
    finding = findings_store.get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    
    return finding_to_detail_response(finding)


@router.get("/findings/summary", response_model=FindingSummaryResponse)
async def get_findings_summary():
    """
    Get a summary of all findings.
    
    Provides aggregated statistics across all cloud security findings
    including counts by severity, provider, status, and type.
    """
    all_findings = list(findings_store.values())
    
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    provider_counts: Dict[str, int] = {}
    status_counts: Dict[str, int] = {}
    type_counts: Dict[str, int] = {}
    
    for finding in all_findings:
        severity_counts[finding.severity.value] += 1
        provider_counts[finding.provider] = provider_counts.get(finding.provider, 0) + 1
        status_counts[finding.status.value] = status_counts.get(finding.status.value, 0) + 1
        type_counts[finding.finding_type] = type_counts.get(finding.finding_type, 0) + 1
    
    return FindingSummaryResponse(
        total_findings=len(all_findings),
        by_severity=SeveritySummary(**severity_counts),
        by_provider=provider_counts,
        by_status=status_counts,
        by_type=type_counts
    )


@router.patch("/findings/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: str,
    request: UpdateFindingRequest
):
    """
    Update a finding's status or add notes.
    
    Used to mark findings as resolved, suppressed, or false positive.
    """
    finding = findings_store.get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    
    if request.status:
        finding.update_status(request.status)
    
    if request.notes:
        finding.evidence["notes"] = request.notes
    
    return finding_to_response(finding)


@router.get("/providers")
async def list_supported_providers():
    """
    List supported cloud providers and their scan capabilities.
    
    Returns available providers and what types of scans are supported for each.
    """
    return {
        "providers": [
            {
                "id": "aws",
                "name": "Amazon Web Services",
                "supported_scans": ["iam", "network", "storage", "activity_logs"],
                "regions": ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"]
            },
            {
                "id": "azure",
                "name": "Microsoft Azure",
                "supported_scans": ["iam", "network", "storage"],
                "regions": ["eastus", "westeurope", "southeastasia"]
            },
            {
                "id": "gcp",
                "name": "Google Cloud Platform",
                "supported_scans": ["iam", "network", "storage"],
                "regions": ["us-central1", "europe-west1", "asia-east1"]
            }
        ]
    }


@router.delete("/scan/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_scan(scan_id: str):
    """
    Cancel a running scan.
    
    Stops an in-progress scan and marks it as cancelled.
    """
    scan_data = active_scans.get(scan_id)
    if not scan_data:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    if scan_data["status"] in [ScanStatus.COMPLETED, ScanStatus.FAILED]:
        raise HTTPException(status_code=400, detail="Cannot cancel a completed or failed scan")
    
    scan_data["status"] = ScanStatus.CANCELLED
    scan_data["completed_at"] = datetime.utcnow().isoformat()
    
    return None
