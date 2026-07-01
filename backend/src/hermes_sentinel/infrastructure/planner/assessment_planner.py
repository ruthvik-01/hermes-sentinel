"""
Assessment Planner - Intelligent assessment planning engine.

The planner discovers the target, understands technologies,
and decides which assessments are applicable.

Key Principles:
- Dynamic assessment selection (skip irrelevant)
- Technology-driven planning
- Extensible without code modifications
- Confidence-based decisions
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Type
from uuid import UUID, uuid4


class AssessmentApplicability(str, Enum):
    """Applicability score for assessment modules."""
    ESSENTIAL = "essential"  # Must run
    RECOMMENDED = "recommended"  # Should run
    OPTIONAL = "optional"  # Can run
    NOT_APPLICABLE = "not_applicable"  # Skip


class AssessmentPhase(str, Enum):
    """Phases of assessment execution."""
    DISCOVERY = "discovery"
    FRONTEND = "frontend"
    BACKEND = "backend"
    API = "api"
    DATABASE = "database"
    CLOUD = "cloud"
    DEVOPS = "devops"
    SECURITY = "security"
    RISK_ANALYSIS = "risk_analysis"
    ARCHITECTURE = "architecture"
    REPORTING = "reporting"


class TechnologyType(str, Enum):
    """Detected technology types."""
    REACT = "react"
    VUE = "vue"
    ANGULAR = "angular"
    NEXT_JS = "next_js"
    STATIC_SITE = "static_site"
    NODE_JS = "node_js"
    PYTHON = "python"
    JAVA = "java"
    GO = "go"
    REST_API = "rest_api"
    GRAPHQL = "graphql"
    WEBSOCKET = "websocket"
    POSTGRESQL = "postgresql"
    MYSQL = "mysql"
    MONGODB = "mongodb"
    REDIS = "redis"
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    DOCKER = "docker"
    KUBERNETES = "kubernetes"
    TERRAFORM = "terraform"
    NGINX = "nginx"
    APACHE = "apache"


@dataclass
class Capability:
    """
    A capability the target possesses.
    
    Detected during discovery phase and used for planning.
    """
    capability_type: str
    technology: TechnologyType
    confidence: float  # 0.0 - 1.0
    evidence: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))


@dataclass
class AssessmentModule:
    """
    An assessment module with its requirements.
    
    Modules are dynamically selected based on discovered capabilities.
    """
    phase: AssessmentPhase
    name: str
    description: str
    estimated_duration: int
    required_capabilities: List[TechnologyType] = field(default_factory=list)
    excluded_capabilities: List[TechnologyType] = field(default_factory=list)
    optional_capabilities: List[TechnologyType] = field(default_factory=list)
    priority: int = 100  # Lower = higher priority
    always_run: bool = False
    minimum_confidence: float = 0.5
    
    def evaluate_applicability(
        self,
        capabilities: List[Capability],
    ) -> tuple[AssessmentApplicability, float, str]:
        """
        Evaluate how applicable this module is to the target.
        
        Returns:
            (applicability, confidence, reasoning)
        """
        # Check excluded capabilities
        for cap in capabilities:
            if cap.technology in self.excluded_capabilities:
                if cap.confidence >= self.minimum_confidence:
                    return (
                        AssessmentApplicability.NOT_APPLICABLE,
                        0.0,
                        f"Excluded by {cap.technology.value} detection"
                    )
        
        # Check required capabilities
        matched_required = 0
        required_confidence = 0.0
        missing_required = []
        
        for req_cap in self.required_capabilities:
            found = False
            for cap in capabilities:
                if cap.technology == req_cap:
                    if cap.confidence >= self.minimum_confidence:
                        matched_required += 1
                        required_confidence += cap.confidence
                        found = True
                        break
            if not found:
                missing_required.append(req_cap.value)
        
        if missing_required and not self.optional_capabilities:
            # Has required capabilities but some missing
            if matched_required > 0:
                return (
                    AssessmentApplicability.OPTIONAL,
                    required_confidence / len(self.required_capabilities),
                    f"Partial match, missing: {', '.join(missing_required)}"
                )
            return (
                AssessmentApplicability.NOT_APPLICABLE,
                0.0,
                f"Missing required: {', '.join(missing_required)}"
            )
        
        # Calculate confidence score
        if self.required_capabilities:
            confidence = required_confidence / len(self.required_capabilities)
        else:
            # No required capabilities - based on optional matches
            optional_matches = sum(
                1 for cap in capabilities
                if cap.technology in self.optional_capabilities
                and cap.confidence >= self.minimum_confidence
            )
            confidence = optional_matches / max(len(self.optional_capabilities), 1)
        
        # Determine applicability
        if self.always_run:
            return AssessmentApplicability.ESSENTIAL, 1.0, "Always run module"
        
        if confidence >= 0.8:
            return AssessmentApplicability.ESSENTIAL, confidence, "Strong capability match"
        elif confidence >= 0.6:
            return AssessmentApplicability.RECOMMENDED, confidence, "Moderate capability match"
        elif confidence >= 0.3:
            return AssessmentApplicability.OPTIONAL, confidence, "Weak capability match"
        else:
            return AssessmentApplicability.NOT_APPLICABLE, confidence, "Insufficient evidence"


@dataclass
class PlannedAssessment:
    """
    An assessment planned for execution.
    
    Contains the module, applicability score, and reasoning.
    """
    module: AssessmentModule
    applicability: AssessmentApplicability
    confidence: float
    reasoning: str
    planned_start: Optional[datetime] = None
    planned_end: Optional[datetime] = None
    execution_order: int = 0
    dependencies: List[str] = field(default_factory=list)
    skip_reason: Optional[str] = None
    
    @property
    def should_execute(self) -> bool:
        """Determine if this assessment should be executed."""
        return self.applicability in [
            AssessmentApplicability.ESSENTIAL,
            AssessmentApplicability.RECOMMENDED,
        ] and self.confidence >= self.module.minimum_confidence


@dataclass
class AssessmentPlan:
    """
    Complete assessment plan.
    
    Generated by the planner and executed by the orchestrator.
    """
    id: UUID = field(default_factory=uuid4)
    target: str = ""
    detected_capabilities: List[Capability] = field(default_factory=list)
    planned_assessments: List[PlannedAssessment] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    estimated_duration: int = 0
    total_modules: int = 0
    skipped_modules: int = 0
    
    def get_modules_to_execute(self) -> List[PlannedAssessment]:
        """Get assessments that should be executed."""
        return [p for p in self.planned_assessments if p.should_execute]
    
    def get_skipped_modules(self) -> List[PlannedAssessment]:
        """Get assessments that were skipped with reasons."""
        return [
            p for p in self.planned_assessments
            if not p.should_execute and p.applicability == AssessmentApplicability.NOT_APPLICABLE
        ]
    
    def get_summary(self) -> Dict[str, Any]:
        """Get plan summary for display."""
        to_execute = self.get_modules_to_execute()
        skipped = self.get_skipped_modules()
        
        return {
            "total_modules": len(self.planned_assessments),
            "modules_to_execute": len(to_execute),
            "modules_skipped": len(skipped),
            "estimated_duration_seconds": sum(
                m.module.estimated_duration for m in to_execute
            ),
            "detected_capabilities": [
                {"type": c.technology.value, "confidence": c.confidence}
                for c in self.detected_capabilities
            ],
            "execution_order": [
                {
                    "phase": m.module.phase.value,
                    "name": m.module.name,
                    "confidence": m.confidence,
                    "reasoning": m.reasoning,
                }
                for m in sorted(to_execute, key=lambda x: x.execution_order)
            ],
            "skipped_with_reasons": [
                {"name": m.module.name, "reason": m.reasoning}
                for m in skipped
            ],
        }


class CapabilityDetector(ABC):
    """
    Abstract detector for target capabilities.
    
    Implementations detect specific technologies from tool results.
    """
    
    @abstractmethod
    async def detect(self, target: str, tool_results: Dict[str, Any]) -> List[Capability]:
        """
        Detect capabilities from tool results.
        
        Args:
            target: Assessment target
            tool_results: Results from discovery tools
            
        Returns:
            List of detected capabilities
        """
        pass


class TechnologyDetector(CapabilityDetector):
    """
    Detects technologies from HTTP headers, responses, and content.
    """
    
    TECHNOLOGY_SIGNATURES = {
        TechnologyType.REACT: ["react", "_react", "reactroot"],
        TechnologyType.VUE: ["vue", "__ vue", "v-"],
        TechnologyType.ANGULAR: ["angular", "ng-"],
        TechnologyType.NEXT_JS: ["next.js", "__next"],
        TechnologyType.STATIC_SITE: ["<!-- static -->", "jekyll", "hugo"],
        TechnologyType.NODE_JS: ["node.js", "express", "koa", "fastify"],
        TechnologyType.PYTHON: ["python", "django", "flask", "fastapi"],
        TechnologyType.AWS: ["aws", "amazon", "awsalb", "x-amz"],
        TechnologyType.AZURE: ["azure", "microsoft"],
        TechnologyType.GCP: ["google cloud", "gcp", "app engine"],
        TechnologyType.DOCKER: ["docker", "container"],
        TechnologyType.KUBERNETES: ["kubernetes", "k8s"],
        TechnologyType.NGINX: ["nginx"],
        TechnologyType.APACHE: ["apache"],
    }
    
    async def detect(self, target: str, tool_results: Dict[str, Any]) -> List[Capability]:
        """Detect technologies from tool outputs."""
        capabilities = []
        
        # Check HTTP headers
        http_result = tool_results.get("http", {})
        headers = http_result.get("parsed_data", {}).get("headers", {})
        raw_output = http_result.get("raw_output", "")
        
        server_header = headers.get("server", "").lower()
        powered_by = headers.get("x-powered-by", "").lower()
        content = raw_output.lower()
        
        for tech, signatures in self.TECHNOLOGY_SIGNATURES.items():
            confidence = 0.0
            evidence = []
            
            for signature in signatures:
                if signature in server_header:
                    confidence += 0.3
                    evidence.append(f"Server header: {signature}")
                if signature in powered_by:
                    confidence += 0.3
                    evidence.append(f"X-Powered-By: {signature}")
                if signature in content:
                    confidence += 0.2
                    evidence.append(f"Content contains: {signature}")
            
            if confidence > 0:
                capabilities.append(Capability(
                    capability_type="technology",
                    technology=tech,
                    confidence=min(confidence, 1.0),
                    evidence=evidence,
                ))
        
        return capabilities


class AssessmentPlanner:
    """
    Intelligent assessment planner.
    
    Discovers target capabilities and generates optimal assessment plan.
    """
    
    # Assessment module definitions
    DEFAULT_MODULES: List[AssessmentModule] = [
        # Discovery
        AssessmentModule(
            phase=AssessmentPhase.DISCOVERY,
            name="Asset Discovery",
            description="Discover all assets and technologies",
            always_run=True,
            estimated_duration=300,
        ),
        # Frontend
        AssessmentModule(
            phase=AssessmentPhase.FRONTEND,
            name="Frontend Security",
            description="Analyze client-side security",
            optional_capabilities=[
                TechnologyType.REACT, TechnologyType.VUE,
                TechnologyType.ANGULAR, TechnologyType.NEXT_JS,
            ],
            excluded_capabilities=[TechnologyType.STATIC_SITE],
            estimated_duration=600,
        ),
        # Backend
        AssessmentModule(
            phase=AssessmentPhase.BACKEND,
            name="Backend Security",
            description="Analyze server-side security",
            optional_capabilities=[
                TechnologyType.NODE_JS, TechnologyType.PYTHON,
                TechnologyType.JAVA, TechnologyType.GO,
            ],
            estimated_duration=900,
        ),
        # API
        AssessmentModule(
            phase=AssessmentPhase.API,
            name="API Security",
            description="Analyze API security",
            required_capabilities=[],
            optional_capabilities=[
                TechnologyType.REST_API, TechnologyType.GRAPHQL,
            ],
            estimated_duration=600,
        ),
        # Database
        AssessmentModule(
            phase=AssessmentPhase.DATABASE,
            name="Database Security",
            description="Analyze database security",
            optional_capabilities=[
                TechnologyType.POSTGRESQL, TechnologyType.MYSQL,
                TechnologyType.MONGODB, TechnologyType.REDIS,
            ],
            estimated_duration=400,
        ),
        # Cloud
        AssessmentModule(
            phase=AssessmentPhase.CLOUD,
            name="Cloud Security",
            description="Analyze cloud infrastructure",
            optional_capabilities=[
                TechnologyType.AWS, TechnologyType.AZURE, TechnologyType.GCP,
            ],
            estimated_duration=800,
        ),
        # DevOps
        AssessmentModule(
            phase=AssessmentPhase.DEVOPS,
            name="DevOps Security",
            description="Analyze CI/CD and container security",
            optional_capabilities=[
                TechnologyType.DOCKER, TechnologyType.KUBERNETES,
                TechnologyType.TERRAFORM,
            ],
            estimated_duration=500,
        ),
        # Security
        AssessmentModule(
            phase=AssessmentPhase.SECURITY,
            name="Security Headers",
            description="Analyze security headers",
            always_run=True,
            estimated_duration=60,
        ),
        # Risk Analysis
        AssessmentModule(
            phase=AssessmentPhase.RISK_ANALYSIS,
            name="Risk Analysis",
            description="Analyze and correlate findings",
            always_run=True,
            estimated_duration=120,
        ),
        # Architecture
        AssessmentModule(
            phase=AssessmentPhase.ARCHITECTURE,
            name="Architecture Review",
            description="Review infrastructure architecture",
            optional_capabilities=[
                TechnologyType.AWS, TechnologyType.AZURE, TechnologyType.GCP,
            ],
            estimated_duration=300,
        ),
        # Reporting
        AssessmentModule(
            phase=AssessmentPhase.REPORTING,
            name="Report Generation",
            description="Generate assessment reports",
            always_run=True,
            estimated_duration=180,
        ),
    ]
    
    def __init__(self, modules: Optional[List[AssessmentModule]] = None):
        self.modules = modules or self.DEFAULT_MODULES
        self.detectors: List[CapabilityDetector] = [TechnologyDetector()]
    
    def register_detector(self, detector: CapabilityDetector) -> None:
        """Register a new capability detector."""
        self.detectors.append(detector)
    
    def register_module(self, module: AssessmentModule) -> None:
        """
        Register a new assessment module.
        
        This enables extending the planner without code modifications.
        """
        self.modules.append(module)
    
    async def create_plan(
        self,
        target: str,
        tool_results: Optional[Dict[str, Any]] = None,
    ) -> AssessmentPlan:
        """
        Create an intelligent assessment plan.
        
        Args:
            target: Assessment target URL
            tool_results: Results from discovery tools (optional)
            
        Returns:
            AssessmentPlan with dynamically selected modules
        """
        tool_results = tool_results or {}
        
        # Step 1: Discover capabilities
        detected_capabilities: List[Capability] = []
        for detector in self.detectors:
            caps = await detector.detect(target, tool_results)
            detected_capabilities.extend(caps)
        
        # Step 2: Evaluate each module
        planned_assessments: List[PlannedAssessment] = []
        execution_order = 0
        
        for module in self.modules:
            applicability, confidence, reasoning = module.evaluate_applicability(
                detected_capabilities
            )
            
            planned = PlannedAssessment(
                module=module,
                applicability=applicability,
                confidence=confidence,
                reasoning=reasoning,
                execution_order=execution_order,
            )
            
            # Set execution order only for modules that will run
            if planned.should_execute:
                execution_order += 1
            
            planned_assessments.append(planned)
        
        # Step 3: Build plan
        plan = AssessmentPlan(
            target=target,
            detected_capabilities=detected_capabilities,
            planned_assessments=planned_assessments,
            total_modules=len(planned_assessments),
            skipped_modules=len([p for p in planned_assessments if not p.should_execute]),
        )
        
        # Calculate estimated duration
        to_execute = plan.get_modules_to_execute()
        plan.estimated_duration = sum(m.module.estimated_duration for m in to_execute)
        
        return plan
    
    def get_plan_explanation(self, plan: AssessmentPlan) -> str:
        """
        Generate human-readable explanation of the plan.
        
        Args:
            plan: Assessment plan
            
        Returns:
            Human-readable explanation
        """
        lines = ["Assessment Plan Explanation", "=" * 40, ""]
        
        # Detected technologies
        lines.append("Detected Technologies:")
        for cap in plan.detected_capabilities:
            lines.append(f"  - {cap.technology.value}: {cap.confidence:.0%} confidence")
            for evidence in cap.evidence[:2]:  # Show top 2
                lines.append(f"    → {evidence}")
        lines.append("")
        
        # Selected modules
        lines.append("Modules Selected for Execution:")
        for assessment in plan.get_modules_to_execute():
            lines.append(f"  ✓ {assessment.module.name}")
            lines.append(f"    Phase: {assessment.module.phase.value}")
            lines.append(f"    Confidence: {assessment.confidence:.0%}")
            lines.append(f"    Reason: {assessment.reasoning}")
            lines.append(f"    Duration: {assessment.module.estimated_duration}s")
            lines.append("")
        
        # Skipped modules
        skipped = plan.get_skipped_modules()
        if skipped:
            lines.append("Modules Skipped:")
            for assessment in skipped:
                lines.append(f"  ✗ {assessment.module.name}")
                lines.append(f"    Reason: {assessment.reasoning}")
            lines.append("")
        
        lines.append(f"Total Duration Estimate: {plan.estimated_duration // 60} minutes")
        lines.append(f"Modules to Run: {len(plan.get_modules_to_execute())}")
        lines.append(f"Modules Skipped: {len(skipped)}")
        
        return "\n".join(lines)
