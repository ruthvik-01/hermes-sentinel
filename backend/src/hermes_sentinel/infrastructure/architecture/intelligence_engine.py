"""
Architecture Intelligence Engine

Flagship capability: Generate current architecture, analyze weaknesses,
recommend secure architecture.

Hermes becomes an AI Cloud Architect.

Supports: AWS, Azure, GCP

Generates:
- Current Architecture
- Weakness Analysis
- Recommended Architecture
- Terraform-ready configurations
- Implementation guidance
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

from ...domain.value_objects.assessment import SeverityLevel


class CloudProvider(str, Enum):
    """Supported cloud providers."""
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"


class ArchitectureComponentType(str, Enum):
    """Types of architecture components."""
    # Network
    VPC = "vpc"
    SUBNET = "subnet"
    SECURITY_GROUP = "security_group"
    NETWORK_ACL = "network_acl"
    LOAD_BALANCER = "load_balancer"
    VPN = "vpn"
    GATEWAY = "gateway"
    
    # Compute
    VM = "vm"
    CONTAINER = "container"
    KUBERNETES = "kubernetes"
    LAMBDA = "lambda"
    FUNCTION = "function"
    
    # Database
    SQL_DATABASE = "sql_database"
    NO_SQL_DATABASE = "no_sql_database"
    CACHE = "cache"
    DATA_WAREHOUSE = "data_warehouse"
    
    # Storage
    OBJECT_STORAGE = "object_storage"
    FILE_STORAGE = "file_storage"
    BLOCK_STORAGE = "block_storage"
    
    # Security
    WAF = "waf"
    FIREWALL = "firewall"
    DLP = "dlp"
    SECRETS_MANAGER = "secrets_manager"
    KMS = "kms"
    IAM = "iam"
    
    # API
    API_GATEWAY = "api_gateway"
    CDN = "cdn"
    
    # Monitoring
    MONITORING = "monitoring"
    LOGGING = "logging"
    ALERTING = "alerting"


class ArchitecturePattern(str, Enum):
    """Architecture patterns."""
    MONOLITH = "monolith"
    MICROSERVICES = "microservices"
    SERVERLESS = "serverless"
    HYBRID = "hybrid"
    MULTI_CLOUD = "multi_cloud"


@dataclass
class ArchitectureComponent:
    """
    Discovered or recommended architecture component.
    """
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    component_type: ArchitectureComponentType = ArchitectureComponentType.VM
    provider: CloudProvider = CloudProvider.AWS
    
    # Configuration
    configuration: Dict[str, Any] = field(default_factory=dict)
    current_settings: Dict[str, Any] = field(default_factory=dict)
    recommended_settings: Dict[str, Any] = field(default_factory=dict)
    
    # Security
    security_score: float = 0.0
    risk_level: str = "medium"
    compliance_status: str = "unknown"
    
    # Relationships
    depends_on: List[UUID] = field(default_factory=list)
    exposed_to: List[UUID] = field(default_factory=list)
    protects: List[UUID] = field(default_factory=list)
    
    # Status
    detected: bool = False
    recommended: bool = False
    existing_resource_id: Optional[str] = None
    
    # Metadata
    tags: List[str] = field(default_factory=list)
    region: Optional[str] = None
    cost_estimate_monthly: Optional[Decimal] = None
    
    def __post_init__(self):
        self.security_score = max(0.0, min(1.0, self.security_score))


@dataclass
class NetworkSegment:
    """
    Network segment (VPC, subnet, etc.).
    """
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    segment_type: str = "subnet"  # vpc, subnet, dmz, private, public
    cidr: Optional[str] = None
    purpose: str = ""
    
    # Security
    is_public: bool = False
    is_isolated: bool = False
    inbound_rules: List[Dict[str, Any]] = field(default_factory=list)
    outbound_rules: List[Dict[str, Any]] = field(default_factory=list)
    
    # Components in this segment
    component_ids: List[UUID] = field(default_factory=list)
    
    # Risk
    exposure_level: float = 0.0
    risk_factors: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        self.exposure_level = max(0.0, min(1.0, self.exposure_level))


@dataclass
class ArchitectureWeakness:
    """
    Identified architecture weakness.
    """
    id: UUID = field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    severity: SeverityLevel = SeverityLevel.MEDIUM
    category: str = ""
    
    # Location
    affected_component_ids: List[UUID] = field(default_factory=list)
    affected_segments: List[str] = field(default_factory=list)
    
    # Analysis
    cwe_id: Optional[str] = None
    cve_ids: List[str] = field(default_factory=list)
    compliance_mappings: List[str] = field(default_factory=list)
    
    # Risk
    likelihood: float = 0.5
    business_impact: str = ""
    technical_impact: str = ""
    
    # Remediation
    remediation_difficulty: str = "moderate"
    estimated_fix_time: str = "unknown"
    
    # Evidence
    evidence: str = ""
    confidence: float = 0.0
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))
        self.likelihood = max(0.0, min(1.0, self.likelihood))


@dataclass
class ArchitectureRecommendation:
    """
    Architecture security recommendation.
    """
    id: UUID = field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    priority: str = "medium"
    
    # What to change
    component_id: Optional[UUID] = None
    action: str = ""  # add, remove, modify, relocate
    
    # Before and After
    current_architecture: str = ""
    recommended_architecture: str = ""
    architectural_change: str = ""
    
    # Justification
    security_benefit: str = ""
    performance_impact: str = ""
    cost_impact: str = ""
    operational_complexity: str = ""
    trade_offs: List[str] = field(default_factory=list)
    
    # Implementation
    implementation_steps: List[str] = field(default_factory=list)
    terraform_changes: str = ""
    validation_steps: List[str] = field(default_factory=list)
    rollback_steps: List[str] = field(default_factory=list)
    
    # References
    cves_addressed: List[str] = field(default_factory=list)
    compliance_standards: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        pass


@dataclass
class CurrentArchitecture:
    """
    Discovered current architecture.
    """
    id: UUID = field(default_factory=uuid4)
    provider: CloudProvider = CloudProvider.AWS
    pattern: ArchitecturePattern = ArchitecturePattern.MONOLITH
    
    # Components
    components: List[ArchitectureComponent] = field(default_factory=list)
    networks: List[NetworkSegment] = field(default_factory=list)
    
    # Security
    security_score: float = 0.0
    zero_trust_maturity: float = 0.0
    
    # Data Flow
    data_flows: List[Dict[str, Any]] = field(default_factory=list)
    trust_boundaries: List[Dict[str, Any]] = field(default_factory=list)
    
    # Evidence
    detection_confidence: float = 0.0
    detected_technologies: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        self.security_score = max(0.0, min(1.0, self.security_score))
        self.zero_trust_maturity = max(0.0, min(1.0, self.zero_trust_maturity))


@dataclass
class RecommendedArchitecture:
    """
    AI-generated recommended architecture.
    """
    id: UUID = field(default_factory=uuid4)
    provider: CloudProvider = CloudProvider.AWS
    pattern: ArchitecturePattern = ArchitecturePattern.MICROSERVICES
    
    # Components
    components: List[ArchitectureComponent] = field(default_factory=list)
    networks: List[NetworkSegment] = field(default_factory=list)
    
    # Security
    security_score: float = 0.0
    zero_trust_maturity: float = 0.0
    security_improvements: List[str] = field(default_factory=list)
    
    # Cost
    estimated_monthly_cost: Optional[Decimal] = None
    cost_delta_from_current: Optional[Decimal] = None
    
    # Migration
    migration_complexity: str = "medium"
    estimated_migration_time: str = "unknown"
    migration_steps: List[str] = field(default_factory=list)
    
    # Comparison
    improvements: List[str] = field(default_factory=list)
    trade_offs: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        self.security_score = max(0.0, min(1.0, self.security_score))


@dataclass
class ArchitectureAnalysis:
    """
    Complete architecture analysis.
    """
    id: UUID = field(default_factory=uuid4)
    assessment_id: UUID = field(default_factory=uuid4)
    target: str = ""
    
    # State
    current: Optional[CurrentArchitecture] = None
    weaknesses: List[ArchitectureWeakness] = field(default_factory=list)
    recommendations: List[ArchitectureRecommendation] = field(default_factory=list)
    recommended: Optional[RecommendedArchitecture] = None
    
    # Analysis
    security_score_delta: float = 0.0
    risk_reduction: float = 0.0
    
    # Terraform
    terraform_current: str = ""
    terraform_recommended: str = ""
    terraform_diff: str = ""
    
    # Metadata
    generated_at: datetime = field(default_factory=datetime.utcnow)
    confidence: float = 0.0


class ArchitectureIntelligenceEngine:
    """
    AI Architecture Intelligence Engine.
    
    Analyzes discovered infrastructure and generates
    secure architecture recommendations.
    """
    
    # Architecture patterns by technology
    PATTERNS = {
        "react": ArchitecturePattern.MICROSERVICES,
        "vue": ArchitecturePattern.MICROSERVICES,
        "node_js": ArchitecturePattern.MICROSERVICES,
        "python": ArchitecturePattern.MICROSERVICES,
        "container": ArchitecturePattern.MICROSERVICES,
        "serverless": ArchitecturePattern.SERVERLESS,
        "lambda": ArchitecturePattern.SERVERLESS,
        "static_site": ArchitecturePattern.SERVERLESS,
    }
    
    # Secure defaults by provider
    SECURE_DEFAULTS = {
        CloudProvider.AWS: {
            "vpc": {
                "enable_dns_hostnames": True,
                "enable_dns_support": True,
                "instance_tenancy": "default",
            },
            "subnet": {
                "map_public_ip_on_launch": False,
            },
            "security_group": {
                "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}],
                "ingress": [],  # Deny all by default
            },
            "iam": {
                "password_policy": {
                    "minimum_password_length": 14,
                    "require_symbols": True,
                    "require_numbers": True,
                    "require_uppercase": True,
                    "require_lowercase": True,
                    "allow_users_to_change_password": True,
                    "max_password_age": 90,
                    "password_reuse_prevention": 12,
                },
                "mfa_required": True,
            },
            "s3": {
                "versioning_enabled": True,
                "encryption": "AES256",
                "public_access_blocked": True,
            },
            "rds": {
                "encryption_at_rest": True,
                "multi_az": True,
                "backup_retention": 7,
                "deletion_protection": True,
                "publicly_accessible": False,
            },
        },
        CloudProvider.AZURE: {
            "network": {
                "ddos_protection": True,
            },
            "storage": {
                "https_only": True,
                "encryption": "Microsoft.Storage",
            },
            "sql": {
                "encryption": True,
                "threat_detection": True,
            },
        },
        CloudProvider.GCP: {
            "vpc": {
                "flow_logs": True,
            },
            "storage": {
                "uniform_bucket_level_access": True,
            },
            "iam": {
                "workload_identity": True,
            },
        },
    }
    
    def __init__(self, llm_client=None):
        self.llm_client = llm_client
    
    async def analyze_architecture(
        self,
        assessment_id: UUID,
        target: str,
        discovered_components: List[Dict[str, Any]],
        provider: CloudProvider = CloudProvider.AWS,
    ) -> ArchitectureAnalysis:
        """
        Analyze infrastructure and generate recommendations.
        
        Args:
            assessment_id: Assessment reference
            target: Target system
            discovered_components: Components detected during assessment
            provider: Cloud provider
            
        Returns:
            Complete architecture analysis
        """
        # Step 1: Build current architecture model
        current = await self._analyze_current_architecture(
            provider, discovered_components
        )
        
        # Step 2: Identify weaknesses
        weaknesses = await self._identify_weaknesses(current, discovered_components)
        
        # Step 3: Generate recommendations
        recommendations = await self._generate_recommendations(
            current, weaknesses, provider
        )
        
        # Step 4: Build recommended architecture
        recommended = await self._build_recommended_architecture(
            current, recommendations, provider
        )
        
        # Step 5: Generate Terraform
        terraform_current = self._generate_terraform(current, provider)
        terraform_recommended = self._generate_terraform(recommended, provider)
        
        # Step 6: Calculate deltas
        security_delta = recommended.security_score - current.security_score
        
        return ArchitectureAnalysis(
            assessment_id=assessment_id,
            target=target,
            current=current,
            weaknesses=weaknesses,
            recommendations=recommendations,
            recommended=recommended,
            security_score_delta=security_delta,
            risk_reduction=security_delta * 0.8,  # Conservative estimate
            terraform_current=terraform_current,
            terraform_recommended=terraform_recommended,
            terraform_diff=self._generate_diff(terraform_current, terraform_recommended),
            confidence=0.85,
        )
    
    async def _analyze_current_architecture(
        self,
        provider: CloudProvider,
        components: List[Dict[str, Any]],
    ) -> CurrentArchitecture:
        """Analyze current architecture from discovered components."""
        arch_components: List[ArchitectureComponent] = []
        networks: List[NetworkSegment] = []
        
        # Detect pattern from technologies
        detected_techs = [c.get("technology", "") for c in components]
        pattern = self._detect_pattern(detected_techs)
        
        # Build components
        for comp in components:
            component = ArchitectureComponent(
                name=comp.get("name", "unknown"),
                component_type=self._map_component_type(comp.get("type", "")),
                provider=provider,
                detected=True,
                existing_resource_id=comp.get("resource_id"),
                configuration=comp.get("configuration", {}),
                current_settings=comp.get("settings", {}),
                security_score=self._calculate_component_security(comp),
            )
            arch_components.append(component)
        
        # Build network segments
        networks = self._infer_network_segments(arch_components, provider)
        
        # Calculate overall security score
        if arch_components:
            security_score = sum(c.security_score for c in arch_components) / len(arch_components)
        else:
            security_score = 0.0
        
        return CurrentArchitecture(
            provider=provider,
            pattern=pattern,
            components=arch_components,
            networks=networks,
            security_score=security_score,
            zero_trust_maturity=self._calculate_zero_trust_maturity(arch_components),
            detected_technologies=detected_techs,
            detection_confidence=0.8,
        )
    
    async def _identify_weaknesses(
        self,
        current: CurrentArchitecture,
        components: List[Dict[str, Any]],
    ) -> List[ArchitectureWeakness]:
        """Identify architecture weaknesses."""
        weaknesses = []
        
        # Check for common patterns
        for component in current.components:
            # Check exposure
            if component.is_public and component.component_type == ArchitectureComponentType.VM:
                weaknesses.append(ArchitectureWeakness(
                    title=f"{component.name} exposed to internet",
                    description=f"Virtual machine {component.name} should not be publicly accessible",
                    severity=SeverityLevel.HIGH,
                    category="exposure",
                    affected_component_ids=[component.id],
                    business_impact="Direct internet exposure increases attack surface",
                    technical_impact="RCE, data breach possible",
                    remediation_difficulty="easy",
                    estimated_fix_time="30 minutes",
                    evidence=f"Component {component.name} configuration shows public access",
                    confidence=0.9,
                ))
            
            # Check database exposure
            if "database" in component.component_type.value and component.is_public:
                weaknesses.append(ArchitectureWeakness(
                    title=f"Database {component.name} publicly accessible",
                    description=f"Database should not be accessible from internet",
                    severity=SeverityLevel.CRITICAL,
                    category="data_exposure",
                    affected_component_ids=[component.id],
                    business_impact="Database breach, data exfiltration",
                    technical_impact="Complete database compromise",
                    remediation_difficulty="moderate",
                    estimated_fix_time="2 hours",
                    evidence="Database configuration shows public access",
                    confidence=0.95,
                ))
            
            # Check encryption
            if component.component_type in [
                ArchitectureComponentType.SQL_DATABASE,
                ArchitectureComponentType.NO_SQL_DATABASE,
            ] and not component.configuration.get("encryption"):
                weaknesses.append(ArchitectureWeakness(
                    title=f"{component.name} lacks encryption at rest",
                    description="Database encryption should be enabled",
                    severity=SeverityLevel.HIGH,
                    category="encryption",
                    affected_component_ids=[component.id],
                    business_impact="Data exposure if storage compromised",
                    remediation_difficulty="easy",
                    estimated_fix_time="30 minutes",
                    evidence="No encryption configuration detected",
                    confidence=0.85,
                ))
        
        # Check network segmentation
        for network in current.networks:
            if network.is_public and network.segment_type == "subnet":
                # Check if public subnet has private resources
                private_components = [
                    cid for cid in network.component_ids
                    if any(c.id == cid and c.component_type in [
                        ArchitectureComponentType.SQL_DATABASE,
                        ArchitectureComponentType.NO_SQL_DATABASE,
                        ArchitectureComponentType.CACHE,
                    ] for c in current.components)
                ]
                
                if private_components:
                    weaknesses.append(ArchitectureWeakness(
                        title=f"Private resources in public subnet",
                        description=f"Database/cache resources should be in private subnets",
                        severity=SeverityLevel.HIGH,
                        category="network_segmentation",
                        affected_component_ids=private_components,
                        business_impact="Increased exposure of sensitive data",
                        remediation_difficulty="complex",
                        estimated_fix_time="4 hours",
                        evidence="Resources detected in public subnet",
                        confidence=0.9,
                    ))
        
        return weaknesses
    
    async def _generate_recommendations(
        self,
        current: CurrentArchitecture,
        weaknesses: List[ArchitectureWeakness],
        provider: CloudProvider,
    ) -> List[ArchitectureRecommendation]:
        """Generate architecture recommendations."""
        recommendations = []
        
        for weakness in weaknesses:
            # Generate specific recommendation
            rec = self._recommendation_from_weakness(weakness, provider)
            if rec:
                recommendations.append(rec)
        
        # Add general recommendations
        if current.security_score < 0.6:
            recommendations.append(ArchitectureRecommendation(
                title="Implement Zero Trust Network Architecture",
                description="Move to a zero trust security model with micro-segmentation",
                priority="high",
                action="rearchitect",
                current_architecture="Traditional perimeter-based security",
                recommended_architecture="Zero trust with least-privilege access",
                security_benefit="Eliminates implicit trust, assumes breach",
                performance_impact="Minimal latency increase",
                cost_impact="Moderate increase for additional security services",
                operational_complexity="High initially, reduces over time",
                trade_offs=["Initial implementation complexity", "User experience changes"],
                implementation_steps=[
                    "Implement identity verification for all users",
                    "Deploy micro-segmentation",
                    "Enable MFA everywhere",
                    "Implement continuous monitoring",
                ],
            ))
        
        return recommendations
    
    async def _build_recommended_architecture(
        self,
        current: CurrentArchitecture,
        recommendations: List[ArchitectureRecommendation],
        provider: CloudProvider,
    ) -> RecommendedArchitecture:
        """Build recommended architecture model."""
        # Start with current
        recommended_components = []
        recommended_networks = []
        
        # Apply recommendations
        for rec in recommendations:
            if rec.action == "add" or rec.action == "modify":
                # Create/modify component
                component = ArchitectureComponent(
                    name="Secured " + (rec.current_architecture or "resource"),
                    component_type=ArchitectureComponentType.WAF,
                    provider=provider,
                    recommended=True,
                    security_score=0.9,
                    configuration=self._get_secure_defaults(ArchitectureComponentType.WAF, provider),
                )
                recommended_components.append(component)
        
        # Calculate score
        if recommended_components:
            security_score = sum(c.security_score for c in recommended_components) / len(recommended_components)
        else:
            security_score = current.security_score + 0.2
        
        return RecommendedArchitecture(
            provider=provider,
            pattern=current.pattern,
            components=recommended_components,
            networks=recommended_networks,
            security_score=min(1.0, security_score),
            zero_trust_maturity=0.8,
            improvements=[r.security_benefit for r in recommendations],
            trade_offs=[t for r in recommendations for t in r.trade_offs],
        )
    
    def _generate_terraform(
        self,
        architecture: CurrentArchitecture | RecommendedArchitecture,
        provider: CloudProvider,
    ) -> str:
        """Generate Terraform configuration for architecture."""
        lines = [
            f'# Hermes Generated Terraform - {provider.value}',
            f'# Generated: {datetime.utcnow().isoformat()}',
            '',
            'terraform {{',
            '  required_version = ">= 1.0"',
            '  required_providers {',
        ]
        
        if provider == CloudProvider.AWS:
            lines.append('    aws = {\n      source  = "hashicorp/aws"\n      version = "~> 5.0"\n    }')
        elif provider == CloudProvider.AZURE:
            lines.append('    azurerm = {\n      source  = "hashicorp/azurerm"\n      version = "~> 3.0"\n    }')
        elif provider == CloudProvider.GCP:
            lines.append('    google = {\n      source  = "hashicorp/google"\n      version = "~> 5.0"\n    }')
        
        lines.extend(['  }', '}', ''])
        
        # Generate resources
        for component in getattr(architecture, 'components', []):
            lines.append(f'# {component.name}')
            lines.append(f'# Type: {component.component_type.value}')
            lines.append(f'# Security Score: {component.security_score:.0%}')
            lines.append('')
        
        return '\n'.join(lines)
    
    def _generate_diff(self, current: str, recommended: str) -> str:
        """Generate diff between current and recommended Terraform."""
        import difflib
        current_lines = current.split('\n')
        recommended_lines = recommended.split('\n')
        
        diff = difflib.unified_diff(
            current_lines, recommended_lines,
            fromfile='current.tf',
            tofile='recommended.tf',
        )
        
        return '\n'.join(diff)
    
    def _detect_pattern(self, technologies: List[str]) -> ArchitecturePattern:
        """Detect architecture pattern from technologies."""
        tech_set = set(t.lower() for t in technologies)
        
        if "lambda" in tech_set or "serverless" in tech_set:
            return ArchitecturePattern.SERVERLESS
        elif "kubernetes" in tech_set or "container" in tech_set:
            return ArchitecturePattern.MICROSERVICES
        else:
            return ArchitecturePattern.HYBRID
    
    def _map_component_type(self, type_str: str) -> ArchitectureComponentType:
        """Map detected type to component type enum."""
        mapping = {
            "vm": ArchitectureComponentType.VM,
            "instance": ArchitectureComponentType.VM,
            "server": ArchitectureComponentType.VM,
            "container": ArchitectureComponentType.CONTAINER,
            "database": ArchitectureComponentType.SQL_DATABASE,
            "postgres": ArchitectureComponentType.SQL_DATABASE,
            "mysql": ArchitectureComponentType.SQL_DATABASE,
            "mongo": ArchitectureComponentType.NO_SQL_DATABASE,
            "redis": ArchitectureComponentType.CACHE,
            "s3": ArchitectureComponentType.OBJECT_STORAGE,
            "bucket": ArchitectureComponentType.OBJECT_STORAGE,
            "lambda": ArchitectureComponentType.LAMBDA,
            "function": ArchitectureComponentType.FUNCTION,
            "waf": ArchitectureComponentType.WAF,
            "elb": ArchitectureComponentType.LOAD_BALANCER,
            "alb": ArchitectureComponentType.LOAD_BALANCER,
        }
        
        return mapping.get(type_str.lower(), ArchitectureComponentType.VM)
    
    def _calculate_component_security(self, component: Dict[str, Any]) -> float:
        """Calculate security score for component."""
        score = 0.5  # Base
        
        config = component.get("configuration", {})
        
        # Check security settings
        if config.get("encryption", False):
            score += 0.2
        if config.get("public_access", "private") == "private":
            score += 0.2
        if config.get("mfa_required", False):
            score += 0.1
        
        return min(1.0, score)
    
    def _calculate_zero_trust_maturity(self, components: List[ArchitectureComponent]) -> float:
        """Calculate zero trust maturity score."""
        if not components:
            return 0.0
        
        # Check for ZT indicators
        has_mfa = any(c.configuration.get("mfa_required") for c in components)
        has_encryption = any(c.configuration.get("encryption") for c in components)
        has_microsegmentation = len(set(c.region for c in components if c.region)) > 1
        
        score = 0.0
        if has_mfa:
            score += 0.3
        if has_encryption:
            score += 0.3
        if has_microsegmentation:
            score += 0.4
        
        return score
    
    def _infer_network_segments(
        self,
        components: List[ArchitectureComponent],
        provider: CloudProvider,
    ) -> List[NetworkSegment]:
        """Infer network segments from components."""
        # Group by region/subnet hints
        segments = []
        
        for comp in components:
            # Infer if public
            is_public = comp.configuration.get("public_ip", False)
            
            segment = NetworkSegment(
                name=f"{'Public' if is_public else 'Private'} Subnet",
                segment_type="public" if is_public else "private",
                is_public=is_public,
                component_ids=[comp.id],
                exposure_level=1.0 if is_public else 0.0,
                risk_factors=["public_exposure"] if is_public else [],
            )
            segments.append(segment)
        
        return segments
    
    def _recommendation_from_weakness(
        self,
        weakness: ArchitectureWeakness,
        provider: CloudProvider,
    ) -> Optional[ArchitectureRecommendation]:
        """Generate recommendation from weakness."""
        if "exposed" in weakness.title.lower():
            return ArchitectureRecommendation(
                title=f"Secure {weakness.title.split(' ')[0]}",
                description=weakness.description,
                priority="critical",
                action="modify",
                current_architecture="Publicly accessible resource",
                recommended_architecture="Private subnet with restricted access",
                security_benefit="Eliminates direct internet exposure",
                performance_impact="No impact",
                cost_impact="None",
                operational_complexity="Low",
                trade_offs=["May require VPN for direct access"],
                implementation_steps=[
                    "Create private subnet",
                    "Move resource to subnet",
                    "Update security groups",
                    "Test connectivity",
                ],
            )
        elif "encryption" in weakness.title.lower():
            return ArchitectureRecommendation(
                title="Enable Encryption at Rest",
                description=weakness.description,
                priority="high",
                action="modify",
                current_architecture="Unencrypted storage",
                recommended_architecture="Encrypted storage with KMS",
                security_benefit="Protects data at rest",
                performance_impact="Minimal (< 5%)",
                cost_impact="KMS key charges",
                operational_complexity="Low",
                trade_offs=["Key management overhead"],
                implementation_steps=[
                    "Create KMS key",
                    "Enable encryption",
                    "Update applications if needed",
                ],
            )
        
        return None
    
    def _get_secure_defaults(
        self,
        component_type: ArchitectureComponentType,
        provider: CloudProvider,
    ) -> Dict[str, Any]:
        """Get secure defaults for component type."""
        defaults = self.SECURE_DEFAULTS.get(provider, {})
        
        type_key = component_type.value.replace("_", "_")
        return defaults.get(type_key, {})
