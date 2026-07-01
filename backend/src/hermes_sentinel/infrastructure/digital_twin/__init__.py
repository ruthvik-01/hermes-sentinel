"""
Security Digital Twin

The crown jewel capability of Hermes Sentinel.

Hermes builds a digital twin of the environment to:
- Understand current attack surface
- Simulate attack paths
- Recommend architecture changes
- Predict risk reduction
- Generate Terraform configurations

This is NOT vulnerability scanning.
This is AI Security Architecture.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4


class AssetType(str, Enum):
    """Types of assets in the digital twin."""
    APPLICATION = "application"
    DATABASE = "database"
    STORAGE = "storage"
    COMPUTE = "compute"
    NETWORK = "network"
    LOAD_BALANCER = "load_balancer"
    WAF = "waf"
    API_GATEWAY = "api_gateway"
    CDN = "cdn"
    FUNCTION = "function"
    CONTAINER = "container"
    SERVERLESS = "serverless"
    BUCKET = "bucket"
    QUEUE = "queue"
    CACHE = "cache"


class ExposureType(str, Enum):
    """Types of exposure."""
    INTERNET_FACING = "internet_facing"
    VPC_INTERNAL = "vpc_internal"
    PRIVATE_SUBNET = "private_subnet"
    PUBLIC_SUBNET = "public_subnet"
    VPN_ONLY = "vpn_only"
    BASTION_ONLY = "bastion_only"
    COMPLETELY_ISOLATED = "completely_isolated"


class TrustBoundary(str, Enum):
    """Trust boundaries in the architecture."""
    INTERNET = "internet"
    DMZ = "dmz"
    APPLICATION_TIER = "application_tier"
    DATA_TIER = "data_tier"
    MANAGEMENT_TIER = "management_tier"
    THIRD_PARTY = "third_party"


@dataclass
class DigitalAsset:
    """An asset in the digital twin."""
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    asset_type: AssetType = AssetType.APPLICATION
    
    # Location
    cloud_provider: str = ""  # aws, azure, gcp
    region: str = ""
    vpc_id: Optional[str] = None
    subnet_id: Optional[str] = None
    exposure: ExposureType = ExposureType.INTERNET_FACING
    trust_boundary: TrustBoundary = TrustBoundary.DMZ
    
    # Configuration
    configuration: Dict[str, Any] = field(default_factory=dict)
    security_groups: List[str] = field(default_factory=list)
    iam_roles: List[str] = field(default_factory=list)
    encryption_enabled: bool = False
    encryption_at_rest: bool = False
    encryption_in_transit: bool = False
    
    # Security state
    vulnerabilities: List[str] = field(default_factory=list)
    compliance_status: Dict[str, str] = field(default_factory=dict)
    risk_score: Decimal = Decimal("0.0")
    
    # Relationships
    connected_to: List[UUID] = field(default_factory=list)  # Other assets
    depends_on: List[UUID] = field(default_factory=list)
    data_flows_to: List[UUID] = field(default_factory=list)
    
    def calculate_risk(self) -> Decimal:
        """Calculate asset risk score."""
        base_risk = Decimal("0")
        
        # Exposure risk
        exposure_weights = {
            ExposureType.INTERNET_FACING: Decimal("10"),
            ExposureType.PUBLIC_SUBNET: Decimal("7"),
            ExposureType.VPC_INTERNAL: Decimal("5"),
            ExposureType.PRIVATE_SUBNET: Decimal("3"),
            ExposureType.VPN_ONLY: Decimal("2"),
            ExposureType.BASTION_ONLY: Decimal("2"),
            ExposureType.COMPLETELY_ISOLATED: Decimal("1"),
        }
        base_risk += exposure_weights.get(self.exposure, Decimal("5"))
        
        # Encryption risk
        if not self.encryption_enabled:
            base_risk += Decimal("5")
        if not self.encryption_at_rest:
            base_risk += Decimal("3")
        if not self.encryption_in_transit:
            base_risk += Decimal("3")
        
        # Vulnerability risk
        base_risk += len(self.vulnerabilities) * Decimal("2")
        
        return min(base_risk, Decimal("100"))


@dataclass
class AttackPath:
    """A potential attack path through the environment."""
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    
    # Path
    entry_point: UUID = field(default_factory=uuid4)
    stages: List[AttackStage] = field(default_factory=list)
    target_asset: Optional[UUID] = None
    
    # Risk
    likelihood: Decimal = Decimal("0.0")  # 0-1
    impact: Decimal = Decimal("0.0")      # 0-1
    risk_score: Decimal = Decimal("0.0")  # 0-100
    
    # Requirements
    prerequisites: List[str] = field(default_factory=list)
    attacker_skills: List[str] = field(default_factory=list)
    time_to_exploit: str = ""  # Estimated time
    
    # Mitigation
    mitigations: List[SecurityControl] = field(default_factory=list)
    residual_risk: Decimal = Decimal("0.0")
    
    def calculate_risk(self) -> Decimal:
        """Calculate overall risk for this path."""
        return (self.likelihood * self.impact * Decimal("100")).quantize(Decimal("0.1"))


@dataclass
class AttackStage:
    """A single stage in an attack path."""
    name: str = ""
    description: str = ""
    mitre_technique: str = ""  # MITRE ATT&CK ID
    asset_id: Optional[UUID] = None
    findings: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "mitre_technique": self.mitre_technique,
            "asset_id": str(self.asset_id) if self.asset_id else None,
            "findings": self.findings,
        }


@dataclass
class SecurityControl:
    """A security control."""
    name: str = ""
    description: str = ""
    control_type: str = ""  # preventive, detective, corrective
    implemented: bool = False
    effectiveness: Decimal = Decimal("0.0")  # 0-1
    
    def residual_risk(self, original_risk: Decimal) -> Decimal:
        """Calculate residual risk after this control."""
        if not self.implemented:
            return original_risk
        return original_risk * (Decimal("1") - self.effectiveness)


@dataclass
class DigitalTwin:
    """
    Security Digital Twin of the environment.
    
    Provides:
    - Complete asset inventory
    - Attack path simulation
    - Architecture recommendations
    - Risk prediction
    """
    id: UUID = field(default_factory=uuid4)
    assessment_id: UUID = field(default_factory=uuid4)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    # Assets
    assets: Dict[UUID, DigitalAsset] = field(default_factory=dict)
    
    # Attack surface
    entry_points: List[UUID] = field(default_factory=list)
    crown_jewels: List[UUID] = field(default_factory=list)
    
    # Attack paths
    attack_paths: List[AttackPath] = field(default_factory=list)
    
    # Risk
    current_risk: Decimal = Decimal("0.0")
    potential_risk: Decimal = Decimal("0.0")
    
    def add_asset(self, asset: DigitalAsset) -> None:
        """Add an asset to the twin."""
        asset.risk_score = asset.calculate_risk()
        self.assets[asset.id] = asset
    
    def find_attack_paths(self) -> List[AttackPath]:
        """Discover all attack paths through the environment."""
        paths: List[AttackPath] = []
        
        for entry in self.entry_points:
            for jewel in self.crown_jewels:
                if entry != jewel:
                    path = self._trace_path(entry, jewel)
                    if path:
                        paths.append(path)
        
        # Sort by risk (highest first)
        paths.sort(key=lambda p: p.risk_score, reverse=True)
        self.attack_paths = paths
        return paths
    
    def _trace_path(self, start: UUID, end: UUID) -> Optional[AttackPath]:
        """Trace attack path from entry to target."""
        # Simplified path finding
        visited = set()
        stages = []
        current = start
        
        while current != end and current not in visited:
            visited.add(current)
            asset = self.assets.get(current)
            if not asset:
                break
            
            stage = AttackStage(
                name=f"{asset.asset_type.value}_{asset.name}",
                description=f"Access {asset.name}",
                asset_id=current,
            )
            stages.append(stage)
            
            # Move to next connected asset
            if asset.connected_to:
                for next_id in asset.connected_to:
                    if next_id not in visited:
                        current = next_id
                        break
                else:
                    break
            else:
                break
        
        if stages:
            return AttackPath(
                name=f"Path from {self.assets[start].name} to {self.assets[end].name}",
                entry_point=start,
                stages=stages,
                target_asset=end,
                likelihood=Decimal("0.7"),
                impact=Decimal("0.8"),
            )
        return None
    
    def generate_recommendations(self) -> List[ArchitectureRecommendation]:
        """Generate security architecture recommendations."""
        recommendations: List[ArchitectureRecommendation] = []
        
        # Analyze current state
        exposed_databases = [
            asset for asset in self.assets.values()
            if asset.asset_type == AssetType.DATABASE
            and asset.exposure == ExposureType.INTERNET_FACING
        ]
        
        if exposed_databases:
            rec = ArchitectureRecommendation(
                title="Move Databases to Private Subnet",
                description=f"Found {len(exposed_databases)} database(s) exposed to internet",
                priority="CRITICAL",
                estimated_effort_hours=4,
                risk_reduction=Decimal("85"),
                terraform_code=self._generate_db_terraform(),
            )
            recommendations.append(rec)
        
        # Find unencrypted assets
        unencrypted = [
            asset for asset in self.assets.values()
            if not asset.encryption_at_rest and asset.asset_type in 
            [AssetType.DATABASE, AssetType.STORAGE, AssetType.BUCKET]
        ]
        
        if unencrypted:
            rec = ArchitectureRecommendation(
                title="Enable Encryption at Rest",
                description=f"{len(unencrypted)} resource(s) lack encryption",
                priority="HIGH",
                estimated_effort_hours=2,
                risk_reduction=Decimal("60"),
                terraform_code=self._generate_encryption_terraform(),
            )
            recommendations.append(rec)
        
        # Sort by priority
        priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        recommendations.sort(key=lambda r: priority_order.get(r.priority, 99))
        
        return recommendations
    
    def _generate_db_terraform(self) -> str:
        """Generate Terraform for database security."""
        return '''
# Move database to private subnet
resource "aws_db_instance" "secure_db" {
  vpc_security_group_ids = [aws_security_group.db_private.id]
  publicly_accessible    = false
  
  # Enable encryption
  storage_encrypted = true
  kms_key_id       = aws_kms_key.db_key.arn
}

resource "aws_security_group" "db_private" {
  name = "db-private-sg"
  
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
'''
    
    def _generate_encryption_terraform(self) -> str:
        """Generate Terraform for encryption."""
        return '''
# Enable encryption
resource "aws_kms_key" "data_key" {
  description = "Key for data encryption"
  
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::\${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      }
    ]
  })
}
'''
    
    def calculate_risk_reduction(
        self,
        recommendations: List[ArchitectureRecommendation]
    ) -> Decimal:
        """Calculate risk reduction from implementing recommendations."""
        total_reduction = Decimal("0")
        
        for rec in recommendations:
            total_reduction += rec.risk_reduction
        
        # Cap at 100
        return min(total_reduction, Decimal("100"))
    
    def export_to_terraform(self, recommendations: List[ArchitectureRecommendation]) -> str:
        """Export recommendations as Terraform."""
        sections = ['# Hermes Sentinel Security Architecture\n']
        sections.append(f'# Generated: {datetime.utcnow().isoformat()}\n')
        sections.append(f'# Assessment: {self.assessment_id}\n\n')
        
        sections.append('terraform {\n')
        sections.append('  required_providers {\n')
        sections.append('    aws = {\n')
        sections.append('      source  = "hashicorp/aws"\n')
        sections.append('      version = "~> 5.0"\n')
        sections.append('    }\n')
        sections.append('  }\n}\n\n')
        
        for rec in recommendations:
            if rec.terraform_code:
                sections.append(f'# {rec.title}\n')
                sections.append(rec.terraform_code)
                sections.append('\n')
        
        return ''.join(sections)


@dataclass
class ArchitectureRecommendation:
    """Security architecture recommendation."""
    title: str = ""
    description: str = ""
    priority: str = "MEDIUM"
    estimated_effort_hours: int = 0
    risk_reduction: Decimal = Decimal("0")
    terraform_code: str = ""
    
    # Implementation
    implementation_steps: List[str] = field(default_factory=list)
    validation_steps: List[str] = field(default_factory=list)
    rollback_steps: List[str] = field(default_factory=list)
    
    # Dependencies
    depends_on_recommendations: List[str] = field(default_factory=list)
    blocks_recommendations: List[str] = field(default_factory=list)


class SecurityDigitalTwin:
    """
    Main entry point for Security Digital Twin functionality.
    
    Usage:
        twin = SecurityDigitalTwin()
        digital_twin = twin.build_from_assessment(assessment)
        paths = digital_twin.find_attack_paths()
        recommendations = digital_twin.generate_recommendations()
    """
    
    def __init__(self):
        self._twins: Dict[UUID, DigitalTwin] = {}
    
    def build_from_assessment(self, assessment_id: UUID) -> DigitalTwin:
        """Build digital twin from assessment."""
        twin = DigitalTwin(assessment_id=assessment_id)
        # In real implementation, would populate from assessment data
        self._twins[twin.id] = twin
        return twin
    
    def get_twin(self, twin_id: UUID) -> Optional[DigitalTwin]:
        """Retrieve a digital twin by ID."""
        return self._twins.get(twin_id)
    
    async def simulate_attack(self, twin_id: UUID, attack_path_id: UUID) -> Dict[str, Any]:
        """Simulate an attack along a path."""
        twin = self._twins.get(twin_id)
        if not twin:
            return {"error": "Twin not found"}
        
        path = next(
            (p for p in twin.attack_paths if p.id == attack_path_id),
            None
        )
        if not path:
            return {"error": "Attack path not found"}
        
        return {
            "path_name": path.name,
            "stages_executed": len(path.stages),
            "success_probability": float(path.likelihood),
            "estimated_damage": float(path.impact * Decimal("100")),
            "mitigations_available": len(path.mitigations),
        }
    
    def calculate_before_after(
        self,
        twin_id: UUID,
        recommendations: List[ArchitectureRecommendation]
    ) -> Dict[str, Decimal]:
        """Calculate before/after risk for recommendations."""
        twin = self._twins.get(twin_id)
        if not twin:
            return {}
        
        before_risk = twin.current_risk
        risk_reduction = twin.calculate_risk_reduction(recommendations)
        after_risk = max(Decimal("0"), before_risk - risk_reduction)
        
        return {
            "before_risk": before_risk,
            "after_risk": after_risk,
            "risk_reduction": risk_reduction,
            "risk_reduction_percent": (risk_reduction / before_risk * Decimal("100")) if before_risk > 0 else Decimal("0"),
        }
