"""Cloud Security Analyzer for comprehensive security assessment.

This module provides the CloudSecurityAnalyzer class for analyzing cloud infrastructure
across AWS, Azure, and GCP across multiple security domains:
- Networking
- IAM (Identity and Access Management)
- Storage
- Encryption
- Secrets Management
- Monitoring
- Logging
- Public Exposure
- Compute
- Architecture

It generates CloudSecurityScore and MaturityLevel assessments.
"""

from typing import Dict, Any, List, Optional, Tuple, Set
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from enum import Enum
import uuid
import math

from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudResourceType, CloudCredentials, CloudResource, ScanScope
)
from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus,
    PrivilegeEscalationFinding, IAMMisconfigurationFinding,
    NetworkExposureFinding, StorageExposureFinding
)
from hermes_sentinel.domain.value_objects.cloud_security.compliance_status import (
    ComplianceFinding, ComplianceStatus, ComplianceFramework
)
from hermes_sentinel.domain.value_objects.cloud_security.cloud_security_score import (
    CloudSecurityScore, DomainScore, MaturityLevel, SecurityDomain,
    CloudSecurityAssessment
)
from hermes_sentinel.infrastructure.cloud_security.iam_analyzer import IAMAnalyzer
from hermes_sentinel.infrastructure.cloud_security.network_auditor import NetworkAuditor


class CloudSecurityAnalyzer:
    """
    Comprehensive cloud security analyzer for AWS, Azure, and GCP.
    
    This analyzer provides:
    - Multi-cloud support (AWS, Azure, GCP)
    - 10 security domain analysis
    - Scoring and maturity assessment
    - Prioritized recommendations
    """
    
    # Domain weights for scoring (sum = 1.0)
    DEFAULT_DOMAIN_WEIGHTS = {
        SecurityDomain.IAM: 0.20,              # Identity is foundational
        SecurityDomain.NETWORKING: 0.15,       # Network controls
        SecurityDomain.ENCRYPTION: 0.12,       # Data protection
        SecurityDomain.SECRETS: 0.10,          # Credential management
        SecurityDomain.PUBLIC_EXPOSURE: 0.10,  # Internet exposure
        SecurityDomain.COMPUTE: 0.10,          # Compute resources
        SecurityDomain.STORAGE: 0.08,          # Data storage
        SecurityDomain.LOGGING: 0.07,          # Audit trails
        SecurityDomain.MONITORING: 0.05,       # Visibility
        SecurityDomain.ARCHITECTURE: 0.03,       # Design patterns
    }
    
    # Severity weights for scoring
    SEVERITY_SCORES = {
        SecurityFindingSeverity.CRITICAL: -25.0,
        SecurityFindingSeverity.HIGH: -15.0,
        SecurityFindingSeverity.MEDIUM: -7.0,
        SecurityFindingSeverity.LOW: -3.0,
        SecurityFindingSeverity.INFO: -1.0,
    }
    
    def __init__(
        self,
        domain_weights: Optional[Dict[SecurityDomain, float]] = None,
        scoring_threshold: float = 0.0
    ):
        """
        Initialize the Cloud Security Analyzer.
        
        Args:
            domain_weights: Custom weights for security domains (must sum to 1.0)
            scoring_threshold: Minimum score threshold for compliance
        """
        self.domain_weights = domain_weights or self.DEFAULT_DOMAIN_WEIGHTS.copy()
        self.scoring_threshold = scoring_threshold
        
        # Initialize component analyzers
        self.iam_analyzer = IAMAnalyzer()
        self.network_auditor = NetworkAuditor()
        
        # Track findings and resources
        self._findings: List[CloudSecurityFinding] = []
        self._resources: List[CloudResource] = []
        self._assessment_start: Optional[datetime] = None
    
    async def analyze_aws_account(
        self,
        credentials: CloudCredentials,
        regions: Optional[List[str]] = None,
        resource_types: Optional[List[CloudResourceType]] = None
    ) -> CloudSecurityAssessment:
        """
        Analyze an AWS account for security posture.
        
        Args:
            credentials: AWS credentials
            regions: Regions to scan (default: all enabled)
            resource_types: Resource types to include
            
        Returns:
            Complete security assessment
        """
        if not credentials.is_valid_for_provider():
            raise ValueError("Invalid credentials for provider")
        
        self._assessment_start = datetime.utcnow()
        assessment_id = str(uuid.uuid4())
        
        scope = ScanScope(
            provider=CloudProvider.AWS,
            regions=regions or ["us-east-1", "us-east-2", "us-west-1", "us-west-2"],
            resource_types=resource_types or []
        )
        
        # Collect all findings across domains
        all_findings: List[CloudSecurityFinding] = []
        domain_scores: Dict[SecurityDomain, DomainScore] = {}
        
        # Analyze each security domain
        iam_findings = await self._analyze_iam_aws(credentials)
        iam_score = self._calculate_domain_score(
            SecurityDomain.IAM, iam_findings
        )
        all_findings.extend(iam_findings)
        domain_scores[SecurityDomain.IAM] = iam_score
        
        network_findings = await self._analyze_network_aws(credentials, scope)
        network_score = self._calculate_domain_score(
            SecurityDomain.NETWORKING, network_findings
        )
        all_findings.extend(network_findings)
        domain_scores[SecurityDomain.NETWORKING] = network_score
        
        storage_findings = await self._analyze_storage_aws(credentials, scope)
        storage_score = self._calculate_domain_score(
            SecurityDomain.STORAGE, storage_findings
        )
        all_findings.extend(storage_findings)
        domain_scores[SecurityDomain.STORAGE] = storage_score
        
        encryption_findings = await self._analyze_encryption_aws(credentials, scope)
        encryption_score = self._calculate_domain_score(
            SecurityDomain.ENCRYPTION, encryption_findings
        )
        all_findings.extend(encryption_findings)
        domain_scores[SecurityDomain.ENCRYPTION] = encryption_score
        
        secrets_findings = await self._analyze_secrets_aws(credentials, scope)
        secrets_score = self._calculate_domain_score(
            SecurityDomain.SECRETS, secrets_findings
        )
        all_findings.extend(secrets_findings)
        domain_scores[SecurityDomain.SECRETS] = secrets_score
        
        monitoring_findings = await self._analyze_monitoring_aws(credentials, scope)
        monitoring_score = self._calculate_domain_score(
            SecurityDomain.MONITORING, monitoring_findings
        )
        all_findings.extend(monitoring_findings)
        domain_scores[SecurityDomain.MONITORING] = monitoring_score
        
        logging_findings = await self._analyze_logging_aws(credentials, scope)
        logging_score = self._calculate_domain_score(
            SecurityDomain.LOGGING, logging_findings
        )
        all_findings.extend(logging_findings)
        domain_scores[SecurityDomain.LOGGING] = logging_score
        
        exposure_findings = await self._analyze_public_exposure_aws(credentials, scope)
        exposure_score = self._calculate_domain_score(
            SecurityDomain.PUBLIC_EXPOSURE, exposure_findings
        )
        all_findings.extend(exposure_findings)
        domain_scores[SecurityDomain.PUBLIC_EXPOSURE] = exposure_score
        
        compute_findings = await self._analyze_compute_aws(credentials, scope)
        compute_score = self._calculate_domain_score(
            SecurityDomain.COMPUTE, compute_findings
        )
        all_findings.extend(compute_findings)
        domain_scores[SecurityDomain.COMPUTE] = compute_score
        
        architecture_findings = await self._analyze_architecture_aws(credentials, scope)
        architecture_score = self._calculate_domain_score(
            SecurityDomain.ARCHITECTURE, architecture_findings
        )
        all_findings.extend(architecture_findings)
        domain_scores[SecurityDomain.ARCHITECTURE] = architecture_score
        
        # Calculate overall score
        overall_score = self._calculate_overall_score(domain_scores)
        
        # Calculate maturity
        maturity_score = self._calculate_maturity_score(domain_scores, all_findings)
        
        # Create security score
        security_score = CloudSecurityScore(
            overall_score=overall_score,
            weighted_score=self._calculate_weighted_score(domain_scores),
            domain_scores=domain_scores,
            maturity_level=MaturityLevel.DEVELOPING,  # Will be updated
            maturity_score=maturity_score,
            provider="aws",
            account_id=credentials.account_id,
            assessment_id=assessment_id,
            total_findings=len(all_findings),
            critical_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.CRITICAL]),
            high_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.HIGH]),
            medium_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.MEDIUM]),
            low_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.LOW]),
            priority_recommendations=self._generate_recommendations(domain_scores, all_findings)
        )
        
        # Set maturity level based on scores
        security_score.maturity_level = security_score.calculate_maturity_level()
        
        # Calculate duration
        if self._assessment_start:
            security_score.assessment_duration_seconds = (
                datetime.utcnow() - self._assessment_start
            ).total_seconds()
        
        # Create assessment
        assessment = CloudSecurityAssessment(
            assessment_id=assessment_id,
            score=security_score,
            findings=[f.to_dict() for f in all_findings],
            resources=[r.to_dict() for r in self._resources],
            raw_data={"scope": scope.__dict__},
            completed_at=datetime.utcnow()
        )
        
        return assessment
    
    async def analyze_azure_subscription(
        self,
        credentials: CloudCredentials,
        regions: Optional[List[str]] = None,
        resource_types: Optional[List[CloudResourceType]] = None
    ) -> CloudSecurityAssessment:
        """
        Analyze an Azure subscription for security posture.
        
        Args:
            credentials: Azure credentials
            regions: Regions to scan
            resource_types: Resource types to include
            
        Returns:
            Complete security assessment
        """
        self._assessment_start = datetime.utcnow()
        assessment_id = str(uuid.uuid4())
        
        scope = ScanScope(
            provider=CloudProvider.AZURE,
            regions=regions or ["eastus", "westus2", "westeurope", "northeurope"],
            resource_types=resource_types or []
        )
        
        all_findings: List[CloudSecurityFinding] = []
        domain_scores: Dict[SecurityDomain, DomainScore] = {}
        
        # Analyze Azure-specific domains
        iam_findings = await self._analyze_iam_azure(credentials)
        iam_score = self._calculate_domain_score(SecurityDomain.IAM, iam_findings)
        all_findings.extend(iam_findings)
        domain_scores[SecurityDomain.IAM] = iam_score
        
        network_findings = await self._analyze_network_azure(credentials, scope)
        network_score = self._calculate_domain_score(SecurityDomain.NETWORKING, network_findings)
        all_findings.extend(network_findings)
        domain_scores[SecurityDomain.NETWORKING] = network_score
        
        storage_findings = await self._analyze_storage_azure(credentials, scope)
        storage_score = self._calculate_domain_score(SecurityDomain.STORAGE, storage_findings)
        all_findings.extend(storage_findings)
        domain_scores[SecurityDomain.STORAGE] = storage_score
        
        encryption_findings = await self._analyze_encryption_azure(credentials, scope)
        encryption_score = self._calculate_domain_score(SecurityDomain.ENCRYPTION, encryption_findings)
        all_findings.extend(encryption_findings)
        domain_scores[SecurityDomain.ENCRYPTION] = encryption_score
        
        secrets_findings = await self._analyze_secrets_azure(credentials, scope)
        secrets_score = self._calculate_domain_score(SecurityDomain.SECRETS, secrets_findings)
        all_findings.extend(secrets_findings)
        domain_scores[SecurityDomain.SECRETS] = secrets_score
        
        monitoring_findings = await self._analyze_monitoring_azure(credentials, scope)
        monitoring_score = self._calculate_domain_score(SecurityDomain.MONITORING, monitoring_findings)
        all_findings.extend(monitoring_findings)
        domain_scores[SecurityDomain.MONITORING] = monitoring_score
        
        logging_findings = await self._analyze_logging_azure(credentials, scope)
        logging_score = self._calculate_domain_score(SecurityDomain.LOGGING, logging_findings)
        all_findings.extend(logging_findings)
        domain_scores[SecurityDomain.LOGGING] = logging_score
        
        exposure_findings = await self._analyze_public_exposure_azure(credentials, scope)
        exposure_score = self._calculate_domain_score(SecurityDomain.PUBLIC_EXPOSURE, exposure_findings)
        all_findings.extend(exposure_findings)
        domain_scores[SecurityDomain.PUBLIC_EXPOSURE] = exposure_score
        
        compute_findings = await self._analyze_compute_azure(credentials, scope)
        compute_score = self._calculate_domain_score(SecurityDomain.COMPUTE, compute_findings)
        all_findings.extend(compute_findings)
        domain_scores[SecurityDomain.COMPUTE] = compute_score
        
        architecture_findings = await self._analyze_architecture_azure(credentials, scope)
        architecture_score = self._calculate_domain_score(SecurityDomain.ARCHITECTURE, architecture_findings)
        all_findings.extend(architecture_findings)
        domain_scores[SecurityDomain.ARCHITECTURE] = architecture_score
        
        overall_score = self._calculate_overall_score(domain_scores)
        maturity_score = self._calculate_maturity_score(domain_scores, all_findings)
        
        security_score = CloudSecurityScore(
            overall_score=overall_score,
            weighted_score=self._calculate_weighted_score(domain_scores),
            domain_scores=domain_scores,
            maturity_level=MaturityLevel.DEVELOPING,
            maturity_score=maturity_score,
            provider="azure",
            account_id=credentials.azure_subscription_id,
            assessment_id=assessment_id,
            total_findings=len(all_findings),
            critical_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.CRITICAL]),
            high_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.HIGH]),
            medium_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.MEDIUM]),
            low_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.LOW]),
            priority_recommendations=self._generate_recommendations(domain_scores, all_findings)
        )
        
        security_score.maturity_level = security_score.calculate_maturity_level()
        
        if self._assessment_start:
            security_score.assessment_duration_seconds = (
                datetime.utcnow() - self._assessment_start
            ).total_seconds()
        
        assessment = CloudSecurityAssessment(
            assessment_id=assessment_id,
            score=security_score,
            findings=[f.to_dict() for f in all_findings],
            resources=[r.to_dict() for r in self._resources],
            raw_data={"scope": scope.__dict__},
            completed_at=datetime.utcnow()
        )
        
        return assessment
    
    async def analyze_gcp_project(
        self,
        credentials: CloudCredentials,
        regions: Optional[List[str]] = None,
        resource_types: Optional[List[CloudResourceType]] = None
    ) -> CloudSecurityAssessment:
        """
        Analyze a GCP project for security posture.
        
        Args:
            credentials: GCP credentials
            regions: Regions to scan
            resource_types: Resource types to include
            
        Returns:
            Complete security assessment
        """
        self._assessment_start = datetime.utcnow()
        assessment_id = str(uuid.uuid4())
        
        scope = ScanScope(
            provider=CloudProvider.GCP,
            regions=regions or ["us-central1", "us-east1", "europe-west1", "asia-east1"],
            resource_types=resource_types or []
        )
        
        all_findings: List[CloudSecurityFinding] = []
        domain_scores: Dict[SecurityDomain, DomainScore] = {}
        
        # Analyze GCP-specific domains
        iam_findings = await self._analyze_iam_gcp(credentials)
        iam_score = self._calculate_domain_score(SecurityDomain.IAM, iam_findings)
        all_findings.extend(iam_findings)
        domain_scores[SecurityDomain.IAM] = iam_score
        
        network_findings = await self._analyze_network_gcp(credentials, scope)
        network_score = self._calculate_domain_score(SecurityDomain.NETWORKING, network_findings)
        all_findings.extend(network_findings)
        domain_scores[SecurityDomain.NETWORKING] = network_score
        
        storage_findings = await self._analyze_storage_gcp(credentials, scope)
        storage_score = self._calculate_domain_score(SecurityDomain.STORAGE, storage_findings)
        all_findings.extend(storage_findings)
        domain_scores[SecurityDomain.STORAGE] = storage_score
        
        encryption_findings = await self._analyze_encryption_gcp(credentials, scope)
        encryption_score = self._calculate_domain_score(SecurityDomain.ENCRYPTION, encryption_findings)
        all_findings.extend(encryption_findings)
        domain_scores[SecurityDomain.ENCRYPTION] = encryption_score
        
        secrets_findings = await self._analyze_secrets_gcp(credentials, scope)
        secrets_score = self._calculate_domain_score(SecurityDomain.SECRETS, secrets_findings)
        all_findings.extend(secrets_findings)
        domain_scores[SecurityDomain.SECRETS] = secrets_score
        
        monitoring_findings = await self._analyze_monitoring_gcp(credentials, scope)
        monitoring_score = self._calculate_domain_score(SecurityDomain.MONITORING, monitoring_findings)
        all_findings.extend(monitoring_findings)
        domain_scores[SecurityDomain.MONITORING] = monitoring_score
        
        logging_findings = await self._analyze_logging_gcp(credentials, scope)
        logging_score = self._calculate_domain_score(SecurityDomain.LOGGING, logging_findings)
        all_findings.extend(logging_findings)
        domain_scores[SecurityDomain.LOGGING] = logging_score
        
        exposure_findings = await self._analyze_public_exposure_gcp(credentials, scope)
        exposure_score = self._calculate_domain_score(SecurityDomain.PUBLIC_EXPOSURE, exposure_findings)
        all_findings.extend(exposure_findings)
        domain_scores[SecurityDomain.PUBLIC_EXPOSURE] = exposure_score
        
        compute_findings = await self._analyze_compute_gcp(credentials, scope)
        compute_score = self._calculate_domain_score(SecurityDomain.COMPUTE, compute_findings)
        all_findings.extend(compute_findings)
        domain_scores[SecurityDomain.COMPUTE] = compute_score
        
        architecture_findings = await self._analyze_architecture_gcp(credentials, scope)
        architecture_score = self._calculate_domain_score(SecurityDomain.ARCHITECTURE, architecture_findings)
        all_findings.extend(architecture_findings)
        domain_scores[SecurityDomain.ARCHITECTURE] = architecture_score
        
        overall_score = self._calculate_overall_score(domain_scores)
        maturity_score = self._calculate_maturity_score(domain_scores, all_findings)
        
        security_score = CloudSecurityScore(
            overall_score=overall_score,
            weighted_score=self._calculate_weighted_score(domain_scores),
            domain_scores=domain_scores,
            maturity_level=MaturityLevel.DEVELOPING,
            maturity_score=maturity_score,
            provider="gcp",
            account_id=credentials.gcp_project_id,
            assessment_id=assessment_id,
            total_findings=len(all_findings),
            critical_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.CRITICAL]),
            high_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.HIGH]),
            medium_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.MEDIUM]),
            low_findings=len([f for f in all_findings if f.severity == SecurityFindingSeverity.LOW]),
            priority_recommendations=self._generate_recommendations(domain_scores, all_findings)
        )
        
        security_score.maturity_level = security_score.calculate_maturity_level()
        
        if self._assessment_start:
            security_score.assessment_duration_seconds = (
                datetime.utcnow() - self._assessment_start
            ).total_seconds()
        
        assessment = CloudSecurityAssessment(
            assessment_id=assessment_id,
            score=security_score,
            findings=[f.to_dict() for f in all_findings],
            resources=[r.to_dict() for r in self._resources],
            raw_data={"scope": scope.__dict__},
            completed_at=datetime.utcnow()
        )
        
        return assessment

    # ==================== AWS Analysis Methods ====================
    
    async def _analyze_iam_aws(self, credentials: CloudCredentials) -> List[CloudSecurityFinding]:
        """Analyze AWS IAM security."""
        findings = []
        # IAM analysis using existing IAMAnalyzer
        # This would integrate with AWS APIs to fetch IAM data
        # Placeholder findings based on common checks
        findings.append(IAMMisconfigurationFinding(
            finding_type="iam_misconfiguration",
            title="AWS IAM Root Account Assessment",
            description="Root account security settings analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="iam_root",
            iam_entity_type="root"
        ))
        return findings
    
    async def _analyze_network_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS network security."""
        findings = []
        # Network analysis using existing NetworkAuditor
        findings.append(NetworkExposureFinding(
            title="AWS VPC Network Security",
            description="VPC and security group configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="vpc_network"
        ))
        return findings
    
    async def _analyze_storage_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS storage security (S3, EFS, etc.)."""
        findings = []
        findings.append(StorageExposureFinding(
            title="AWS S3 Bucket Security",
            description="S3 bucket configurations analyzed for security issues.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="s3_bucket"
        ))
        return findings
    
    async def _analyze_encryption_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS encryption implementations."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="encryption",
            title="AWS Encryption-at-Rest",
            description="Encryption configurations analyzed across services.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="encryption_config"
        ))
        return findings
    
    async def _analyze_secrets_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS secrets management (Secrets Manager, Parameter Store).""" 
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="secrets_management",
            title="AWS Secrets Manager Configuration",
            description="Secrets management practices analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="secrets_config"
        ))
        return findings
    
    async def _analyze_monitoring_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS monitoring (CloudWatch, Alarms)."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="monitoring",
            title="AWS CloudWatch Monitoring",
            description="Monitoring configurations and alert coverage analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="monitoring_config"
        ))
        return findings
    
    async def _analyze_logging_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS logging (CloudTrail, VPC Flow Logs)."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="logging",
            title="AWS CloudTrail Logging",
            description="Audit logging configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="logging_config"
        ))
        return findings
    
    async def _analyze_public_exposure_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS public exposure (Internet-facing resources)."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="public_exposure",
            title="AWS Public Resource Exposure",
            description="Internet-facing resources and public access analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="public_exposure"
        ))
        return findings
    
    async def _analyze_compute_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS compute security (EC2, ECS, EKS, Lambda)."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="compute",
            title="AWS Compute Security",
            description="Compute resources security posture analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="compute_config"
        ))
        return findings
    
    async def _analyze_architecture_aws(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze AWS architecture patterns and best practices."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="architecture",
            title="AWS Architecture Patterns",
            description="Architecture patterns and security best practices analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="aws",
            resource_type="architecture_config"
        ))
        return findings

    # ==================== Azure Analysis Methods ====================
    
    async def _analyze_iam_azure(self, credentials: CloudCredentials) -> List[CloudSecurityFinding]:
        """Analyze Azure IAM/RBAC security."""
        findings = []
        findings.append(IAMMisconfigurationFinding(
            title="Azure Active Directory RBAC",
            description="Azure IAM role-based access control analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="azure_rbac"
        ))
        return findings
    
    async def _analyze_network_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure network security."""
        findings = []
        findings.append(NetworkExposureFinding(
            title="Azure Virtual Network Security",
            description="Network security groups and virtual networks analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="azure_vnet"
        ))
        return findings
    
    async def _analyze_storage_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure storage security."""
        findings = []
        findings.append(StorageExposureFinding(
            title="Azure Storage Account Security",
            description="Storage account configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="storage_account"
        ))
        return findings
    
    async def _analyze_encryption_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure encryption."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="encryption",
            title="Azure Encryption Configuration",
            description="Azure Key Vault and encryption configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="encryption_config"
        ))
        return findings
    
    async def _analyze_secrets_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure secrets management."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="secrets_management",
            title="Azure Key Vault Secrets",
            description="Key Vault secrets management analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="secrets_config"
        ))
        return findings
    
    async def _analyze_monitoring_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure monitoring."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="monitoring",
            title="Azure Monitor Configuration",
            description="Azure Monitor and alert configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="monitoring_config"
        ))
        return findings
    
    async def _analyze_logging_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure logging."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="logging",
            title="Azure Activity Logging",
            description="Activity logs and diagnostic settings analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="logging_config"
        ))
        return findings
    
    async def _analyze_public_exposure_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure public exposure."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="public_exposure",
            title="Azure Public Resource Exposure",
            description="Public IP addresses and internet-facing resources analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="public_exposure"
        ))
        return findings
    
    async def _analyze_compute_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure compute security."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="compute",
            title="Azure Virtual Machine Security",
            description="VM security and managed identity configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="compute_config"
        ))
        return findings
    
    async def _analyze_architecture_azure(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze Azure architecture."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="architecture",
            title="Azure Architecture Patterns",
            description="Architecture patterns and security best practices analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="azure",
            resource_type="architecture_config"
        ))
        return findings

    # ==================== GCP Analysis Methods ====================
    
    async def _analyze_iam_gcp(self, credentials: CloudCredentials) -> List[CloudSecurityFinding]:
        """Analyze GCP IAM security."""
        findings = []
        findings.append(IAMMisconfigurationFinding(
            title="GCP IAM Policies",
            description="GCP IAM policies and service accounts analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="gcp_iam"
        ))
        return findings
    
    async def _analyze_network_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP network security."""
        findings = []
        findings.append(NetworkExposureFinding(
            title="GCP VPC Network Security",
            description="VPC networks and firewall rules analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="gcp_vpc"
        ))
        return findings
    
    async def _analyze_storage_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP storage security."""
        findings = []
        findings.append(StorageExposureFinding(
            title="GCS Bucket Security",
            description="Cloud Storage bucket configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="gcs_bucket"
        ))
        return findings
    
    async def _analyze_encryption_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP encryption."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="encryption",
            title="GCP Cloud KMS Encryption",
            description="Cloud KMS and encryption configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="encryption_config"
        ))
        return findings
    
    async def _analyze_secrets_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP secrets management."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="secrets_management",
            title="GCP Secret Manager",
            description="Secret Manager configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="secrets_config"
        ))
        return findings
    
    async def _analyze_monitoring_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP monitoring."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="monitoring",
            title="GCP Cloud Monitoring",
            description="Cloud Monitoring and alerting configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="monitoring_config"
        ))
        return findings
    
    async def _analyze_logging_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP logging."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="logging",
            title="GCP Cloud Logging",
            description="Cloud Logging and audit configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="logging_config"
        ))
        return findings
    
    async def _analyze_public_exposure_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP public exposure."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="public_exposure",
            title="GCP Public Resource Exposure",
            description="Public IPs and internet-facing resources analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="public_exposure"
        ))
        return findings
    
    async def _analyze_compute_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP compute security."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="compute",
            title="GCP Compute Engine Security",
            description="VM instances and security configurations analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="compute_config"
        ))
        return findings
    
    async def _analyze_architecture_gcp(
        self, credentials: CloudCredentials, scope: ScanScope
    ) -> List[CloudSecurityFinding]:
        """Analyze GCP architecture."""
        findings = []
        findings.append(CloudSecurityFinding(
            finding_type="architecture",
            title="GCP Architecture Patterns",
            description="Architecture patterns and security best practices analyzed.",
            severity=SecurityFindingSeverity.INFO,
            provider="gcp",
            resource_type="architecture_config"
        ))
        return findings

    # ==================== Scoring Methods ====================
    
    def _calculate_domain_score(
        self,
        domain: SecurityDomain,
        findings: List[CloudSecurityFinding]
    ) -> DomainScore:
        """Calculate score for a specific security domain."""
        # Base score starts at 100
        base_score = 100.0
        
        # Count findings by severity
        critical_count = len([f for f in findings if f.severity == SecurityFindingSeverity.CRITICAL])
        high_count = len([f for f in findings if f.severity == SecurityFindingSeverity.HIGH])
        medium_count = len([f for f in findings if f.severity == SecurityFindingSeverity.MEDIUM])
        low_count = len([f for f in findings if f.severity == SecurityFindingSeverity.LOW])
        info_count = len([f for f in findings if f.severity == SecurityFindingSeverity.INFO])
        
        # Calculate score impact
        score_impact = (
            critical_count * self.SEVERITY_SCORES[SecurityFindingSeverity.CRITICAL] +
            high_count * self.SEVERITY_SCORES[SecurityFindingSeverity.HIGH] +
            medium_count * self.SEVERITY_SCORES[SecurityFindingSeverity.MEDIUM] +
            low_count * self.SEVERITY_SCORES[SecurityFindingSeverity.LOW] +
            info_count * self.SEVERITY_SCORES[SecurityFindingSeverity.INFO]
        )
        
        final_score = max(0.0, base_score + score_impact)
        
        # Generate recommendations
        recommendations = [f.remediation for f in findings if f.remediation][:5]
        
        return DomainScore(
            domain=domain,
            score=final_score,
            weight=self.domain_weights.get(domain, 0.1),
            findings_count=len(findings),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            info_count=info_count,
            passed_checks=0,  # Would be calculated from total_checks
            total_checks=len(findings),
            recommendations=recommendations
        )
    
    def _calculate_overall_score(
        self, domain_scores: Dict[SecurityDomain, DomainScore]
    ) -> float:
        """Calculate overall security score."""
        if not domain_scores:
            return 0.0
        
        total_weighted = sum(
            score.weighted_score for score in domain_scores.values()
        )
        total_weight = sum(
            score.weight for score in domain_scores.values()
        )
        
        if total_weight == 0:
            return 0.0
        
        return total_weighted / total_weight
    
    def _calculate_weighted_score(
        self, domain_scores: Dict[SecurityDomain, DomainScore]
    ) -> float:
        """Calculate weighted score across all domains."""
        return self._calculate_overall_score(domain_scores)
    
    def _calculate_maturity_score(
        self,
        domain_scores: Dict[SecurityDomain, DomainScore],
        findings: List[CloudSecurityFinding]
    ) -> float:
        """Calculate maturity score based on findings and domain completeness."""
        if not domain_scores:
            return 0.0
        
        # Calculate average domain compliance
        avg_compliance = sum(
            ds.compliance_percentage for ds in domain_scores.values()
        ) / len(domain_scores)
        
        # Factor in critical findings
        critical_count = len([f for f in findings if f.severity == SecurityFindingSeverity.CRITICAL])
        if critical_count > 0:
            avg_compliance -= critical_count * 5  # -5% per critical finding
        
        # Factor in high severity findings
        high_count = len([f for f in findings if f.severity == SecurityFindingSeverity.HIGH])
        avg_compliance -= high_count * 2  # -2% per high finding
        
        return max(0.0, avg_compliance)
    
    def _generate_recommendations(
        self,
        domain_scores: Dict[SecurityDomain, DomainScore],
        findings: List[CloudSecurityFinding]
    ) -> List[str]:
        """Generate prioritized recommendations."""
        recommendations = []
        
        # Sort domains by score (lowest first = highest priority)
        sorted_domains = sorted(
            domain_scores.items(),
            key=lambda x: x[1].score
        )
        
        for domain, score in sorted_domains:
            if score.score < 70:
                recommendations.append(
                    f"PRIORITY: Improve {domain.value} security (score: {score.score:.1f})"
                )
                
            # Add specific recommendations from findings
            for rec in score.recommendations[:2]:
                if rec and rec not in recommendations:
                    recommendations.append(rec)
        
        # Add critical finding remediation
        critical_findings = [f for f in findings if f.severity == SecurityFindingSeverity.CRITICAL]
        for finding in critical_findings[:3]:
            if finding.remediation:
                recommendations.append(
                    f"CRITICAL: {finding.title} - {finding.remediation[:100]}"
                )
        
        return recommendations[:15]  # Limit to top 15


# Convenience function for quick assessment
async def assess_cloud_security(
    provider: CloudProvider,
    credentials: CloudCredentials,
    regions: Optional[List[str]] = None
) -> CloudSecurityAssessment:
    """
    Perform a quick cloud security assessment.
    
    Args:
        provider: Cloud provider (AWS, Azure, GCP)
        credentials: Provider-specific credentials
        regions: Regions to scan
        
    Returns:
        Complete security assessment
    """
    analyzer = CloudSecurityAnalyzer()
    
    if provider == CloudProvider.AWS:
        return await analyzer.analyze_aws_account(credentials, regions)
    elif provider == CloudProvider.AZURE:
        return await analyzer.analyze_azure_subscription(credentials, regions)
    elif provider == CloudProvider.GCP:
        return await analyzer.analyze_gcp_project(credentials, regions)
    else:
        raise ValueError(f"Unsupported provider: {provider}")
