"""Cloud provider value objects for Cloud Security Intelligence."""

from enum import Enum, auto
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from datetime import datetime


class CloudProvider(str, Enum):
    """Supported cloud providers."""
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"


class CloudResourceType(str, Enum):
    """Types of cloud resources that can be scanned."""
    # IAM Resources
    IAM_USER = "iam_user"
    IAM_ROLE = "iam_role"
    IAM_POLICY = "iam_policy"
    IAM_GROUP = "iam_group"
    SERVICE_ACCOUNT = "service_account"
    
    # Network Resources
    SECURITY_GROUP = "security_group"
    NETWORK_ACL = "network_acl"
    VPC = "vpc"
    SUBNET = "subnet"
    LOAD_BALANCER = "load_balancer"
    FIREWALL = "firewall"
    ROUTE_TABLE = "route_table"
    
    # Storage Resources
    S3_BUCKET = "s3_bucket"
    BLOB_CONTAINER = "blob_container"
    GCS_BUCKET = "gcs_bucket"
    EBS_VOLUME = "ebs_volume"
    MANAGED_DISK = "managed_disk"
    
    # Compute Resources
    EC2_INSTANCE = "ec2_instance"
    VM_INSTANCE = "vm_instance"
    GCE_INSTANCE = "gce_instance"
    LAMBDA_FUNCTION = "lambda_function"
    AZURE_FUNCTION = "azure_function"
    CLOUD_FUNCTION = "cloud_function"
    
    # Database Resources
    RDS_INSTANCE = "rds_instance"
    SQL_DATABASE = "sql_database"
    CLOUD_SQL = "cloud_sql"
    DYNAMODB_TABLE = "dynamodb_table"
    COSMOS_DB = "cosmos_db"
    
    # Logging/Monitoring
    CLOUDTRAIL = "cloudtrail"
    ACTIVITY_LOG = "activity_log"
    AUDIT_LOG = "audit_log"
    CLOUDWATCH_LOG = "cloudwatch_log"
    
    # Kubernetes
    EKS_CLUSTER = "eks_cluster"
    AKS_CLUSTER = "aks_cluster"
    GKE_CLUSTER = "gke_cluster"


@dataclass(frozen=True)
class CloudRegion:
    """Cloud region with provider-specific details."""
    provider: CloudProvider
    region_code: str
    display_name: str = ""
    
    # Common region codes
    AWS_REGIONS = {
        "us-east-1": "US East (N. Virginia)",
        "us-east-2": "US East (Ohio)",
        "us-west-1": "US West (N. California)",
        "us-west-2": "US West (Oregon)",
        "eu-west-1": "Europe (Ireland)",
        "eu-central-1": "Europe (Frankfurt)",
        "ap-southeast-1": "Asia Pacific (Singapore)",
        "ap-northeast-1": "Asia Pacific (Tokyo)",
    }
    
    AZURE_REGIONS = {
        "eastus": "East US",
        "westus2": "West US 2",
        "westeurope": "West Europe",
        "northeurope": "North Europe",
        "southeastasia": "Southeast Asia",
        "japaneast": "Japan East",
    }
    
    GCP_REGIONS = {
        "us-central1": "Iowa",
        "us-east1": "South Carolina",
        "europe-west1": "Belgium",
        "europe-west2": "London",
        "asia-east1": "Taiwan",
        "asia-northeast1": "Tokyo",
    }
    
    def __post_init__(self):
        if not self.display_name:
            regions = {
                CloudProvider.AWS: self.AWS_REGIONS,
                CloudProvider.AZURE: self.AZURE_REGIONS,
                CloudProvider.GCP: self.GCP_REGIONS,
            }
            name = regions.get(self.provider, {}).get(self.region_code, self.region_code)
            object.__setattr__(self, 'display_name', name)


@dataclass
class CloudResource:
    """Base class for cloud resources."""
    resource_id: str
    resource_type: CloudResourceType
    provider: CloudProvider
    region: Optional[str] = None
    name: str = ""
    arn: Optional[str] = None  # AWS ARN or equivalent
    tags: Dict[str, str] = field(default_factory=dict)
    created_at: Optional[datetime] = None
    last_modified: Optional[datetime] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def get_identifier(self) -> str:
        """Get unique identifier for this resource."""
        return self.arn or self.resource_id
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "resource_id": self.resource_id,
            "resource_type": self.resource_type.value,
            "provider": self.provider.value,
            "region": self.region,
            "name": self.name,
            "arn": self.arn,
            "tags": self.tags,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_modified": self.last_modified.isoformat() if self.last_modified else None,
            "metadata": self.metadata,
        }


@dataclass
class CloudCredentials:
    """Cloud provider credentials."""
    provider: CloudProvider
    account_id: Optional[str] = None
    # AWS
    aws_access_key_id: Optional[str] = None
    aws_secret_access_key: Optional[str] = None
    aws_session_token: Optional[str] = None
    # Azure
    azure_tenant_id: Optional[str] = None
    azure_client_id: Optional[str] = None
    azure_client_secret: Optional[str] = None
    azure_subscription_id: Optional[str] = None
    # GCP
    gcp_project_id: Optional[str] = None
    gcp_service_account_key: Optional[Dict[str, Any]] = None
    gcp_access_token: Optional[str] = None
    
    def is_valid_for_provider(self) -> bool:
        """Check if credentials are valid for the provider."""
        if self.provider == CloudProvider.AWS:
            return bool(self.aws_access_key_id and self.aws_secret_access_key)
        elif self.provider == CloudProvider.AZURE:
            return bool(self.azure_client_id and self.azure_client_secret and 
                       self.azure_tenant_id and self.azure_subscription_id)
        elif self.provider == CloudProvider.GCP:
            return bool(self.gcp_project_id and 
                       (self.gcp_service_account_key or self.gcp_access_token))
        return False


@dataclass
class ScanScope:
    """Defines the scope of a cloud security scan."""
    provider: CloudProvider
    regions: List[str] = field(default_factory=list)
    resource_types: List[CloudResourceType] = field(default_factory=list)
    exclude_resource_ids: List[str] = field(default_factory=list)
    include_tags: Dict[str, str] = field(default_factory=dict)
    exclude_tags: Dict[str, str] = field(default_factory=dict)
    
    def should_scan_resource(self, resource: CloudResource) -> bool:
        """Check if a resource should be scanned based on scope."""
        # Check provider
        if resource.provider != self.provider:
            return False
        
        # Check region
        if self.regions and resource.region not in self.regions:
            return False
        
        # Check resource type
        if self.resource_types and resource.resource_type not in self.resource_types:
            return False
        
        # Check exclusions
        if resource.resource_id in self.exclude_resource_ids:
            return False
        
        # Check tags
        for key, value in self.exclude_tags.items():
            if resource.tags.get(key) == value:
                return False
        
        if self.include_tags:
            for key, value in self.include_tags.items():
                if resource.tags.get(key) != value:
                    return False
        
        return True
