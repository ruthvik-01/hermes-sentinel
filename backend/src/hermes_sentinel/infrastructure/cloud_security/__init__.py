"""Infrastructure package for cloud security."""

from .base_cloud_scanner import BaseCloudScanner, ScannerResult, ProvisionedResource
from .scanner.aws_scanner import AWSS3Scanner, AWSIAMScanner, AWSSecurityGroupScanner
from .scanner.azure_scanner import AzureSecurityScanner
from .scanner.gcp_scanner import GCPSecurityScanner
from .iam_analyzer import IAMAnalyzer
from .network_auditor import NetworkAuditor
from .cloud_security_analyzer import (
    CloudSecurityAnalyzer,
    assess_cloud_security,
)

__all__ = [
    # Base
    'BaseCloudScanner',
    'ScannerResult',
    'ProvisionedResource',
    # Scanners
    'AWSS3Scanner',
    'AWSIAMScanner',
    'AWSSecurityGroupScanner',
    'AzureSecurityScanner',
    'GCPSecurityScanner',
    # Analyzers
    'IAMAnalyzer',
    'NetworkAuditor',
    'CloudSecurityAnalyzer',
    'assess_cloud_security',
]
