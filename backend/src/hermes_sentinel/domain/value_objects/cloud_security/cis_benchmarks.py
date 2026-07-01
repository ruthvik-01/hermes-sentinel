"""CIS Benchmark controls for cloud security."""

from typing import Dict, Any, List


class CISBenchmarks:
    """CIS Benchmark controls for AWS, Azure, and GCP."""
    
    AWS_CONTROLS: Dict[str, Dict[str, Any]] = {
        "1.1": {
            "title": "Maintain current contact details",
            "description": "Ensure contact email and telephone details for AWS accounts are current.",
            "severity": "Medium",
            "remediation": "Update contact information in AWS Account Settings",
        },
        "1.3": {
            "title": "Ensure security contact information is registered",
            "description": "Ensure security contact information is registered for AWS accounts.",
            "severity": "High",
            "remediation": "Update security contact in AWS Account Settings",
        },
        "1.4": {
            "title": "Ensure no 'root' user account access key exists",
            "description": "The root user account is the most privileged AWS account. Access keys should not exist.",
            "severity": "Critical",
            "remediation": "Delete root user access keys from IAM Console",
        },
        "1.13": {
            "title": "Ensure MFA is enabled for the 'root' user account",
            "description": "Multi-factor authentication (MFA) adds an extra layer of protection on top of username and password.",
            "severity": "Critical",
            "remediation": "Enable MFA for root user in IAM Console",
        },
        "1.16": {
            "title": "Ensure IAM policies are attached only to groups or roles",
            "description": "By default IAM users, groups, and roles have no permissions.",
            "severity": "Low",
            "remediation": "Remove inline policies from users, attach to groups/roles instead",
        },
        "1.20": {
            "title": "Ensure that IAM Access analyzer is enabled for all regions",
            "description": "Enable IAM Access analyzer to identify resources shared with external entities.",
            "severity": "Medium",
            "remediation": "Enable IAM Access analyzer in all regions",
        },
        "1.22": {
            "title": "Ensure IAM users are managed with AWS Organizations SCPs",
            "description": "Use Service Control Policies (SCPs) to manage IAM users.",
            "severity": "Medium",
            "remediation": "Implement AWS Organizations with SCPs",
        },
        "2.1.1": {
            "title": "Ensure all S3 buckets employ encryption-at-rest",
            "description": "Encrypt all sensitive data at rest using S3-managed keys or KMS.",
            "severity": "High",
            "remediation": "Enable default encryption on S3 buckets",
        },
        "2.1.2": {
            "title": "Ensure S3 bucket policy allows HTTPS requests only",
            "description": "S3 bucket policy should enforce secure transport using HTTPS.",
            "severity": "Medium",
            "remediation": "Add bucket policy Deny for aws:SecureTransport=false",
        },
        "2.1.3": {
            "title": "Ensure MFA Delete is enabled on S3 buckets",
            "description": "Add additional layer of security for S3 bucket deletion.",
            "severity": "Medium",
            "remediation": "Enable MFA Delete on versioned S3 buckets",
        },
        "2.1.5": {
            "title": "Ensure S3 Buckets are configured with 'Block public access'",
            "description": "Block public access to S3 buckets to prevent accidental exposure.",
            "severity": "High",
            "remediation": "Enable Block Public Access settings on S3 buckets",
        },
        "3.1": {
            "title": "Ensure CloudTrail is enabled in all regions",
            "description": "AWS CloudTrail provides audit logging of API calls.",
            "severity": "High",
            "remediation": "Enable CloudTrail with multi-region trail",
        },
        "4.1": {
            "title": "Ensure no security groups allow ingress from 0.0.0.0/0 to port 22",
            "description": "Security groups should restrict SSH access from the internet.",
            "severity": "High",
            "remediation": "Remove 0.0.0.0/0 ingress rule for port 22",
        },
        "4.2": {
            "title": "Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389",
            "description": "Security groups should restrict RDP access from the internet.",
            "severity": "High",
            "remediation": "Remove 0.0.0.0/0 ingress rule for port 3389",
        },
        "4.3": {
            "title": "Ensure the default security group restricts all traffic",
            "description": "Default security group should not allow any inbound/outbound traffic.",
            "severity": "Medium",
            "remediation": "Remove all rules from default security group",
        },
        "4.4": {
            "title": "Ensure no security groups allow ingress from ::/0 to port 22",
            "description": "Security groups should restrict IPv6 SSH access from the internet.",
            "severity": "High",
            "remediation": "Remove ::/0 ingress rule for port 22",
        },
        "5.1": {
            "title": "Ensure no network ACLs allow ingress from 0.0.0.0/0 to any port",
            "description": "Network ACLs should not allow unrestricted ingress.",
            "severity": "Medium",
            "remediation": "Restrict network ACL ingress rules",
        },
    }
    
    AZURE_CONTROLS: Dict[str, Dict[str, Any]] = {
        "1.1": {
            "title": "Ensure that 'Security Center' pricing tier is set to 'Standard'",
            "description": "Azure Defender provides advanced security features and threat detection.",
            "severity": "High",
            "remediation": "Upgrade Security Center to Standard tier",
        },
        "1.2": {
            "title": "Ensure that 'Automatic provisioning of monitoring agent' is enabled",
            "description": "Enable automatic provisioning of monitoring agent for VMs.",
            "severity": "High",
            "remediation": "Enable automatic provisioning in Security Center",
        },
        "1.4": {
            "title": "Ensure that 'Sensitive data discovery' is enabled",
            "description": "Enable sensitive data discovery to classify data.",
            "severity": "Medium",
            "remediation": "Enable sensitive data discovery in Security Center",
        },
        "1.21": {
            "title": "Ensure that 'Security contact emails' is set",
            "description": "Security contact email receives security alerts.",
            "severity": "High",
            "remediation": "Set security contact email in Security Center",
        },
        "2.1": {
            "title": "Ensure that Azure Defender is enabled for Servers",
            "description": "Enable Azure Defender for enhanced VM security.",
            "severity": "High",
            "remediation": "Enable Azure Defender for Servers",
        },
        "3.1": {
            "title": "Ensure storage account key regeneration period is set to 90 days",
            "description": "Regenerate storage account keys every 90 days.",
            "severity": "Medium",
            "remediation": "Set key regeneration reminder to 90 days",
        },
        "3.2": {
            "title": "Ensure that 'Secure transfer required' is set to 'Enabled'",
            "description": "Storage account should use secure transfer (HTTPS).",
            "severity": "High",
            "remediation": "Enable secure transfer required in storage account settings",
        },
        "3.7": {
            "title": "Ensure default network access rule for Storage Accounts is set to deny",
            "description": "Storage accounts should not allow public access by default.",
            "severity": "High",
            "remediation": "Set default network access to Deny",
        },
        "3.9": {
            "title": "Ensure storage for critical data types are encrypted with customer-managed keys",
            "description": "Use customer-managed keys for critical data encryption.",
            "severity": "High",
            "remediation": "Configure customer-managed keys for storage encryption",
        },
        "4.1": {
            "title": "Ensure that 'Add vulnerabilities to VMs' is set to 'On'",
            "description": "Enable vulnerability scanning for VMs.",
            "severity": "High",
            "remediation": "Enable vulnerability scanning in Security Center",
        },
        "4.2": {
            "title": "Ensure that VM disks are encrypted",
            "description": "VM disks should be encrypted at rest.",
            "severity": "High",
            "remediation": "Enable disk encryption for VMs",
        },
        "5.1.1": {
            "title": "Ensure that 'Diagnostics logs' in SQL DBs are enabled",
            "description": "Enable diagnostic logging for SQL databases.",
            "severity": "Medium",
            "remediation": "Enable diagnostic logs in SQL DB settings",
        },
        "6.1": {
            "title": "Ensure that RDP access from the Internet is denied",
            "description": "NSG rules should not allow RDP from the internet.",
            "severity": "Critical",
            "remediation": "Remove NSG rules allowing RDP from Internet",
        },
        "6.2": {
            "title": "Ensure that SSH access from the Internet is denied",
            "description": "NSG rules should not allow SSH from the internet.",
            "severity": "Critical",
            "remediation": "Remove NSG rules allowing SSH from Internet",
        },
    }
    
    GCP_CONTROLS: Dict[str, Dict[str, Any]] = {
        "1.1": {
            "title": "Ensure that corporate login credentials are used",
            "description": "Avoid using Gmail accounts, use Google Workspace or Cloud Identity.",
            "severity": "Medium",
            "remediation": "Configure Cloud Identity or Google Workspace",
        },
        "1.2": {
            "title": "Ensure that multi-factor authentication is enabled for all non-service accounts",
            "description": "Enable MFA for all user accounts.",
            "severity": "Critical",
            "remediation": "Enable 2-Step Verification for all users",
        },
        "1.3": {
            "title": "Ensure that Security Key Enforcement is enabled for all admin accounts",
            "description": "Require hardware security keys for admin accounts.",
            "severity": "High",
            "remediation": "Enable Security Key Enforcement for admins",
        },
        "1.4": {
            "title": "Ensure that 'Service account key age' <= 90 days",
            "description": "Service account keys should be rotated every 90 days.",
            "severity": "Medium",
            "remediation": "Rotate service account keys older than 90 days",
        },
        "1.5": {
            "title": "Ensure that Service Account has no Admin privileges",
            "description": "Service accounts should not have owner/editor/viewer roles.",
            "severity": "High",
            "remediation": "Remove admin privileges from service accounts",
        },
        "1.11": {
            "title": "Ensure that Separation of duties is enforced while assigning KMS related roles",
            "description": "Separate encryption key management from encryption operations.",
            "severity": "Medium",
            "remediation": "Implement separation of duties for KMS roles",
        },
        "2.1": {
            "title": "Ensure that Cloud Audit Logging is configured properly",
            "description": "Enable audit logging for all services.",
            "severity": "High",
            "remediation": "Configure Cloud Audit Logging for all services",
        },
        "3.1": {
            "title": "Ensure that 'Restrict traffic using IP allowlisting' is enabled for MySQL in Cloud SQL",
            "description": "Restrict Cloud SQL access using authorized networks.",
            "severity": "Medium",
            "remediation": "Configure IP allowlisting for Cloud SQL",
        },
        "3.2": {
            "title": "Ensure that SSL connection is enabled for Cloud SQL",
            "description": "Enforce SSL connections for Cloud SQL instances.",
            "severity": "Medium",
            "remediation": "Require SSL connections in Cloud SQL settings",
        },
        "4.1": {
            "title": "Ensure that Compute instances do not use the default service account",
            "description": "Use custom service accounts with minimal permissions.",
            "severity": "High",
            "remediation": "Replace default service account with custom service account",
        },
        "4.2": {
            "title": "Ensure that instances are not configured to use the default service account with full access to all Cloud APIs",
            "description": "Disable full access to Cloud APIs for default service accounts.",
            "severity": "High",
            "remediation": "Remove cloud-platform access from default service accounts",
        },
        "4.3": {
            "title": "Ensure 'Block Project-wide SSH keys' is enabled for VM instances",
            "description": "Block project-wide SSH keys for instances.",
            "severity": "Medium",
            "remediation": "Enable Block Project-wide SSH keys in VM settings",
        },
        "4.4": {
            "title": "Ensure OS Login is enabled for all VM instances",
            "description": "Enable OS Login for secure VM access.",
            "severity": "High",
            "remediation": "Enable OS Login in project or instance metadata",
        },
        "4.5": {
            "title": "Ensure 'Enable connecting to serial ports' is not enabled for VM instances",
            "description": "Disable serial port access for VM instances.",
            "severity": "Medium",
            "remediation": "Disable serial port access in VM settings",
        },
        "4.6": {
            "title": "Ensure IP forwarding is not enabled for VM instances",
            "description": "Disable IP forwarding on VM instances.",
            "severity": "High",
            "remediation": "Disable IP forwarding in VM network settings",
        },
        "5.1": {
            "title": "Ensure that Cloud Storage bucket is not anonymously or publicly accessible",
            "description": "Remove allUsers and allAuthenticatedUsers access from storage buckets.",
            "severity": "Critical",
            "remediation": "Remove public access from Cloud Storage buckets",
        },
        "5.2": {
            "title": "Ensure that Cloud Storage buckets have uniform bucket-level access enabled",
            "description": "Enable uniform bucket-level access for consistent permissions.",
            "severity": "Medium",
            "remediation": "Enable uniform bucket-level access",
        },
    }
    
    @classmethod
    def get_control(cls, provider: str, control_id: str) -> Dict[str, Any]:
        """Get a CIS control by provider and ID."""
        controls = {
            "aws": cls.AWS_CONTROLS,
            "azure": cls.AZURE_CONTROLS,
            "gcp": cls.GCP_CONTROLS,
        }
        
        provider_controls = controls.get(provider.lower(), {})
        return provider_controls.get(control_id, {
            "title": "Unknown control",
            "description": "Control not found",
            "severity": "Unknown",
            "remediation": "N/A",
        })
    
    @classmethod
    def get_all_controls(cls, provider: str) -> Dict[str, Dict[str, Any]]:
        """Get all CIS controls for a provider."""
        controls = {
            "aws": cls.AWS_CONTROLS,
            "azure": cls.AZURE_CONTROLS,
            "gcp": cls.GCP_CONTROLS,
        }
        return controls.get(provider.lower(), {})
