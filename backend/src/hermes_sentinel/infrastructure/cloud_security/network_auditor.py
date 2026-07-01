"""Network Security Auditor for Cloud Security Intelligence.

This module provides comprehensive network security auditing including:
- Security group analysis
- Open port detection
- Network ACL validation
"""

from typing import Dict, Any, List, Optional, Set, Tuple
from datetime import datetime
from dataclasses import dataclass, field
from enum import Enum

from hermes_sentinel.domain.value_objects.cloud_security.cloud_provider import (
    CloudProvider, CloudResourceType
)
from hermes_sentinel.domain.value_objects.cloud_security.security_finding import (
    CloudSecurityFinding, SecurityFindingSeverity, SecurityFindingStatus,
    NetworkExposureFinding
)
from hermes_sentinel.domain.value_objects.cloud_security.network_rule import (
    SecurityGroupRule, NetworkRuleDirection, NetworkRuleProtocol, PortRange
)


class PortRiskLevel(Enum):
    """Risk level classification for ports."""
    CRITICAL = "critical"  # Management interfaces, databases
    HIGH = "high"          # Services with known vulnerabilities
    MEDIUM = "medium"      # Services that should be restricted
    LOW = "low"            # Standard web services
    INFO = "info"          # Standard allowable services


@dataclass
class PortClassification:
    """Classification for network ports."""
    port: int
    service: str
    risk_level: PortRiskLevel
    description: str
    common_exploits: List[str] = field(default_factory=list)
    recommendation: str = ""


@dataclass
class SecurityGroupAnalysis:
    """Results of security group analysis."""
    security_group_id: str
    security_group_name: str
    vpc_id: str
    region: str
    provider: CloudProvider
    inbound_rules_analyzed: int = 0
    outbound_rules_analyzed: int = 0
    high_risk_rules: List[Dict[str, Any]] = field(default_factory=list)
    unrestricted_rules: List[Dict[str, Any]] = field(default_factory=list)
    redundant_rules: List[Dict[str, Any]] = field(default_factory=list)
    total_findings: int = 0


class NetworkAuditor:
    """Auditor for network security configurations."""
    
    # Port classifications for risk assessment
    PORT_CLASSIFICATIONS = {
        # Critical - Management & Database
        22: PortClassification(22, "SSH", PortRiskLevel.CRITICAL,
            "Secure Shell remote access",
            ["Brute force", "Credential stuffing", "Protocol vulnerabilities"],
            "Restrict to bastion hosts or VPN CIDRs. Use AWS Systems Manager Session Manager instead."),
        23: PortClassification(23, "Telnet", PortRiskLevel.CRITICAL,
            "Telnet unencrypted remote access",
            ["Clear text credential theft", "Man-in-the-middle"],
            "Disable Telnet. Use SSH with key-based authentication only."),
        3389: PortClassification(3389, "RDP", PortRiskLevel.CRITICAL,
            "Remote Desktop Protocol",
            ["BlueKeep", "Ransomware propagation", "Brute force"],
            "Restrict to VPN or bastion hosts. Enable NLA. Consider Session Manager port forwarding."),
        1433: PortClassification(1433, "MSSQL", PortRiskLevel.CRITICAL,
            "Microsoft SQL Server",
            ["SQL injection via network", "Credential brute force"],
            "Use VPC endpoints or private connections. Never expose to internet."),
        3306: PortClassification(3306, "MySQL", PortRiskLevel.CRITICAL,
            "MySQL Database",
            ["Unauthorized data access", "Credential brute force"],
            "Access via VPC only. Use RDS security groups with specific CIDRs."),
        5432: PortClassification(5432, "PostgreSQL", PortRiskLevel.CRITICAL,
            "PostgreSQL Database",
            ["Unauthorized data access", "Privilege escalation"],
            "Never expose to public internet. Use VPC peering or private links."),
        27017: PortClassification(27017, "MongoDB", PortRiskLevel.CRITICAL,
            "MongoDB Database",
            ["Unauthorized data access", "Ransomware attacks"],
            "Enable authentication. Bind to localhost or VPC only."),
        6379: PortClassification(6379, "Redis", PortRiskLevel.CRITICAL,
            "Redis In-Memory Store",
            ["Unauthorized command execution", "Data exfiltration"],
            "Enable AUTH. Use Redis ACL. Never expose to internet."),
        9200: PortClassification(9200, "Elasticsearch", PortRiskLevel.CRITICAL,
            "Elasticsearch REST API",
            ["Remote code execution", "Data exfiltration", "Cryptomining"],
            "Enable authentication and TLS. Use security features. Never expose to internet."),
        5439: PortClassification(5439, "Redshift", PortRiskLevel.CRITICAL,
            "Amazon Redshift",
            ["Data exfiltration", "Unauthorized analytics access"],
            "Use VPC security groups. Enable enhanced VPC routing."),
        
        # High Risk
        21: PortClassification(21, "FTP", PortRiskLevel.HIGH,
            "File Transfer Protocol",
            ["Clear text credentials", "Anonymous access", "Protocol vulnerabilities"],
            "Use SFTP or FTPS instead. Avoid if possible."),
        25: PortClassification(25, "SMTP", PortRiskLevel.HIGH,
            "Simple Mail Transfer",
            ["Open relay exploitation", "Spam distribution"],
            "Restrict to specific sources. Implement authentication."),
        110: PortClassification(110, "POP3", PortRiskLevel.HIGH,
            "Post Office Protocol",
            ["Clear text credentials"],
            "Use POP3S or web-based mail instead."),
        143: PortClassification(143, "IMAP", PortRiskLevel.HIGH,
            "Internet Message Access",
            ["Clear text credentials"],
            "Use IMAPS or modern authentication."),
        445: PortClassification(445, "SMB", PortRiskLevel.HIGH,
            "Server Message Block",
            ["EternalBlue", "SMBGhost", "Lateral movement"],
            "Never expose to internet. Use VPN or AWS Storage Gateway."),
        2049: PortClassification(2049, "NFS", PortRiskLevel.HIGH,
            "Network File System",
            ["Unauthorized mount", "Data access"],
            "Restrict to VPC CIDRs. Use EFS with proper security groups."),
        11211: PortClassification(11211, "Memcached", PortRiskLevel.HIGH,
            "Memcached Cache",
            ["Cache poisoning", "Reflection attacks", "Data exposure"],
            "Bind to localhost or VPC only. Enable SASL authentication."),
        5985: PortClassification(5985, "WinRM HTTP", PortRiskLevel.HIGH,
            "Windows Remote Management",
            ["Cleartext credential exposure", "Command execution"],
            "Use HTTPS (5986) only. Enable certificate-based authentication."),
        
        # Medium Risk
        80: PortClassification(80, "HTTP", PortRiskLevel.MEDIUM,
            "HTTP Web Traffic",
            ["Man-in-the-middle", "Protocol downgrade"],
            "Use HTTPS only. Redirect HTTP to HTTPS at load balancer."),
        8000: PortClassification(8000, "HTTP Alt", PortRiskLevel.MEDIUM,
            "HTTP Alternate",
            ["Development server exposure", "Debug information leak"],
            "Never expose development servers. Use reverse proxy with auth."),
        8080: PortClassification(8080, "HTTP Proxy", PortRiskLevel.MEDIUM,
            "HTTP Proxy/Alternate",
            ["Proxy abuse", "Information disclosure"],
            "Implement authentication. Log all proxy activity."),
        8888: PortClassification(8888, "Jupyter/Alt", PortRiskLevel.MEDIUM,
            "Jupyter Notebook / Alternate HTTP",
            ["RCE via Jupyter", "Token theft"],
            "Enable authentication tokens. Use JupyterHub for multi-user."),
        
        # Low Risk
        443: PortClassification(443, "HTTPS", PortRiskLevel.LOW,
            "HTTPS Secure Web",
            [],
            "Standard web service port. Validate TLS configuration."),
        8443: PortClassification(8443, "HTTPS Alt", PortRiskLevel.LOW,
            "HTTPS Alternate",
            [],
            "Common for admin interfaces. Ensure proper TLS."),
    }
    
    def __init__(self, provider: CloudProvider = CloudProvider.AWS):
        """Initialize network auditor."""
        self.provider = provider
    
    def analyze_security_groups(
        self,
        security_groups: List[Dict[str, Any]],
        include_compliance_check: bool = True
    ) -> Tuple[List[NetworkExposureFinding], List[SecurityGroupAnalysis]]:
        """
        Analyze security groups for security issues.
        
        Args:
            security_groups: List of security group configurations
            include_compliance_check: Whether to include compliance framework checks
            
        Returns:
            Tuple of (findings, analysis_metadata)
        """
        findings = []
        analyses = []
        
        for sg in security_groups:
            sg_id = sg.get("GroupId", "unknown")
            sg_name = sg.get("GroupName", "unnamed")
            vpc_id = sg.get("VpcId", "unknown")
            region = sg.get("Region", "unknown")
            
            analysis = SecurityGroupAnalysis(
                security_group_id=sg_id,
                security_group_name=sg_name,
                vpc_id=vpc_id,
                region=region,
                provider=self.provider
            )
            
            # Get inbound rules
            inbound_rules = sg.get("IpPermissions", [])
            analysis.inbound_rules_analyzed = len(inbound_rules)
            
            # Get outbound rules
            outbound_rules = sg.get("IpPermissionsEgress", [])
            analysis.outbound_rules_analyzed = len(outbound_rules)
            
            # Analyze each inbound rule
            for rule in inbound_rules:
                rule_findings = self._analyze_security_group_rule(
                    sg_id, sg_name, vpc_id, rule, "ingress", region
                )
                findings.extend(rule_findings)
                
                for finding in rule_findings:
                    if finding.severity in [SecurityFindingSeverity.CRITICAL, SecurityFindingSeverity.HIGH]:
                        analysis.high_risk_rules.append(rule)
                    if finding.unrestricted_access:
                        analysis.unrestricted_rules.append(rule)
            
            # Check for overly permissive egress
            for rule in outbound_rules:
                egress_findings = self._analyze_egress_rule(
                    sg_id, sg_name, vpc_id, rule, region
                )
                findings.extend(egress_findings)
            
            analysis.total_findings = len([f for f in findings if f.resource_id == sg_id])
            analyses.append(analysis)
        
        return findings, analyses
    
    def open_port_detection(
        self,
        rules: List[Dict[str, Any]],
        cidr_check: bool = True,
        check_internal_ranges: bool = False
    ) -> List[Dict[str, Any]]:
        """
        Detect open ports in network rules.
        
        Args:
            rules: List of security group or NACL rules
            cidr_check: Whether to validate CIDR ranges
            check_internal_ranges: Whether to flag internal RFC1918 ranges
            
        Returns:
            List of detected open port issues
        """
        open_ports = []
        
        for rule in rules:
            from_port = rule.get("FromPort", 0)
            to_port = rule.get("ToPort", 65535)
            protocol = rule.get("IpProtocol", "tcp")
            
            ip_ranges = rule.get("IpRanges", [])
            ipv6_ranges = rule.get("Ipv6Ranges", [])
            
            # Check for internet-wide access
            has_internet_access = False
            if cidr_check:
                for ip_range in ip_ranges:
                    cidr = ip_range.get("CidrIp", "")
                    if cidr == "0.0.0.0/0":
                        has_internet_access = True
                for ipv6_range in ipv6_ranges:
                    cidr = ipv6_range.get("CidrIpv6", "")
                    if cidr == "::/0":
                        has_internet_access = True
            
            # Analyze each port in range
            for port in range(from_port, to_port + 1):
                classification = self.PORT_CLASSIFICATIONS.get(port)
                
                if classification:
                    issue = {
                        "port": port,
                        "service": classification.service,
                        "risk_level": classification.risk_level.value,
                        "protocol": protocol,
                        "open_to_internet": has_internet_access,
                        "recommendation": classification.recommendation,
                        "description": classification.description
                    }
                    
                    if has_internet_access:
                        issue["severity"] = self._port_to_severity(classification.risk_level)
                    
                    open_ports.append(issue)
        
        return open_ports
    
    def _analyze_security_group_rule(
        self,
        sg_id: str,
        sg_name: str,
        vpc_id: str,
        rule: Dict[str, Any],
        direction: str,
        region: str
    ) -> List[NetworkExposureFinding]:
        """Analyze a single security group rule."""
        findings = []
        
        from_port = rule.get("FromPort")
        to_port = rule.get("ToPort", from_port)
        protocol = rule.get("IpProtocol", "tcp")
        
        ip_ranges = rule.get("IpRanges", [])
        ipv6_ranges = rule.get("Ipv6Ranges", [])
        
        # Determine if open to internet
        open_to_internet = False
        sources = []
        
        for ip_range in ip_ranges:
            cidr = ip_range.get("CidrIp", "")
            sources.append(cidr)
            if cidr == "0.0.0.0/0":
                open_to_internet = True
        
        for ipv6_range in ipv6_ranges:
            cidr = ipv6_range.get("CidrIpv6", "")
            sources.append(cidr)
            if cidr == "::/0":
                open_to_internet = True
        
        user_id_groups = rule.get("UserIdGroupPairs", [])
        for ug in user_id_groups:
            group_id = ug.get("GroupId", "")
            if group_id:
                sources.append(f"sg:{group_id}")
        
        # Analyze ports in range
        if from_port is not None:
            critical_ports = []
            high_ports = []
            
            for port in range(from_port, to_port + 1):
                classification = self.PORT_CLASSIFICATIONS.get(port)
                if classification:
                    port_info = {
                        "port": port,
                        "protocol": protocol,
                        "service": classification.service
                    }
                    
                    if classification.risk_level == PortRiskLevel.CRITICAL:
                        critical_ports.append((port_info, classification))
                    elif classification.risk_level == PortRiskLevel.HIGH:
                        high_ports.append((port_info, classification))
            
            # Create findings for critical ports
            if critical_ports and open_to_internet:
                ports_list = [p[0] for p in critical_ports]
                desc = f"Security group '{sg_name}' exposes critical management/database ports to the internet: " + \
                       ", ".join([f"{p['port']}/{p['service']}" for p in ports_list[:3]])
                
                finding = NetworkExposureFinding(
                    title="Critical Ports Exposed to Internet",
                    description=desc,
                    severity=SecurityFindingSeverity.CRITICAL,
                    resource_id=sg_id,
                    resource_type="security_group",
                    provider=self.provider.value,
                    region=region,
                    security_group_id=sg_id,
                    security_group_name=sg_name,
                    vpc_id=vpc_id,
                    open_ports=ports_list,
                    unrestricted_access=True,
                    exposed_to_internet=True,
                    rule_direction=direction,
                    remediation=critical_ports[0][1].recommendation
                )
                finding.evidence = {
                    "rule": rule,
                    "sources": sources,
                    "ports": ports_list
                }
                findings.append(finding)
            
            # Create findings for high-risk ports
            if high_ports and open_to_internet:
                ports_list = [p[0] for p in high_ports]
                desc = f"Security group '{sg_name}' exposes high-risk ports to the internet: " + \
                       ", ".join([f"{p['port']}/{p['service']}" for p in ports_list[:3]])
                
                finding = NetworkExposureFinding(
                    title="High-Risk Ports Exposed to Internet",
                    description=desc,
                    severity=SecurityFindingSeverity.HIGH,
                    resource_id=sg_id,
                    resource_type="security_group",
                    provider=self.provider.value,
                    region=region,
                    security_group_id=sg_id,
                    security_group_name=sg_name,
                    vpc_id=vpc_id,
                    open_ports=ports_list,
                    unrestricted_access=True,
                    exposed_to_internet=True,
                    rule_direction=direction,
                    remediation=high_ports[0][1].recommendation
                )
                findings.append(finding)
            
            # Check for overly broad port range
            if from_port == 0 and to_port == 65535 and open_to_internet:
                finding = NetworkExposureFinding(
                    title="All Ports Open to Internet",
                    description=f"Security group '{sg_name}' allows all ports (0-65535) from any IP address.",
                    severity=SecurityFindingSeverity.CRITICAL,
                    resource_id=sg_id,
                    resource_type="security_group",
                    provider=self.provider.value,
                    region=region,
                    security_group_id=sg_id,
                    security_group_name=sg_name,
                    vpc_id=vpc_id,
                    open_ports=[{"port": "0-65535", "protocol": protocol}],
                    unrestricted_access=True,
                    exposed_to_internet=True,
                    rule_direction=direction,
                    remediation="Follow least privilege principle. Open only required ports with specific CIDR ranges."
                )
                findings.append(finding)
        
        return findings
    
    def _analyze_egress_rule(
        self,
        sg_id: str,
        sg_name: str,
        vpc_id: str,
        rule: Dict[str, Any],
        region: str
    ) -> List[NetworkExposureFinding]:
        """Analyze an outbound security group rule."""
        findings = []
        
        ip_ranges = rule.get("IpRanges", [])
        protocol = rule.get("IpProtocol", "-1")
        
        # Check for unrestricted outbound
        for ip_range in ip_ranges:
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                # Only flag if it's truly unrestricted (all traffic)
                if protocol == "-1":
                    finding = NetworkExposureFinding(
                        title="Unrestricted Outbound Traffic",
                        description=f"Security group '{sg_name}' allows all outbound traffic to any destination.",
                        severity=SecurityFindingSeverity.LOW,
                        resource_id=sg_id,
                        resource_type="security_group",
                        provider=self.provider.value,
                        region=region,
                        security_group_id=sg_id,
                        security_group_name=sg_name,
                        vpc_id=vpc_id,
                        unrestricted_access=True,
                        exposed_to_internet=False,
                        rule_direction="egress",
                        remediation="Restrict outbound access to specific required destinations. Use VPC endpoints for AWS services."
                    )
                    findings.append(finding)
        
        return findings
    
    def _port_to_severity(self, risk_level: PortRiskLevel) -> SecurityFindingSeverity:
        """Convert port risk level to finding severity."""
        mapping = {
            PortRiskLevel.CRITICAL: SecurityFindingSeverity.CRITICAL,
            PortRiskLevel.HIGH: SecurityFindingSeverity.HIGH,
            PortRiskLevel.MEDIUM: SecurityFindingSeverity.MEDIUM,
            PortRiskLevel.LOW: SecurityFindingSeverity.LOW,
            PortRiskLevel.INFO: SecurityFindingSeverity.INFO,
        }
        return mapping.get(risk_level, SecurityFindingSeverity.MEDIUM)
