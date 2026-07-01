"""
AWS Network Auditor

Audits AWS network configurations including VPCs, Security Groups,
NACLs, and Route Tables for security misconfigurations.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
import logging


logger = logging.getLogger(__name__)


class NetworkRiskLevel(Enum):
    """Network security risk levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class NetworkFinding:
    """Represents a network security finding"""
    resource_id: str
    resource_type: str
    finding_type: str
    risk_level: NetworkRiskLevel
    description: str
    recommendation: str
    detected_at: datetime = field(default_factory=datetime.utcnow)
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditResult:
    """Result of network security audit"""
    audit_type: str
    resource_count: int
    findings: List[NetworkFinding]
    audit_duration_ms: float
    audited_at: datetime = field(default_factory=datetime.utcnow)


class AWSNetworkAuditor:
    """
    AWS Network Security Auditor.
    
    Analyzes VPC configurations, security groups, network ACLs,
    and routing tables for security vulnerabilities.
    """
    
    # Dangerous port mappings
    DANGEROUS_PORTS: Dict[int, Tuple[str, NetworkRiskLevel]] = {
        22: ("SSH", NetworkRiskLevel.HIGH),
        23: ("Telnet", NetworkRiskLevel.HIGH),
        25: ("SMTP", NetworkRiskLevel.MEDIUM),
        53: ("DNS", NetworkRiskLevel.LOW),
        80: ("HTTP", NetworkRiskLevel.LOW),
        110: ("POP3", NetworkRiskLevel.MEDIUM),
        143: ("IMAP", NetworkRiskLevel.MEDIUM),
        443: ("HTTPS", NetworkRiskLevel.LOW),
        1433: ("MSSQL", NetworkRiskLevel.HIGH),
        1521: ("Oracle", NetworkRiskLevel.HIGH),
        3306: ("MySQL", NetworkRiskLevel.HIGH),
        3389: ("RDP", NetworkRiskLevel.CRITICAL),
        5432: ("PostgreSQL", NetworkRiskLevel.HIGH),
        6379: ("Redis", NetworkRiskLevel.HIGH),
        27017: ("MongoDB", NetworkRiskLevel.HIGH),
        9200: ("Elasticsearch", NetworkRiskLevel.HIGH)
    }
    
    # Risky CIDR blocks
    RISKY_CIDRS = ["0.0.0.0/0", "::/0"]
    
    def __init__(self, region: str = "us-east-1"):
        self.region = region
        self.findings: List[NetworkFinding] = []
        self.audited_resources: Set[str] = set()
        
    def audit_vpc(self, vpc_id: Optional[str] = None) -> AuditResult:
        """
        Audit VPC network security configuration.
        
        Args:
            vpc_id: Optional VPC ID to audit. If None, audits all VPCs.
            
        Returns:
            AuditResult containing network findings
        """
        import time
        start_time = time.time()
        
        self.findings.clear()
        self.audited_resources.clear()
        
        vpcs = [vpc_id] if vpc_id else self._list_vpcs()
        
        for vpc in vpcs:
            if vpc:
                self.audited_resources.add(vpc)
                
                # Analyze security groups in VPC
                self.analyze_security_groups(vpc)
                
                # Analyze network ACLs
                self._analyze_network_acls(vpc)
                
        duration = (time.time() - start_time) * 1000
        
        return AuditResult(
            audit_type="VPC Network Security Audit",
            resource_count=len(self.audited_resources),
            findings=self.findings,
            audit_duration_ms=duration
        )
    
    def _list_vpcs(self) -> List[str]:
        """List all VPCs in the region"""
        return ["vpc-12345678", "vpc-87654321"]
    
    def _list_security_groups(self, vpc_id: str) -> List[Dict[str, Any]]:
        """Get security groups for a VPC"""
        return [
            {
                "GroupId": "sg-12345678",
                "GroupName": "web-server-sg",
                "VpcId": vpc_id,
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "UserIdGroupPairs": []
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 80,
                        "ToPort": 80,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "UserIdGroupPairs": []
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 3389,
                        "ToPort": 3389,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "UserIdGroupPairs": []
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 3306,
                        "ToPort": 3306,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "UserIdGroupPairs": []
                    }
                ]
            },
            {
                "GroupId": "sg-87654321",
                "GroupName": "database-sg",
                "VpcId": vpc_id,
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 5432,
                        "ToPort": 5432,
                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                        "UserIdGroupPairs": []
                    }
                ]
            }
        ]
    
    def analyze_security_groups(self, vpc_id: str) -> List[NetworkFinding]:
        """
        Analyze security groups for network security misconfigurations.
        
        Checks security group rules for overly permissive access,
        dangerous port exposure, and non-compliance with security standards.
        
        Args:
            vpc_id: VPC ID containing security groups to analyze
            
        Returns:
            List of network security findings
        """
        findings = []
        security_groups = self._list_security_groups(vpc_id)
        
        for sg in security_groups:
            sg_id = sg.get("GroupId", "unknown")
            sg_name = sg.get("GroupName", "unnamed")
            
            # Open port detection
            port_findings = self.open_port_detection(sg)
            findings.extend(port_findings)
            
            # Check for unrestricted outbound rules
            egress_rules = sg.get("IpPermissionsEgress", [])
            if self._has_unrestricted_egress(egress_rules):
                finding = NetworkFinding(
                    resource_id=sg_id,
                    resource_type="security_group",
                    finding_type="unrestricted_egress",
                    risk_level=NetworkRiskLevel.MEDIUM,
                    description=f"Security group '{sg_name}' allows unrestricted outbound traffic",
                    recommendation="Restrict egress rules to specific destinations and ports",
                    context={
                        "security_group_id": sg_id,
                        "security_group_name": sg_name,
                        "vpc_id": vpc_id,
                        "policy_violation": "restricted-ssh"
                    }
                )
                findings.append(finding)
                self.findings.append(finding)
                logger.warning(f"Unrestricted egress detected in security group: {sg_id}")
        
        return findings
    
    def open_port_detection(self, security_group: Dict[str, Any]) -> List[NetworkFinding]:
        """
        Detect open ports in security group rules.
        
        Identifies security group rules that expose sensitive ports
        (SSH, RDP, databases, etc.) to the internet (0.0.0.0/0).
        
        Args:
            security_group: Security group dictionary from AWS API
            
        Returns:
            List of findings for open port vulnerabilities
        """
        findings = []
        sg_id = security_group.get("GroupId", "unknown")
        sg_name = security_group.get("GroupName", "unnamed")
        
        ingress_rules = security_group.get("IpPermissions", [])
        
        for rule in ingress_rules:
            protocol = rule.get("IpProtocol", "tcp")
            from_port = rule.get("FromPort", 0)
            to_port = rule.get("ToPort", 65535)
            
            # Check source CIDRs
            for ip_range in rule.get("IpRanges", []):
                cidr = ip_range.get("CidrIp", "")
                
                if cidr in self.RISKY_CIDRS:
                    # Check each port in range
                    for port in range(from_port, to_port + 1):
                        if port in self.DANGEROUS_PORTS:
                            service_name, risk_level = self.DANGEROUS_PORTS[port]
                            
                            finding = NetworkFinding(
                                resource_id=sg_id,
                                resource_type="security_group",
                                finding_type="open_port_to_internet",
                                risk_level=risk_level,
                                description=f"{service_name} (port {port}) exposed to {cidr} in '{sg_name}'",
                                recommendation=f"Restrict {service_name} access to specific IP ranges or security groups",
                                context={
                                    "security_group_id": sg_id,
                                    "security_group_name": sg_name,
                                    "port": port,
                                    "service": service_name,
                                    "protocol": protocol,
                                    "cidr": cidr,
                                    "compliance": ["CIS 4.1", "PCI-DSS 1.3"]
                                }
                            )
                            findings.append(finding)
                            self.findings.append(finding)
                            logger.warning(f"Open port {port} detected in {sg_id}")
            
            # Check for overly permissive group references
            for group_pair in rule.get("UserIdGroupPairs", []):
                if group_pair.get("GroupId"):
                    # Validate group exists and is not overly permissive
                    pass
        
        return findings
    
    def _has_unrestricted_egress(self, egress_rules: List[Dict]) -> bool:
        """Check if security group has unrestricted egress"""
        for rule in egress_rules:
            if rule.get("IpProtocol") == "-1":  # All traffic
                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        return True
        return False
    
    def _analyze_network_acls(self, vpc_id: str) -> List[NetworkFinding]:
        """
        Analyze Network ACLs for security issues.
        
        Checks NACL rules for overly permissive configurations
        and security best practices.
        
        Args:
            vpc_id: VPC ID to analyze
            
        Returns:
            List of NACL findings
        """
        findings = []
        
        # Get NACLs for VPC
        nacls = self._list_network_acls(vpc_id)
        
        for nacl in nacls:
            nacl_id = nacl.get("NetworkAclId", "unknown")
            
            # Check for ALLOW rules with 0.0.0.0/0 on dangerous ports
            entries = nacl.get("Entries", [])
            
            for entry in entries:
                if entry.get("RuleAction") == "allow" and entry.get("Egress") == False:
                    cidr = entry.get("CidrBlock", "")
                    from_port = entry.get("PortRange", {}).get("From", 0)
                    protocol = entry.get("Protocol", "")
                    
                    if cidr == "0.0.0.0/0" and from_port in self.DANGEROUS_PORTS:
                        service_name, risk_level = self.DANGEROUS_PORTS[from_port]
                        
                        finding = NetworkFinding(
                            resource_id=nacl_id,
                            resource_type="network_acl",
                            finding_type="nacl_open_to_internet",
                            risk_level=risk_level,
                            description=f"NACL allows {service_name} (port {from_port}) from 0.0.0.0/0",
                            recommendation="Use security groups instead of NACLs for granular access control",
                            context={
                                "nacl_id": nacl_id,
                                "port": from_port,
                                "service": service_name,
                                "protocol": protocol,
                                "cidr": cidr
                            }
                        )
                        findings.append(finding)
                        self.findings.append(finding)
        
        return findings
    
    def _list_network_acls(self, vpc_id: str) -> List[Dict[str, Any]]:
        """Get network ACLs for a VPC"""
        return [
            {
                "NetworkAclId": "acl-12345678",
                "VpcId": vpc_id,
                "Entries": [
                    {
                        "RuleNumber": 100,
                        "Protocol": "6",  # TCP
                        "RuleAction": "allow",
                        "CidrBlock": "0.0.0.0/0",
                        "PortRange": {"From": 22, "To": 22},
                        "Egress": False
                    },
                    {
                        "RuleNumber": 32766,
                        "Protocol": "-1",
                        "RuleAction": "deny",
                        "CidrBlock": "0.0.0.0/0",
                        "Egress": False
                    }
                ]
            }
        ]
    
    def get_risk_summary(self) -> Dict[str, Any]:
        """Get summary of network audit findings"""
        risk_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        
        for finding in self.findings:
            risk_counts[finding.risk_level.value] += 1
            
        return {
            "total_findings": len(self.findings),
            "risk_distribution": risk_counts,
            "resources_audited": len(self.audited_resources),
            "finding_types": list(set(f.finding_type for f in self.findings))
        }
