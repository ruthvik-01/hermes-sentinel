"""Network rule value objects for security group auditing."""

from datetime import datetime
from enum import Enum, auto
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from ipaddress import ip_network, IPv4Network, IPv6Network


class NetworkRuleDirection(str, Enum):
    """Direction of network traffic."""
    INGRESS = "ingress"
    EGRESS = "egress"


class NetworkRuleProtocol(str, Enum):
    """Network protocols."""
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ICMPV6 = "icmpv6"
    ALL = "all"
    
    # Common application protocols
    HTTP = "tcp"  # Port 80
    HTTPS = "tcp"  # Port 443
    SSH = "tcp"  # Port 22
    RDP = "tcp"  # Port 3389
    DNS = "udp"  # Port 53
    FTP = "tcp"  # Port 21
    TELNET = "tcp"  # Port 23
    SMTP = "tcp"  # Port 25


@dataclass
class PortRange:
    """Port range for network rules."""
    from_port: int
    to_port: int
    
    def __post_init__(self):
        if self.from_port > self.to_port:
            raise ValueError("from_port must be <= to_port")
    
    def includes_port(self, port: int) -> bool:
        """Check if port is in range."""
        return self.from_port <= port <= self.to_port
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "from_port": self.from_port,
            "to_port": self.to_port,
            "display": f"{self.from_port}" if self.from_port == self.to_port else f"{self.from_port}-{self.to_port}",
        }


@dataclass
class SecurityGroupRule:
    """Security group / firewall rule."""
    rule_id: Optional[str] = None
    direction: NetworkRuleDirection = NetworkRuleDirection.INGRESS
    protocol: str = "tcp"
    port_ranges: List[PortRange] = field(default_factory=list)
    
    # Source/Destination
    source_cidr: Optional[str] = None
    source_security_group_id: Optional[str] = None
    source_prefix_list_id: Optional[str] = None
    
    # Action
    action: str = "allow"  # allow, deny
    
    # Additional fields
    description: Optional[str] = None
    
    # Evaluation
    is_public: bool = False
    allows_internet_access: bool = False
    
    def __post_init__(self):
        # Parse source to determine if public
        if self.source_cidr:
            self._evaluate_cidr_access()
    
    def _evaluate_cidr_access(self):
        """Evaluate if the CIDR allows public/internet access."""
        if not self.source_cidr:
            return
        
        # Universal CIDRs that allow internet access
        universal_cidrs = ["0.0.0.0/0", "::/0"]
        
        if self.source_cidr in universal_cidrs:
            self.is_public = True
            self.allows_internet_access = True
            return
        
        # Check if CIDR is public (not RFC1918)
        try:
            network = ip_network(self.source_cidr, strict=False)
            network_str = str(network)
            
            # RFC1918 private ranges (as strings for comparison)
            if network_str.startswith("10.") or network_str.startswith("192.168."):
                self.is_public = False
                return
            if network_str.startswith("172."):
                # Check for 172.16.0.0/12
                octets = network_str.split(".")
                if len(octets) >= 2:
                    second_octet = int(octets[1])
                    if 16 <= second_octet <= 31:
                        self.is_public = False
                        return
            
            # Link-local
            if network_str.startswith("169.254."):
                self.is_public = False
                return
            
            # Loopback
            if network_str.startswith("127."):
                self.is_public = False
                return
                
            self.is_public = True
            
        except ValueError:
            pass
    
    def has_risky_port(self) -> bool:
        """Check if rule allows risky ports."""
        risky_ports = [22, 23, 25, 53, 110, 143, 3389, 5432, 3306, 1433, 27017, 6379, 9200]
        
        for port_range in self.port_ranges:
            for port in risky_ports:
                if port_range.includes_port(port):
                    return True
        return False
    
    def get_risky_ports(self) -> List[int]:
        """Get list of risky ports allowed."""
        risky_ports = [22, 23, 25, 53, 110, 143, 3389, 5432, 3306, 1433, 27017, 6379, 9200, 9300, 5000, 5984, 5985]
        found = []
        
        for port_range in self.port_ranges:
            for port in risky_ports:
                if port_range.includes_port(port) and port not in found:
                    found.append(port)
        return found
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "direction": self.direction.value,
            "protocol": self.protocol,
            "port_ranges": [r.to_dict() for r in self.port_ranges],
            "source_cidr": self.source_cidr,
            "source_security_group_id": self.source_security_group_id,
            "source_prefix_list_id": self.source_prefix_list_id,
            "action": self.action,
            "description": self.description,
            "is_public": self.is_public,
            "allows_internet_access": self.allows_internet_access,
            "has_risky_port": self.has_risky_port(),
            "risky_ports": self.get_risky_ports(),
        }


@dataclass
class NetworkFlow:
    """Network flow log entry for analysis."""
    flow_id: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packets: int
    bytes_transferred: int
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    action: str = "ACCEPT"  # ACCEPT or REJECT
    log_status: str = "OK"
    
    # AWS VPC Flow Log specific
    vpc_id: Optional[str] = None
    subnet_id: Optional[str] = None
    instance_id: Optional[str] = None
    
    # Azure NSG Flow Log specific  
    nsg_rule: Optional[str] = None
    
    # Analysis results
    is_suspicious: bool = False
    anomaly_reason: Optional[str] = None