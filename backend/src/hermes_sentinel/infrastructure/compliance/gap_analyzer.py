"""Gap analysis for compliance frameworks."""

from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from .frameworks import ControlRequirement, ComplianceFramework, get_framework


class GapSeverity(Enum):
    """Gap severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class GapStatus(Enum):
    """Gap statuses."""
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    ACCEPTED = "accepted"


@dataclass
class ComplianceGap:
    """A compliance gap finding."""
    id: str
    control_id: str
    framework: str
    severity: GapSeverity
    status: GapStatus
    title: str
    description: str
    evidence_found: List[str] = field(default_factory=list)
    missing_evidence: List[str] = field(default_factory=list)
    remediation_steps: List[str] = field(default_factory=list)
    estimated_effort_hours: int = 0
    created_at: datetime = field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "control_id": self.control_id,
            "framework": self.framework,
            "severity": self.severity.value,
            "status": self.status.value,
            "title": self.title,
            "description": self.description,
            "evidence_found": self.evidence_found,
            "missing_evidence": self.missing_evidence,
            "remediation_steps": self.remediation_steps,
            "estimated_effort_hours": self.estimated_effort_hours,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None
        }


@dataclass
class GapAnalysisResult:
    """Complete gap analysis result."""
    framework_id: str
    framework_name: str
    total_controls: int
    compliant_controls: int
    gaps: List[ComplianceGap]
    generated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def gap_count(self) -> int:
        """Total number of gaps."""
        return len(self.gaps)
    
    @property
    def compliance_percentage(self) -> float:
        """Compliance percentage."""
        if self.total_controls == 0:
            return 0.0
        return (self.compliant_controls / self.total_controls) * 100
    
    def gaps_by_severity(self) -> Dict[str, List[ComplianceGap]]:
        """Group gaps by severity."""
        result = {"critical": [], "high": [], "medium": [], "low": []}
        for gap in self.gaps:
            result[gap.severity.value].append(gap)
        return result
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "framework_id": self.framework_id,
            "framework_name": self.framework_name,
            "total_controls": self.total_controls,
            "compliant_controls": self.compliant_controls,
            "gap_count": self.gap_count,
            "compliance_percentage": round(self.compliance_percentage, 2),
            "gaps": [g.to_dict() for g in self.gaps],
            "gaps_by_severity": {
                sev: [g.to_dict() for g in gaps]
                for sev, gaps in self.gaps_by_severity().items()
            },
            "generated_at": self.generated_at.isoformat()
        }


class GapAnalyzer:
    """Analyzes compliance gaps."""
    
    def __init__(self):
        self.analyses: Dict[str, GapAnalysisResult] = {}
    
    def analyze(self, 
                findings: List[Dict[str, Any]], 
                framework_id: str,
                evidence_collected: Optional[Dict[str, List[str]]] = None) -> GapAnalysisResult:
        """
        Analyze compliance gaps for a framework.
        
        Args:
            findings: Security findings to map to controls
            framework_id: Framework to assess against
            evidence_collected: Dict of {control_id: [evidence_items]}
            
        Returns:
            GapAnalysisResult with all gaps
        """
        framework = get_framework(framework_id)
        if not framework:
            raise ValueError(f"Unknown framework: {framework_id}")
        
        if evidence_collected is None:
            evidence_collected = {}
        
        gaps = []
        compliant_count = 0
        
        for control_id, control in framework.controls.items():
            # Check if this control has evidence
            control_evidence = evidence_collected.get(control_id, [])
            
            # Map findings to this control
            control_findings = self._map_findings_to_control(findings, control)
            
            if self._is_control_compliant(control, control_evidence, control_findings):
                compliant_count += 1
            else:
                gap = self._create_gap(
                    control, framework_id, control_evidence, control_findings
                )
                gaps.append(gap)
        
        result = GapAnalysisResult(
            framework_id=framework_id,
            framework_name=framework.name,
            total_controls=len(framework.controls),
            compliant_controls=compliant_count,
            gaps=gaps
        )
        
        # Store for later retrieval
        self.analyses[framework_id] = result
        
        return result
    
    def _map_findings_to_control(self, 
                                  findings: List[Dict[str, Any]], 
                                  control: ControlRequirement) -> List[Dict[str, Any]]:
        """Map security findings to a control based on categories."""
        mapped = []
        
        # Mapping rules based on control category
        category_mappings = {
            "Network Security": ["network", "firewall", "port", "ingress", "egress"],
            "Cryptography": ["encryption", "tls", "ssl", "cipher", "cert"],
            "Access Control": ["access", "permission", "role", "privilege"],
            "Identity Management": ["auth", "password", "mfa", "login"],
            "Data Protection": ["sensitive", "data", "storage", "retention"],
            "Vulnerability Management": ["vuln", "patch", "update"],
            "Malware Protection": ["antivirus", "malware", "defender"],
            "Monitoring": ["log", "monitor", "audit", "alert"],
            "Physical Security": ["physical", "facility", "access"],
            "Governance": ["policy", "procedure", "standard"],
        }
        
        control_keywords = category_mappings.get(control.category, [])
        
        for finding in findings:
            finding_str = str(finding).lower()
            if any(kw in finding_str for kw in control_keywords):
                mapped.append(finding)
        
        return mapped
    
    def _is_control_compliant(self, 
                             control: ControlRequirement,
                             evidence: List[str],
                             findings: List[Dict[str, Any]]) -> bool:
        """Check if control is compliant."""
        # Critical controls need strong evidence
        if control.severity == "critical":
            if len(evidence) < len(control.evidence_required) * 0.7:
                return False
            if findings:
                return False
        
        # High severity needs good evidence
        if control.severity == "high":
            if len(evidence) < len(control.evidence_required) * 0.5:
                return False
        
        # Medium/Low need some evidence or no findings
        return len(evidence) > 0 or not findings
    
    def _create_gap(self,
                   control: ControlRequirement,
                   framework_id: str,
                   evidence: List[str],
                   findings: List[Dict[str, Any]]) -> ComplianceGap:
        """Create a compliance gap."""
        # Determine severity
        if control.severity == "critical":
            severity = GapSeverity.CRITICAL
        elif control.severity == "high":
            severity = GapSeverity.HIGH
        elif control.severity == "medium":
            severity = GapSeverity.MEDIUM
        else:
            severity = GapSeverity.LOW
        
        # Find missing evidence
        missing = [e for e in control.evidence_required if e not in evidence]
        
        # Generate remediation steps
        remediation = self._generate_remediation(control, missing, findings)
        
        # Estimate effort based on severity
        effort_map = {
            GapSeverity.CRITICAL: 40,
            GapSeverity.HIGH: 24,
            GapSeverity.MEDIUM: 8,
            GapSeverity.LOW: 4
        }
        
        return ComplianceGap(
            id=f"{framework_id}-{control.id}",
            control_id=control.id,
            framework=framework_id,
            severity=severity,
            status=GapStatus.OPEN,
            title=f"{control.id}: {control.name}",
            description=control.description,
            evidence_found=evidence,
            missing_evidence=missing,
            remediation_steps=remediation,
            estimated_effort_hours=effort_map[severity]
        )
    
    def _generate_remediation(self,
                             control: ControlRequirement,
                             missing_evidence: List[str],
                             findings: List[Dict[str, Any]]) -> List[str]:
        """Generate remediation steps."""
        steps = []
        
        # Add steps for missing evidence
        if missing_evidence:
            steps.append(f"Collect required evidence: {', '.join(missing_evidence)}")
        
        # Add remediation guidance
        if control.remediation_guidance:
            steps.append(control.remediation_guidance)
        
        # Add steps for findings
        for finding in findings:
            if "title" in finding:
                steps.append(f"Remediate finding: {finding['title']}")
            elif "issue" in finding:
                steps.append(f"Fix issue: {finding['issue']}")
        
        # Add test procedure
        steps.append(f"Verify: {control.test_procedure}")
        
        return steps
    
    def generate_remediation_report(self, 
                                   framework_id: str) -> Dict[str, Any]:
        """
        Generate a remediation report for a framework.
        
        Returns:
            Report with remediation plan
        """
        if framework_id not in self.analyses:
            raise ValueError(f"No analysis found for {framework_id}")
        
        analysis = self.analyses[framework_id]
        
        # Group by severity
        by_severity = analysis.gaps_by_severity()
        
        # Calculate total effort
        total_effort_hours = sum(g.estimated_effort_hours for g in analysis.gaps)
        
        # Prioritized remediations
        prioritized = []
        for sev in ["critical", "high", "medium", "low"]:
            for gap in by_severity.get(sev, []):
                prioritized.append({
                    "priority": "immediate" if sev == "critical" else sev,
                    "control": gap.control_id,
                    "title": gap.title,
                    "effort_hours": gap.estimated_effort_hours,
                    "steps": gap.remediation_steps,
                    "status": gap.status.value
                })
        
        return {
            "framework_id": framework_id,
            "framework_name": analysis.framework_name,
            "generated_at": datetime.utcnow().isoformat(),
            "summary": {
                "total_gaps": analysis.gap_count,
                "compliance_percentage": round(analysis.compliance_percentage, 2),
                "total_remediation_hours": total_effort_hours
            },
            "gaps_by_severity": {
                sev: len(gaps) for sev, gaps in by_severity.items()
            },
            "prioritized_remediations": prioritized
        }
    
    def get_gap(self, gap_id: str) -> Optional[ComplianceGap]:
        """Get a specific gap by ID."""
        for analysis in self.analyses.values():
            for gap in analysis.gaps:
                if gap.id == gap_id:
                    return gap
        return None