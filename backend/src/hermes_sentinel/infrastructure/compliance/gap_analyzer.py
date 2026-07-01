"""
Gap Analysis Module

Provides capabilities to analyze security findings against compliance frameworks,
identify compliance gaps, and generate remediation recommendations.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Any
from datetime import datetime
from enum import Enum
import json
from collections import defaultdict

from .frameworks import (
    ComplianceFramework,
    FrameworkControl,
    FrameworkRequirement,
    ControlCategory,
    RiskLevel,
    get_framework
)


class GapStatus(Enum):
    """Status of a compliance gap."""
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    REMEDIATED = "remediated"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"


class RemediationEffort(Enum):
    """Estimated effort for remediation."""
    QUICK = "quick"        # Hours to days
    MEDIUM = "medium"      # Days to weeks
    COMPLEX = "complex"    # Weeks to months
    MAJOR = "major"        # Major project


@dataclass
class Finding:
    """Represents a security finding from a scanner or assessment."""
    finding_id: str
    title: str
    severity: str  # critical, high, medium, low, info
    description: str
    resource_type: str
    resource_id: str
    control_id: Optional[str] = None  # Mapped control
    framework_id: Optional[str] = None
    service: Optional[str] = None
    remediation: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class ComplianceGap:
    """Represents a gap between current state and compliance requirement."""
    gap_id: str
    control_id: str
    framework_id: str
    requirement_id: str
    title: str
    description: str
    current_state: str
    required_state: str
    risk_level: RiskLevel
    status: GapStatus = GapStatus.OPEN
    findings: List[Finding] = field(default_factory=list)
    affected_resources: List[str] = field(default_factory=list)
    affected_services: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    remediated_at: Optional[datetime] = None
    remediation_evidence: Optional[str] = None


@dataclass
class RemediationRecommendation:
    """Represents a remediation recommendation for a compliance gap."""
    recommendation_id: str
    gap_id: str
    title: str
    description: str
    steps: List[str]
    effort: RemediationEffort
    estimated_time: str
    automation_potential: float  # 0.0 to 1.0
    priority: int  # 1 (highest) to 5 (lowest)
    requires_downtime: bool
    prerequisites: List[str] = field(default_factory=list)
    tools: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)


@dataclass
class GapAnalysisResult:
    """Complete result of a gap analysis."""
    analysis_id: str
    framework_id: str
    timestamp: datetime
    total_controls: int
    compliant_controls: int
    non_compliant_controls: int
    not_applicable_controls: int
    gaps: List[ComplianceGap]
    recommendations: List[RemediationRecommendation]
    summary: Dict[str, Any] = field(default_factory=dict)
    risk_distribution: Dict[str, int] = field(default_factory=dict)


class GapAnalyzer:
    """
    Analyzes security findings against compliance frameworks to identify gaps.
    
    This class provides methods to:
    - Map findings to compliance controls
    - Identify compliance gaps
    - Generate remediation recommendations
    - Track gap remediation progress
    """
    
    def __init__(self):
        """Initialize the GapAnalyzer."""
        self._findings_cache: Dict[str, List[Finding]] = {}
        self._control_mappings: Dict[str, Set[str]] = {}
        
    def analyze(
        self,
        findings: List[Finding],
        framework: ComplianceFramework,
        scope: Optional[List[str]] = None
    ) -> GapAnalysisResult:
        """
        Analyze findings against a compliance framework.
        
        Args:
            findings: List of security findings to analyze
            framework: Compliance framework to analyze against
            scope: Optional list of service/resource types to scope analysis
            
        Returns:
            GapAnalysisResult with identified gaps and statistics
        """
        analysis_id = f"GA-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
        
        # Filter findings by scope if specified
        if scope:
            findings = [f for f in findings if f.service in scope]
        
        # Map findings to controls
        control_to_findings = self._map_findings_to_controls(findings, framework)
        
        # Identify gaps
        gaps = self._identify_gaps(
            findings, framework, control_to_findings
        )
        
        # Generate recommendations
        recommendations = self.generate_remediations(gaps, framework)
        
        # Calculate statistics
        total_controls = sum(
            len(req.controls) for req in framework.requirements.values()
        )
        
        unique_control_ids = set()
        for gap in gaps:
            unique_control_ids.add(gap.control_id)
            
        non_compliant = len(unique_control_ids)
        compliant = total_controls - non_compliant
        
        # Risk distribution
        risk_distribution = defaultdict(int)
        for gap in gaps:
            risk_distribution[gap.risk_level.name] += 1
        
        # Build summary
        summary = {
            "framework": framework.name,
            "version": framework.version,
            "total_findings_analyzed": len(findings),
            "controls_with_gaps": non_compliant,
            "compliance_percentage": round((compliant / total_controls) * 100, 2) if total_controls > 0 else 100
        }
        
        return GapAnalysisResult(
            analysis_id=analysis_id,
            framework_id=framework.name,
            timestamp=datetime.utcnow(),
            total_controls=total_controls,
            compliant_controls=compliant,
            non_compliant_controls=non_compliant,
            not_applicable_controls=0,
            gaps=gaps,
            recommendations=recommendations,
            summary=summary,
            risk_distribution=dict(risk_distribution)
        )
    
    def _map_findings_to_controls(
        self,
        findings: List[Finding],
        framework: ComplianceFramework
    ) -> Dict[str, List[Finding]]:
        """
        Map findings to compliance framework controls.
        
        Args:
            findings: List of findings to map
            framework: Compliance framework
            
        Returns:
            Dictionary mapping control_id to list of findings
        """
        control_to_findings: Dict[str, List[Finding]] = defaultdict(list)
        
        # Build lookup maps
        control_keywords: Dict[str, List[str]] = {}
        service_to_controls: Dict[str, Set[str]] = defaultdict(set)
        
        for req in framework.requirements.values():
            for control in req.controls.values():
                # Build keyword list for control
                keywords = [
                    control.control_id.lower(),
                    control.name.lower(),
                    control.description.lower()
                ]
                control_keywords[control.control_id] = keywords
                
                # Map services to controls
                for service in control.applicable_services:
                    service_to_controls[service].add(control.control_id)
        
        # Map each finding to controls
        for finding in findings:
            mapped = False
            
            # Direct mapping if control_id is specified
            if finding.control_id:
                control_to_findings[finding.control_id].append(finding)
                mapped = True
            
            # Service-based mapping
            if finding.service and not mapped:
                matching_controls = service_to_controls.get(finding.service, set())
                for control_id in matching_controls:
                    control_to_findings[control_id].append(finding)
                    mapped = True
            
            # Keyword-based mapping
            if not mapped:
                finding_text = f"{finding.title} {finding.description}".lower()
                for control_id, keywords in control_keywords.items():
                    if any(keyword in finding_text for keyword in keywords if len(keyword) > 5):
                        control_to_findings[control_id].append(finding)
                        mapped = True
                        break
            
            # Default: categorize as general governance gap
            if not mapped:
                control_to_findings["UNMAPPED"].append(finding)
        
        return dict(control_to_findings)
    
    def _identify_gaps(
        self,
        findings: List[Finding],
        framework: ComplianceFramework,
        control_to_findings: Dict[str, List[Finding]]
    ) -> List[ComplianceGap]:
        """
        Identify compliance gaps from findings.
        
        Args:
            findings: All findings
            framework: Compliance framework
            control_to_findings: Mapping of controls to findings
            
        Returns:
            List of identified compliance gaps
        """
        gaps = []
        gap_counter = 0
        
        for req_id, requirement in framework.requirements.items():
            for control_id, control in requirement.controls.items():
                control_findings = control_to_findings.get(control_id, [])
                
                if control_findings:
                    gap_counter += 1
                    gap_id = f"GAP-{gap_counter:04d}"
                    
                    # Determine affected resources
                    affected_resources = list(set(
                        f.resource_id for f in control_findings
                    ))
                    
                    # Determine affected services
                    affected_services = list(set(
                        f.service for f in control_findings if f.service
                    ))
                    
                    # Build current state description
                    current_state = self._build_current_state(control_findings)
                    
                    gap = ComplianceGap(
                        gap_id=gap_id,
                        control_id=control_id,
                        framework_id=framework.name,
                        requirement_id=req_id,
                        title=f"Non-compliance: {control.name}",
                        description=control.description,
                        current_state=current_state,
                        required_state=control.description,
                        risk_level=control.risk_level,
                        status=GapStatus.OPEN,
                        findings=control_findings,
                        affected_resources=affected_resources,
                        affected_services=affected_services
                    )
                    gaps.append(gap)
        
        # Add gaps for unmapped findings
        unmapped_findings = control_to_findings.get("UNMAPPED", [])
        if unmapped_findings:
            gap_counter += 1
            gap_id = f"GAP-{gap_counter:04d}"
            
            gap = ComplianceGap(
                gap_id=gap_id,
                control_id="UNMAPPED",
                framework_id=framework.name,
                requirement_id="GENERAL",
                title="Unmapped Security Findings",
                description="Security findings that could not be mapped to specific controls",
                current_state=f"{len(unmapped_findings)} unmapped security issues",
                required_state="All security findings should map to compliance controls",
                risk_level=RiskLevel.MEDIUM,
                status=GapStatus.OPEN,
                findings=unmapped_findings,
                affected_resources=list(set(f.resource_id for f in unmapped_findings)),
                affected_services=list(set(f.service for f in unmapped_findings if f.service))
            )
            gaps.append(gap)
        
        return gaps
    
    def _build_current_state(self, findings: List[Finding]) -> str:
        """Build a description of current state from findings."""
        if not findings:
            return "Compliant"
        
        severity_counts = defaultdict(int)
        for f in findings:
            severity_counts[f.severity] += 1
        
        state_parts = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = severity_counts.get(sev, 0)
            if count > 0:
                state_parts.append(f"{count} {sev} finding(s)")
        
        return "; ".join(state_parts) if state_parts else "Unknown state"
    
    def generate_remediations(
        self,
        gaps: List[ComplianceGap],
        framework: ComplianceFramework
    ) -> List[RemediationRecommendation]:
        """
        Generate remediation recommendations for identified gaps.
        
        Args:
            gaps: List of compliance gaps
            framework: Compliance framework
            
        Returns:
            List of remediation recommendations
        """
        recommendations = []
        
        for gap in gaps:
            recommendation = self._create_recommendation(gap, framework)
            if recommendation:
                recommendations.append(recommendation)
        
        # Sort by priority (lower number = higher priority)
        recommendations.sort(key=lambda r: r.priority)
        
        return recommendations
    
    def _create_recommendation(
        self,
        gap: ComplianceGap,
        framework: ComplianceFramework
    ) -> Optional[RemediationRecommendation]:
        """Create a remediation recommendation for a gap."""
        
        # Get control details
        control = None
        requirement = None
        for req in framework.requirements.values():
            if gap.control_id in req.controls:
                control = req.controls[gap.control_id]
                requirement = req
                break
        
        if not control:
            return self._create_generic_recommendation(gap)
        
        # Determine effort level
        effort = self._estimate_effort(gap, control)
        
        # Calculate priority based on risk and effort
        priority = self._calculate_priority(gap.risk_level, effort)
        
        # Generate specific steps based on control category
        steps = self._generate_remediation_steps(control, gap)
        
        # Determine automation potential
        automation = self._calculate_automation_potential(control)
        
        # Get tools and prerequisites
        tools = control.automated_checks.copy() if control.automated_checks else []
        prerequisites = self._determine_prerequisites(control, gap)
        
        return RemediationRecommendation(
            recommendation_id=f"REC-{gap.gap_id}",
            gap_id=gap.gap_id,
            title=f"Remediate: {control.name}",
            description=f"Address compliance gap in {requirement.name} - {control.description}",
            steps=steps,
            effort=effort,
            estimated_time=self._get_time_estimate(effort),
            automation_potential=automation,
            priority=priority,
            requires_downtime=self._requires_downtime(control),
            prerequisites=prerequisites,
            tools=tools,
            references=self._get_references(framework, control)
        )
    
    def _create_generic_recommendation(
        self,
        gap: ComplianceGap
    ) -> RemediationRecommendation:
        """Create a generic recommendation for unmapped gaps."""
        return RemediationRecommendation(
            recommendation_id=f"REC-{gap.gap_id}",
            gap_id=gap.gap_id,
            title="Review and Remediate Unmapped Findings",
            description="Review unmapped security findings and determine appropriate remediation",
            steps=[
                "Review unmapped findings",
                "Identify applicable compliance controls",
                "Create remediation plan",
                "Implement fixes",
                "Document evidence"
            ],
            effort=RemediationEffort.MEDIUM,
            estimated_time="1-2 weeks",
            automation_potential=0.3,
            priority=3,
            requires_downtime=False,
            prerequisites=["Complete findings inventory"],
            tools=["SIEM", "Asset Inventory"],
            references=[]
        )
    
    def _estimate_effort(
        self,
        gap: ComplianceGap,
        control: FrameworkControl
    ) -> RemediationEffort:
        """Estimate remediation effort based on gap severity and complexity."""
        resource_count = len(gap.affected_resources)
        
        if gap.risk_level == RiskLevel.CRITICAL:
            return RemediationEffort.QUICK if resource_count < 10 else RemediationEffort.MEDIUM
        elif gap.risk_level == RiskLevel.HIGH:
            return RemediationEffort.MEDIUM
        elif gap.risk_level == RiskLevel.MEDIUM:
            return RemediationEffort.COMPLEX if resource_count > 50 else RemediationEffort.MEDIUM
        else:
            return RemediationEffort.QUICK if resource_count < 5 else RemediationEffort.MEDIUM
    
    def _calculate_priority(
        self,
        risk: RiskLevel,
        effort: RemediationEffort
    ) -> int:
        """Calculate remediation priority (1-5, 1 being highest)."""
        risk_score = risk.value
        effort_score = {
            RemediationEffort.QUICK: 1,
            RemediationEffort.MEDIUM: 2,
            RemediationEffort.COMPLEX: 3,
            RemediationEffort.MAJOR: 4
        }.get(effort, 3)
        
        # Priority = normalize composite score
        score = (risk_score * 2) + effort_score
        
        if score >= 9:
            return 1
        elif score >= 7:
            return 2
        elif score >= 5:
            return 3
        else:
            return 4
    
    def _generate_remediation_steps(
        self,
        control: FrameworkControl,
        gap: ComplianceGap
    ) -> List[str]:
        """Generate specific remediation steps based on control."""
        steps = []
        
        # Add category-specific steps
        if control.category == ControlCategory.TECHNICAL:
            steps.append("Review current technical implementation")
            steps.append("Identify configuration changes needed")
            if gap.affected_resources:
                steps.append(f"Apply fixes to {len(gap.affected_resources)} affected resources")
            steps.append("Test changes in non-production environment")
            steps.append("Deploy to production with monitoring")
            
        elif control.category == ControlCategory.ADMINISTRATIVE:
            steps.append("Review current policies and procedures")
            steps.append("Draft updated policy documentation")
            steps.append("Obtain management approval")
            steps.append("Communicate changes to affected parties")
            steps.append("Train personnel on new procedures")
            
        elif control.category == ControlCategory.OPERATIONAL:
            steps.append("Assess current operational procedures")
            steps.append("Define process changes")
            steps.append("Update operational runbooks")
            steps.append("Implement process automation where possible")
            steps.append("Monitor process effectiveness")
            
        elif control.category == ControlCategory.PHYSICAL:
            steps.append("Review physical access controls")
            steps.append("Assess physical security measures")
            steps.append("Implement or upgrade physical controls")
            steps.append("Document physical security procedures")
        
        steps.append("Collect evidence of compliance")
        steps.append("Validate remediation effectiveness")
        
        return steps
    
    def _calculate_automation_potential(self, control: FrameworkControl) -> float:
        """Calculate potential for automation (0.0 to 1.0)."""
        if control.automated_checks:
            base = min(len(control.automated_checks) * 0.2, 0.8)
        else:
            base = 0.2
        
        # Adjust based on category
        if control.category == ControlCategory.TECHNICAL:
            base = min(base + 0.2, 0.9)
        elif control.category == ControlCategory.OPERATIONAL:
            base = min(base + 0.1, 0.7)
        
        return round(base, 2)
    
    def _determine_prerequisites(
        self,
        control: FrameworkControl,
        gap: ComplianceGap
    ) -> List[str]:
        """Determine prerequisites for remediation."""
        prerequisites = []
        
        if gap.affected_resources:
            prerequisites.append(f"Inventory of {len(gap.affected_resources)} affected resources")
        
        if control.risk_level in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
            prerequisites.append("Change approval for high-risk changes")
        
        if control.category == ControlCategory.ADMINISTRATIVE:
            prerequisites.append("Policy owner involvement")
        
        if gap.affected_services:
            prerequisites.append(f"Access to {gap.affected_services[0]} management console")
        
        return prerequisites
    
    def _requires_downtime(self, control: FrameworkControl) -> bool:
        """Determine if remediation requires downtime."""
        # Generally technical changes may require downtime
        if control.category == ControlCategory.TECHNICAL:
            high_impact_services = ["database", "iam", "network", "encryption"]
            return any(s in high_impact_services for s in control.applicable_services)
        return False
    
    def _get_time_estimate(self, effort: RemediationEffort) -> str:
        """Get estimated time for remediation."""
        estimates = {
            RemediationEffort.QUICK: "1-3 days",
            RemediationEffort.MEDIUM: "1-2 weeks",
            RemediationEffort.COMPLEX: "2-4 weeks",
            RemediationEffort.MAJOR: "1-3 months"
        }
        return estimates.get(effort, "Unknown")
    
    def _get_references(
        self,
        framework: ComplianceFramework,
        control: FrameworkControl
    ) -> List[str]:
        """Get reference documentation for the control."""
        references = []
        references.append(f"{framework.name} v{framework.version} - {control.control_id}")
        
        if control.automated_checks:
            references.append(f"Automated checks: {', '.join(control.automated_checks[:2])}")
        
        return references
    
    def update_gap_status(
        self,
        gap: ComplianceGap,
        new_status: GapStatus,
        evidence: Optional[str] = None
    ) -> ComplianceGap:
        """
        Update the status of a compliance gap.
        
        Args:
            gap: Gap to update
            new_status: New status to set
            evidence: Optional remediation evidence
            
        Returns:
            Updated ComplianceGap
        """
        gap.status = new_status
        gap.updated_at = datetime.utcnow()
        
        if new_status in [GapStatus.REMEDIATED, GapStatus.ACCEPTED]:
            gap.remediated_at = datetime.utcnow()
        
        if evidence:
            gap.remediation_evidence = evidence
        
        return gap
    
    def export_analysis(
        self,
        result: GapAnalysisResult,
        format: str = "json"
    ) -> str:
        """
        Export gap analysis results to various formats.
        
        Args:
            result: GapAnalysisResult to export
            format: Export format (json, csv, html)
            
        Returns:
            Exported analysis as string
        """
        if format.lower() == "json":
            return self._export_to_json(result)
        else:
            raise ValueError(f"Export format '{format}' not supported")
    
    def _export_to_json(self, result: GapAnalysisResult) -> str:
        """Export analysis to JSON format."""
        export_data = {
            "analysis_id": result.analysis_id,
            "framework_id": result.framework_id,
            "timestamp": result.timestamp.isoformat(),
            "summary": result.summary,
            "statistics": {
                "total_controls": result.total_controls,
                "compliant_controls": result.compliant_controls,
                "non_compliant_controls": result.non_compliant_controls,
                "compliance_percentage": result.summary.get("compliance_percentage", 0)
            },
            "risk_distribution": result.risk_distribution,
            "gaps": [
                {
                    "gap_id": g.gap_id,
                    "control_id": g.control_id,
                    "requirement_id": g.requirement_id,
                    "title": g.title,
                    "risk_level": g.risk_level.name,
                    "status": g.status.value,
                    "findings_count": len(g.findings),
                    "affected_resources": g.affected_resources
                }
                for g in result.gaps
            ]
        }
        
        return json.dumps(export_data, indent=2)
