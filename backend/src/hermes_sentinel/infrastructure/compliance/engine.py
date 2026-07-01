"""
Compliance Engine

Main engine for mapping security findings to compliance standards
and calculating compliance scores.

Supports:
- OWASP Top 10 2021
- OWASP ASVS 4.0
- CIS Benchmarks 8.0
- NIST Cybersecurity Framework 1.1
"""

import re
from typing import Dict, List, Optional, Tuple, Any, Set
from datetime import datetime
from uuid import UUID, uuid4
import statistics

from hermes_sentinel.domain.entities.assessment import Finding, SeverityLevel
from hermes_sentinel.domain.entities.compliance.assessment import GapFinding, GapSeverity

from .standards_mappings import (
    StandardsLibrary,
    StandardDefinition,
    StandardControl,
    StandardType,
    StandardScore,
    ControlScore,
    ComplianceReport,
    ScoreGrade,
    FindingMapping,
    get_standards_library,
)


class ComplianceEngine:
    """
    Engine for compliance mapping and scoring.
    
    Maps security findings to compliance controls across multiple frameworks
    and calculates compliance scores.
    """
    
    # Severity to risk level mapping
    SEVERITY_TO_GAP_SEVERITY = {
        SeverityLevel.CRITICAL: GapSeverity.CRITICAL,
        SeverityLevel.HIGH: GapSeverity.HIGH,
        SeverityLevel.MEDIUM: GapSeverity.MEDIUM,
        SeverityLevel.LOW: GapSeverity.LOW,
        SeverityLevel.INFO: GapSeverity.INFO,
    }
    
    def __init__(self):
        """Initialize the compliance engine."""
        self._standards_library = get_standards_library()
        self._keyword_mappings: Dict[str, List[Tuple[StandardType, str]]] = {}
        self._build_keyword_index()
        self._mappings: Dict[UUID, FindingMapping] = {}
    
    def _build_keyword_index(self) -> None:
        """Build keyword index for fast finding-to-control mapping."""
        for standard_type, standard in self._standards_library.get_all_standards().items():
            for control_id, control in standard.controls.items():
                for keyword in control.keywords:
                    keyword_lower = keyword.lower()
                    if keyword_lower not in self._keyword_mappings:
                        self._keyword_mappings[keyword_lower] = []
                    self._keyword_mappings[keyword_lower].append((standard_type, control_id))
    
    def map_finding_to_standards(
        self,
        finding: Finding,
        confidence_threshold: float = 0.3
    ) -> List[FindingMapping]:
        """
        Map a finding to applicable compliance controls across all standards.
        
        Args:
            finding: Security finding to map
            confidence_threshold: Minimum confidence for inclusion
            
        Returns:
            List of control mappings
        """
        mappings = []
        
        # Check for CWE mappings
        cwe_id = finding.cwe_id
        owasp_category = finding.owasp_category
        
        # Extract text for keyword analysis
        finding_text = f"{finding.title} {finding.description}".lower()
        
        # Build scores per control
        control_scores: Dict[Tuple[StandardType, str], float] = {}
        
        # 1. Check CWE mapping
        if cwe_id:
            for standard_type, standard in self._standards_library.get_all_standards().items():
                for control_id, control in standard.controls.items():
                    if cwe_id in control.cwe_mappings:
                        key = (standard_type, control_id)
                        control_scores[key] = control_scores.get(key, 0.0) + 0.5
        
        # 2. Check OWASP category mapping (for Top 10)
        if owasp_category:
            standard = self._standards_library.get_standard(StandardType.OWASP_TOP_10)
            if standard:
                for control_id, control in standard.controls.items():
                    if owasp_category.lower() in finding_text or owasp_category in control.keywords:
                        key = (StandardType.OWASP_TOP_10, control_id)
                        control_scores[key] = control_scores.get(key, 0.0) + 0.4
        
        # 3. Keyword-based mapping
        for keyword, controls in self._keyword_mappings.items():
            if keyword in finding_text:
                # Higher score for longer, more specific keywords
                keyword_score = min(len(keyword) / 10, 0.3)
                for standard_type, control_id in controls:
                    key = (standard_type, control_id)
                    control_scores[key] = control_scores.get(key, 0.0) + keyword_score
        
        # 4. Severity-based confidence boost
        severity_boost = {
            SeverityLevel.CRITICAL: 0.3,
            SeverityLevel.HIGH: 0.2,
            SeverityLevel.MEDIUM: 0.1,
            SeverityLevel.LOW: 0.05,
            SeverityLevel.INFO: 0.0,
        }
        for key in control_scores:
            control_scores[key] += severity_boost.get(finding.severity, 0.0)
        
        # Create mappings for controls above threshold
        for (standard_type, control_id), score in control_scores.items():
            if score >= confidence_threshold:
                control = self._standards_library.get_control(standard_type, control_id)
                if control:
                    mapping = FindingMapping(
                        finding_id=finding.id,
                        standard=standard_type,
                        control_id=control_id,
                        confidence=min(score, 1.0),
                        mapping_type="automatic"
                    )
                    mappings.append(mapping)
                    self._mappings[mapping.mapping_id] = mapping
        
        # Sort by confidence (highest first)
        mappings.sort(key=lambda m: m.confidence, reverse=True)
        
        return mappings
    
    def map_findings_to_standards(
        self,
        findings: List[Finding],
        confidence_threshold: float = 0.3
    ) -> Dict[UUID, List[FindingMapping]]:
        """
        Map multiple findings to standards.
        
        Args:
            findings: List of findings to map
            confidence_threshold: Minimum confidence threshold
            
        Returns:
            Dictionary mapping finding_id to list of mappings
        """
        result = {}
        for finding in findings:
            mappings = self.map_finding_to_standards(finding, confidence_threshold)
            result[finding.id] = mappings
        return result
    
    def calculate_standard_score(
        self,
        standard_type: StandardType,
        mapped_findings: Dict[str, List[Finding]]
    ) -> StandardScore:
        """
        Calculate compliance score for a standard.
        
        Args:
            standard_type: Standard to score
            mapped_findings: Dict mapping control_id to list of findings
            
        Returns:
            StandardScore with detailed metrics
        """
        standard = self._standards_library.get_standard(standard_type)
        if not standard:
            raise ValueError(f"Standard not found: {standard_type}")
        
        score = StandardScore(
            standard=standard_type,
            standard_name=standard.name,
            version=standard.version,
        )
        
        # Track category scores
        category_totals: Dict[str, Tuple[float, float]] = {}  # (total, compliant)
        
        for control_id, control in standard.controls.items():
            score.total_controls += 1
            
            # Get findings for this control
            findings = mapped_findings.get(control_id, [])
            
            # Create control score
            control_score = ControlScore(
                control_id=control_id,
                standard=standard_type,
                weight=control.weight,
            )
            
            if not findings:
                # Compliant
                score.compliant_controls += 1
                control_score.compliant = True
                control_score.raw_score = 100.0
                control_score.weighted_score = 100.0 * control.weight
            else:
                # Calculate severity-based compliance
                severity_weights = {
                    SeverityLevel.CRITICAL: 4,
                    SeverityLevel.HIGH: 3,
                    SeverityLevel.MEDIUM: 2,
                    SeverityLevel.LOW: 1,
                    SeverityLevel.INFO: 0.5,
                }
                
                total_weight = 0.0
                penalty = 0.0
                
                for finding in findings:
                    control_score.findings_count += 1
                    sev_weight = severity_weights.get(finding.severity, 1)
                    total_weight += sev_weight
                    
                    if finding.severity == SeverityLevel.CRITICAL:
                        control_score.critical_findings += 1
                        score.critical_gaps += 1
                    elif finding.severity == SeverityLevel.HIGH:
                        control_score.high_findings += 1
                        score.high_gaps += 1
                    elif finding.severity == SeverityLevel.MEDIUM:
                        control_score.medium_findings += 1
                    elif finding.severity == SeverityLevel.LOW:
                        control_score.low_findings += 1
                
                # Calculate score with severity weighting
                if total_weight > 0:
                    control_score.raw_score = max(0, 100 - (total_weight * 15))
                
                # Weight the score
                control_score.weighted_score = control_score.raw_score * control.weight
                
                # Determine compliance status
                if control_score.raw_score >= 80:
                    control_score.compliant = True
                    score.compliant_controls += 1
                elif control_score.raw_score >= 50:
                    control_score.partially_compliant = True
                    score.partially_compliant_controls += 1
                else:
                    control_score.not_compliant = True
                    score.non_compliant_controls += 1
            
            # Track category scores
            category = control.category
            if category not in category_totals:
                category_totals[category] = (0.0, 0.0)
            
            current_total, current_compliant = category_totals[category]
            category_totals[category] = (
                current_total + control.weight,
                current_compliant + control_score.weighted_score
            )
            
            score.control_scores[control_id] = control_score
        
        # Calculate category scores
        for category, (total, compliant) in category_totals.items():
            if total > 0:
                score.category_scores[category] = (compliant / total)
        
        # Calculate overall scores
        if score.total_controls > 0:
            # Base compliance percentage
            score.compliance_percentage = (
                (score.compliant_controls / score.total_controls) * 100
            )
            
            # Weighted score considering partial compliance
            weighted_total = sum(
                cs.weighted_score for cs in score.control_scores.values()
            )
            weighted_max = sum(
                cs.weight * 100 for cs in score.control_scores.values()
            )
            
            if weighted_max > 0:
                score.overall_score = (weighted_total / weighted_max) * 100
            
            # Risk score (inverse of compliance, weighted by gaps)
            risk_numerator = (
                score.critical_gaps * 4 +
                score.high_gaps * 3 +
                score.non_compliant_controls * 2
            )
            risk_denominator = score.total_controls * 4
            if risk_denominator > 0:
                score.risk_score = (risk_numerator / risk_denominator) * 100
            
            # Determine grade
            score.grade = self._calculate_grade(score.overall_score)
        
        return score
    
    def _calculate_grade(self, score: float) -> ScoreGrade:
        """Calculate letter grade from numeric score."""
        if score >= 95:
            return ScoreGrade.A_PLUS
        elif score >= 90:
            return ScoreGrade.A
        elif score >= 85:
            return ScoreGrade.A_MINUS
        elif score >= 80:
            return ScoreGrade.B_PLUS
        elif score >= 70:
            return ScoreGrade.B
        elif score >= 65:
            return ScoreGrade.B_MINUS
        elif score >= 60:
            return ScoreGrade.C
        elif score >= 50:
            return ScoreGrade.D
        else:
            return ScoreGrade.F
    
    def generate_compliance_report(
        self,
        assessment_id: Optional[UUID],
        findings: List[Finding],
        standards: Optional[List[StandardType]] = None
    ) -> ComplianceReport:
        """
        Generate a comprehensive compliance report.
        
        Args:
            assessment_id: Optional assessment ID
            findings: List of findings to analyze
            standards: List of standards to include (default: all)
            
        Returns:
            Complete compliance report
        """
        if standards is None:
            standards = list(StandardType)
        
        report = ComplianceReport(
            assessment_id=assessment_id,
            total_findings=len(findings),
        )
        
        # Map all findings to standards
        all_mappings = self.map_findings_to_standards(findings)
        
        # Count mapped findings
        mapped_count = sum(len(mappings) for mappings in all_mappings.values())
        report.mapped_findings = len([m for m in all_mappings.values() if m])
        report.unmapped_findings = report.total_findings - report.mapped_findings
        
        # Build finding lists per control per standard
        for standard_type in standards:
            standard_findings: Dict[str, List[Finding]] = {}
            
            # Group findings by control
            for finding in findings:
                mappings = all_mappings.get(finding.id, [])
                for mapping in mappings:
                    if mapping.standard == standard_type:
                        control_id = mapping.control_id
                        if control_id not in standard_findings:
                            standard_findings[control_id] = []
                        standard_findings[control_id].append(finding)
            
            # Calculate score
            standard_score = self.calculate_standard_score(
                standard_type, standard_findings
            )
            report.standard_scores[standard_type] = standard_score
        
        # Calculate overall score
        if report.standard_scores:
            scores = [s.overall_score for s in report.standard_scores.values()]
            report.overall_compliance_score = statistics.mean(scores)
            report.overall_grade = self._calculate_grade(report.overall_compliance_score)
        
        return report
    
    def get_unmapped_findings(
        self,
        findings: List[Finding],
        confidence_threshold: float = 0.3
    ) -> List[Finding]:
        """
        Get findings that couldn't be mapped to any controls.
        
        Args:
            findings: List of findings to check
            confidence_threshold: Minimum confidence threshold
            
        Returns:
            List of unmapped findings
        """
        unmapped = []
        for finding in findings:
            mappings = self.map_finding_to_standards(finding, confidence_threshold)
            if not mappings:
                unmapped.append(finding)
        return unmapped
    
    def get_remediation_priority(
        self,
        finding_list: List[Finding],
        standard: StandardType
    ) -> List[Dict[str, Any]]:
        """
        Get prioritized remediation actions.
        
        Args:
            finding_list: List of findings
            standard: Standard to prioritize against
            
        Returns:
            List of prioritized actions with metadata
        """
        # Group findings by control
        control_findings: Dict[str, List[Finding]] = {}
        
        # Map each finding individually
        for finding in finding_list:
            mappings = self.map_finding_to_standards(finding)
            for mapping in mappings:
                if mapping.standard == standard:
                    control_id = mapping.control_id
                    if control_id not in control_findings:
                        control_findings[control_id] = []
                    control_findings[control_id].append(finding)
        
        # Calculate priority for each control
        priorities = []
        all_standards = self._standards_library.get_all_standards()
        
        for control_id, control_findings_list in control_findings.items():
            standard_def = all_standards.get(standard)
            if not standard_def:
                continue
            
            control = standard_def.get_control(control_id)
            if not control:
                continue
            
            # Calculate priority score
            severity_scores = {
                SeverityLevel.CRITICAL: 10,
                SeverityLevel.HIGH: 7,
                SeverityLevel.MEDIUM: 4,
                SeverityLevel.LOW: 2,
                SeverityLevel.INFO: 1,
            }
            
            critical_count = sum(
                1 for f in control_findings_list if f.severity == SeverityLevel.CRITICAL
            )
            
            priority_score = sum(
                severity_scores.get(f.severity, 1) for f in control_findings_list
            ) * control.weight
            
            priorities.append({
                "control_id": control_id,
                "control_name": control.name,
                "category": control.category,
                "priority_score": priority_score,
                "findings_count": len(control_findings_list),
                "critical_findings": critical_count,
                "weight": control.weight,
                "is_critical": control.critical,
                "findings": [f.to_dict() for f in control_findings_list],
            })
        
        # Sort by priority (highest first)
        priorities.sort(key=lambda x: x["priority_score"], reverse=True)
        
        return priorities
    
    def get_control_recommendations(
        self,
        control_id: str,
        standard: StandardType,
        findings: List[Finding]
    ) -> Dict[str, Any]:
        """
        Get remediation recommendations for a specific control.
        
        Args:
            control_id: Control to remediate
            standard: Standard type
            findings: Relevant findings
            
        Returns:
            Recommendation details
        """
        standard_def = self._standards_library.get_standard(standard)
        if not standard_def:
            return {}
        
        control = standard_def.get_control(control_id)
        if not control:
            return {}
        
        # Analyze findings
        severities = [f.severity.value for f in findings]
        severity_counts = {}
        for sev in severities:
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        
        # Generate recommendations
        recommendations = {
            "control_id": control_id,
            "control_name": control.name,
            "standard": standard.value,
            "description": control.description,
            "category": control.category,
            "severity_summary": severity_counts,
            "total_findings": len(findings),
            "recommendations": [],
        }
        
        # Standard-specific recommendations
        if standard == StandardType.OWASP_TOP_10:
            recommendations["resources"] = [
                f"https://owasp.org/Top10/{control_id}/",
            ]
        elif standard == StandardType.OWASP_ASVS:
            recommendations["resources"] = [
                "https://owasp.org/www-project-application-security-verification-standard/",
            ]
        elif standard == StandardType.CIS_BENCHMARKS:
            recommendations["resources"] = [
                "https://www.cisecurity.org/cis-benchmarks",
            ]
        elif standard == StandardType.NIST_CSF:
            recommendations["resources"] = [
                "https://www.nist.gov/cyberframework",
            ]
        
        # Add CWE references
        if control.cwe_mappings:
            recommendations["cwe_references"] = [
                f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[1]}.html"
                for cwe in control.cwe_mappings[:5]  # Limit to first 5
            ]
        
        return recommendations

    def export_to_gap_findings(
        self,
        finding: Finding,
        mapping: FindingMapping
    ) -> GapFinding:
        """
        Convert a finding mapping to a GapFinding entity.
        
        Args:
            finding: Original finding
            mapping: Mapping to a control
            
        Returns:
            GapFinding entity
        """
        standard_def = self._standards_library.get_standard(mapping.standard)
        if not standard_def:
            standard_def = StandardDefinition(
                standard_id=mapping.standard.value,
                name=mapping.standard.value,
                version="1.0",
                description="",
                standard_type=mapping.standard,
            )
        
        control = standard_def.get_control(mapping.control_id)
        control_name = control.name if control else mapping.control_id
        
        gap_severity = self.SEVERITY_TO_GAP_SEVERITY.get(finding.severity, GapSeverity.MEDIUM)
        
        gap = GapFinding(
            id=uuid4(),
            control_id=mapping.control_id,
            title=f"Non-compliance: {control_name}",
            description=f"Finding mapped to {mapping.standard.value} control {mapping.control_id}",
            severity=gap_severity,
            security_finding_id=finding.id,
            security_finding_title=finding.title,
            cwe_id=finding.cwe_id,
            owasp_category=finding.owasp_category,
        )
        
        # Calculate the gap score
        gap.calculate_gap_score()
        return gap


# Global instance
_compliance_engine = None

def get_compliance_engine() -> ComplianceEngine:
    """Get the global compliance engine instance."""
    global _compliance_engine
    if _compliance_engine is None:
        _compliance_engine = ComplianceEngine()
    return _compliance_engine
