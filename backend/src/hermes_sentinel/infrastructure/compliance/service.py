"""
Compliance Service

High-level service for compliance operations.
Provides a clean API for mapping findings and calculating scores.
"""

from typing import Dict, List, Optional, Any
from uuid import UUID

from hermes_sentinel.domain.entities.assessment import Finding, SeverityLevel
from hermes_sentinel.domain.entities.compliance.assessment import GapFinding

from .standards_mappings import (
    StandardType,
    ComplianceReport,
    StandardScore,
    ScoreGrade,
)
from .engine import ComplianceEngine, get_compliance_engine


class ComplianceService:
    """
    High-level service for compliance operations.
    
    Provides simplified APIs for:
    - Mapping findings to standards
    - Calculating compliance scores
    - Generating compliance reports
    - Prioritizing remediation
    """
    
    def __init__(self, engine: Optional[ComplianceEngine] = None):
        """
        Initialize the compliance service.
        
        Args:
            engine: Optional custom compliance engine
        """
        self._engine = engine or get_compliance_engine()
    
    def map_findings_to_owasp_top10(
        self,
        findings: List[Finding],
        confidence_threshold: float = 0.3
    ) -> Dict[str, List[Finding]]:
        """
        Map findings to OWASP Top 10 categories.
        
        Args:
            findings: Security findings to map
            confidence_threshold: Minimum confidence for inclusion
            
        Returns:
            Dictionary mapping OWASP Top 10 category to findings
        """
        result: Dict[str, List[Finding]] = {
            "A01": [], "A02": [], "A03": [], "A04": [],
            "A05": [], "A06": [], "A07": [], "A08": [],
            "A09": [], "A10": [],
        }
        
        for finding in findings:
            mappings = self._engine.map_finding_to_standards(
                finding, confidence_threshold
            )
            for mapping in mappings:
                if mapping.standard == StandardType.OWASP_TOP_10:
                    control_id = mapping.control_id
                    if control_id in result:
                        result[control_id].append(finding)
        
        return result
    
    def map_findings_to_asvs(
        self,
        findings: List[Finding],
        confidence_threshold: float = 0.3
    ) -> Dict[str, List[Finding]]:
        """
        Map findings to OWASP ASVS controls.
        
        Args:
            findings: Security findings to map
            confidence_threshold: Minimum confidence for inclusion
            
        Returns:
            Dictionary mapping ASVS control ID to findings
        """
        result: Dict[str, List[Finding]] = {}
        
        for finding in findings:
            mappings = self._engine.map_finding_to_standards(
                finding, confidence_threshold
            )
            for mapping in mappings:
                if mapping.standard == StandardType.OWASP_ASVS:
                    control_id = mapping.control_id
                    if control_id not in result:
                        result[control_id] = []
                    result[control_id].append(finding)
        
        return result
    
    def map_findings_to_cis(
        self,
        findings: List[Finding],
        confidence_threshold: float = 0.3
    ) -> Dict[str, List[Finding]]:
        """
        Map findings to CIS Benchmarks controls.
        
        Args:
            findings: Security findings to map
            confidence_threshold: Minimum confidence for inclusion
            
        Returns:
            Dictionary mapping CIS control ID to findings
        """
        result: Dict[str, List[Finding]] = {}
        
        for finding in findings:
            mappings = self._engine.map_finding_to_standards(
                finding, confidence_threshold
            )
            for mapping in mappings:
                if mapping.standard == StandardType.CIS_BENCHMARKS:
                    control_id = mapping.control_id
                    if control_id not in result:
                        result[control_id] = []
                    result[control_id].append(finding)
        
        return result
    
    def map_findings_to_nist_csf(
        self,
        findings: List[Finding],
        confidence_threshold: float = 0.3
    ) -> Dict[str, List[Finding]]:
        """
        Map findings to NIST CSF controls.
        
        Args:
            findings: Security findings to map
            confidence_threshold: Minimum confidence for inclusion
            
        Returns:
            Dictionary mapping NIST CSF control ID to findings
        """
        result: Dict[str, List[Finding]] = {}
        
        for finding in findings:
            mappings = self._engine.map_finding_to_standards(
                finding, confidence_threshold
            )
            for mapping in mappings:
                if mapping.standard == StandardType.NIST_CSF:
                    control_id = mapping.control_id
                    if control_id not in result:
                        result[control_id] = []
                    result[control_id].append(finding)
        
        return result
    
    def calculate_owasp_top10_score(
        self,
        findings: List[Finding]
    ) -> StandardScore:
        """
        Calculate OWASP Top 10 compliance score.
        
        Args:
            findings: Security findings
            
        Returns:
            OWASP Top 10 compliance score
        """
        mapped_findings = self.map_findings_to_owasp_top10(findings)
        return self._engine.calculate_standard_score(
            StandardType.OWASP_TOP_10, mapped_findings
        )
    
    def calculate_asvs_score(
        self,
        findings: List[Finding]
    ) -> StandardScore:
        """
        Calculate OWASP ASVS compliance score.
        
        Args:
            findings: Security findings
            
        Returns:
            OWASP ASVS compliance score
        """
        mapped_findings = self.map_findings_to_asvs(findings)
        return self._engine.calculate_standard_score(
            StandardType.OWASP_ASVS, mapped_findings
        )
    
    def calculate_cis_score(
        self,
        findings: List[Finding]
    ) -> StandardScore:
        """
        Calculate CIS Benchmarks compliance score.
        
        Args:
            findings: Security findings
            
        Returns:
            CIS Benchmarks compliance score
        """
        mapped_findings = self.map_findings_to_cis(findings)
        return self._engine.calculate_standard_score(
            StandardType.CIS_BENCHMARKS, mapped_findings
        )
    
    def calculate_nist_csf_score(
        self,
        findings: List[Finding]
    ) -> StandardScore:
        """
        Calculate NIST CSF compliance score.
        
        Args:
            findings: Security findings
            
        Returns:
            NIST CSF compliance score
        """
        mapped_findings = self.map_findings_to_nist_csf(findings)
        return self._engine.calculate_standard_score(
            StandardType.NIST_CSF, mapped_findings
        )
    
    def calculate_all_scores(
        self,
        findings: List[Finding]
    ) -> Dict[StandardType, StandardScore]:
        """
        Calculate compliance scores for all supported standards.
        
        Args:
            findings: Security findings
            
        Returns:
            Dictionary mapping standard type to score
        """
        scores = {}
        
        scores[StandardType.OWASP_TOP_10] = self.calculate_owasp_top10_score(findings)
        scores[StandardType.OWASP_ASVS] = self.calculate_asvs_score(findings)
        scores[StandardType.CIS_BENCHMARKS] = self.calculate_cis_score(findings)
        scores[StandardType.NIST_CSF] = self.calculate_nist_csf_score(findings)
        
        return scores
    
    def generate_full_report(
        self,
        assessment_id: Optional[UUID],
        findings: List[Finding]
    ) -> ComplianceReport:
        """
        Generate full compliance report for all standards.
        
        Args:
            assessment_id: Optional assessment ID
            findings: Security findings
            
        Returns:
            Complete compliance report
        """
        return self._engine.generate_compliance_report(
            assessment_id=assessment_id,
            findings=findings,
            standards=list(StandardType)
        )
    
    def generate_owasp_top10_report(
        self,
        assessment_id: Optional[UUID],
        findings: List[Finding]
    ) -> ComplianceReport:
        """
        Generate OWASP Top 10 compliance report.
        
        Args:
            assessment_id: Optional assessment ID
            findings: Security findings
            
        Returns:
            OWASP Top 10 compliance report
        """
        return self._engine.generate_compliance_report(
            assessment_id=assessment_id,
            findings=findings,
            standards=[StandardType.OWASP_TOP_10]
        )
    
    def get_owasp_top10_remediation_priority(
        self,
        findings: List[Finding]
    ) -> List[Dict[str, Any]]:
        """
        Get OWASP Top 10 prioritized remediation actions.
        
        Args:
            findings: Security findings
            
        Returns:
            List of prioritized remediation actions
        """
        return self._engine.get_remediation_priority(
            finding_list=findings,
            standard=StandardType.OWASP_TOP_10
        )
    
    def get_asvs_remediation_priority(
        self,
        findings: List[Finding]
    ) -> List[Dict[str, Any]]:
        """
        Get OWASP ASVS prioritized remediation actions.
        
        Args:
            findings: Security findings
            
        Returns:
            List of prioritized remediation actions
        """
        return self._engine.get_remediation_priority(
            finding_list=findings,
            standard=StandardType.OWASP_ASVS
        )
    
    def get_top_violations(
        self,
        findings: List[Finding],
        standard: StandardType,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Get top compliance violations for a standard.
        
        Args:
            findings: Security findings
            standard: Standard to analyze
            limit: Maximum number of results
            
        Returns:
            List of top violations
        """
        priorities = self._engine.get_remediation_priority(
            finding_list=findings,
            standard=standard
        )
        return priorities[:limit]
    
    def export_compliance_gaps(
        self,
        findings: List[Finding],
        standard: StandardType
    ) -> List[GapFinding]:
        """
        Export findings as compliance gaps.
        
        Args:
            findings: Security findings
            standard: Standard to map to
            
        Returns:
            List of gap findings
        """
        gap_findings = []
        
        for finding in findings:
            mappings = self._engine.map_finding_to_standards(finding)
            for mapping in mappings:
                if mapping.standard == standard:
                    gap = self._engine.export_to_gap_findings(finding, mapping)
                    gap_findings.append(gap)
        
        return gap_findings


# Global instance
_compliance_service = None


def get_compliance_service() -> ComplianceService:
    """Get the global compliance service instance."""
    global _compliance_service
    if _compliance_service is None:
        _compliance_service = ComplianceService()
    return _compliance_service
