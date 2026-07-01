"""
Risk Intelligence Engine

Multi-dimensional risk calculation engine with security scoring.
Provides comprehensive risk assessment and security score generation
for applications, cloud resources, infrastructure, and identity systems.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from uuid import UUID

from ...domain.entities.assessment import SeverityLevel, Finding, Assessment
from ...domain.services.risk_analyzer import RiskAnalyzer
from ...domain.value_objects.trend.metrics import TrendDirection

from .risk_profile_entity import (
    RiskProfile,
    RiskProfileCollection,
    RiskDimensions,
    SecurityScore,
    ScoreTrend,
    AssetType,
    BusinessCriticality,
)


@dataclass
class RiskCalculationWeights:
    """Weights for multi-dimensional risk calculation."""
    # Likelihood weights
    likelihood: float = 0.25
    threat_frequency: float = 0.25
    vulnerability_prevalence: float = 0.25
    
    # Impact weights
    impact: float = 0.30
    business_impact: float = 0.25
    technical_impact: float = 0.20
    data_impact: float = 0.25
    
    # Exploitability weights
    exploitability: float = 0.30
    exploit_availability: float = 0.30
    attack_complexity: float = 0.20
    privileges_required: float = 0.10
    user_interaction: float = 0.10
    
    # Exposure weights
    exposure: float = 0.50
    attack_surface: float = 0.30
    network_accessibility: float = 0.20
    
    # Asset value weights
    asset_value: float = 0.40
    data_classification: float = 0.35
    compliance_scope: float = 0.25
    
    def __post_init__(self):
        """Normalize weights."""
        for attr in self.__dataclass_fields__:
            value = getattr(self, attr)
            setattr(self, attr, max(0.0, min(1.0, float(value))))


class MultiDimensionalRiskCalculator:
    """
    Calculates multi-dimensional risk factors.
    
    Combines likelihood, impact, exploitability, exposure,
    asset value, and confidence to produce comprehensive risk scores.
    """
    
    SEVERITY_TO_IMPACT = {
        SeverityLevel.CRITICAL: 1.0,
        SeverityLevel.HIGH: 0.8,
        SeverityLevel.MEDIUM: 0.5,
        SeverityLevel.LOW: 0.3,
        SeverityLevel.INFO: 0.1,
    }
    
    SEVERITY_TO_EXPLOITABILITY = {
        SeverityLevel.CRITICAL: 0.9,
        SeverityLevel.HIGH: 0.7,
        SeverityLevel.MEDIUM: 0.5,
        SeverityLevel.LOW: 0.3,
        SeverityLevel.INFO: 0.1,
    }
    
    def __init__(self, weights: Optional[RiskCalculationWeights] = None):
        self.weights = weights or RiskCalculationWeights()
    
    def calculate_likelihood(self, findings: List[Finding]) -> Dict[str, float]:
        """
        Calculate likelihood dimensions from findings.
        
        Returns:
            Dict with likelihood, threat_frequency, vulnerability_prevalence
        """
        if not findings:
            return {
                "likelihood": 0.1,
                "threat_frequency": 0.1,
                "vulnerability_prevalence": 0.0,
            }
        
        # Count by severity
        severity_counts = {level: 0 for level in SeverityLevel}
        for f in findings:
            severity_counts[f.severity] += 1
        
        total = len(findings)
        
        # Likelihood based on weighted severity
        weighted_sum = sum(
            self.SEVERITY_TO_IMPACT[sev] * count
            for sev, count in severity_counts.items()
        )
        likelihood = weighted_sum / total
        
        # Threat frequency based on critical/high count
        critical_high = severity_counts[SeverityLevel.CRITICAL] + severity_counts[SeverityLevel.HIGH]
        threat_frequency = min(1.0, critical_high / total * 2) if total > 0 else 0.0
        
        # Vulnerability prevalence based on total findings
        # More findings = higher prevalence
        if total == 0:
            prevalence = 0.0
        elif total < 5:
            prevalence = 0.2
        elif total < 20:
            prevalence = 0.5
        elif total < 50:
            prevalence = 0.7
        else:
            prevalence = 1.0
        
        return {
            "likelihood": likelihood,
            "threat_frequency": threat_frequency,
            "vulnerability_prevalence": prevalence,
        }
    
    def calculate_impact(
        self,
        findings: List[Finding],
        business_criticality: BusinessCriticality = BusinessCriticality.MEDIUM
    ) -> Dict[str, float]:
        """
        Calculate impact dimensions from findings and asset criticality.
        
        Returns:
            Dict with impact, business_impact, technical_impact, data_impact
        """
        if not findings:
            return {
                "impact": 0.1,
                "business_impact": 0.1,
                "technical_impact": 0.1,
                "data_impact": 0.0,
            }
        
        # Criticality multiplier
        criticality_map = {
            BusinessCriticality.CRITICAL: 1.0,
            BusinessCriticality.HIGH: 0.8,
            BusinessCriticality.MEDIUM: 0.6,
            BusinessCriticality.LOW: 0.4,
            BusinessCriticality.MINIMAL: 0.2,
        }
        crit_mult = criticality_map.get(business_criticality, 0.6)
        
        # Get max severity impact
        max_severity = max(
            findings,
            key=lambda f: list(SeverityLevel).index(f.severity)
        ).severity
        base_impact = self.SEVERITY_TO_IMPACT.get(max_severity, 0.1)
        
        # Business impact from critical/high findings with business context
        business_impact = base_impact * crit_mult
        
        # Technical impact from all findings
        total_confidence = sum(f.confidence for f in findings)
        avg_confidence = total_confidence / len(findings) if findings else 0.0
        technical_impact = base_impact * avg_confidence
        
        # Data impact - inferred from finding types
        data_related_types = [
            "sql_injection", "xss", "data_exposure", "sensitive_data_exposure",
            "information_disclosure", "privacy_violation"
        ]
        data_findings = [f for f in findings if any(t in f.finding_type.lower() for t in data_related_types)]
        data_impact = len(data_findings) / len(findings) if findings else 0.0
        
        return {
            "impact": base_impact,
            "business_impact": business_impact,
            "technical_impact": technical_impact,
            "data_impact": data_impact,
        }
    
    def calculate_exploitability(self, findings: List[Finding]) -> Dict[str, float]:
        """
        Calculate exploitability dimensions from findings.
        
        Returns:
            Dict with exploitability, exploit_availability, attack_complexity,
            privileges_required, user_interaction
        """
        if not findings:
            return {
                "exploitability": 0.1,
                "exploit_availability": 0.0,
                "attack_complexity": 0.5,
                "privileges_required": 0.5,
                "user_interaction": 0.5,
            }
        
        # Base exploitability from severity
        max_severity = max(
            findings,
            key=lambda f: list(SeverityLevel).index(f.severity)
        ).severity
        exploitability = self.SEVERITY_TO_EXPLOITABILITY.get(max_severity, 0.1)
        
        # Exploit availability - assume high for critical/high
        exploit_available = max_severity in [SeverityLevel.CRITICAL, SeverityLevel.HIGH]
        exploit_availability = 0.7 if exploit_available else 0.2
        
        # Extract complexity from confidence
        # Higher confidence = easier to exploit
        avg_confidence = sum(f.confidence for f in findings) / len(findings)
        attack_complexity = 1.0 - avg_confidence  # Invert
        
        # Privileges required - default to medium
        # Could be enhanced with CWE check
        privileges_required = 0.5
        
        # User interaction required
        # Assume not required for most attacks
        user_interaction = 0.2
        
        return {
            "exploitability": exploitability,
            "exploit_availability": exploit_availability,
            "attack_complexity": attack_complexity,
            "privileges_required": privileges_required,
            "user_interaction": user_interaction,
        }
    
    def calculate_exposure(
        self,
        findings: List[Finding],
        network_access: str = "internal"
    ) -> Dict[str, float]:
        """
        Calculate exposure dimensions.
        
        Args:
            findings: Security findings
            network_access: Network accessibility level (internal, dmz, internet)
        
        Returns:
            Dict with exposure, attack_surface, network_accessibility
        """
        if not findings:
            return {
                "exposure": 0.1,
                "attack_surface": 0.1,
                "network_accessibility": 0.3,
            }
        
        # Network accessibility
        access_map = {
            "internal": 0.2,
            "dmz": 0.5,
            "internet": 1.0,
        }
        network_accessibility = access_map.get(network_access.lower(), 0.3)
        
        # Attack surface from number of findings
        # More findings = larger attack surface
        count = len(findings)
        if count < 5:
            attack_surface = 0.2
        elif count < 20:
            attack_surface = 0.4
        elif count < 50:
            attack_surface = 0.6
        else:
            attack_surface = 0.8
        
        # Overall exposure
        exposure = network_accessibility * attack_surface * 0.5
        
        return {
            "exposure": exposure,
            "attack_surface": attack_surface,
            "network_accessibility": network_accessibility,
        }
    
    def calculate_asset_value(
        self,
        business_criticality: BusinessCriticality = BusinessCriticality.MEDIUM,
        data_sensitivity: str = "internal",
        compliance_frameworks: Optional[List[str]] = None
    ) -> Dict[str, float]:
        """
        Calculate asset value dimensions.
        
        Args:
            business_criticality: How critical the asset is
            data_sensitivity: Data sensitivity level
            compliance_frameworks: List of compliance frameworks in scope
        
        Returns:
            Dict with asset_value, data_classification, compliance_scope
        """
        # Criticality to value
        criticality_map = {
            BusinessCriticality.CRITICAL: 1.0,
            BusinessCriticality.HIGH: 0.8,
            BusinessCriticality.MEDIUM: 0.5,
            BusinessCriticality.LOW: 0.3,
            BusinessCriticality.MINIMAL: 0.1,
        }
        asset_value = criticality_map.get(business_criticality, 0.5)
        
        # Data classification
        sensitivity_map = {
            "public": 0.1,
            "internal": 0.3,
            "confidential": 0.6,
            "restricted": 0.8,
            "secret": 1.0,
        }
        data_classification = sensitivity_map.get(data_sensitivity.lower(), 0.3)
        
        # Compliance scope
        # More frameworks = higher compliance risk
        framework_count = len(compliance_frameworks) if compliance_frameworks else 0
        compliance_scope = min(1.0, framework_count * 0.2)
        
        return {
            "asset_value": asset_value,
            "data_classification": data_classification,
            "compliance_scope": compliance_scope,
        }
    
    def calculate_confidence(self, findings: List[Finding]) -> Dict[str, float]:
        """
        Calculate confidence dimensions from findings.
        
        Returns:
            Dict with confidence, evidence_strength, verification_status
        """
        if not findings:
            return {
                "confidence": 1.0,
                "evidence_strength": 0.0,
                "verification_status": 0.0,
            }
        
        # Average confidence from findings
        avg_confidence = sum(f.confidence for f in findings) / len(findings)
        
        # Evidence strength based on evidence count
        total_evidence = sum(len(f.evidence) for f in findings)
        if total_evidence == 0:
            evidence_strength = 0.0
        elif total_evidence < 5:
            evidence_strength = 0.3
        elif total_evidence < 15:
            evidence_strength = 0.6
        else:
            evidence_strength = 0.9
        
        # Verification status - assume verified if high confidence
        verification_status = 1.0 if avg_confidence > 0.8 else 0.0
        
        return {
            "confidence": avg_confidence,
            "evidence_strength": evidence_strength,
            "verification_status": verification_status,
        }
    
    def calculate_all_dimensions(
        self,
        findings: List[Finding],
        business_criticality: BusinessCriticality = BusinessCriticality.MEDIUM,
        network_access: str = "internal",
        data_sensitivity: str = "internal",
        compliance_frameworks: Optional[List[str]] = None
    ) -> RiskDimensions:
        """
        Calculate all risk dimensions comprehensively.
        
        Returns:
            RiskDimensions populated with calculated values
        """
        likelihood = self.calculate_likelihood(findings)
        impact = self.calculate_impact(findings, business_criticality)
        exploitability = self.calculate_exploitability(findings)
        exposure = self.calculate_exposure(findings, network_access)
        asset_value = self.calculate_asset_value(
            business_criticality, data_sensitivity, compliance_frameworks
        )
        confidence = self.calculate_confidence(findings)
        
        return RiskDimensions(
            likelihood=likelihood["likelihood"],
            threat_frequency=likelihood["threat_frequency"],
            vulnerability_prevalence=likelihood["vulnerability_prevalence"],
            impact=impact["impact"],
            business_impact=impact["business_impact"],
            technical_impact=impact["technical_impact"],
            data_impact=impact["data_impact"],
            exploitability=exploitability["exploitability"],
            exploit_availability=exploitability["exploit_availability"],
            attack_complexity=exploitability["attack_complexity"],
            privileges_required=exploitability["privileges_required"],
            user_interaction=exploitability["user_interaction"],
            exposure=exposure["exposure"],
            attack_surface=exposure["attack_surface"],
            network_accessibility=exposure["network_accessibility"],
            asset_value=asset_value["asset_value"],
            data_classification=asset_value["data_classification"],
            compliance_scope=asset_value["compliance_scope"],
            confidence=confidence["confidence"],
            evidence_strength=confidence["evidence_strength"],
            verification_status=confidence["verification_status"],
        )


class SecurityScoreCalculator:
    """
    Calculates security scores for different domains.
    
    Generates Application, Cloud, Infrastructure, and Identity
    security scores with support for trending and sub-score calculations.
    """
    
    # Finding type to domain mapping
    DOMAIN_MAPPINGS = {
        # Application security
        "application_security": [
            "xss", "sql_injection", "injection", "csrf", "ssrf",
            "command_injection", "code_injection", "path_traversal",
            "xml_external_entity", "xxe", "deserialization",
            "business_logic", "authentication", "authorization",
            "session_management", "input_validation", "output_encoding"
        ],
        # Cloud security
        "cloud_security": [
            "iam_policy", "security_group", "s3_bucket", "storage",
            "cloud_trail", "cloud_watch", "kms", "encryption",
            "network_acl", "route_table", "vpc", "subnet",
            "cloud_misconfiguration", "public_exposure"
        ],
        # Infrastructure security
        "infrastructure_security": [
            "docker", "container", "kubernetes", "k8s", "helm",
            "infrastructure", "ssl", "tls", "certificate",
            "dns", "network", "port", "service",
            "patching", "vulnerability", "cve",
            "configuration", "hardening"
        ],
        # Identity security
        "identity_security": [
            "identity", "authentication", "authorization",
            "mfa", "password", "credential", "token", "jwt",
            "oauth", "saml", "ldap", "active_directory",
            "privilege_escalation", "account_takeover",
            "session", "identity_provider"
        ],
    }
    
    # Severity penalties
    SEVERITY_PENALTIES = {
        SeverityLevel.CRITICAL: 25,
        SeverityLevel.HIGH: 10,
        SeverityLevel.MEDIUM: 4,
        SeverityLevel.LOW: 1,
        SeverityLevel.INFO: 0.1,
    }
    
    def __init__(self):
        self.risk_analyzer = RiskAnalyzer()
    
    def categorize_findings(
        self,
        findings: List[Finding]
    ) -> Dict[str, List[Finding]]:
        """
        Categorize findings by security domain.
        
        Returns:
            Dict mapping domain name to list of findings
        """
        categorized = {domain: [] for domain in self.DOMAIN_MAPPINGS.keys()}
        categorized["uncategorized"] = []
        
        for finding in findings:
            assigned = False
            finding_type_lower = finding.finding_type.lower()
            
            for domain, patterns in self.DOMAIN_MAPPINGS.items():
                if any(pattern in finding_type_lower for pattern in patterns):
                    categorized[domain].append(finding)
                    assigned = True
                    break
            
            if not assigned:
                categorized["uncategorized"].append(finding)
        
        return categorized
    
    def calculate_domain_score(
        self,
        domain: str,
        findings: List[Finding],
        previous_score: Optional[float] = None
    ) -> SecurityScore:
        """
        Calculate security score for a specific domain.
        
        Args:
            domain: Domain name (e.g., 'application_security')
            findings: Findings in this domain
            previous_score: Previous score for trend calculation
        
        Returns:
            SecurityScore for the domain
        """
        base_score = 100.0
        
        # Count findings by severity
        severity_counts = {level: 0 for level in SeverityLevel}
        for f in findings:
            severity_counts[f.severity] += 1
        
        # Calculate penalty
        penalty = sum(
            self.SEVERITY_PENALTIES[sev] * count
            for sev, count in severity_counts.items()
        )
        
        score = max(0.0, base_score - penalty)
        
        # Calculate sub-scores
        coverage_score = self._calculate_coverage_score(findings)
        maturity_score = self._calculate_maturity_score(findings)
        compliance_score = self._calculate_compliance_score(findings)
        
        return SecurityScore(
            name=domain,
            score=round(score, 2),
            previous_score=previous_score,
            critical_findings=severity_counts[SeverityLevel.CRITICAL],
            high_findings=severity_counts[SeverityLevel.HIGH],
            medium_findings=severity_counts[SeverityLevel.MEDIUM],
            low_findings=severity_counts[SeverityLevel.LOW],
            info_findings=severity_counts[SeverityLevel.INFO],
            coverage_score=coverage_score,
            maturity_score=maturity_score,
            compliance_score=compliance_score,
        )
    
    def _calculate_coverage_score(self, findings: List[Finding]) -> float:
        """Calculate assessment coverage score (simplified)."""
        # More unique finding types = better coverage
        unique_types = len(set(f.finding_type for f in findings))
        if unique_types == 0:
            return 0.0
        elif unique_types < 3:
            return 30.0
        elif unique_types < 6:
            return 60.0
        elif unique_types < 10:
            return 80.0
        return 95.0
    
    def _calculate_maturity_score(self, findings: List[Finding]) -> float:
        """Calculate security maturity score based on findings."""
        if not findings:
            return 100.0
        
        # Maturity inversely related to basic issues
        basic_types = ["info", "low", "configuration"]
        basic_count = sum(
            1 for f in findings
            if any(t in f.finding_type.lower() for t in basic_types)
        )
        
        if basic_count == 0:
            return 90.0
        elif basic_count < len(findings) * 0.3:
            return 70.0
        elif basic_count < len(findings) * 0.6:
            return 50.0
        return 30.0
    
    def _calculate_compliance_score(self, findings: List[Finding]) -> float:
        """Calculate compliance adherence score."""
        # Simplified - penalize for findings that likely violate compliance
        compliance_related = [
            "encryption", "access_control", "logging",
            "data_protection", "privacy"
        ]
        
        violations = sum(
            1 for f in findings
            if any(t in f.finding_type.lower() for t in compliance_related)
            and f.severity in [SeverityLevel.HIGH, SeverityLevel.CRITICAL]
        )
        
        return max(0.0, 100.0 - (violations * 15))
    
    def calculate_all_scores(
        self,
        findings: List[Finding],
        previous_scores: Optional[Dict[str, float]] = None
    ) -> Dict[str, SecurityScore]:
        """
        Calculate security scores for all domains.
        
        Returns:
            Dict mapping domain name to SecurityScore
        """
        previous_scores = previous_scores or {}
        categorized = self.categorize_findings(findings)
        
        scores = {}
        for domain in self.DOMAIN_MAPPINGS.keys():
            domain_findings = categorized.get(domain, [])
            scores[domain] = self.calculate_domain_score(
                domain,
                domain_findings,
                previous_scores.get(domain)
            )
        
        return scores
    
    def calculate_overall_score(
        self,
        scores: Dict[str, SecurityScore]
    ) -> SecurityScore:
        """
        Calculate overall security score from domain scores.
        
        Returns:
            SecurityScore representing overall security posture
        """
        weights = {
            "application_security": 0.30,
            "cloud_security": 0.25,
            "infrastructure_security": 0.25,
            "identity_security": 0.20,
        }
        
        total_weight = 0.0
        weighted_sum = 0.0
        
        total_critical = 0
        total_high = 0
        total_medium = 0
        total_low = 0
        total_info = 0
        
        for domain, weight in weights.items():
            if domain in scores:
                score_obj = scores[domain]
                weighted_sum += score_obj.score * weight
                total_weight += weight
                
                total_critical += score_obj.critical_findings
                total_high += score_obj.high_findings
                total_medium += score_obj.medium_findings
                total_low += score_obj.low_findings
                total_info += score_obj.info_findings
        
        if total_weight == 0:
            overall = 100.0
        else:
            overall = weighted_sum / total_weight
        
        # Get previous overall
        prev_overall = None
        if scores:
            prev_scores = [s.previous_score for s in scores.values() if s.previous_score is not None]
            if prev_scores:
                prev_overall = sum(prev_scores) / len(prev_scores)
        
        return SecurityScore(
            name="overall_security",
            score=round(overall, 2),
            previous_score=prev_overall,
            weight=1.0,
            critical_findings=total_critical,
            high_findings=total_high,
            medium_findings=total_medium,
            low_findings=total_low,
            info_findings=total_info,
        )


class RiskIntelligenceEngineV2:
    """
    Main Risk Intelligence Engine (Version 2).
    
    Provides comprehensive risk assessment capabilities:
    - Multi-dimensional risk calculation
    - Security score generation with trends
    - Risk profile management
    - Integration with existing RiskAnalyzer
    """
    
    def __init__(self):
        self.risk_calculator = MultiDimensionalRiskCalculator()
        self.score_calculator = SecurityScoreCalculator()
        self.risk_analyzer = RiskAnalyzer()
        self._profile_cache: Dict[UUID, RiskProfile] = {}
    
    async def create_risk_profile(
        self,
        name: str,
        asset_id: Optional[UUID] = None,
        asset_type: AssetType = AssetType.APPLICATION,
        business_criticality: BusinessCriticality = BusinessCriticality.MEDIUM,
        findings: Optional[List[Finding]] = None,
        network_access: str = "internal",
        data_sensitivity: str = "internal",
        compliance_frameworks: Optional[List[str]] = None,
        **kwargs
    ) -> RiskProfile:
        """
        Create a comprehensive risk profile.
        
        Args:
            name: Profile name
            asset_id: Optional asset UUID
            asset_type: Type of asset
            business_criticality: Business criticality level
            findings: List of findings to analyze
            network_access: Network accessibility level
            data_sensitivity: Data sensitivity classification
            compliance_frameworks: Applicable compliance frameworks
            **kwargs: Additional profile attributes
        
        Returns:
            RiskProfile with calculated dimensions and scores
        """
        findings = findings or []
        
        # Calculate risk dimensions
        dimensions = self.risk_calculator.calculate_all_dimensions(
            findings,
            business_criticality,
            network_access,
            data_sensitivity,
            compliance_frameworks
        )
        
        # Calculate security scores
        scores = self.score_calculator.calculate_all_scores(findings)
        
        # Create profile
        profile = RiskProfile(
            name=name,
            asset_id=asset_id,
            asset_type=asset_type,
            business_criticality=business_criticality,
            dimensions=dimensions,
            application_security_score=scores.get("application_security", 
                SecurityScore(name="application_security", score=100.0)),
            cloud_security_score=scores.get("cloud_security",
                SecurityScore(name="cloud_security", score=100.0)),
            infrastructure_security_score=scores.get("infrastructure_security",
                SecurityScore(name="infrastructure_security", score=100.0)),
            identity_security_score=scores.get("identity_security",
                SecurityScore(name="identity_security", score=100.0)),
            **kwargs
        )
        
        # Add findings
        for finding in findings:
            profile.add_finding(finding.id)
        
        # Cache profile
        self._profile_cache[profile.id] = profile
        
        return profile
    
    async def assess_findings(
        self,
        findings: List[Finding],
        previous_assessment: Optional[Assessment] = None
    ) -> Dict[str, Any]:
        """
        Assess findings and generate comprehensive risk report.
        
        Args:
            findings: Security findings to assess
            previous_assessment: Optional previous assessment for trending
        
        Returns:
            Dict with complete risk assessment results
        """
        # Calculate dimensions
        dimensions = self.risk_calculator.calculate_all_dimensions(findings)
        
        # Calculate scores
        scores = self.score_calculator.calculate_all_scores(findings)
        overall = self.score_calculator.calculate_overall_score(scores)
        
        # Calculate trend if previous assessment available
        trend = None
        if previous_assessment:
            prev_score = previous_assessment.calculate_security_score()
            diff = overall.score - prev_score
            if abs(diff) < 1:
                trend = "stable"
            else:
                trend = "improving" if diff > 0 else "degrading"
        
        return {
            "dimensions": dimensions.to_dict(),
            "security_scores": {
                "overall": overall.to_dict(),
                "application": scores.get("application_security", SecurityScore("application", 0)).to_dict(),
                "cloud": scores.get("cloud_security", SecurityScore("cloud", 0)).to_dict(),
                "infrastructure": scores.get("infrastructure_security", SecurityScore("infrastructure", 0)).to_dict(),
                "identity": scores.get("identity_security", SecurityScore("identity", 0)).to_dict(),
            },
            "trend": {
                "direction": trend or "unknown",
                "previous_overall": previous_assessment.calculate_security_score() if previous_assessment else None,
            },
            "summary": {
                "total_findings": len(findings),
                "risk_level": self._assess_risk_level(dimensions),
                "residual_risk": self._calculate_residual_risk(dimensions, overall.score),
            }
        }
    
    def _assess_risk_level(self, dimensions: RiskDimensions) -> str:
        """Determine risk level from dimensions."""
        risk_score = (
            dimensions.likelihood * 0.3 +
            dimensions.impact * 0.3 +
            dimensions.exploitability * 0.2 +
            dimensions.exposure * 0.2
        )
        
        if risk_score >= 0.8:
            return "critical"
        elif risk_score >= 0.6:
            return "high"
        elif risk_score >= 0.4:
            return "medium"
        elif risk_score >= 0.2:
            return "low"
        return "info"
    
    def _calculate_residual_risk(
        self,
        dimensions: RiskDimensions,
        security_score: float
    ) -> float:
        """Calculate residual risk."""
        inherent = (
            dimensions.likelihood *
            dimensions.impact *
            (1.0 + dimensions.exposure)
        )
        control_effectiveness = security_score / 100.0
        return round(inherent * (1.0 - control_effectiveness * 0.8), 4)
    
    async def get_profile(self, profile_id: UUID) -> Optional[RiskProfile]:
        """Get a cached risk profile."""
        return self._profile_cache.get(profile_id)
    
    async def update_profile_scores(
        self,
        profile_id: UUID,
        new_findings: List[Finding]
    ) -> Optional[RiskProfile]:
        """
        Update a profile with new findings and recalculate scores.
        
        Args:
            profile_id: Profile UUID
            new_findings: New findings to incorporate
        
        Returns:
            Updated RiskProfile or None if not found
        """
        profile = self._profile_cache.get(profile_id)
        if not profile:
            return None
        
        # Get all findings (existing + new)
        # In real implementation, would fetch from repository
        all_findings = new_findings  # Simplified
        
        # Store previous scores for trending
        prev_overall = profile.overall_security_score.score
        profile.overall_score_trend.add_score(prev_overall)
        
        # Recalculate dimensions
        profile.dimensions = self.risk_calculator.calculate_all_dimensions(
            all_findings,
            profile.business_criticality
        )
        
        # Recalculate scores
        scores = self.score_calculator.calculate_all_scores(all_findings)
        profile.application_security_score = scores.get("application_security", profile.application_security_score)
        profile.cloud_security_score = scores.get("cloud_security", profile.cloud_security_score)
        profile.infrastructure_security_score = scores.get("infrastructure_security", profile.infrastructure_security_score)
        profile.identity_security_score = scores.get("identity_security", profile.identity_security_score)
        
        # Add new findings
        for finding in new_findings:
            profile.add_finding(finding.id)
        
        profile.record_assessment()
        
        return profile
    
    async def create_collection(
        self,
        name: str,
        profile_ids: List[UUID]
    ) -> RiskProfileCollection:
        """
        Create a collection of risk profiles.
        
        Args:
            name: Collection name
            profile_ids: List of profile UUIDs
        
        Returns:
            RiskProfileCollection
        """
        collection = RiskProfileCollection(name=name)
        
        for pid in profile_ids:
            profile = self._profile_cache.get(pid)
            if profile:
                collection.add_profile(profile)
        
        return collection
    
    def get_risk_summary(self, profile: RiskProfile) -> Dict[str, Any]:
        """
        Generate a human-readable risk summary.
        
        Args:
            profile: RiskProfile to summarize
        
        Returns:
            Dict with summary information
        """
        overall = profile.overall_security_score
        
        return {
            "profile_name": profile.name,
            "asset_type": profile.asset_type.value,
            "business_criticality": profile.business_criticality.value,
            "overall_security_score": overall.score,
            "trend": overall.trend_direction,
            "trend_change": overall.trend_percentage,
            "risk_level": profile.risk_level.value,
            "residual_risk": profile.residual_risk,
            "findings_summary": {
                "critical": overall.critical_findings,
                "high": overall.high_findings,
                "medium": overall.medium_findings,
                "low": overall.low_findings,
                "info": overall.info_findings,
                "total": (
                    overall.critical_findings + overall.high_findings +
                    overall.medium_findings + overall.low_findings +
                    overall.info_findings
                )
            },
            "domain_scores": {
                "application": profile.application_security_score.score,
                "cloud": profile.cloud_security_score.score,
                "infrastructure": profile.infrastructure_security_score.score,
                "identity": profile.identity_security_score.score,
            },
            "recommendations": self._generate_recommendations(profile),
        }
    
    def _generate_recommendations(self, profile: RiskProfile) -> List[str]:
        """Generate recommendations based on risk profile."""
        recommendations = []
        
        d = profile.dimensions
        
        # Likelihood recommendations
        if d.likelihood > 0.7:
            recommendations.append(
                "High likelihood of threats - consider threat intelligence integration"
            )
        
        # Impact recommendations
        if d.business_impact > 0.7:
            recommendations.append(
                "High business impact - prioritize business continuity planning"
            )
        
        # Exploitability recommendations
        if d.exploit_availability > 0.5:
            recommendations.append(
                "Public exploits available - patch vulnerable systems immediately"
            )
        
        # Exposure recommendations
        if d.network_accessibility > 0.7:
            recommendations.append(
                "High network exposure - implement network segmentation"
            )
        
        # Asset value recommendations
        if d.compliance_scope > 0.5:
            recommendations.append(
                "Compliance scope - ensure continuous compliance monitoring"
            )
        
        # Score-based recommendations
        if profile.application_security_score.score < 60:
            recommendations.append(
                "Application security needs attention - consider security review"
            )
        
        if profile.cloud_security_score.score < 60:
            recommendations.append(
                "Cloud security gaps detected - review cloud security posture"
            )
        
        if profile.identity_security_score.score < 60:
            recommendations.append(
                "Identity security concerns - strengthen IAM controls"
            )
        
        return recommendations
