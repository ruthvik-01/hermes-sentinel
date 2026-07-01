"""Risk Assessment Service for calculating and evaluating risks."""

from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime
from uuid import UUID

from hermes_sentinel.domain.entities.risk.risk_entity import Risk, RiskRegister, RiskStatus
from hermes_sentinel.domain.value_objects.risk.risk_level import RiskLevel, RiskSeverity
from hermes_sentinel.domain.value_objects.risk.cvss_scoring import CVSSVector, EPSSScore, CompositeRiskScore


class RiskCalculator:
    """Calculate various risk scores and metrics."""
    
    @staticmethod
    def calculate_dread(damage: int, reproducibility: int, exploitability: int,
                         affected_users: int, discoverability: int) -> RiskLevel:
        """
        Calculate risk using DREAD model.
        
        DREAD: Damage, Reproducibility, Exploitability, Affected Users, Discoverability
        Each rated 1-10, average = final score
        """
        avg_score = (damage + reproducibility + exploitability + 
                    affected_users + discoverability) / 5.0
        return RiskLevel.from_cvss(avg_score)
    
    @staticmethod
    def calculate_attack_probability(threat_capability: float, 
                                     vulnerability_exposure: float,
                                     control_effectiveness: float) -> float:
        """
        Calculate probability of successful attack.
        
        Args:
            threat_capability: 0.0-1.0 capability of threat actor
            vulnerability_exposure: 0.0-1.0 exposure of vulnerability
            control_effectiveness: 0.0-1.0 effectiveness of mitigating controls
        
        Returns:
            Probability 0.0-1.0
        """
        return min(threat_capability * vulnerability_exposure * (1 - control_effectiveness), 1.0)
    
    @staticmethod
    def calculate_residual_risk(inherent_risk: float, 
                                 control_effectiveness: float) -> float:
        """
        Calculate residual risk after controls.
        
        Args:
            inherent_risk: Initial risk score 0-10
            control_effectiveness: Control effectiveness 0.0-1.0
        
        Returns:
            Residual risk score 0-10
        """
        return inherent_risk * (1 - control_effectiveness)
    
    @staticmethod
    def calculate_risk_matrix(likelihood: str, impact: str) -> RiskLevel:
        """
        Calculate risk level from 5x5 risk matrix.
        
        Args:
            likelihood: "rare", "unlikely", "possible", "likely", "certain"
            impact: "negligible", "minor", "moderate", "major", "catastrophic"
        """
        likelihood_scores = {
            "rare": 1, "unlikely": 2, "possible": 3, 
            "likely": 4, "certain": 5
        }
        impact_scores = {
            "negligible": 1, "minor": 2, "moderate": 3, 
            "major": 4, "catastrophic": 5
        }
        
        l_score = likelihood_scores.get(likelihood.lower(), 3)
        i_score = impact_scores.get(impact.lower(), 3)
        
        # Risk = likelihood * impact, scale to 0-10
        raw_score = l_score * i_score
        cvss_equivalent = (raw_score / 25.0) * 10.0
        
        return RiskLevel.from_cvss(cvss_equivalent)
    
    @staticmethod
    def calculate_annual_loss_expectancy(annual_rate_of_occurrence: float,
                                        single_loss_expectancy: float) -> float:
        """
        Calculate Annual Loss Expectancy (ALE).
        
        ALE = ARO × SLE
        Used for financial risk quantification.
        """
        return annual_rate_of_occurrence * single_loss_expectancy


class RiskPrioritizer:
    """Prioritize risks based on multiple factors."""
    
    @staticmethod
    def prioritize_risks(risks: List[Risk], 
                        urgency_weight: float = 0.3,
                        impact_weight: float = 0.4,
                        effort_weight: float = 0.3) -> List[Tuple[Risk, float]]:
        """
        Prioritize risks using weighted scoring.
        
        Args:
            risks: List of risks to prioritize
            urgency_weight: Weight for urgency/likelihood (0.0-1.0)
            impact_weight: Weight for impact (0.0-1.0)
            effort_weight: Weight for remediation effort (inverse, 0.0-1.0)
        
        Returns:
            List of (risk, priority_score) sorted by priority
        """
        scored_risks = []
        
        for risk in risks:
            # Normalize values to 0-1 scale
            urgency = risk.likelihood
            impact = (risk.business_impact + risk.technical_impact) / 2.0
            
            # Effort is inverse (lower effort = higher priority)
            effort_factors = {"low": 1.0, "medium": 0.7, "high": 0.4}
            effort = effort_factors.get(risk.remediation_effort, 0.7)
            
            # Weighted score
            priority = (urgency * urgency_weight + 
                       impact * impact_weight + 
                       effort * effort_weight)
            
            scored_risks.append((risk, priority))
        
        # Sort by priority descending
        scored_risks.sort(key=lambda x: x[1], reverse=True)
        return scored_risks
    
    @staticmethod
    def group_risks_by_remediation(risks: List[Risk]) -> Dict[str, List[Risk]]:
        """Group risks by remediation strategy."""
        groups = {
            "quick_wins": [],       # Low effort, high impact
            "strategic": [],        # High effort, high impact
            "fill_ins": [],         # Low effort, low impact
            "avoid": []             # High effort, low impact
        }
        
        for risk in risks:
            effort = 1 if risk.remediation_effort == "low" else 0
            impact = 1 if risk.level.score >= 7.0 else 0
            
            if effort and impact:
                groups["quick_wins"].append(risk)
            elif not effort and impact:
                groups["strategic"].append(risk)
            elif effort and not impact:
                groups["fill_ins"].append(risk)
            else:
                groups["avoid"].append(risk)
        
        return groups


class RiskAssessmentService:
    """Main service for risk assessment operations."""
    
    def __init__(self):
        self.calculator = RiskCalculator()
        self.prioritizer = RiskPrioritizer()
    
    def assess_vulnerability_risk(self,
                                   cve_id: str,
                                   cvss_vector: CVSSVector,
                                   epss_score: Optional[EPSSScore] = None,
                                   asset_value: float = 1.0,
                                   exposure: float = 1.0) -> Risk:
        """
        Assess risk from a vulnerability.
        
        Args:
            cve_id: CVE identifier
            cvss_vector: CVSS scoring vector
            epss_score: Optional EPSS exploitation probability
            asset_value: Asset criticality 0.0-1.0
            exposure: Exposure level 0.0-1.0
        
        Returns:
            Risk entity with calculated scores
        """
        cvss_score = cvss_vector.calculate_score()
        
        risk = Risk(
            title=f"Vulnerability: {cve_id}",
            description=f"Risk assessment for {cve_id}",
            cvss_vector=cvss_vector,
            cvss_score=cvss_score,
            likelihood=exposure
        )
        
        # Add EPSS if available
        if epss_score:
            risk.update_epss(epss_score)
        
        # Adjust business impact based on asset value
        risk.business_impact = asset_value
        
        return risk
    
    def assess_compliance_gap(self,
                              requirement_id: str,
                              requirement_name: str,
                              compliance_framework: str,
                              gap_severity: str,
                              affected_assets: int = 1) -> Risk:
        """
        Assess risk from compliance gap.
        
        Args:
            requirement_id: Compliance requirement ID
            requirement_name: Human-readable requirement name
            compliance_framework: e.g., "PCI-DSS", "GDPR"
            gap_severity: "critical", "high", "medium", "low"
            affected_assets: Number of affected assets
        
        Returns:
            Risk entity for compliance gap
        """
        severity_scores = {
            "critical": 9.5,
            "high": 7.5,
            "medium": 5.0,
            "low": 2.5
        }
        
        score = severity_scores.get(gap_severity.lower(), 5.0)
        # Adjust for scope
        score = min(score * (1 + (affected_assets - 1) * 0.1), 10.0)
        
        risk = Risk(
            title=f"Compliance Gap: {requirement_name}",
            description=f"Non-compliance with {compliance_framework} requirement {requirement_id}",
            level=RiskLevel.from_cvss(score),
            business_impact=0.8 if gap_severity in ["critical", "high"] else 0.5,
            likelihood=1.0,  # Already in violation
            remediation_effort="high" if gap_severity == "critical" else "medium"
        )
        
        return risk
    
    def create_risk_register(self,
                           name: str,
                           description: str,
                           assessment_id: Optional[UUID] = None) -> RiskRegister:
        """Create a new risk register."""
        return RiskRegister(
            name=name,
            description=description,
            assessment_id=assessment_id
        )
    
    def generate_risk_heatmap(self, risks: List[Risk]) -> Dict[str, Any]:
        """
        Generate risk heatmap data for visualization.
        
        Returns 5x5 matrix with impact (y) vs likelihood (x).
        """
        matrix = [[[] for _ in range(5)] for _ in range(5)]
        
        for risk in risks:
            # Map likelihood (0-1) to 5 buckets
            l_bucket = min(int(risk.likelihood * 5), 4)
            # Map business impact (0-1) to 5 buckets
            i_bucket = min(int(risk.business_impact * 5), 4)
            
            matrix[4 - i_bucket][l_bucket].append(risk.id)
        
        return {
            "matrix": matrix,
            "labels": {
                "likelihood": ["Rare", "Unlikely", "Possible", "Likely", "Certain"],
                "impact": ["Negligible", "Minor", "Moderate", "Major", "Catastrophic"]
            }
        }
    
    def calculate_portfolio_risk(self, risk_register: RiskRegister) -> Dict[str, Any]:
        """
        Calculate overall portfolio risk metrics.
        
        Returns comprehensive risk portfolio metrics.
        """
        risks = risk_register.get_open_risks()
        total = len(risks)
        
        if total == 0:
            return {"score": 0, "level": "none", "trend": "stable"}
        
        # Calculate weighted average risk score
        total_score = sum(r.level.score for r in risks)
        avg_score = total_score / total
        
        # Count by severity
        severity_counts = {}
        for sev in RiskSeverity:
            count = len([r for r in risks if r.level.severity == sev])
            severity_counts[sev.value] = count
        
        # Calculate risk velocity (number of critical/high in last 30 days)
        from datetime import timedelta
        recent_date = datetime.utcnow() - timedelta(days=30)
        recent_high_risks = [
            r for r in risks 
            if r.created_at > recent_date and 
            r.level.severity in [RiskSeverity.CRITICAL, RiskSeverity.HIGH]
        ]
        risk_velocity = len(recent_high_risks)
        
        return {
            "portfolio_risk_score": round(avg_score, 2),
            "risk_level": self._get_portfolio_level(avg_score),
            "total_open_risks": total,
            "severity_distribution": severity_counts,
            "critical_risk_count": severity_counts.get("critical", 0),
            "high_risk_count": severity_counts.get("high", 0),
            "risk_velocity_30d": risk_velocity,
            "average_fix_time": self._calculate_avg_fix_time(risks),
            "remediation_progress": self._calculate_remediation_progress(risk_register)
        }
    
    def _get_portfolio_level(self, score: float) -> str:
        """Get portfolio risk level from score."""
        if score >= 7.5:
            return "critical"
        elif score >= 5.0:
            return "high"
        elif score >= 2.5:
            return "medium"
        return "low"
    
    def _calculate_avg_fix_time(self, risks: List[Risk]) -> Optional[float]:
        """Calculate average time to fix risks."""
        closed_times = []
        for risk in risks:
            if risk.status == RiskStatus.MITIGATED and risk.mitigated_at:
                days = (risk.mitigated_at - risk.identified_at).days
                closed_times.append(days)
        
        return sum(closed_times) / len(closed_times) if closed_times else None
    
    def _calculate_remediation_progress(self, register: RiskRegister) -> Dict[str, Any]:
        """Calculate remediation progress metrics."""
        total = len(register.risks)
        if total == 0:
            return {"percentage": 0, "completed": 0, "remaining": 0}
        
        closed = len([r for r in register.risks 
                     if r.status in [RiskStatus.CLOSED, RiskStatus.MITIGATED]])
        
        return {
            "percentage": round((closed / total) * 100, 1),
            "completed": closed,
            "remaining": total - closed
        }