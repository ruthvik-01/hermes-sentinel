"""
Compliance Scoring Module

Provides scoring algorithms for compliance posture assessment,
maturity evaluation, and trend analysis.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime
from enum import Enum
import statistics

from .frameworks import RiskLevel, ComplianceFramework, ControlCategory
from .gap_analyzer import ComplianceGap, GapStatus, GapAnalysisResult


class MaturityLevel(Enum):
    """CMMI-like maturity levels for compliance programs."""
    INITIAL = 1       # Ad-hoc, reactive
    MANAGED = 2       # Planned, tracked
    DEFINED = 3       # Standardized, documented
    QUANTITATIVELY_MANAGED = 4  # Measured, controlled
    OPTIMIZING = 5    # Continuously improving


class ComplianceGrade(Enum):
    """Letter grades for compliance scoring."""
    A_PLUS = (95, 100, "A+", "Excellent")
    A = (90, 94, "A", "Very Good")
    A_MINUS = (85, 89, "A-", "Good")
    B_PLUS = (80, 84, "B+", "Above Average")
    B = (70, 79, "B", "Average")
    B_MINUS = (65, 69, "B-", "Below Average")
    C = (60, 64, "C", "Poor")
    D = (50, 59, "D", "Very Poor")
    F = (0, 49, "F", "Critical")
    
    def __init__(self, min_score: int, max_score: int, letter: str, descriptor: str):
        self.min_score = min_score
        self.max_score = max_score
        self.letter = letter
        self.descriptor = descriptor


def get_grade_from_score(score: float) -> ComplianceGrade:
    """Get the letter grade for a numeric score."""
    for grade in ComplianceGrade:
        if grade.min_score <= score <= grade.max_score:
            return grade
    return ComplianceGrade.F


@dataclass
class ComplianceScore:
    """Represents a compliance score with detailed breakdown."""
    overall_score: float  # 0-100
    raw_score: float
    weighted_score: float
    grade: ComplianceGrade
    framework_id: str
    timestamp: datetime
    
    # Component scores
    technical_score: float
    administrative_score: float
    operational_score: float
    
    # Statistics
    total_controls: int
    passed_controls: int
    failed_controls: int
    
    # Risk-weighted breakdown
    critical_gaps: int
    high_gaps: int
    medium_gaps: int
    low_gaps: int
    
    # Trend
    previous_score: Optional[float] = None
    score_delta: float = 0.0
    trend_direction: str = "stable"  # improving, declining, stable


@dataclass
class MaturityAssessment:
    """Represents a maturity assessment for a compliance domain."""
    domain: str
    level: MaturityLevel
    score: float  # 1.0 - 5.0
    evidence: List[str] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class ComplianceReport:
    """Complete compliance report with scores and maturity."""
    report_id: str
    generated_at: datetime
    framework_id: str
    score: ComplianceScore
    maturity: Dict[str, MaturityAssessment]
    overall_maturity: MaturityLevel
    overall_maturity_score: float
    trending: Dict[str, Any] = field(default_factory=dict)
    executive_summary: str = ""


class ComplianceScorer:
    """
    Calculates compliance scores and maturity ratings.
    
    This class provides:
    - Weighted compliance scoring based on findings and controls
    - Maturity assessment using CMMI-like levels
    - Trend analysis and benchmarking
    - Executive reporting data
    """
    
    # Risk weights for scoring
    RISK_WEIGHTS = {
        RiskLevel.CRITICAL: 4.0,
        RiskLevel.HIGH: 3.0,
        RiskLevel.MEDIUM: 2.0,
        RiskLevel.LOW: 1.0,
        RiskLevel.INFO: 0.5
    }
    
    # Category weights for scoring
    CATEGORY_WEIGHTS = {
        ControlCategory.TECHNICAL: 1.2,
        ControlCategory.ADMINISTRATIVE: 1.0,
        ControlCategory.OPERATIONAL: 1.0,
        ControlCategory.PHYSICAL: 1.0
    }
    
    def __init__(self):
        """Initialize the ComplianceScorer."""
        self._score_history: List[Tuple[datetime, float]] = []
        self._maturity_weights = {
            MaturityLevel.INITIAL: 1.0,
            MaturityLevel.MANAGED: 2.0,
            MaturityLevel.DEFINED: 3.0,
            MaturityLevel.QUANTITATIVELY_MANAGED: 4.0,
            MaturityLevel.OPTIMIZING: 5.0
        }
    
    def calculate_score(
        self,
        gaps: List[ComplianceGap],
        framework: ComplianceFramework,
        previous_score: Optional[float] = None
    ) -> ComplianceScore:
        """
        Calculate compliance score from identified gaps.
        
        Args:
            gaps: List of compliance gaps
            framework: Compliance framework
            previous_score: Optional previous score for trend calculation
            
        Returns:
            ComplianceScore with detailed breakdown
        """
        total_controls = sum(len(req.controls) for req in framework.requirements.values())
        
        if total_controls == 0:
            total_controls = len(gaps)
        
        # Count gaps by risk level
        gaps_by_risk = {
            RiskLevel.CRITICAL: 0,
            RiskLevel.HIGH: 0,
            RiskLevel.MEDIUM: 0,
            RiskLevel.LOW: 0
        }
        
        # Count gaps by category
        gaps_by_category = {
            ControlCategory.TECHNICAL: 0,
            ControlCategory.ADMINISTRATIVE: 0,
            ControlCategory.OPERATIONAL: 0,
            ControlCategory.PHYSICAL: 0
        }
        
        weighted_penalty = 0.0
        total_weight = 0.0
        
        # Get closed/remediated gaps
        active_gaps = [g for g in gaps if g.status in [GapStatus.OPEN, GapStatus.IN_PROGRESS]]
        
        for gap in active_gaps:
            gaps_by_risk[gap.risk_level] = gaps_by_risk.get(gap.risk_level, 0) + 1
            
            # Look up control category
            category = ControlCategory.TECHNICAL
            for req in framework.requirements.values():
                if gap.control_id in req.controls:
                    category = req.controls[gap.control_id].category
                    break
            
            gaps_by_category[category] += 1
            
            # Calculate weighted penalty
            risk_weight = self.RISK_WEIGHTS.get(gap.risk_level, 1.0)
            category_weight = self.CATEGORY_WEIGHTS.get(category, 1.0)
            combined_weight = risk_weight * category_weight
            
            weighted_penalty += combined_weight
            total_weight += combined_weight
        
        # Calculate component scores
        technical_total = sum(1 for req in framework.requirements.values() 
                            for c in req.controls.values() if c.category == ControlCategory.TECHNICAL)
        admin_total = sum(1 for req in framework.requirements.values() 
                        for c in req.controls.values() if c.category == ControlCategory.ADMINISTRATIVE)
        
        technical_score = self._calculate_category_score(
            technical_total, gaps_by_category[ControlCategory.TECHNICAL]
        )
        administrative_score = self._calculate_category_score(
            admin_total, gaps_by_category[ControlCategory.ADMINISTRATIVE]
        )
        operational_score = self._calculate_category_score(
            gaps_by_category[ControlCategory.OPERATIONAL] + 
            gaps_by_category[ControlCategory.PHYSICAL],
            gaps_by_category[ControlCategory.OPERATIONAL] + 
            gaps_by_category[ControlCategory.PHYSICAL]
        )
        
        # Base raw score (percentage of compliant controls)
        compliant = total_controls - len(active_gaps)
        raw_score = (compliant / total_controls) * 100 if total_controls > 0 else 100
        
        # Weighted score adjusting for risk
        if total_weight > 0:
            weighted_factor = weighted_penalty / (total_weight + len(active_gaps))
            weighted_score = max(0, raw_score - (weighted_factor * 20))
        else:
            weighted_score = raw_score
        
        # Final score with risk penalties
        overall_score = round(weighted_score, 2)
        overall_score = max(0, min(100, overall_score))
        
        # Determine grade
        grade = get_grade_from_score(overall_score)
        
        # Calculate trend
        trend_direction = "stable"
        score_delta = 0.0
        if previous_score is not None:
            score_delta = overall_score - previous_score
            if score_delta > 5:
                trend_direction = "improving"
            elif score_delta < -5:
                trend_direction = "declining"
        
        return ComplianceScore(
            overall_score=overall_score,
            raw_score=round(raw_score, 2),
            weighted_score=round(weighted_score, 2),
            grade=grade,
            framework_id=framework.name,
            timestamp=datetime.utcnow(),
            technical_score=round(technical_score, 2),
            administrative_score=round(administrative_score, 2),
            operational_score=round(operational_score, 2),
            total_controls=total_controls,
            passed_controls=compliant,
            failed_controls=len(active_gaps),
            critical_gaps=gaps_by_risk[RiskLevel.CRITICAL],
            high_gaps=gaps_by_risk[RiskLevel.HIGH],
            medium_gaps=gaps_by_risk[RiskLevel.MEDIUM],
            low_gaps=gaps_by_risk[RiskLevel.LOW],
            previous_score=previous_score,
            score_delta=round(score_delta, 2),
            trend_direction=trend_direction
        )
    
    def _calculate_category_score(self, total: int, gaps: int) -> float:
        """Calculate score for a control category."""
        if total == 0:
            return 100.0
        compliant = total - gaps
        return (compliant / total) * 100
    
    def calculate_maturity(
        self,
        assessments: Dict[str, Dict[str, Any]],
        framework: ComplianceFramework
    ) -> Dict[str, MaturityAssessment]:
        """
        Calculate maturity assessments for compliance domains.
        
        Args:
            assessments: Dictionary of domain assessments with evidence
            framework: Compliance framework
            
        Returns:
            Dictionary of maturity assessments by domain
        """
        maturity_assessments = {}
        
        for domain, assessment in assessments.items():
            # Calculate maturity score based on evidence
            evidence_count = len(assessment.get("evidence", []))
            gaps_count = len(assessment.get("gaps", []))
            
            # Base score on evidence presence
            base_score = min(evidence_count * 0.5, 5.0)
            
            # Adjust for gaps
            gap_penalty = min(gaps_count * 0.2, 2.0)
            
            # Final maturity score (1.0 - 5.0)
            maturity_score = max(1.0, min(5.0, base_score - gap_penalty + 1.0))
            
            # Determine maturity level
            level = self._score_to_maturity_level(maturity_score)
            
            # Generate recommendations
            recommendations = self._generate_maturity_recommendations(
                level, evidence_count, gaps_count
            )
            
            maturity_assessments[domain] = MaturityAssessment(
                domain=domain,
                level=level,
                score=round(maturity_score, 2),
                evidence=assessment.get("evidence", []),
                gaps=assessment.get("gaps", []),
                recommendations=recommendations
            )
        
        return maturity_assessments
    
    def _score_to_maturity_level(self, score: float) -> MaturityLevel:
        """Convert numeric score to maturity level."""
        if score >= 4.5:
            return MaturityLevel.OPTIMIZING
        elif score >= 3.5:
            return MaturityLevel.QUANTITATIVELY_MANAGED
        elif score >= 2.5:
            return MaturityLevel.DEFINED
        elif score >= 1.5:
            return MaturityLevel.MANAGED
        else:
            return MaturityLevel.INITIAL
    
    def _generate_maturity_recommendations(
        self,
        level: MaturityLevel,
        evidence_count: int,
        gaps_count: int
    ) -> List[str]:
        """Generate recommendations for maturity improvement."""
        recommendations = []
        
        if level == MaturityLevel.INITIAL:
            recommendations.append("Establish basic documented processes for compliance")
            recommendations.append("Define roles and responsibilities")
            recommendations.append("Implement basic monitoring and logging")
        elif level == MaturityLevel.MANAGED:
            recommendations.append("Standardize compliance processes across organization")
            recommendations.append("Establish regular compliance reviews")
            recommendations.append("Document lessons learned")
        elif level == MaturityLevel.DEFINED:
            recommendations.append("Implement metrics and KPIs for compliance")
            recommendations.append("Automate compliance checks where possible")
            recommendations.append("Conduct regular maturity assessments")
        elif level == MaturityLevel.QUANTITATIVELY_MANAGED:
            recommendations.append("Optimize compliance processes using data insights")
            recommendations.append("Implement predictive compliance analytics")
            recommendations.append("Share best practices across teams")
        
        if gaps_count > 0:
            recommendations.append(f"Address {gaps_count} identified gaps")
        
        if evidence_count < 3:
            recommendations.append("Collect additional compliance evidence")
        
        return recommendations
    
    def calculate_overall_maturity(
        self,
        maturity_assessments: Dict[str, MaturityAssessment]
    ) -> Tuple[MaturityLevel, float]:
        """
        Calculate overall maturity from domain assessments.
        
        Args:
            maturity_assessments: Dictionary of maturity assessments
            
        Returns:
            Tuple of (overall_maturity_level, overall_maturity_score)
        """
        if not maturity_assessments:
            return MaturityLevel.INITIAL, 1.0
        
        scores = [ma.score for ma in maturity_assessments.values()]
        avg_score = statistics.mean(scores)
        
        # Weight by lowest maturity domain (weakest link)
        min_score = min(scores)
        
        # Overall score is weighted average with emphasis on weak areas
        overall_score = (avg_score * 0.7) + (min_score * 0.3)
        overall_level = self._score_to_maturity_level(overall_score)
        
        return overall_level, round(overall_score, 2)
    
    def generate_report(
        self,
        score: ComplianceScore,
        maturity_assessments: Dict[str, MaturityAssessment],
        framework: ComplianceFramework
    ) -> ComplianceReport:
        """
        Generate a comprehensive compliance report.
        
        Args:
            score: Compliance score
            maturity_assessments: Maturity assessments
            framework: Compliance framework
            
        Returns:
            ComplianceReport with all metrics
        """
        overall_level, overall_score = self.calculate_overall_maturity(maturity_assessments)
        
        # Generate trending data
        trending = self._calculate_trends(score)
        
        # Generate executive summary
        summary = self._generate_executive_summary(
            score, overall_level, overall_score, framework
        )
        
        return ComplianceReport(
            report_id=f"RPT-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}",
            generated_at=datetime.utcnow(),
            framework_id=framework.name,
            score=score,
            maturity=maturity_assessments,
            overall_maturity=overall_level,
            overall_maturity_score=overall_score,
            trending=trending,
            executive_summary=summary
        )
    
    def _calculate_trends(self, score: ComplianceScore) -> Dict[str, Any]:
        """Calculate trending information."""
        trending = {
            "current_score": score.overall_score,
            "grade": score.grade.letter,
            "grade_descriptor": score.grade.descriptor,
            "direction": score.trend_direction,
            "delta": score.score_delta
        }
        
        # Risk trend
        risk_score = (
            (score.critical_gaps * 4) +
            (score.high_gaps * 3) +
            (score.medium_gaps * 2) +
            (score.low_gaps * 1)
        )
        trending["risk_score"] = risk_score
        trending["risk_trend"] = "stable"
        
        return trending
    
    def _generate_executive_summary(
        self,
        score: ComplianceScore,
        maturity_level: MaturityLevel,
        maturity_score: float,
        framework: ComplianceFramework
    ) -> str:
        """Generate executive summary text."""
        summary_parts = []
        
        summary_parts.append(
            f"Compliance Assessment for {framework.name} (v{framework.version})"
        )
        
        summary_parts.append(
            f"Overall Score: {score.overall_score:.1f}% (Grade: {score.grade.letter} - {score.grade.descriptor})"
        )
        
        summary_parts.append(
            f"Maturity Level: {maturity_level.name.replace('_', ' ').title()} ({maturity_score:.1f}/5.0)"
        )
        
        summary_parts.append(
            f"Compliance Status: {score.passed_controls} of {score.total_controls} controls compliant"
        )
        
        if score.critical_gaps > 0 or score.high_gaps > 0:
            summary_parts.append(
                f"ATTENTION REQUIRED: {score.critical_gaps} critical and {score.high_gaps} high-risk gaps identified"
            )
        
        if score.trend_direction != "stable":
            direction = "improved" if score.trend_direction == "improving" else "declined"
            summary_parts.append(f"Score has {direction} by {abs(score.score_delta):.1f} points")
        
        return "\n".join(summary_parts)
    
    def compare_scores(
        self,
        score1: ComplianceScore,
        score2: ComplianceScore
    ) -> Dict[str, Any]:
        """
        Compare two compliance scores and return differences.
        
        Args:
            score1: First compliance score (baseline)
            score2: Second compliance score (current)
            
        Returns:
            Dictionary with comparison results
        """
        return {
            "overall_delta": round(score2.overall_score - score1.overall_score, 2),
            "grade_change": f"{score1.grade.letter} -> {score2.grade.letter}",
            "improved": score2.overall_score > score1.overall_score,
            "critical_gaps_delta": score2.critical_gaps - score1.critical_gaps,
            "high_gaps_delta": score2.high_gaps - score1.high_gaps,
            "technical_score_delta": round(score2.technical_score - score1.technical_score, 2),
            "administrative_score_delta": round(score2.administrative_score - score1.administrative_score, 2),
        }


# Utility functions

def calculate_risk_score(gaps: List[ComplianceGap]) -> float:
    """Calculate aggregate risk score from gaps."""
    if not gaps:
        return 0.0
    
    total_risk = sum(gap.risk_level.value for gap in gaps)
    return round(total_risk / len(gaps), 2)


def get_score_color(score: float) -> str:
    """Get color code for a score (for UI display)."""
    if score >= 90:
        return "#28a745"  # Green
    elif score >= 70:
        return "#ffc107"  # Yellow
    else:
        return "#dc3545"  # Red


def aggregate_scores(scores: List[ComplianceScore]) -> Dict[str, Any]:
    """Aggregate multiple compliance scores."""
    if not scores:
        return {}
    
    avg_score = statistics.mean(s.overall_score for s in scores)
    min_score = min(s.overall_score for s in scores)
    max_score = max(s.overall_score for s in scores)
    
    return {
        "average_score": round(avg_score, 2),
        "min_score": round(min_score, 2),
        "max_score": round(max_score, 2),
        "total_critical_gaps": sum(s.critical_gaps for s in scores),
        "total_high_gaps": sum(s.high_gaps for s in scores),
        "frameworks": list(set(s.framework_id for s in scores))
    }
