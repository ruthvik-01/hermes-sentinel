"""Compliance scoring and maturity assessment."""

from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from .gap_analyzer import GapAnalysisResult, ComplianceGap


class MaturityLevel(Enum):
    """Compliance maturity levels."""
    INITIAL = 1
    MANAGED = 2
    DEFINED = 3
    QUANTITATIVELY_MANAGED = 4
    OPTIMIZING = 5


@dataclass
class CapabilityScore:
    """Score for a specific capability."""
    name: str
    score: int
    max_score: int
    evidence_count: int
    gaps_count: int
    
    @property
    def percentage(self) -> float:
        """Score as percentage."""
        if self.max_score == 0:
            return 0.0
        return (self.score / self.max_score) * 100


@dataclass
class ComplianceScore:
    """Overall compliance score."""
    framework_id: str
    score: int
    max_score: int
    percentage: float
    maturity_level: str
    critical_gaps: int
    high_gaps: int
    gaps_resolved: int
    total_controls: int
    controls_compliant: int
    calculated_at: datetime
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "framework_id": self.framework_id,
            "score": self.score,
            "max_score": self.max_score,
            "percentage": round(self.percentage, 2),
            "maturity_level": self.maturity_level,
            "critical_gaps": self.critical_gaps,
            "high_gaps": self.high_gaps,
            "gaps_resolved": self.gaps_resolved,
            "total_controls": self.total_controls,
            "controls_compliant": self.controls_compliant,
            "calculated_at": self.calculated_at.isoformat()
        }


class ComplianceScorer:
    """Calculate compliance scores."""
    
    # Weights for different severity gaps
    SEVERITY_WEIGHTS = {
        "critical": 10,
        "high": 5,
        "medium": 2,
        "low": 1
    }
    
    # Maturity level thresholds
    MATURITY_THRESHOLDS = {
        MaturityLevel.OPTIMIZING: 95,
        MaturityLevel.QUANTITATIVELY_MANAGED: 85,
        MaturityLevel.DEFINED: 70,
        MaturityLevel.MANAGED: 50,
        MaturityLevel.INITIAL: 0
    }
    
    def __init__(self):
        self.scores: Dict[str, ComplianceScore] = {}
    
    def calculate_score(self, analysis: GapAnalysisResult) -> ComplianceScore:
        """
        Calculate compliance score from gap analysis.
        
        Args:
            analysis: Gap analysis result
            
        Returns:
            ComplianceScore
        """
        # Base score is number of compliant controls
        compliant = analysis.compliant_controls
        total = analysis.total_controls
        
        # Calculate penalty for gaps
        penalty = 0
        critical_gaps = 0
        high_gaps = 0
        
        for gap in analysis.gaps:
            weight = self.SEVERITY_WEIGHTS.get(gap.severity.value, 1)
            penalty += weight
            
            if gap.severity.value == "critical":
                critical_gaps += 1
            elif gap.severity.value == "high":
                high_gaps += 1
        
        # Calculate final score
        max_score = total * 10  # Each control worth up to 10 points
        raw_score = (compliant * 10) - penalty
        score = max(0, raw_score)  # Don't go below zero
        
        # Calculate percentage
        percentage = (score / max_score) * 100 if max_score > 0 else 0.0
        
        # Determine maturity level
        maturity = self._determine_maturity(percentage, critical_gaps)
        
        # Count resolved gaps
        gaps_resolved = sum(1 for g in analysis.gaps if g.status.value == "resolved")
        
        compliance_score = ComplianceScore(
            framework_id=analysis.framework_id,
            score=score,
            max_score=max_score,
            percentage=percentage,
            maturity_level=maturity,
            critical_gaps=critical_gaps,
            high_gaps=high_gaps,
            gaps_resolved=gaps_resolved,
            total_controls=total,
            controls_compliant=compliant,
            calculated_at=datetime.utcnow()
        )
        
        self.scores[analysis.framework_id] = compliance_score
        
        return compliance_score
    
    def _determine_maturity(self, percentage: float, critical_gaps: int) -> str:
        """Determine maturity level."""
        # Cannot be above MANAGED with critical gaps
        if critical_gaps > 0:
            if percentage < 50:
                return "initial"
            return "managed"
        
        for level, threshold in sorted(
            self.MATURITY_THRESHOLDS.items(), 
            key=lambda x: x[1], 
            reverse=True
        ):
            if percentage >= threshold:
                return level.name.lower().replace("_", "-")
        
        return "initial"
    
    def calculate_maturity(self,
                          assessments: List[GapAnalysisResult],
                          months_of_history: int = 12) -> Dict[str, Any]:
        """
        Calculate maturity trends over time.
        
        Args:
            assessments: Historical assessments ordered by date
            months_of_history: Number of months to analyze
            
        Returns:
            Maturity assessment report
        """
        if not assessments:
            return {
                "current_maturity": "not-assessed",
                "trend": "stable",
                "improvement_rate": 0.0
            }
        
        # Current maturity
        latest = assessments[-1]
        current_score = self.calculate_score(latest)
        current_maturity = current_score.maturity_level
        
        # Calculate trend
        if len(assessments) < 2:
            trend = "stable"
            improvement_rate = 0.0
        else:
            first = assessments[0]
            first_score = self.calculate_score(first)
            
            score_change = current_score.percentage - first_score.percentage
            
            # Determine trend
            if score_change > 10:
                trend = "improving-significantly"
            elif score_change > 5:
                trend = "improving"
            elif score_change > -5:
                trend = "stable"
            elif score_change > -10:
                trend = "declining"
            else:
                trend = "declining-significantly"
            
            # Calculate improvement rate
            months = months_of_history
            improvement_rate = score_change / months if months > 0 else 0.0
        
        # Gap trend
        gap_trend = self._analyze_gap_trend(assessments)
        
        # Maturity roadmap
        roadmap = self._generate_maturity_roadmap(
            current_maturity, 
            current_score.critical_gaps,
            current_score.high_gaps
        )
        
        return {
            "current_maturity": current_maturity,
            "current_score": current_score.percentage,
            "trend": trend,
            "improvement_rate_per_month": round(improvement_rate, 2),
            "gap_trend": gap_trend,
            "assessments_analyzed": len(assessments),
            "maturity_roadmap": roadmap
        }
    
    def _analyze_gap_trend(self, 
                          assessments: List[GapAnalysisResult]) -> Dict[str, Any]:
        """Analyze how gaps have changed over time."""
        if len(assessments) < 2:
            return {
                "trend": "not-enough-data",
                "critical_gaps_change": 0,
                "high_gaps_change": 0
            }
        
        first = assessments[0]
        latest = assessments[-1]
        
        first_critical = sum(1 for g in first.gaps 
                           if g.severity.value == "critical")
        first_high = sum(1 for g in first.gaps 
                        if g.severity.value == "high")
        latest_critical = sum(1 for g in latest.gaps 
                              if g.severity.value == "critical")
        latest_high = sum(1 for g in latest.gaps 
                         if g.severity.value == "high")
        
        critical_change = first_critical - latest_critical
        high_change = first_high - latest_high
        
        if critical_change > 0:
            trend = "critical-gaps-reduced"
        elif critical_change < 0:
            trend = "critical-gaps-increased"
        elif high_change > 0:
            trend = "high-gaps-reduced"
        elif high_change < 0:
            trend = "high-gaps-increased"
        else:
            trend = "stable"
        
        return {
            "trend": trend,
            "critical_gaps_change": critical_change,
            "high_gaps_change": high_change,
            "total_gap_reduction": (len(first.gaps) - len(latest.gaps))
        }
    
    def _generate_maturity_roadmap(self,
                                 current_maturity: str,
                                 critical_gaps: int,
                                 high_gaps: int) -> List[Dict[str, Any]]:
        """Generate roadmap to next maturity level."""
        roadmap = []
        
        # Immediate actions
        if critical_gaps > 0:
            roadmap.append({
                "phase": "immediate",
                "priority": 1,
                "action": f"Resolve {critical_gaps} critical gap(s)",
                "estimated_effort_days": critical_gaps * 5
            })
        
        if high_gaps > 0:
            roadmap.append({
                "phase": "short-term",
                "priority": 2,
                "action": f"Address {high_gaps} high priority gap(s)",
                "estimated_effort_days": high_gaps * 2
            })
        
        # Maturity progression
        maturity_order = ["initial", "managed", "defined", 
                         "quantitatively-managed", "optimizing"]
        
        if current_maturity in maturity_order:
            idx = maturity_order.index(current_maturity)
            if idx < len(maturity_order) - 1:
                next_level = maturity_order[idx + 1]
                roadmap.append({
                    "phase": "medium-term",
                    "priority": 3,
                    "action": f"Achieve {next_level} maturity level",
                    "estimated_effort_days": 30
                })
        
        return roadmap
    
    def get_grade(self, percentage: float) -> str:
        """Get letter grade for compliance score."""
        if percentage < 50:
            return "F"
        elif percentage < 60:
            return "D"
        elif percentage < 70:
            return "C"
        elif percentage < 80:
            return "B-"
        elif percentage < 85:
            return "B"
        elif percentage < 90:
            return "B+"
        elif percentage < 95:
            return "A-"
        else:
            return "A"
    
    def generate_executive_summary(self, 
                                  framework_id: str) -> Dict[str, Any]:
        """Generate executive summary for a framework."""
        if framework_id not in self.scores:
            raise ValueError(f"No score calculated for {framework_id}")
        
        score = self.scores[framework_id]
        
        return {
            "framework": framework_id,
            "score": score.percentage,
            "grade": self.get_grade(score.percentage),
            "maturity_level": score.maturity_level,
            "critical_issues": score.critical_gaps,
            "requires_immediate_attention": score.critical_gaps > 0,
            "summary": self._generate_summary_text(score),
            "recommendations": self._generate_recommendations(score)
        }
    
    def _generate_summary_text(self, score: ComplianceScore) -> str:
        """Generate human-readable summary."""
        if score.percentage >= 95:
            return (f"Excellent compliance posture with {score.controls_compliant}/{score.total_controls} "
                   f"controls compliant. Only {score.critical_gaps} critical gaps remain.")
        elif score.percentage >= 85:
            return (f"Good compliance level with {score.controls_compliant}/{score.total_controls} "
                   f"controls compliant. Address {score.critical_gaps} critical gaps to reach excellence.")
        elif score.percentage >= 70:
            return (f"Fair compliance with {score.controls_compliant}/{score.total_controls} "
                   f"controls compliant. Significant effort needed to reach industry standard.")
        else:
            return (f"Compliance requires immediate attention. Only {score.controls_compliant}/{score.total_controls} "
                   f"controls compliant. {score.critical_gaps} critical gaps need remediation.")
    
    def _generate_recommendations(self, score: ComplianceScore) -> List[str]:
        """Generate recommendations based on score."""
        recs = []
        
        if score.critical_gaps > 0:
            recs.append(f"IMMEDIATE: Address {score.critical_gaps} critical compliance gaps")
        
        if score.high_gaps > 0:
            recs.append(f"PRIORITY: Remediate {score.high_gaps} high-priority gaps")
        
        if score.percentage < 70:
            recs.append("Establish compliance improvement program with dedicated resources")
        elif score.percentage < 85:
            recs.append("Continue compliance enhancement to reach industry-leading levels")
        else:
            recs.append("Maintain current compliance posture and optimize processes")
        
        return recs