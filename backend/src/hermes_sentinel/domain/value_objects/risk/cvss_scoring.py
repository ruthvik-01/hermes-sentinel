"""CVSS Scoring value objects for Risk Intelligence Engine."""

from dataclasses import dataclass
from typing import Optional, Dict, Any
from enum import Enum
import re


class CVSSVersion(str, Enum):
    """CVSS version enumeration."""
    v2_0 = "2.0"
    v3_0 = "3.0"
    v3_1 = "3.1"


class AttackVector(str, Enum):
    """CVSS Attack Vector values."""
    NETWORK = "N"
    ADJACENT = "A"
    LOCAL = "L"
    PHYSICAL = "P"


class AttackComplexity(str, Enum):
    """CVSS Attack Complexity values."""
    LOW = "L"
    HIGH = "H"


class PrivilegesRequired(str, Enum):
    """CVSS Privileges Required values."""
    NONE = "N"
    LOW = "L"
    HIGH = "H"


class UserInteraction(str, Enum):
    """CVSS User Interaction values."""
    NONE = "N"
    REQUIRED = "R"


class Scope(str, Enum):
    """CVSS Scope values."""
    UNCHANGED = "U"
    CHANGED = "C"


class Impact(str, Enum):
    """CVSS Impact values."""
    NONE = "N"
    LOW = "L"
    HIGH = "H"


@dataclass(frozen=True)
class CVSSVector:
    """CVSS v3.1 vector string parser and calculator."""
    version: CVSSVersion
    attack_vector: AttackVector
    attack_complexity: AttackComplexity
    privileges_required: PrivilegesRequired
    user_interaction: UserInteraction
    scope: Scope
    confidentiality_impact: Impact
    integrity_impact: Impact
    availability_impact: Impact
    
    # Temporal metrics (optional)
    exploit_code_maturity: Optional[str] = None
    remediation_level: Optional[str] = None
    report_confidence: Optional[str] = None
    
    @classmethod
    def from_string(cls, vector_string: str) -> "CVSSVector":
        """Parse CVSS v3.1 vector string.
        
        Example: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
        """
        if not vector_string.startswith("CVSS:"):
            raise ValueError("Invalid CVSS vector string")
        
        parts = {}
        for part in vector_string.split("/")[1:]:
            if ":" in part:
                key, value = part.split(":")
                parts[key] = value
        
        return cls(
            version=CVSSVersion.v3_1 if "3.1" in vector_string else CVSSVersion.v3_0,
            attack_vector=AttackVector(parts.get("AV", "N")),
            attack_complexity=AttackComplexity(parts.get("AC", "L")),
            privileges_required=PrivilegesRequired(parts.get("PR", "N")),
            user_interaction=UserInteraction(parts.get("UI", "N")),
            scope=Scope(parts.get("S", "U")),
            confidentiality_impact=Impact(parts.get("C", "N")),
            integrity_impact=Impact(parts.get("I", "N")),
            availability_impact=Impact(parts.get("A", "N"))
        )
    
    def to_string(self) -> str:
        """Convert back to CVSS vector string."""
        parts = [
            f"CVSS:{self.version.value}",
            f"AV:{self.attack_vector.value}",
            f"AC:{self.attack_complexity.value}",
            f"PR:{self.privileges_required.value}",
            f"UI:{self.user_interaction.value}",
            f"S:{self.scope.value}",
            f"C:{self.confidentiality_impact.value}",
            f"I:{self.integrity_impact.value}",
            f"A:{self.availability_impact.value}"
        ]
        return "/".join(parts)
    
    def calculate_score(self) -> float:
        """Calculate CVSS Base Score v3.1."""
        # Map values to numerical scores
        av_scores = {AttackVector.NETWORK: 0.85, AttackVector.ADJACENT: 0.62,
                    AttackVector.LOCAL: 0.55, AttackVector.PHYSICAL: 0.2}
        ac_scores = {AttackComplexity.LOW: 0.77, AttackComplexity.HIGH: 0.44}
        
        pr_scores_scope = {
            PrivilegesRequired.NONE: 0.85,
            PrivilegesRequired.LOW: 0.68,
            PrivilegesRequired.HIGH: 0.5
        }
        pr_scores_changed = {
            PrivilegesRequired.NONE: 0.85,
            PrivilegesRequired.LOW: 0.62,
            PrivilegesRequired.HIGH: 0.27
        }
        
        ui_scores = {UserInteraction.NONE: 0.85, UserInteraction.REQUIRED: 0.62}
        impact_scores = {Impact.NONE: 0, Impact.LOW: 0.22, Impact.HIGH: 0.56}
        
        # Calculate Impact Sub-Score (ISS)
        iss = 1 - ((1 - impact_scores[self.confidentiality_impact]) * \
                   (1 - impact_scores[self.integrity_impact]) * \
                   (1 - impact_scores[self.availability_impact]))
        
        # Calculate Impact
        if self.scope == Scope.UNCHANGED:
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * pow(iss - 0.02, 15)
        
        # Calculate Exploitability
        if self.scope == Scope.UNCHANGED:
            pr_score = pr_scores_scope[self.privileges_required]
        else:
            pr_score = pr_scores_changed[self.privileges_required]
        
        exploitability = 8.22 * av_scores[self.attack_vector] * \
                        ac_scores[self.attack_complexity] * pr_score * \
                        ui_scores[self.user_interaction]
        
        # Calculate Base Score
        if impact <= 0:
            base_score = 0.0
        else:
            if self.scope == Scope.UNCHANGED:
                base_score = min(impact + exploitability, 10.0)
            else:
                base_score = min(1.08 * (impact + exploitability), 10.0)
        
        return round(base_score, 1)


@dataclass(frozen=True)
class EPSSScore:
    """Exploit Prediction Scoring System score."""
    cve_id: str
    epss_score: float  # 0.0 to 1.0 (probability of exploitation)
    percentile: float  # Percentile rank
    date: str  # Score date YYYY-MM-DD
    
    def __post_init__(self):
        if not 0.0 <= self.epss_score <= 1.0:
            raise ValueError(f"EPSS score must be between 0.0 and 1.0")
        if not 0.0 <= self.percentile <= 1.0:
            raise ValueError(f"EPSS percentile must be between 0.0 and 1.0")
    
    @property
    def exploitation_likelihood(self) -> str:
        """Human-readable exploitation likelihood."""
        if self.epss_score >= 0.5:
            return "very_high"
        elif self.epss_score >= 0.2:
            return "high"
        elif self.epss_score >= 0.05:
            return "medium"
        elif self.epss_score >= 0.01:
            return "low"
        return "very_low"


@dataclass(frozen=True)
class CompositeRiskScore:
    """Combined vulnerability score using CVSS + EPSS."""
    cvss_score: float
    epss_score: float
    combined_score: float
    
    @classmethod
    def calculate(cls, cvss_score: float, epss_score: float, 
                  cvss_weight: float = 0.6, epss_weight: float = 0.4) -> "CompositeRiskScore":
        """
        Calculate composite risk score.
        
        CVSS (0-10) and EPSS (0-1) are combined to give holistic view:
        - High CVSS + High EPSS = Critical priority
        - Low CVSS + High EPSS = Monitor closely (active exploitation)
        - High CVSS + Low EPSS = Patch when possible
        """
        # Normalize CVSS to 0-1 scale
        normalized_cvss = cvss_score / 10.0
        
        # Weighted combination
        combined = (normalized_cvss * cvss_weight) + (epss_score * epss_weight)
        
        # Scale back to 0-10
        return cls(
            cvss_score=cvss_score,
            epss_score=epss_score,
            combined_score=round(combined * 10, 2)
        )