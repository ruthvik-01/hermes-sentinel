"""Risk Level value objects for the Risk Intelligence Engine."""

from enum import Enum, auto
from dataclasses import dataclass
from typing import Optional


class RiskSeverity(str, Enum):
    """Risk severity levels aligned with industry standards."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(frozen=True)
class RiskLevel:
    """Immutable risk level with scoring thresholds."""
    severity: RiskSeverity
    score: float  # 0.0 to 10.0
    
    def __post_init__(self):
        if not 0.0 <= self.score <= 10.0:
            raise ValueError(f"Risk score must be between 0.0 and 10.0, got {self.score}")
    
    @classmethod
    def from_cvss(cls, cvss_score: float) -> "RiskLevel":
        """Create RiskLevel from CVSS score."""
        if cvss_score >= 9.0:
            return cls(RiskSeverity.CRITICAL, cvss_score)
        elif cvss_score >= 7.0:
            return cls(RiskSeverity.HIGH, cvss_score)
        elif cvss_score >= 4.0:
            return cls(RiskSeverity.MEDIUM, cvss_score)
        elif cvss_score >= 0.1:
            return cls(RiskSeverity.LOW, cvss_score)
        else:
            return cls(RiskSeverity.INFO, 0.0)
    
    @classmethod
    def from_dread(cls, damage: int, reproducibility: int, exploitability: int, 
                   affected_users: int, discoverability: int) -> "RiskLevel":
        """Calculate risk from DREAD scoring (1-10 each)."""
        dread_score = (damage + reproducibility + exploitability + 
                      affected_users + discoverability) / 5.0
        return cls.from_cvss(dread_score)
    
    def __str__(self) -> str:
        return f"{self.severity.value.upper()} ({self.score:.1f})"
    
    def __lt__(self, other: "RiskLevel") -> bool:
        severity_order = {
            RiskSeverity.INFO: 0,
            RiskSeverity.LOW: 1,
            RiskSeverity.MEDIUM: 2,
            RiskSeverity.HIGH: 3,
            RiskSeverity.CRITICAL: 4
        }
        if severity_order[self.severity] != severity_order[other.severity]:
            return severity_order[self.severity] < severity_order[other.severity]
        return self.score < other.score
    
    def __gt__(self, other: "RiskLevel") -> bool:
        return other < self


@dataclass(frozen=True)
class RiskThresholds:
    """Configurable risk thresholds for organization."""
    critical_threshold: float = 9.0
    high_threshold: float = 7.0
    medium_threshold: float = 4.0
    low_threshold: float = 0.1
    
    def classify(self, score: float) -> RiskSeverity:
        """Classify score into severity."""
        if score >= self.critical_threshold:
            return RiskSeverity.CRITICAL
        elif score >= self.high_threshold:
            return RiskSeverity.HIGH
        elif score >= self.medium_threshold:
            return RiskSeverity.MEDIUM
        elif score >= self.low_threshold:
            return RiskSeverity.LOW
        return RiskSeverity.INFO