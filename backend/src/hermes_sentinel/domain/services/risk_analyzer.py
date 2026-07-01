"""
Domain Services - Business logic that doesn't fit in entities.
"""

from typing import List

from ..entities.assessment import Assessment, Finding, SeverityLevel, Team


class RiskAnalyzer:
    """Analyzes and calculates risk scores."""

    SEVERITY_WEIGHTS = {
        SeverityLevel.CRITICAL: 100,
        SeverityLevel.HIGH: 75,
        SeverityLevel.MEDIUM: 50,
        SeverityLevel.LOW: 25,
        SeverityLevel.INFO: 10,
    }

    def calculate_finding_risk(self, finding: Finding) -> int:
        """Calculate individual finding risk score."""
        base_weight = self.SEVERITY_WEIGHTS.get(finding.severity, 0)
        return int(base_weight * finding.confidence)

    def calculate_assessment_risk(self, assessment: Assessment) -> int:
        """Calculate overall assessment risk score."""
        if not assessment.findings:
            return 0

        total_risk = sum(self.calculate_finding_risk(f) for f in assessment.findings)
        return min(total_risk, 100)

    def calculate_security_score(self, assessment: Assessment) -> int:
        """Calculate security score (inverse of risk, 0-100)."""
        risk = self.calculate_assessment_risk(assessment)
        return max(0, 100 - risk)

    def get_risk_trend(self, assessments: List[Assessment]) -> dict:
        """Calculate risk trend across multiple assessments."""
        if not assessments:
            return {"trend": "stable", "change_percent": 0}

        scores = [self.calculate_security_score(a) for a in assessments]
        if len(scores) < 2:
            return {"trend": "stable", "change_percent": 0}

        current_avg = sum(scores[-5:]) / min(len(scores), 5)
        previous_avg = sum(scores[:-5]) / max(len(scores) - 5, 1) if len(scores) > 5 else scores[0]

        change = ((current_avg - previous_avg) / previous_avg) * 100 if previous_avg else 0

        if change > 5:
            trend = "improving"
        elif change < -5:
            trend = "degrading"
        else:
            trend = "stable"

        return {"trend": trend, "change_percent": round(change, 2)}


class TeamAssigner:
    """Assigns findings to appropriate teams."""

    CATEGORIES = {
        "sql_injection": Team.BACKEND,
        "xss": Team.FRONTEND,
        "cors": Team.BACKEND,
        "jwt_vulnerability": Team.API,
        "rate_limiting": Team.API,
        "database_exposure": Team.DATABASE,
        "iam_policy": Team.CLOUD,
        "security_group": Team.CLOUD,
        "docker_security": Team.DEVOPS,
        "ci_cd_vulnerability": Team.DEVOPS,
        "authentication": Team.BACKEND,
        "authorization": Team.BACKEND,
        "sensitive_data_exposure": Team.SECURITY,
    }

    def assign_team(self, finding_type: str) -> Team:
        """Assign a team based on finding type."""
        return self.CATEGORIES.get(finding_type, Team.SECURITY)

    def get_team_workload(self, team: Team, findings: List[Finding]) -> dict:
        """Calculate workload metrics for a team."""
        team_findings = [f for f in findings if f.affected_team == team]

        return {
            "total": len(team_findings),
            "critical": len([f for f in team_findings if f.severity == SeverityLevel.CRITICAL]),
            "high": len([f for f in team_findings if f.severity == SeverityLevel.HIGH]),
            "medium": len([f for f in team_findings if f.severity == SeverityLevel.MEDIUM]),
            "low": len([f for f in team_findings if f.severity == SeverityLevel.LOW]),
            "estimated_hours": self._estimate_hours(team_findings),
        }

    def _estimate_hours(self, findings: List[Finding]) -> int:
        """Estimate hours needed to fix findings."""
        hours = 0
        for finding in findings:
            if finding.recommendation:
                # Parse "2 hours", "1 day", etc.
                time_str = finding.recommendation.estimated_time.lower()
                if "hour" in time_str:
                    hours += int(time_str.split()[0])
                elif "day" in time_str:
                    hours += int(time_str.split()[0]) * 8
        return hours


class DuplicateDetector:
    """Detects duplicate findings."""

    def find_duplicates(self, findings: List[Finding]) -> List[tuple]:
        """Return list of duplicate finding ID pairs."""
        duplicates = []
        for i, f1 in enumerate(findings):
            for f2 in findings[i + 1 :]:
                if self._is_duplicate(f1, f2):
                    duplicates.append((f1.id, f2.id))
        return duplicates

    def _is_duplicate(self, f1: Finding, f2: Finding) -> bool:
        """Check if two findings are duplicates."""
        # Same type, similar title, similar evidence
        if f1.finding_type != f2.finding_type:
            return False

        # Simple string similarity (can be enhanced with fuzzy matching)
        return f1.title.lower() == f2.title.lower()
