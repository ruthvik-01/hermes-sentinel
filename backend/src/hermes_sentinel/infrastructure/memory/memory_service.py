"""
Assessment Memory Service - Historical analysis, trend detection, and alerting.
"""

from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Tuple
from uuid import UUID
import statistics
import numpy as np

from hermes_sentinel.domain.entities.assessment_timeline import (
    AssessmentTimeline,
    RegressionDetection,
    PhaseEvent,
)
from hermes_sentinel.domain.value_objects.assessment_phases import (
    AssessmentPhase,
    AssessmentTimelineSnapshot,
    PhaseMetrics,
)
from hermes_sentinel.domain.repositories.assessment_timeline_repository import AssessmentTimelineRepository
from hermes_sentinel.infrastructure.memory.models import (
    AssessmentTrendModel,
    TimelineRegressionModel,
)


class AssessmentMemoryService:
    """
    Service for historical analysis, trend detection, and regression detection.
    
    This service provides:
    - Trend analysis over time
    - Regression detection comparing current vs historical baselines
    - Statistical analysis of phase durations
    - Historical benchmarking
    - Anomaly detection
    """

    def __init__(self, repository: AssessmentTimelineRepository) -> None:
        self.repository = repository

    # === Historical Data Operations ===

    async def record_timeline_snapshot(
        self,
        timeline: AssessmentTimeline
    ) -> AssessmentTimelineSnapshot:
        """Create and save a timeline snapshot."""
        snapshot = timeline.create_snapshot()
        await self.repository.save_snapshot(snapshot)

        # Record trend data
        await self._record_trend_data(timeline)

        return snapshot

    async def _record_trend_data(self, timeline: AssessmentTimeline) -> None:
        """Record trend data points for the timeline."""
        trends = []

        # Progress trend
        trends.append(AssessmentTrendModel(
            timestamp=datetime.utcnow(),
            assessment_id=timeline.assessment_id,
            metric_type="progress_percentage",
            value=timeline.calculate_progress(),
            scope_type="assessment",
            scope_id=timeline.assessment_id,
        ))

        # Phase completion trends
        for phase, instance in timeline.phases.items():
            if instance.completed_at:
                trends.append(AssessmentTrendModel(
                    timestamp=instance.completed_at,
                    assessment_id=timeline.assessment_id,
                    metric_type=f"phase_duration_{phase.value}",
                    value=instance.duration_seconds or 0,
                    scope_type="phase",
                    scope_id=None,
                    tags=[phase.value, instance.status.value],
                ))

        # Record findings count per phase
        for phase, instance in timeline.phases.items():
            findings = instance.metrics.get("findings_count", 0)
            trends.append(AssessmentTrendModel(
                timestamp=datetime.utcnow(),
                assessment_id=timeline.assessment_id,
                metric_type=f"phase_findings_{phase.value}",
                value=float(findings),
                scope_type="phase",
                scope_id=None,
            ))

        # Add all trends to session
        for trend in trends:
            await self.repository.session.add(trend)  # type: ignore

        await self.repository.session.commit()  # type: ignore

    async def get_historical_timelines(
        self,
        days: int = 30,
        limit: int = 100
    ) -> List[AssessmentTimeline]:
        """Get historical timelines within a time window."""
        start = datetime.utcnow() - timedelta(days=days)
        end = datetime.utcnow()
        return await self.repository.get_timelines_by_date_range(start, end, limit)

    async def get_timeline_snapshots(
        self,
        assessment_id: UUID,
        limit: int = 100
    ) -> List[AssessmentTimelineSnapshot]:
        """Get historical snapshots for an assessment."""
        return await self.repository.get_snapshots(assessment_id, limit)

    # === Trend Analysis ===

    async def analyze_phase_durations(
        self,
        phase: Optional[AssessmentPhase] = None,
        days: int = 30
    ) -> Dict[str, Any]:
        """
        Analyze phase duration trends over time.
        
        Returns:
            Dictionary with trend analysis including:
            - historical statistics
            - trend direction
            - anomalies detected
        """
        stats = await self.repository.get_phase_duration_statistics(phase, days)

        if stats["count"] == 0:
            return {
                "status": "no_data",
                "message": f"No data available for phase {phase.value if phase else 'all'} in last {days} days",
            }

        # Calculate trend direction
        start = datetime.utcnow() - timedelta(days=days)
        timelines = await self.repository.get_timelines_by_date_range(start, datetime.utcnow())

        # Analyze trend
        if len(timelines) >= 3:
            # Get recent durations
            recent_durations = []
            for t in timelines:
                if phase and phase in t.phases:
                    if t.phases[phase].duration_seconds:
                        recent_durations.append(t.phases[phase].duration_seconds)

            if recent_durations:
                # Simple trend analysis
                if len(recent_durations) >= 2:
                    recent_avg = statistics.mean(recent_durations[-3:]) if len(recent_durations) >= 3 else statistics.mean(recent_durations)
                    older_avg = statistics.mean(recent_durations[:len(recent_durations)//2]) if len(recent_durations) >= 2 else recent_avg

                    if recent_avg < older_avg * 0.8:
                        trend_direction = "improving"
                        trend_slope = -1
                    elif recent_avg > older_avg * 1.2:
                        trend_direction = "degrading"
                        trend_slope = 1
                    else:
                        trend_direction = "stable"
                        trend_slope = 0
                else:
                    trend_direction = "stable"
                    trend_slope = 0

                stats["trend_direction"] = trend_direction
                stats["trend_slope"] = trend_slope

        return stats

    async def calculate_trends(
        self,
        metric_type: str,
        assessment_id: Optional[UUID] = None,
        days: int = 30,
        granularity: str = "daily"
    ) -> List[Dict[str, Any]]:
        """
        Calculate trends for a specific metric.
        
        Returns:
            List of trend data points with values and timestamps
        """
        # Implementation would query AssessmentTrendModel
        # For now, return sample structure
        return []

    # === Regression Detection ===

    async def detect_phase_regressions(
        self,
        timeline: AssessmentTimeline,
        phase: AssessmentPhase,
        threshold_percentage: float = 20.0,
        historical_days: int = 30
    ) -> List[RegressionDetection]:
        """
        Detect regressions in phase duration and metrics.
        
        Args:
            timeline: Current assessment timeline
            phase: Phase to analyze
            threshold_percentage: Threshold for considering a regression significant
            historical_days: Lookback period for baseline
            
        Returns:
            List of detected regressions
        """
        regressions = []
        phase_instance = timeline.phases.get(phase)
        if not phase_instance:
            return regressions

        # Get baseline from historical data
        baseline_stats = await self.repository.get_phase_duration_statistics(
            phase, historical_days
        )

        if baseline_stats["count"] == 0:
            return regressions

        # Check duration regression
        if phase_instance.duration_seconds:
            baseline_duration = baseline_stats.get("mean", phase_instance.duration_seconds)
            deviation = ((phase_instance.duration_seconds - baseline_duration) / baseline_duration) * 100

            if abs(deviation) >= threshold_percentage and deviation > 0:
                regression = RegressionDetection(
                    metric_name=f"{phase.value}_duration",
                    baseline_value=baseline_duration,
                    current_value=phase_instance.duration_seconds,
                    deviation_percentage=deviation,
                    severity=self._calculate_regression_severity(deviation),
                    description=f"Phase {phase.value} duration exceeded baseline by {deviation:.1f}%",
                    phase=phase,
                )
                regressions.append(regression)
                timeline.add_regression(regression)
                await self.repository.save_regression(timeline.assessment_id, regression)

        return regressions

    async def detect_all_regressions(
        self,
        timeline: AssessmentTimeline,
        threshold_percentage: float = 15.0,
        historical_days: int = 30
    ) -> List[RegressionDetection]:
        """
        Detect all regressions across all phases.
        
        Returns:
            Combined list of all detected regressions
        """
        all_regressions = []

        for phase in AssessmentPhase:
            phase_regressions = await self.detect_phase_regressions(
                timeline, phase, threshold_percentage, historical_days
            )
            all_regressions.extend(phase_regressions)

        return all_regressions

    def _calculate_regression_severity(self, deviation_percentage: float) -> str:
        """Calculate severity level based on deviation percentage."""
        if abs(deviation_percentage) >= 100:
            return "critical"
        elif abs(deviation_percentage) >= 50:
            return "high"
        elif abs(deviation_percentage) >= 20:
            return "medium"
        else:
            return "low"

    async def get_active_regressions(
        self,
        assessment_id: UUID,
        min_severity: str = "medium"
    ) -> List[RegressionDetection]:
        """Get active (unacknowledged) regressions for an assessment."""
        severities = ["low", "medium", "high", "critical"]
        min_idx = severities.index(min_severity) if min_severity in severities else 0

        regressions = await self.repository.get_regressions(assessment_id, include_acknowledged=False)
        return [r for r in regressions if r.severity in severities[min_idx:]]

    async def acknowledge_regression(
        self,
        assessment_id: UUID,
        regression_id: UUID,
        user: str
    ) -> None:
        """Acknowledge a regression."""
        await self.repository.acknowledge_regression(assessment_id, regression_id, user)

    # === Anomaly Detection ===

    async def detect_anomalies(
        self,
        assessment_id: UUID,
        metric_type: str,
        threshold: float = 2.0
    ) -> List[Dict[str, Any]]:
        """
        Detect anomalies in metric values using statistical methods.
        
        Uses z-score method to identify outliers.
        
        Args:
            assessment_id: Assessment to analyze
            metric_type: Metric to check for anomalies
            threshold: Z-score threshold for anomaly detection
            
        Returns:
            List of detected anomalies
        """
        # Implementation would query historical data and calculate z-scores
        return []

    # === Benchmarking ===

    async def get_phase_benchmarks(
        self,
        target_phase: AssessmentPhase,
        days: int = 30
    ) -> Dict[str, Any]:
        """
        Get benchmarking data for a phase.
        
        Provides percentiles for comparison with historical data.
        
        Returns:
            Benchmark data including percentiles and recommendations
        """
        stats = await self.repository.get_phase_duration_statistics(target_phase, days)

        return {
            "phase": target_phase.value,
            "time_window_days": days,
            "statistics": stats,
            "benchmarks": {
                "excellent": stats.get("p25"),
                "good": stats.get("p50"),
                "acceptable": stats.get("p75"),
                "needs_improvement": stats.get("p90"),
            },
            "recommendations": self._generate_benchmark_recommendations(stats),
        }

    def _generate_benchmark_recommendations(self, stats: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on benchmark data."""
        recommendations = []

        if stats.get("count", 0) < 5:
            recommendations.append("Insufficient data for meaningful benchmarks. Run more assessments.")
            return recommendations

        cv = (stats.get("std", 0) / stats.get("mean", 1)) * 100 if stats.get("mean", 0) > 0 else 0

        if cv > 30:
            recommendations.append(
                f"High variability detected (CV: {cv:.1f}%). Consider standardizing phase execution."
            )

        return recommendations

    # === Reporting ===

    async def generate_historical_report(
        self,
        assessment_id: UUID,
        include_regressions: bool = True
    ) -> Dict[str, Any]:
        """
        Generate a comprehensive historical report for an assessment.
        
        Returns:
            Dictionary containing:
            - Timeline snapshots
            - Trend analysis
            - Regressions detected
            - Benchmarks
        """
        report = {
            "assessment_id": str(assessment_id),
            "generated_at": datetime.utcnow().isoformat(),
        }

        # Get timeline
        timeline = await self.repository.get_by_assessment_id(assessment_id)
        if not timeline:
            report["error"] = "Timeline not found"
            return report

        # Timeline snapshots
        report["timeline_data"] = timeline.to_dict()

        # Historical snapshots
        snapshots = await self.get_timeline_snapshots(assessment_id, limit=50)
        report["historical_snapshots"] = [s.to_dict() for s in snapshots]

        # Phase analytics
        phase_analytics = {}
        for phase in AssessmentPhase:
            phase_analytics[phase.value] = await self.get_phase_benchmarks(phase)
        report["phase_analytics"] = phase_analytics

        # Regressions
        if include_regressions:
            regressions = await self.repository.get_regressions(assessment_id, include_acknowledged=True)
            report["regressions"] = {
                "total": len(regressions),
                "active": len([r for r in regressions if not r.is_acknowledged]),
                "acknowledged": len([r for r in regressions if r.is_acknowledged]),
                "by_severity": {
                    "critical": len([r for r in regressions if r.severity == "critical"]),
                    "high": len([r for r in regressions if r.severity == "high"]),
                    "medium": len([r for r in regressions if r.severity == "medium"]),
                    "low": len([r for r in regressions if r.severity == "low"]),
                },
                "details": [r.to_dict() for r in regressions],
            }

        return report

    async def compare_assessments(
        self,
        assessment_id_1: UUID,
        assessment_id_2: UUID
    ) -> Dict[str, Any]:
        """
        Compare two assessments side-by-side.
        
        Returns:
            Comparison report with differences highlighted
        """
        timeline_1 = await self.repository.get_by_assessment_id(assessment_id_1)
        timeline_2 = await self.repository.get_by_assessment_id(assessment_id_2)

        if not timeline_1 or not timeline_2:
            return {"error": "One or both assessments not found"}

        comparison = {
            "assessment_1_id": str(assessment_id_1),
            "assessment_2_id": str(assessment_id_2),
            "compared_at": datetime.utcnow().isoformat(),
            "total_duration": {
                "assessment_1": timeline_1.get_total_duration(),
                "assessment_2": timeline_2.get_total_duration(),
                "difference": timeline_1.get_total_duration() - timeline_2.get_total_duration(),
            },
            "phase_comparison": {},
        }

        for phase in AssessmentPhase:
            phase_1 = timeline_1.phases.get(phase)
            phase_2 = timeline_2.phases.get(phase)

            comparison["phase_comparison"][phase.value] = {
                "status_1": phase_1.status.value if phase_1 else None,
                "status_2": phase_2.status.value if phase_2 else None,
                "duration_1": phase_1.duration_seconds if phase_1 else None,
                "duration_2": phase_2.duration_seconds if phase_2 else None,
            }

        return comparison
