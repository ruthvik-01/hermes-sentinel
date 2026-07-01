"""Report Generator - Core report generation service."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from uuid import UUID, uuid4

from .templates import (
    ExecutiveReportTemplate,
    TechnicalReportTemplate,
    ReportTemplate,
)
from .export_handlers import PDFExportHandler, HTMLExportHandler, DOCXExportHandler
from ...domain.entities.assessment import Assessment, Finding, SeverityLevel


class ReportType(str, Enum):
    """Types of reports available."""
    EXECUTIVE = "executive"
    TECHNICAL = "technical"
    COMPLIANCE = "compliance"
    RISK_REGISTER = "risk_register"
    FINDINGS_DETAIL = "findings_detail"
    FULL_ASSESSMENT = "full_assessment"


class ReportFormat(str, Enum):
    """Available export formats."""
    PDF = "pdf"
    HTML = "html"
    DOCX = "docx"
    MARKDOWN = "markdown"
    JSON = "json"


@dataclass
class BrandingConfig:
    """Custom branding configuration for reports."""
    company_name: str = "Hermes Sentinel Security"
    logo_path: Optional[str] = None
    logo_data: Optional[str] = None  # Base64 encoded logo
    primary_color: str = "#1E40AF"  # Blue
    secondary_color: str = "#64748B"  # Slate
    accent_color: str = "#10B981"  # Green
    header_text: Optional[str] = None
    footer_text: str = "© {year} Confidential Security Assessment Report"
    disclaimer: str = (
        "This report contains confidential security information. Authorized recipients only."
    )
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "company_name": self.company_name,
            "logo_path": self.logo_path,
            "logo_data": self.logo_data,
            "primary_color": self.primary_color,
            "secondary_color": self.secondary_color,
            "accent_color": self.accent_color,
            "header_text": self.header_text,
            "footer_text": self.footer_text.format(year=datetime.utcnow().year),
            "disclaimer": self.disclaimer,
        }


@dataclass
class ReportSection:
    """Individual report section configuration."""
    section_type: str  # findings, risks, executive_summary, etc.
    title: str
    enabled: bool = True
    order: int = 0
    include_evidence: bool = True
    include_screenshots: bool = True
    custom_content: Optional[str] = None
    max_items: Optional[int] = None  # Limit number of items shown


@dataclass
class ReportConfig:
    """Configuration for report generation."""
    report_type: ReportType = ReportType.TECHNICAL
    title: Optional[str] = None
    subtitle: Optional[str] = None
    do_score_obfuscation: bool = False  # Hide specific scores in executive view
    branding: BrandingConfig = field(default_factory=BrandingConfig)
    sections: List[ReportSection] = field(default_factory=list)
    include_appendices: bool = True
    language: str = "en"
    classification_level: str = "confidential"  # public, internal, confidential, secret
    
    def __post_init__(self):
        if not self.sections:
            self.sections = self._get_default_sections()
    
    def _get_default_sections(self) -> List[ReportSection]:
        """Get default sections based on report type."""
        if self.report_type == ReportType.EXECUTIVE:
            return [
                ReportSection("executive_summary", "Executive Summary", order=1, include_evidence=False),
                ReportSection("risk_overview", "Risk Overview", order=2, include_evidence=False),
                ReportSection("key_findings", "Key Findings", order=3, max_items=10),
                ReportSection("recommendations", "Recommendations", order=4, include_evidence=False),
                ReportSection("next_steps", "Next Steps", order=5, include_evidence=False),
            ]
        elif self.report_type == ReportType.TECHNICAL:
            return [
                ReportSection("executive_summary", "Summary", order=1),
                ReportSection("methodology", "Methodology", order=2, include_evidence=False),
                ReportSection("findings", "Detailed Findings", order=3, include_evidence=True),
                ReportSection("risks", "Risk Analysis", order=4, include_evidence=False),
                ReportSection("evidence", "Evidence Documentation", order=5, include_evidence=True),
                ReportSection("recommendations", "Remediation Recommendations", order=6),
            ]
        elif self.report_type == ReportType.RISK_REGISTER:
            return [
                ReportSection("risk_summary", "Risk Summary", order=1, include_evidence=False),
                ReportSection("risk_matrix", "Risk Matrix Visualization", order=2, include_evidence=False),
                ReportSection("risk_details", "Detailed Risk Register", order=3, include_evidence=False),
                ReportSection("treatment_plan", "Risk Treatment Plan", order=4, include_evidence=False),
            ]
        return []


@dataclass
class GeneratedReport:
    """Generated report result."""
    id: UUID = field(default_factory=uuid4)
    assessment_id: Optional[UUID] = None
    report_type: ReportType = ReportType.TECHNICAL
    format: ReportFormat = ReportFormat.PDF
    title: str = ""
    content: Union[str, bytes] = field(default_factory=str)
    metadata: Dict[str, Any] = field(default_factory=dict)
    file_path: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    file_size_bytes: int = 0
    generated_by: str = ""
    
    @property
    def is_binary(self) -> bool:
        """Check if report content is binary."""
        return isinstance(self.content, bytes)
    
    def get_download_filename(self) -> str:
        """Get filename for download."""
        timestamp = self.created_at.strftime("%Y%m%d")
        safe_title = self.title.replace(" ", "_").lower()[:50]
        return f"{safe_title}_{timestamp}.{self.format.value}"


class ReportGenerator:
    """
    Main report generation service.
    
    Coordinates templates, export handlers, and AI insights
    to create comprehensive security assessment reports.
    """
    
    def __init__(self, ai_service: Optional[Any] = None):
        """
        Initialize report generator.
        
        Args:
            ai_service: Optional AI service for generating insights
        """
        self.ai_service = ai_service
        self._export_handlers = {
            ReportFormat.PDF: PDFExportHandler(),
            ReportFormat.HTML: HTMLExportHandler(),
            ReportFormat.DOCX: DOCXExportHandler(),
            ReportFormat.MARKDOWN: None,  # Direct conversion
            ReportFormat.JSON: None,  # Direct conversion
        }
    
    async def generate_report(
        self,
        assessment: Assessment,
        config: ReportConfig,
        format: ReportFormat,
        generated_by: str = "system",
    ) -> GeneratedReport:
        """
        Generate a complete report.
        
        Args:
            assessment: Assessment to report on
            config: Report configuration
            format: Output format
            generated_by: User/system generating the report
            
        Returns:
            Generated report
        """
        # Get template based on report type
        template = self._get_template(config.report_type)
        
        # Collect all report data
        report_data = await self._collect_report_data(assessment, config)
        
        # Generate AI insights if available
        if self.ai_service and config.report_type == ReportType.EXECUTIVE:
            report_data["ai_insights"] = await self._generate_ai_insights(
                assessment, report_data
            )
        
        # Render template to intermediate format
        rendered = template.render(report_data, config)
        
        # Export to desired format
        if format == ReportFormat.JSON:
            content = json.dumps(report_data, indent=2, default=str)
        elif format == ReportFormat.MARKDOWN:
            content = self._convert_to_markdown(report_data, config)
        else:
            handler = self._export_handlers.get(format)
            if handler:
                content = await handler.export(rendered, config, report_data)
            else:
                content = json.dumps(report_data, indent=2, default=str)
        
        return GeneratedReport(
            assessment_id=assessment.id,
            report_type=config.report_type,
            format=format,
            title=config.title or f"Security Assessment Report - {assessment.name}",
            content=content,
            metadata={
                "assessment_name": assessment.name,
                "target": assessment.target,
                "findings_count": len(assessment.findings),
                "security_score": assessment.calculate_security_score(),
                "generation_date": datetime.utcnow().isoformat(),
            },
            file_size_bytes=len(content) if isinstance(content, bytes) else len(content.encode()),
            generated_by=generated_by,
        )
    
    def _get_template(self, report_type: ReportType) -> ReportTemplate:
        """Get appropriate template for report type."""
        if report_type == ReportType.EXECUTIVE:
            return ExecutiveReportTemplate()
        elif report_type in (ReportType.TECHNICAL, ReportType.FINDINGS_DETAIL):
            return TechnicalReportTemplate()
        else:
            return TechnicalReportTemplate()
    
    async def _collect_report_data(
        self,
        assessment: Assessment,
        config: ReportConfig,
    ) -> Dict[str, Any]:
        """
        Collect all data needed for the report.
        
        Args:
            assessment: Assessment entity
            config: Report configuration
            
        Returns:
            Complete report data dictionary
        """
        data = {
            "report_info": {
                "title": config.title or f"Security Assessment Report - {assessment.name}",
                "subtitle": config.subtitle,
                "generated_at": datetime.utcnow().isoformat(),
                "classification": config.classification_level,
                "report_type": config.report_type.value,
            },
            "branding": config.branding.to_dict(),
            "assessment": assessment.to_dict(),
            "sections": [],
        }
        
        # Process each section
        for section_config in sorted(config.sections, key=lambda s: s.order):
            if not section_config.enabled:
                continue
                
            section_data = await self._generate_section(
                section_config, assessment, config
            )
            data["sections"].append(section_data)
        
        # Add summary statistics
        data["statistics"] = self._calculate_statistics(assessment)
        
        return data
    
    async def _generate_section(
        self,
        section_config: ReportSection,
        assessment: Assessment,
        config: ReportConfig,
    ) -> Dict[str, Any]:
        """Generate data for a specific report section."""
        section = {
            "type": section_config.section_type,
            "title": section_config.title,
            "content": None,
        }
        
        if section_config.section_type == "executive_summary":
            section["content"] = self._generate_executive_summary(assessment)
        
        elif section_config.section_type == "findings":
            findings = assessment.findings
            if section_config.max_items:
                findings = findings[: section_config.max_items]
            section["content"] = [f.to_dict() for f in findings]
            section["total_count"] = len(assessment.findings)
            section["showing_count"] = len(findings)
        
        elif section_config.section_type == "key_findings":
            # Show only critical and high severity for executives
            key_findings = [
                f for f in assessment.findings
                if f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
            ]
            key_findings.sort(key=lambda f: f.calculate_risk_score(), reverse=True)
            if section_config.max_items:
                key_findings = key_findings[: section_config.max_items]
            section["content"] = [f.to_dict() for f in key_findings]
        
        elif section_config.section_type == "methodology":
            section["content"] = self._generate_methodology_content(assessment)
        
        elif section_config.section_type == "risks":
            section["content"] = self._generate_risk_section(assessment)
        
        elif section_config.section_type == "recommendations":
            section["content"] = self._generate_recommendations(assessment)
        
        elif section_config.section_type == "next_steps":
            section["content"] = self._generate_next_steps(assessment)
        
        elif section_config.section_type == "risk_overview":
            section["content"] = self._generate_risk_overview(assessment)
        
        elif section_config.custom_content:
            section["content"] = section_config.custom_content
        
        return section
    
    def _generate_executive_summary(self, assessment: Assessment) -> Dict[str, Any]:
        """Generate executive summary content."""
        critical = len([f for f in assessment.findings if f.severity == SeverityLevel.CRITICAL])
        high = len([f for f in assessment.findings if f.severity == SeverityLevel.HIGH])
        medium = len([f for f in assessment.findings if f.severity == SeverityLevel.MEDIUM])
        low = len([f for f in assessment.findings if f.severity == SeverityLevel.LOW])
        
        security_score = assessment.calculate_security_score()
        
        # Determine overall risk
        if critical > 0:
            overall_risk = "Critical"
            risk_description = (
                f"CRITICAL vulnerabilities requiring immediate attention detected. "
                f"{critical} critical and {high} high severity issues found."
            )
        elif high > 3:
            overall_risk = "High"
            risk_description = (
                f"HIGH risk level. {high} high severity vulnerabilities present. "
                "Immediate remediation recommended."
            )
        elif medium > 5 or high > 0:
            overall_risk = "Medium"
            risk_description = (
                f"MEDIUM risk level with {high} high, {medium} medium, and {low} low issues. "
                "Remediation plan recommended."
            )
        else:
            overall_risk = "Low"
            risk_description = (
                f"LOW risk level. {medium} medium and {low} low severity issues found. "
                "Good overall security posture."
            )
        
        return {
            "overall_risk": overall_risk,
            "risk_description": risk_description,
            "security_score": security_score,
            "findings_summary": {
                "critical": critical,
                "high": high,
                "medium": medium,
                "low": low,
                "total": len(assessment.findings),
            },
            "scope": {
                "target": assessment.target,
                "assessment_types": assessment.assessment_types,
                "start_date": assessment.started_at.isoformat() if assessment.started_at else None,
                "completion_date": assessment.completed_at.isoformat() if assessment.completed_at else None,
            },
            "key_takeaways": self._generate_key_takeaways(assessment),
        }
    
    def _generate_key_takeaways(self, assessment: Assessment) -> List[str]:
        """Generate key takeaways for executive summary."""
        takeaways = []
        critical_count = len([f for f in assessment.findings if f.severity == SeverityLevel.CRITICAL])
        high_count = len([f for f in assessment.findings if f.severity == SeverityLevel.HIGH])
        
        score = assessment.calculate_security_score()
        
        if critical_count > 0:
            takeaways.append(
                f"🔴 CRITICAL: {critical_count} critical vulnerabilities require immediate action"
            )
        if high_count > 0:
            takeaways.append(
                f"🟠 HIGH: {high_count} high severity issues identified"
            )
        
        if score < 50:
            takeaways.append(
                f"⚠️ Security score of {score}/100 indicates significant security gaps"
            )
        elif score < 70:
            takeaways.append(
                f"⚡ Security score of {score}/100 shows room for improvement"
            )
        else:
            takeaways.append(
                f"✅ Security score of {score}/100 reflects strong security posture"
            )
        
        # Team-specific takeaways
        teams_affected = {}
        for finding in assessment.findings:
            team = finding.affected_team.value
            teams_affected[team] = teams_affected.get(team, 0) + 1
        
        if teams_affected:
            most_affected = max(teams_affected.items(), key=lambda x: x[1])
            takeaways.append(
                f"👥 {most_affected[0].title()} team has {most_affected[1]} findings requiring attention"
            )
        
        return takeaways
    
    def _generate_methodology_content(self, assessment: Assessment) -> Dict[str, Any]:
        """Generate methodology section content."""
        return {
            "description": (
                "This security assessment was conducted using automated security testing tools, "
                "manual verification, and AI-powered analysis. The assessment covered multiple "
                "security domains including web application security, API security, infrastructure, "
                "and configuration review."
            ),
            "assessment_types": [t.value for t in assessment.assessment_types],
            "tools_used": assessment.metadata.get("tools_used", []),
            "standards": ["OWASP Top 10", "CWE Top 25", "NIST Cybersecurity Framework"],
        }
    
    def _generate_risk_section(self, assessment: Assessment) -> Dict[str, Any]:
        """Generate risk analysis section."""
        findings_by_severity = {
            "critical": [f.to_dict() for f in assessment.findings if f.severity == SeverityLevel.CRITICAL],
            "high": [f.to_dict() for f in assessment.findings if f.severity == SeverityLevel.HIGH],
            "medium": [f.to_dict() for f in assessment.findings if f.severity == SeverityLevel.MEDIUM],
            "low": [f.to_dict() for f in assessment.findings if f.severity == SeverityLevel.LOW],
            "info": [f.to_dict() for f in assessment.findings if f.severity == SeverityLevel.INFO],
        }
        
        # Calculate risk score distribution
        risk_scores = [f.calculate_risk_score() for f in assessment.findings]
        avg_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 0
        max_risk = max(risk_scores) if risk_scores else 0
        
        return {
            "findings_by_severity": findings_by_severity,
            "total_risk_score": sum(risk_scores),
            "average_risk_score": round(avg_risk, 2),
            "max_risk_score": max_risk,
            "risk_distribution_chart": self._generate_risk_chart_data(assessment.findings),
        }
    
    def _generate_risk_chart_data(self, findings: List[Finding]) -> Dict[str, Any]:
        """Generate data for risk distribution charts."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        team_counts = {}
        
        for finding in findings:
            severity_counts[finding.severity.value] += 1
            team = finding.affected_team.value
            team_counts[team] = team_counts.get(team, 0) + 1
        
        return {
            "by_severity": severity_counts,
            "by_team": team_counts,
            "total_findings": len(findings),
        }
    
    def _generate_recommendations(self, assessment: Assessment) -> Dict[str, Any]:
        """Generate recommendations section."""
        critical_high = [
            f for f in assessment.findings
            if f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
            and f.recommendation
        ]
        
        quick_wins = [f for f in critical_high if f.recommendation and ", " in f.recommendation.difficulty.lower()]
        strategic = [f for f in critical_high if f.recommendation and "high" in f.recommendation.difficulty.lower()]
        
        return {
            "quick_wins": [
                {
                    "finding_id": str(f.id),
                    "title": f.title,
                    "remediation": f.recommendation.to_dict() if f.recommendation else None,
                    "estimated_time": f.recommendation.estimated_time if f.recommendation else None,
                }
                for f in quick_wins[:5]
            ],
            "strategic": [
                {
                    "finding_id": str(f.id),
                    "title": f.title,
                    "remediation": f.recommendation.to_dict() if f.recommendation else None,
                }
                for f in strategic[:5]
            ],
            "priority_order": [
                {
                    "finding_id": str(f.id),
                    "title": f.title,
                    "severity": f.severity.value,
                    "risk_score": f.calculate_risk_score(),
                }
                for f in sorted(
                    critical_high,
                    key=lambda x: x.calculate_risk_score(),
                    reverse=True
                )[:10]
            ],
        }
    
    def _generate_next_steps(self, assessment: Assessment) -> Dict[str, Any]:
        """Generate next steps section for executives."""
        critical_count = len([f for f in assessment.findings if f.severity == SeverityLevel.CRITICAL])
        
        steps = [
            {
                "priority": "Immediate (24-48 hours)",
                "actions": [
                    f"Address {critical_count} critical vulnerabilities" if critical_count > 0 else "Review security monitoring alerts",
                    "Notify stakeholders of high-risk findings",
                    "Enable protective monitoring for exposed vulnerabilities",
                ],
            },
            {
                "priority": "Short-term (1-2 weeks)",
                "actions": [
                    "Deploy patches for high-severity issues",
                    "Review and update security policies",
                    "Conduct team-specific remediation training",
                ],
            },
            {
                "priority": "Long-term (1-3 months)",
                "actions": [
                    "Implement continuous security testing",
                    "Establish security metrics and KPIs",
                    "Schedule follow-up assessment",
                ],
            },
        ]
        
        return {"steps": steps}
    
    def _generate_risk_overview(self, assessment: Assessment) -> Dict[str, Any]:
        """Generate high-level risk overview for executives."""
        return {
            "heatmap_data": self._generate_risk_chart_data(assessment.findings),
            "trend": "increasing",  # Would be calculated from historical data
            "compliance_status": "at_risk",  # Would be calculated from compliance data
            "key_risks": self._generate_key_takeaways(assessment),
        }
    
    def _calculate_statistics(self, assessment: Assessment) -> Dict[str, Any]:
        """Calculate overall report statistics."""
        findings = assessment.findings
        
        return {
            "total_findings": len(findings),
            "severity_breakdown": {
                "critical": len([f for f in findings if f.severity == SeverityLevel.CRITICAL]),
                "high": len([f for f in findings if f.severity == SeverityLevel.HIGH]),
                "medium": len([f for f in findings if f.severity == SeverityLevel.MEDIUM]),
                "low": len([f for f in findings if f.severity == SeverityLevel.LOW]),
                "info": len([f for f in findings if f.severity == SeverityLevel.INFO]),
            },
            "team_breakdown": self._calculate_team_breakdown(findings),
            "security_score": assessment.calculate_security_score(),
            "assessment_duration_minutes": (
                (assessment.completed_at - assessment.started_at).total_seconds() / 60
                if assessment.started_at and assessment.completed_at
                else None
            ),
        }
    
    def _calculate_team_breakdown(self, findings: List[Finding]) -> Dict[str, int]:
        """Calculate findings per team."""
        breakdown = {}
        for finding in findings:
            team = finding.affected_team.value
            breakdown[team] = breakdown.get(team, 0) + 1
        return breakdown
    
    async def _generate_ai_insights(
        self,
        assessment: Assessment,
        report_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Generate AI-powered insights for executive summary."""
        if not self.ai_service:
            return {"available": False}
        
        try:
            # This would call the AI service
            return {
                "available": True,
                "executive_summary": "AI-generated executive summary would go here",
                "risk_analysis": "AI risk analysis would go here",
                "recommendations": "AI recommendations would go here",
            }
        except Exception as e:
            return {
                "available": False,
                "error": str(e),
            }
    
    def _convert_to_markdown(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Convert report data to Markdown format."""
        lines = []
        
        # Header
        lines.append(f"# {report_data['report_info']['title']}")
        lines.append("")
        lines.append(f"**Generated:** {report_data['report_info']['generated_at']}")
        lines.append(f"**Classification:** {report_data['report_info']['classification'].upper()}")
        lines.append("")
        
        # Sections
        for section in report_data.get("sections", []):
            lines.append(f"## {section['title']}")
            lines.append("")
            
            if section["type"] == "executive_summary" and section["content"]:
                content = section["content"]
                lines.append(f"**Overall Risk Level:** {content.get('overall_risk', 'N/A')}")
                lines.append("")
                lines.append(content.get("risk_description", ""))
                lines.append("")
                
                if "key_takeaways" in content:
                    lines.append("### Key Takeaways")
                    for takeaway in content["key_takeaways"]:
                        lines.append(f"- {takeaway}")
                    lines.append("")
            
            elif section["type"] == "findings" and section["content"]:
                lines.append(f"Total findings: {section.get('total_count', 0)}")
                lines.append("")
                
                for finding in section["content"][:20]:  # Limit to 20 in markdown
                    lines.append(f"### {finding.get('title', 'Unknown')}")
                    lines.append(f"**Severity:** {finding.get('severity', 'N/A')}")
                    lines.append(f"**Team:** {finding.get('affected_team', 'N/A')}")
                    lines.append("")
                    lines.append(finding.get("description", "No description available"))
                    lines.append("")
        
        lines.append("---")
        lines.append(f"\n{config.branding.footer_text.format(year=datetime.utcnow().year)}")
        
        return "\n".join(lines)
    
    async def generate_executive_summary(
        self,
        assessment: Assessment,
        format: ReportFormat = ReportFormat.PDF,
        branding: Optional[BrandingConfig] = None,
    ) -> GeneratedReport:
        """
        Convenience method to generate executive summary.
        
        Args:
            assessment: Assessment to report on
            format: Output format
            branding: Optional custom branding
            
        Returns:
            Generated executive report
        """
        config = ReportConfig(
            report_type=ReportType.EXECUTIVE,
            branding=branding or BrandingConfig(),
            title=f"Executive Summary - {assessment.name}",
        )
        return await self.generate_report(assessment, config, format)
    
    async def generate_technical_report(
        self,
        assessment: Assessment,
        format: ReportFormat = ReportFormat.PDF,
        include_evidence: bool = True,
        branding: Optional[BrandingConfig] = None,
    ) -> GeneratedReport:
        """
        Convenience method to generate technical report.
        
        Args:
            assessment: Assessment to report on
            format: Output format
            include_evidence: Whether to include evidence details
            branding: Optional custom branding
            
        Returns:
            Generated technical report
        """
        config = ReportConfig(
            report_type=ReportType.TECHNICAL,
            branding=branding or BrandingConfig(),
            title=f"Technical Assessment Report - {assessment.name}",
        )
        
        # Update sections based on include_evidence
        for section in config.sections:
            if not include_evidence and section.section_type == "evidence":
                section.enabled = False
        
        return await self.generate_report(assessment, config, format)
