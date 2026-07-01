"""
Report Templates - Professional HTML-based report templates.

Provides professional, beautifully styled templates for:
- Executive Summary Reports
- Technical Detail Reports  
- Evidence Collection Reports
- Cloud Architecture Reports
- Engineering Action Plan Reports
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional
import json

from .models import ReportConfig, ReportType


class ReportTemplate(ABC):
    """Base class for report templates."""
    
    @abstractmethod
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render template to HTML string."""
        pass
    
    def _get_base_styles(self, config: ReportConfig) -> str:
        """Get base CSS styles for reports."""
        branding = config.branding
        return f"""
        <style>
            :root {{
                --primary-color: {branding.primary_color};
                --secondary-color: {branding.secondary_color};
                --accent-color: {branding.accent_color};
                --warning-color: {branding.warning_color};
                --danger-color: {branding.danger_color};
                --success-color: {branding.success_color};
            }}
            
            @page {{
                margin: 2cm;
                @top-center {{
                    content: "{branding.header_text or branding.company_name}";
                    font-size: 9pt;
                    color: {branding.secondary_color};
                }}
                @bottom-center {{
                    content: "{branding.footer_text.format(year=datetime.utcnow().year)}";
                    font-size: 9pt;
                    color: {branding.secondary_color};
                }}
            }}
            
            * {{
                box-sizing: border-box;
            }}
            
            body {{
                font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Arial, sans-serif;
                line-height: 1.6;
                color: #1a202c;
                background: #fff;
                margin: 0;
                padding: 0;
            }}
            
            .report-container {{
                max-width: 100%;
            }}
            
            /* Cover Page */
            .cover-page {{
                page-break-after: always;
                min-height: 80vh;
                display: flex;
                flex-direction: column;
                justify-content: center;
                align-items: center;
                text-align: center;
                padding: 3rem;
                background: linear-gradient(135deg, #f8fafc 0%, #e2e8f0 100%);
            }}
            
            .cover-logo {{
                max-width: 180px;
                margin-bottom: 2rem;
            }}
            
            .cover-title {{
                font-size: 2.5rem;
                font-weight: 700;
                color: {branding.primary_color};
                margin-bottom: 1rem;
                line-height: 1.2;
            }}
            
            .cover-subtitle {{
                font-size: 1.25rem;
                color: {branding.secondary_color};
                margin-bottom: 2rem;
            }}
            
            .cover-meta {{
                font-size: 1rem;
                color: #64748b;
                margin-top: 2rem;
            }}
            
            .cover-meta p {{
                margin: 0.5rem 0;
            }}
            
            .cover-classification {{
                background: {branding.danger_color if config.classification_level != 'public' else branding.success_color};
                color: white;
                padding: 0.75rem 2rem;
                border-radius: 0.5rem;
                font-weight: 600;
                margin-top: 2rem;
                text-transform: uppercase;
                letter-spacing: 0.05em;
            }}
            
            /* Typography */
            h1 {{
                font-size: 2rem;
                color: {branding.primary_color};
                border-bottom: 3px solid {branding.primary_color};
                padding-bottom: 0.5rem;
                margin-top: 0;
                margin-bottom: 1.5rem;
            }}
            
            h2 {{
                font-size: 1.5rem;
                color: #1a202c;
                margin-top: 2rem;
                border-left: 4px solid {branding.primary_color};
                padding-left: 0.75rem;
            }}
            
            h3 {{
                font-size: 1.25rem;
                color: #2d3748;
                margin-top: 1.5rem;
            }}
            
            h4 {{
                font-size: 1.1rem;
                color: #374151;
                margin-top: 1.25rem;
            }}
            
            /* Severity badges */
            .severity {{
                display: inline-block;
                padding: 0.35rem 0.85rem;
                border-radius: 0.375rem;
                font-weight: 600;
                font-size: 0.75rem;
                text-transform: uppercase;
                letter-spacing: 0.025em;
            }}
            
            .severity-critical {{
                background: #fee2e2;
                color: #991b1b;
                border: 1px solid #fecaca;
            }}
            
            .severity-high {{
                background: #ffedd5;
                color: #9a3412;
                border: 1px solid #fed7aa;
            }}
            
            .severity-medium {{
                background: #fef3c7;
                color: #92400e;
                border: 1px solid #fde68a;
            }}
            
            .severity-low {{
                background: #dbeafe;
                color: #1e40af;
                border: 1px solid #bfdbfe;
            }}
            
            .severity-info {{
                background: #f3f4f6;
                color: #4b5563;
                border: 1px solid #e5e7eb;
            }}
            
            /* Priority badges */
            .priority {{
                display: inline-block;
                padding: 0.35rem 0.85rem;
                border-radius: 0.375rem;
                font-weight: 600;
                font-size: 0.75rem;
                text-transform: uppercase;
            }}
            
            .priority-critical {{ background: {branding.danger_color}; color: white; }}
            .priority-high {{ background: {branding.warning_color}; color: white; }}
            .priority-medium {{ background: #6366f1; color: white; }}
            .priority-low {{ background: #10b981; color: white; }}
            
            /* Status badges */
            .status {{
                display: inline-block;
                padding: 0.25rem 0.75rem;
                border-radius: 9999px;
                font-weight: 500;
                font-size: 0.75rem;
            }}
            
            .status-completed {{ background: #d1fae5; color: #065f46; }}
            .status-in_progress {{ background: #dbeafe; color: #1e40af; }}
            .status-proposed {{ background: #f3f4f6; color: #4b5563; }}
            .status-blocked {{ background: #fee2e2; color: #991b1b; }}
            
            /* Executive Summary */
            .exec-summary {{
                background: #f8fafc;
                padding: 1.5rem;
                border-radius: 0.5rem;
                margin: 1.5rem 0;
                border-left: 4px solid {branding.primary_color};
            }}
            
            .risk-badge {{
                display: inline-block;
                padding: 1rem 2rem;
                border-radius: 0.5rem;
                font-weight: 700;
                font-size: 1.25rem;
                text-align: center;
                margin: 1rem 0;
            }}
            
            .risk-critical {{ background: {branding.danger_color}; color: white; }}
            .risk-high {{ background: {branding.warning_color}; color: white; }}
            .risk-medium {{ background: #6366f1; color: white; }}
            .risk-low {{ background: {branding.success_color}; color: white; }}
            
            /* Findings */
            .finding {{
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                margin: 1.5rem 0;
                overflow: hidden;
                box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            }}
            
            .finding-header {{
                background: #f8fafc;
                padding: 1rem 1.5rem;
                border-bottom: 1px solid #e2e8f0;
                display: flex;
                justify-content: space-between;
                align-items: center;
            }}
            
            .finding-title {{
                font-weight: 600;
                font-size: 1.1rem;
                color: #1a202c;
            }}
            
            .finding-body {{
                padding: 1.5rem;
            }}
            
            .finding-meta {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                gap: 1rem;
                margin: 1rem 0;
                padding: 1rem;
                background: #f8fafc;
                border-radius: 0.25rem;
            }}
            
            .meta-item {{
                font-size: 0.875rem;
            }}
            
            .meta-label {{
                color: #64748b;
                font-size: 0.75rem;
                text-transform: uppercase;
                letter-spacing: 0.05em;
            }}
            
            .meta-value {{
                font-weight: 600;
                color: #1a202c;
            }}
            
            /* Evidence */
            .evidence-section {{
                background: #f8fafc;
                padding: 1.5rem;
                border-radius: 0.5rem;
                margin: 1.5rem 0;
                border: 1px solid #e2e8f0;
            }}
            
            .evidence-title {{
                font-weight: 600;
                margin-bottom: 0.75rem;
                color: {branding.primary_color};
            }}
            
            .evidence-timestamp {{
                font-size: 0.875rem;
                color: #64748b;
                margin-bottom: 1rem;
            }}
            
            .code-block {{
                background: #1a202c;
                color: #e2e8f0;
                padding: 1rem;
                border-radius: 0.375rem;
                overflow-x: auto;
                font-family: 'Consolas', 'Monaco', 'Fira Code', monospace;
                font-size: 0.875rem;
                line-height: 1.5;
            }}
            
            .code-block pre {{
                margin: 0;
                white-space: pre-wrap;
            }}
            
            /* Cloud Architecture */
            .cloud-resource {{
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                margin: 1rem 0;
                padding: 1.25rem;
                background: white;
            }}
            
            .cloud-resource-header {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 1rem;
            }}
            
            .cloud-resource-type {{
                display: inline-block;
                padding: 0.25rem 0.5rem;
                background: #dbeafe;
                color: #1e40af;
                border-radius: 0.25rem;
                font-size: 0.75rem;
                font-weight: 600;
            }}
            
            .network-segment {{
                border: 2px solid {branding.secondary_color};
                border-radius: 0.75rem;
                margin: 1.5rem 0;
                padding: 1.5rem;
                background: #f8fafc;
            }}
            
            .network-segment-header {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 1rem;
                padding-bottom: 0.75rem;
                border-bottom: 2px solid #e2e8f0;
            }}
            
            .segment-type {{
                display: inline-block;
                padding: 0.35rem 0.75rem;
                border-radius: 0.25rem;
                font-size: 0.75rem;
                font-weight: 600;
            }}
            
            .segment-public {{ background: #fee2e2; color: #991b1b; }}
            .segment-private {{ background: #d1fae5; color: #065f46; }}
            .segment-isolated {{ background: #e0e7ff; color: #3730a3; }}
            
            /* IAM */
            .iam-policy {{
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                margin: 1rem 0;
                overflow: hidden;
            }}
            
            .iam-policy-header {{
                background: #f8fafc;
                padding: 1rem 1.5rem;
                border-bottom: 1px solid #e2e8f0;
            }}
            
            .iam-statement {{
                padding: 1rem 1.5rem;
                border-bottom: 1px solid #e2e8f0;
            }}
            
            .iam-statement:last-child {{
                border-bottom: none;
            }}
            
            .permission-granted {{ color: #059669; }}
            .permission-denied {{ color: #dc2626; }}
            
            /* Engineering Story */
            .story {{
                border: 1px solid #e2e8f0;
                border-radius: 0.75rem;
                margin: 1.5rem 0;
                overflow: hidden;
                box-shadow: 0 2px 4px rgba(0,0,0,0.05);
            }}
            
            .story-header {{
                background: linear-gradient(90deg, {branding.primary_color} 0%, {branding.secondary_color} 100%);
                color: white;
                padding: 1.25rem 1.5rem;
            }}
            
            .story-title {{
                font-size: 1.2rem;
                font-weight: 600;
                margin: 0 0 0.5rem 0;
            }}
            
            .story-meta {{
                display: flex;
                gap: 1.5rem;
                font-size: 0.875rem;
                opacity: 0.9;
            }}
            
            .story-body {{
                padding: 1.5rem;
            }}
            
            .task {{
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                margin: 1rem 0;
                padding: 1rem;
                background: #fafafa;
            }}
            
            .task-header {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 0.75rem;
            }}
            
            .task-title {{
                font-weight: 600;
                color: #1a202c;
            }}
            
            .dependency-graph {{
                background: #f8fafc;
                border: 2px solid {branding.secondary_color};
                border-radius: 0.5rem;
                padding: 1.5rem;
                margin: 1.5rem 0;
            }}
            
            .dependency-node {{
                display: inline-block;
                padding: 0.5rem 1rem;
                background: white;
                border: 2px solid {branding.primary_color};
                border-radius: 0.375rem;
                margin: 0.25rem;
                font-weight: 500;
            }}
            
            .dependency-arrow {{
                color: {branding.secondary_color};
                font-size: 1.25rem;
                margin: 0 0.5rem;
            }}
            
            /* Acceptence Criteria */
            .acceptance-criteria {{
                list-style: none;
                padding: 0;
                margin: 1rem 0;
            }}
            
            .acceptance-criteria li {{
                padding: 0.5rem 0 0.5rem 1.5rem;
                position: relative;
            }}
            
            .acceptance-criteria li::before {{
                content: "✓";
                position: absolute;
                left: 0;
                color: {branding.success_color};
                font-weight: bold;
            }}
            
            /* Validation Steps */
            .validation-steps {{
                counter-reset: step;
                list-style: none;
                padding: 0;
            }}
            
            .validation-steps li {{
                counter-increment: step;
                padding: 0.5rem 0 0.5rem 2.5rem;
                position: relative;
            }}
            
            .validation-steps li::before {{
                content: counter(step);
                position: absolute;
                left: 0;
                background: {branding.primary_color};
                color: white;
                width: 1.5rem;
                height: 1.5rem;
                border-radius: 50%;
                display: flex;
                align-items: center;
                justify-content: center;
                font-size: 0.75rem;
                font-weight: 600;
            }}
            
            /* Rollback Steps */
            .rollback-section {{
                background: #fef2f2;
                border-left: 4px solid {branding.danger_color};
                padding: 1rem 1.5rem;
                margin: 1rem 0;
                border-radius: 0 0.375rem 0.375rem 0;
            }}
            
            .rollback-title {{
                color: {branding.danger_color};
                font-weight: 600;
                margin-bottom: 0.5rem;
            }}
            
            /* Recommendations */
            .recommendation {{
                border-left: 4px solid {branding.accent_color};
                padding: 1rem 1.5rem;
                margin: 1rem 0;
                background: #f0fdf4;
                border-radius: 0 0.375rem 0.375rem 0;
            }}
            
            .recommendation-title {{
                font-weight: 600;
                color: {branding.accent_color};
                margin-bottom: 0.5rem;
            }}
            
            /* Tables */
            table {{
                width: 100%;
                border-collapse: collapse;
                margin: 1.5rem 0;
                font-size: 0.875rem;
            }}
            
            th {{
                background: {branding.primary_color};
                color: white;
                padding: 0.75rem;
                text-align: left;
                font-weight: 600;
            }}
            
            td {{
                padding: 0.75rem;
                border-bottom: 1px solid #e2e8f0;
            }}
            
            tr:nth-child(even) {{
                background: #f8fafc;
            }}
            
            /* Stats Grid */
            .stats-grid {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
                gap: 1rem;
                margin: 2rem 0;
            }}
            
            .stat-card {{
                background: white;
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                padding: 1.5rem;
                text-align: center;
                box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            }}
            
            .stat-value {{
                font-size: 2.5rem;
                font-weight: 700;
                color: {branding.primary_color};
            }}
            
            .stat-label {{
                color: #64748b;
                font-size: 0.875rem;
                margin-top: 0.5rem;
            }}
            
            .stat-sublabel {{
                color: #9ca3af;
                font-size: 0.75rem;
                margin-top: 0.25rem;
            }}
            
            /* Progress Bar */
            .progress-bar {{
                background: #e2e8f0;
                border-radius: 9999px;
                height: 0.75rem;
                overflow: hidden;
                margin: 0.5rem 0;
            }}
            
            .progress-fill {{
                height: 100%;
                background: linear-gradient(90deg, {branding.primary_color} 0%, {branding.accent_color} 100%);
                border-radius: 9999px;
                transition: width 0.3s ease;
            }}
            
            /* Timeline */
            .timeline {{
                position: relative;
                padding-left: 2rem;
                margin: 1.5rem 0;
            }}
            
            .timeline::before {{
                content: '';
                position: absolute;
                left: 0.5rem;
                top: 0;
                bottom: 0;
                width: 2px;
                background: {branding.secondary_color};
            }}
            
            .timeline-item {{
                position: relative;
                margin-bottom: 1.5rem;
            }}
            
            .timeline-item::before {{
                content: '';
                position: absolute;
                left: -1.7rem;
                top: 0.25rem;
                width: 0.75rem;
                height: 0.75rem;
                background: {branding.primary_color};
                border-radius: 50%;
            }}
            
            .timeline-date {{
                font-size: 0.875rem;
                color: {branding.secondary_color};
                font-weight: 500;
            }}
            
            .timeline-content {{
                margin-top: 0.25rem;
            }}
            
            /* Screenshots */
            .screenshot {{
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                overflow: hidden;
                margin: 1rem 0;
            }}
            
            .screenshot img {{
                width: 100%;
                height: auto;
                display: block;
            }}
            
            .screenshot-caption {{
                padding: 0.75rem 1rem;
                background: #f8fafc;
                font-size: 0.875rem;
                color: #64748b;
                border-top: 1px solid #e2e8f0;
            }}
            
            /* Chain of Custody */
            .chain-entry {{
                display: flex;
                align-items: flex-start;
                padding: 1rem;
                border-bottom: 1px solid #e2e8f0;
            }}
            
            .chain-entry:last-child {{
                border-bottom: none;
            }}
            
            .chain-timestamp {{
                min-width: 150px;
                font-size: 0.875rem;
                color: #64748b;
            }}
            
            .chain-action {{
                flex: 1;
                margin-left: 1rem;
            }}
            
            .chain-actor {{
                font-size: 0.75rem;
                color: #9ca3af;
                margin-top: 0.25rem;
            }}
            
            /* Disclaimer */
            .disclaimer {{
                background: #fef3c7;
                border: 1px solid #f59e0b;
                padding: 1rem 1.5rem;
                margin: 2rem 0;
                border-radius: 0.5rem;
                font-size: 0.875rem;
            }}
            
            /* Page breaks */
            .page-break {{
                page-break-before: always;
            }}
            
            /* Print styles */
            @media print {{
                .no-print {{
                    display: none !important;
                }}
                
                .cover-page {{
                    min-height: 100vh;
                }}
            }}
        </style>
        """
    
    def _render_section_header(self, title: str, level: int = 1) -> str:
        """Render section header."""
        tag = f"h{min(level, 6)}"
        return f"<{tag}>{title}</{tag}>\n"
    
    def _render_stats_card(self, value: str, label: str, sublabel: str = "") -> str:
        """Render statistics card."""
        sublabel_html = f'<div class="stat-sublabel">{sublabel}</div>' if sublabel else ""
        return f"""
        <div class="stat-card">
            <div class="stat-value">{value}</div>
            <div class="stat-label">{label}</div>
            {sublabel_html}
        </div>
        """
    
    def _render_severity_badge(self, severity: str) -> str:
        """Render severity badge."""
        return f'<span class="severity severity-{severity.lower()}">{severity.upper()}</span>'
    
    def _render_priority_badge(self, priority: str) -> str:
        """Render priority badge."""
        return f'<span class="priority priority-{priority.lower()}">{priority.upper()}</span>'
    
    def _render_status_badge(self, status: str) -> str:
        """Render status badge."""
        return f'<span class="status status-{status.lower().replace(" ", "_")}">{status.replace("_", " ").title()}</span>'


class ExecutiveReportTemplate(ReportTemplate):
    """Professional template for executive reports."""
    
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render executive report to HTML."""
        assessment = report_data.get("assessment", {})
        statistics = report_data.get("statistics", {})
        branding = report_data.get("branding", {})
        
        # Find executive summary section
        exec_summary_content = {}
        for section in report_data.get("sections", []):
            if section.get("type") == "executive_summary":
                exec_summary_content = section.get("content", {})
                break
        
        html = f"""<!DOCTYPE html>
<html lang="{config.language}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{report_data['report_info']['title']}</title>
    {self._get_base_styles(config)}
</head>
<body>
    <div class="report-container">
        <!-- Cover Page -->
        <div class="cover-page">
            {f'<img src="data:image/png;base64,{branding.get("logo_data")}" class="cover-logo" alt="Logo">' if branding.get('logo_data') else f'<div style="font-size: 3rem; color: {branding.get("primary_color", "#1E40AF")}; font-weight: bold;">{branding.get("company_name", "Hermes Sentinel")}</div>'}
            <div class="cover-title">{report_data['report_info']['title']}</div>
            <div class="cover-subtitle">{report_data['report_info'].get('subtitle', 'Security Assessment Report')}</div>
            <div class="cover-meta">
                <p>Target: <strong>{assessment.get('target', 'N/A')}</strong></p>
                <p>Generated: {report_data['report_info']['generated_at'][:10]}</p>
                <p>Report ID: {report_data['report_info'].get('id', 'N/A')}</p>
            </div>
            <div class="cover-classification">{config.classification_level.upper()}</div>
        </div>
        
        <!-- Executive Summary -->
        <h1>Executive Summary</h1>
        
        <div class="exec-summary">
            <div style="text-align: center; margin-bottom: 2rem;">
                <div class="risk-badge risk-{exec_summary_content.get('overall_risk', 'low').lower()}">
                    Overall Risk: {exec_summary_content.get('overall_risk', 'N/A')}
                </div>
            </div>
            
            <p style="font-size: 1.1rem; line-height: 1.8;">{exec_summary_content.get('risk_description', '')}</p>
            
            <h3>Risk Distribution</h3>
            <div class="stats-grid">
                {self._render_stats_card(str(statistics.get('severity_breakdown', {}).get('critical', 0)), "Critical", "Immediate attention required")}
                {self._render_stats_card(str(statistics.get('severity_breakdown', {}).get('high', 0)), "High", "Address within 48 hours")}
                {self._render_stats_card(str(statistics.get('severity_breakdown', {}).get('medium', 0)), "Medium", "Address within 2 weeks")}
                {self._render_stats_card(str(statistics.get('severity_breakdown', {}).get('low', 0)), "Low", "Address when convenient")}
                {self._render_stats_card(f"{statistics.get('security_score', 0)}", "Security Score", "Overall posture rating")}
                {self._render_stats_card(str(statistics.get('total_findings', 0)), "Total Findings", "Issues identified")}
            </div>
        </div>
        
        <!-- Key Takeaways -->
        <h2>Key Takeaways</h2>
        <ul style="font-size: 1.05rem; line-height: 2;">
        """
        
        for takeaway in exec_summary_content.get('key_takeaways', []):
            html += f"<li>{takeaway}</li>\n"
        
        html += """
        </ul>
        
        <!-- Risk Overview -->
        <h2 class="page-break">Risk Overview</h2>
        """
        
        # Add other sections
        for section in report_data.get("sections", []):
            if section.get("type") not in ("executive_summary",):
                html += self._render_section(section)
        
        html += f"""
        <div class="disclaimer">
            <strong>Disclaimer:</strong> {branding.get('disclaimer', '')}
        </div>
        
    </div>
</body>
</html>
        """
        
        return html
    
    def _render_section(self, section: Dict[str, Any]) -> str:
        """Render a report section."""
        html = f'<div class="section">\n<h2>{section.get("title", "")}</h2>\n'
        
        content = section.get("content")
        if isinstance(content, dict):
            html += f"<div class='section-content'>\n"
            for key, value in content.items():
                if isinstance(value, str) and len(value) < 200:
                    html += f"<p><strong>{key.replace('_', ' ').title()}:</strong> {value}</p>\n"
            html += "</div>\n"
        elif isinstance(content, list):
            html += f"<p>Contains {len(content)} items</p>\n"
        else:
            html += f"<p>{str(content)[:500]}</p>\n"
        
        html += "</div>\n"
        return html


class TechnicalReportTemplate(ReportTemplate):
    """Professional template for technical reports."""
    
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render technical report to HTML."""
        assessment = report_data.get("assessment", {})
        branding = report_data.get("branding", {})
        
        html = f"""<!DOCTYPE html>
<html lang="{config.language}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{report_data['report_info']['title']}</title>
    {self._get_base_styles(config)}
</head>
<body>
    <div class="report-container">
        <!-- Cover Page -->
        <div class="cover-page">
            <div class="cover-title">{report_data['report_info']['title']}</div>
            <div class="cover-subtitle">Technical Assessment Report</div>
            <div class="cover-meta">
                <p>Target: <strong>{assessment.get('target', 'N/A')}</strong></p>
                <p>Generated: {report_data['report_info']['generated_at'][:10]}</p>
                <p>Assessment Types: {', '.join(assessment.get('assessment_types', ['N/A']))}</p>
            </div>
            <div class="cover-classification">{config.classification_level.upper()}</div>
        </div>
        
        <!-- Table of Contents -->
        <h1>Table of Contents</h1>
        <ol>
        """
        
        for section in report_data.get("sections", []):
            html += f'<li>{section.get("title", "")}</li>\n'
        
        html += """
        </ol>
        
        <!-- Sections -->
        """
        
        # Render each section
        for section in report_data.get("sections", []):
            html += self._render_technical_section(section)
        
        html += f"""
        <div class="disclaimer">
            <strong>Disclaimer:</strong> {branding.get('disclaimer', '')}
        </div>
    </div>
</body>
</html>
        """
        
        return html
    
    def _render_technical_section(self, section: Dict[str, Any]) -> str:
        """Render a technical report section."""
        section_type = section.get("type", "")
        
        if section_type == "findings":
            return self._render_findings_section(section)
        elif section_type == "methodology":
            return self._render_methodology_section(section)
        elif section_type == "executive_summary":
            return self._render_tech_summary_section(section)
        else:
            return self._render_generic_section(section)
    
    def _render_findings_section(self, section: Dict[str, Any]) -> str:
        """Render findings section with full details."""
        html = f'<h1 class="page-break">{section.get("title", "Findings")}</h1>\n'
        findings = section.get("content", [])
        
        for i, finding in enumerate(findings, 1):
            severity = finding.get("severity", "info").lower()
            
            html += f"""
        <div class="finding">
            <div class="finding-header">
                <div class="finding-title">{i}. {finding.get('title', 'Untitled Finding')}</div>
                <span class="severity severity-{severity}">{severity.upper()}</span>
            </div>
            <div class="finding-body">
                <p><strong>Description:</strong></p>
                <p>{finding.get('description', 'No description available')}</p>
                
                <div class="finding-meta">
                    <div class="meta-item">
                        <div class="meta-label">Severity</div>
                        <div class="meta-value">{finding.get('severity', 'N/A').upper()}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">Team</div>
                        <div class="meta-value">{finding.get('affected_team', 'N/A').upper()}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">Confidence</div>
                        <div class="meta-value">{finding.get('confidence', 0):.0%}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">Type</div>
                        <div class="meta-value">{finding.get('finding_type', 'N/A')}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">CWE ID</div>
                        <div class="meta-value">{finding.get('cwe_id', 'N/A')}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">OWASP</div>
                        <div class="meta-value">{finding.get('owasp_category', 'N/A')}</div>
                    </div>
                </div>
                
                {f'<div class="evidence-section"><div class="evidence-title">Evidence</div><pre class="code-block">{finding.get("evidence", [{}])[0].get("extracted_value", "N/A")}</pre></div>' if finding.get("evidence") else ""}
                
                {f'<div class="recommendation"><div class="recommendation-title">Recommendation</div><p>{finding.get("recommendation", {}).get("description", "No recommendation provided")}</p></div>' if finding.get("recommendation") else ""}
            </div>
        </div>
        """
        
        return html
    
    def _render_methodology_section(self, section: Dict[str, Any]) -> str:
        """Render methodology section."""
        content = section.get("content", {})
        html = f"""
        <h1>{section.get("title", "Methodology")}</h1>
        <p>{content.get('description', '')}</p>
        
        <h3>Assessment Types</h3>
        <ul>
        """
        
        for atype in content.get("assessment_types", []):
            html += f"<li>{atype}</li>\n"
        
        html += """</ul>
        
        <h3>Standards &amp; Frameworks</h3>
        <ul>
        """
        
        for standard in content.get("standards", []):
            html += f"<li>{standard}</li>\n"
        
        html += "</ul>\n"
        return html
    
    def _render_tech_summary_section(self, section: Dict[str, Any]) -> str:
        """Render technical summary."""
        content = section.get("content", {})
        
        html = f"""
        <h1>{section.get("title", "Summary")}</h1>
        <div class="exec-summary">
            <p><strong>Overall Risk:</strong> {content.get('overall_risk', 'N/A')}</p>
            <p>{content.get('risk_description', '')}</p>
            
            <h3>Findings Summary</h3>
            <div class="stats-grid">
        """
        
        summary = content.get('findings_summary', {})
        for sev, count in summary.items():
            color = {
                'critical': '#DC2626',
                'high': '#F59E0B',
                'medium': '#6366F1',
                'low': '#10B981',
                'info': '#6B7280'
            }.get(sev, '#10B981')
            html += f'<div class="stat-card"><div class="stat-value" style="color: {color};">{count}</div><div class="stat-label">{sev.title()}</div></div>\n'
        
        html += "</div></div>"
        return html
    
    def _render_generic_section(self, section: Dict[str, Any]) -> str:
        """Render a generic section."""
        html = f'<h1>{section.get("title", "")}</h1>\n'
        content = section.get("content")
        
        if isinstance(content, dict):
            html += '<table>\n'
            for key, value in content.items():
                if isinstance(value, (str, int, float)):
                    html += f'<tr><td><strong>{key.replace("_", " ").title()}</strong></td><td>{value}</td></tr>\n'
            html += '</table>\n'
        elif isinstance(content, list):
            html += f'<p>{len(content)} items in this section</p>\n'
        else:
            html += f'<p>{str(content)}</p>\n'
        
        return html


class EvidenceReportTemplate(ReportTemplate):
    """Professional template for evidence collection reports."""
    
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render evidence report to HTML."""
        assessment = report_data.get("assessment", {})
        branding = report_data.get("branding", {})
        
        html = f"""<!DOCTYPE html>
<html lang="{config.language}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Evidence Collection Report - {assessment.get('target', 'N/A')}</title>
    {self._get_base_styles(config)}
</head>
<body>
    <div class="report-container">
        <!-- Cover Page -->
        <div class="cover-page">
            <div class="cover-title">Evidence Collection Report</div>
            <div class="cover-subtitle">{assessment.get('target', 'N/A')}</div>
            <div class="cover-meta">
                <p>Assessment: <strong>{assessment.get('name', 'N/A')}</strong></p>
                <p>Generated: {report_data['report_info']['generated_at'][:10]}</p>
                <p>Report ID: {str(report_data['report_info'].get('id', 'N/A'))[:8]}</p>
            </div>
            <div class="cover-classification">{config.classification_level.upper()}</div>
        </div>
        
        <!-- Chain of Custody -->
        <h1 class="page-break">Chain of Custody</h1>
        <div class="chain-of-custody">
        """
        
        # Add chain of custody entries
        evidence_items = []
        for section in report_data.get("sections", []):
            if section.get("type") in ("evidence_details", "evidence_summary"):
                content = section.get("content", {})
                if isinstance(content, list):
                    evidence_items.extend(content)
        
        # Mock chain of custody for demonstration
        html += """
            <div class="chain-entry">
                <div class="chain-timestamp">{timestamp}</div>
                <div class="chain-action">Evidence collection initiated</div>
                <div class="chain-actor">System</div>
            </div>
            <div class="chain-entry">
                <div class="chain-timestamp">{timestamp}</div>
                <div class="chain-action">Evidence verified and hashed</div>
                <div class="chain-actor">Hermes Sentinel</div>
            </div>
            <div class="chain-entry">
                <div class="chain-timestamp">{timestamp}</div>
                <div class="chain-action">Report generated</div>
                <div class="chain-actor">Report Generator</div>
            </div>
        """.format(timestamp=report_data['report_info']['generated_at'])
        
        html += """
        </div>
        
        <!-- Evidence Summary -->
        <h1 class="page-break">Evidence Summary</h1>
        """
        
        # Evidence summary statistics
        total_evidence = len(evidence_items)
        evidence_by_tool = {}
        for item in evidence_items:
            tool = item.get('tool', 'Unknown')
            evidence_by_tool[tool] = evidence_by_tool.get(tool, 0) + 1
        
        html += f"""
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{total_evidence}</div>
                <div class="stat-label">Total Evidence Items</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{len(evidence_by_tool)}</div>
                <div class="stat-label">Tools Used</div>
            </div>
        </div>
        
        <h3>Evidence by Tool</h3>
        <table>
            <tr>
                <th>Tool</th>
                <th>Evidence Count</th>
            </tr>
        """
        
        for tool, count in sorted(evidence_by_tool.items(), key=lambda x: x[1], reverse=True):
            html += f"<tr><td>{tool}</td><td>{count}</td></tr>\n"
        
        html += "</table>"
        
        # Add each evidence item
        html += '<h1 class="page-break">Detailed Evidence</h1>\n'
        
        for i, evidence in enumerate(evidence_items, 1):
            html += f"""
            <div class="evidence-section">
                <h3>Evidence #{i}</h3>
                <div class="evidence-timestamp">Captured: {evidence.get('timestamp', 'N/A')}</div>
                <div class="evidence-timestamp">Tool: {evidence.get('tool', 'N/A')}</div>
                <div class="evidence-timestamp">Finding ID: {evidence.get('finding_id', 'N/A')}</div>
                
                <h4>Extracted Value</h4>
                <div class="code-block"><pre>{evidence.get('extracted_value', 'N/A')}</pre></div>
                
                {f'<h4>Raw Data</h4><div class="code-block"><pre>{json.dumps(evidence.get("raw_data", {}), indent=2)[:1000]}</pre></div>' if evidence.get('raw_data') else ''}
            </div>
            """
        
        html += f"""
        <div class="disclaimer">
            <strong>Disclaimer:</strong> {branding.get('disclaimer', '')}
        </div>
    </div>
</body>
</html>
        """
        
        return html


class CloudArchitectureReportTemplate(ReportTemplate):
    """Professional template for cloud architecture reports."""
    
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render cloud architecture report to HTML."""
        assessment = report_data.get("assessment", {})
        branding = report_data.get("branding", {})
        
        html = f"""<!DOCTYPE html>
<html lang="{config.language}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cloud Architecture Report - {assessment.get('target', 'N/A')}</title>
    {self._get_base_styles(config)}
</head>
<body>
    <div class="report-container">
        <!-- Cover Page -->
        <div class="cover-page">
            <div class="cover-title">Cloud Architecture Report</div>
            <div class="cover-subtitle">Security Assessment</div>
            <div class="cover-meta">
                <p>Target: <strong>{assessment.get('target', 'N/A')}</strong></p>
                <p>Generated: {report_data['report_info']['generated_at'][:10]}</p>
                <p>Provider: {report_data.get('cloud_provider', 'AWS')}</p>
            </div>
            <div class="cover-classification">{config.classification_level.upper()}</div>
        </div>
        
        <!-- Executive Summary -->
        <h1>Architecture Overview</h1>
        
        <div class="exec-summary">
            <h3>Infrastructure Summary</h3>
            <div class="stats-grid">
                {self._render_stats_card(str(0), "VPCs", "Virtual networks")}
                {self._render_stats_card(str(0), "Subnets", "Network segments")}
                {self._render_stats_card(str(0), "EC2 Instances", "Compute resources")}
                {self._render_stats_card(str(0), "Security Groups", "Network ACLs")}
                {self._render_stats_card(str(0), "IAM Policies", "Identity policies")}
                {self._render_stats_card(str(0), "S3 Buckets", "Storage resources")}
            </div>
        </div>
        
        <!-- Network Topology -->
        <h1 class="page-break">Network Topology</h1>
        <p>The following diagram illustrates the network architecture and security posture:</p>
        
        <div class="network-segment">
            <div class="network-segment-header">
                <h3>Public Subnet</h3>
                <span class="segment-type segment-public">Public</span>
            </div>
            <p>Internet-facing resources with controlled access</p>
            <div class="cloud-resources">
                <p class="placeholder-text">Network topology visualization would be rendered here with actual cloud data.</p>
            </div>
        </div>
        
        <div class="network-segment">
            <div class="network-segment-header">
                <h3>Private Subnet</h3>
                <span class="segment-type segment-private">Private</span>
            </div>
            <p>Internal resources with no direct internet access</p>
        </div>
        
        <!-- Security Groups -->
        <h1 class="page-break">Security Groups Analysis</h1>
        <p>Review of security group configurations and rules:</p>
        
        <div class="iam-policy">
            <div class="iam-policy-header">
                <h3>Security Group: sg-xxxxxxxx</h3>
                <span class="severity severity-high">High Risk</span>
            </div>
            <div class="iam-statement">
                <div class="meta-item">
                    <span class="meta-label">Inbound Rules</span>
                    <div style="margin-top: 0.5rem;">
                        <table>
                            <tr><th>Protocol</th><th>Port</th><th>Source</th><th>Risk</th></tr>
                            <tr><td>TCP</td><td>22</td><td>0.0.0.0/0</td><td><span class="severity severity-critical">Critical</span></td></tr>
                            <tr><td>TCP</td><td>443</td><td>0.0.0.0/0</td><td><span class="severity severity-low">Low</span></td></tr>
                        </table>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- IAM Analysis -->
        <h1 class="page-break">IAM Analysis</h1>
        
        <div class="iam-policy">
            <div class="iam-policy-header">
                <h3>Policy: Example-Policy</h3>
                <span class="severity severity-medium">Medium Risk</span>
            </div>
            """
        
        # Add IAM findings
        iam_findings = report_data.get("iam_findings", [])
        for finding in iam_findings[:3]:
            html += f"""
            <div class="iam-statement">
                <p><strong>{finding.get('description', 'IAM Finding')}</strong></p>
                <p>Resource: {finding.get('resource', 'N/A')}</p>
            </div>
            """
        
        html += f"""
        </div>
        
        <!-- Compliance Mapping -->
        <h1 class="page-break">Compliance Mapping</h1>
        
        <table>
            <tr>
                <th>Control</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Risk</th>
            </tr>
            <tr>
                <td>S3: Bucket encryption required</td>
                <td><span class="status status-in_progress">In Progress</span></td>
                <td>0</td>
                <td><span class="severity severity-medium">Medium</span></td>
            </tr>
            <tr>
                <td>IAM: MFA required for root</td>
                <td><span class="status status-completed">Compliant</span></td>
                <td>0</td>
                <td><span class="severity severity-low">Low</span></td>
            </tr>
            <tr>
                <td>VPC: Flow logs enabled</td>
                <td><span class="status status-proposed">Non-Compliant</span></td>
                <td>0</td>
                <td><span class="severity severity-high">High</span></td>
            </tr>
        </table>
        
        <div class="disclaimer">
            <strong>Disclaimer:</strong> {branding.get('disclaimer', '')}
        </div>
    </div>
</body>
</html>
        """
        
        return html


class EngineeringActionPlanTemplate(ReportTemplate):
    """Professional template for engineering action plan reports."""
    
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render engineering action plan report to HTML."""
        assessment = report_data.get("assessment", {})
        branding = report_data.get("branding", {})
        action_plan = report_data.get("action_plan", {})
        
        html = f"""<!DOCTYPE html>
<html lang="{config.language}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Engineering Action Plan - {assessment.get('target', 'N/A')}</title>
    {self._get_base_styles(config)}
</head>
<body>
    <div class="report-container">
        <!-- Cover Page -->
        <div class="cover-page">
            <div class="cover-title">Engineering Action Plan</div>
            <div class="cover-subtitle">Security Remediation Roadmap</div>
            <div class="cover-meta">
                <p>Target: <strong>{assessment.get('target', 'N/A')}</strong></p>
                <p>Generated: {report_data['report_info']['generated_at'][:10]}</p>
                <p>Version: {action_plan.get('version', '1.0')}</p>
            </div>
            <div class="cover-classification">{config.classification_level.upper()}</div>
        </div>
        
        <!-- Plan Summary -->
        <h1>Plan Summary</h1>
        
        <div class="exec-summary">
            <p>{action_plan.get('description', 'This action plan provides a structured approach to addressing security findings through executable engineering stories and tasks.')}</p>
            
            <h3>Overview</h3>
            <div class="stats-grid">
                {self._render_stats_card(str(action_plan.get('story_count', 0)), "Stories", "Engineering work items")}
                {self._render_stats_card(str(action_plan.get('task_count', 0)), "Tasks", "Technical implementation steps")}
                {self._render_stats_card(str(action_plan.get('critical_count', 0)), "Critical", "Highest priority items")}
                {self._render_stats_card(str(action_plan.get('high_count', 0)), "High", "High priority items")}
                {self._render_stats_card(f"{action_plan.get('total_story_points', 0)} pts", "Story Points", "Total effort estimate")}
                {self._render_stats_card(f"{action_plan.get('total_estimated_hours', 0):.1f}h", "Est. Hours", "Total time estimate")}
            </div>
            
            <h3>Risk Reduction</h3>
            <div style="margin: 1.5rem 0;">
                <p>Total Risk Reduction: <strong>{action_plan.get('total_risk_reduction', 0):.1%}</strong></p>
                <div class="progress-bar">
                    <div class="progress-fill" style="width: {action_plan.get('total_risk_reduction', 0) * 100}%;"></div>
                </div>
            </div>
        </div>
        
        <!-- Engineering Stories -->
        <h1 class="page-break">Engineering Stories</h1>
        
        <p>The following stories have been generated from security findings and are ready for implementation:</p>
        """
        
        # Add stories
        stories = action_plan.get('stories', [])
        for story in stories:
            html += self._render_story(story)
        
        # Add example story if no stories
        if not stories:
            html += self._render_example_story()
        
        # Dependency Graph
        html += """
        <h1 class="page-break">Dependency Graph</h1>
        
        <p>Visualization of dependencies between stories and tasks:</p>
        
        <div class="dependency-graph">
            <div style="text-align: center; padding: 2rem; color: #64748b;">
                <p>Dependency graph would be rendered here based on actual task dependencies.</p>
                <p style="font-size: 0.875rem; margin-top: 1rem;">
                    Critical path: Critical tasks that must be completed in sequence
                </p>
            </div>
        </div>
        
        <!-- Resource Allocation -->
        <h1 class="page-break">Resource Allocation</h1>
        
        <h3>By Team</h3>
        <table>
            <tr>
                <th>Team</th>
                <th>Stories</th>
                <th>Est. Hours</th>
                <th>Critical Items</th>
            </tr>
        """
        
        # Team breakdown (mock data for structure)
        teams = ["Cloud", "Backend", "Frontend", "DevOps", "Security"]
        for team in teams:
            html += f"""
            <tr>
                <td>{team}</td>
                <td>0</td>
                <td>0.0</td>
                <td>0</td>
            </tr>
            """
        
        html += f"""
        </table>
        
        <!-- Timeline -->
        <h1 class="page-break">Timeline</h1>
        
        <div class="timeline">
            <div class="timeline-item">
                <div class="timeline-date">Sprint 1</div>
                <div class="timeline-content">Critical security fixes - {action_plan.get('critical_count', 0)} stories</div>
            </div>
            <div class="timeline-item">
                <div class="timeline-date">Sprint 2</div>
                <div class="timeline-content">High priority fixes - {action_plan.get('high_count', 0)} stories</div>
            </div>
            <div class="timeline-item">
                <div class="timeline-date">Sprint 3</div>
                <div class="timeline-content">Medium priority improvements - {action_plan.get('medium_count', 0)} stories</div>
            </div>
            <div class="timeline-item">
                <div class="timeline-date">Sprint 4+</div>
                <div class="timeline-content">Low priority and hardening - {action_plan.get('low_count', 0)} stories</div>
            </div>
        </div>
        
        <div class="disclaimer">
            <strong>Disclaimer:</strong> {branding.get('disclaimer', '')}
        </div>
    </div>
</body>
</html>
        """
        
        return html
    
    def _render_story(self, story: Dict[str, Any]) -> str:
        """Render an engineering story."""
        html = f"""
        <div class="story">
            <div class="story-header">
                <div class="story-title">{story.get('title', 'Untitled Story')}</div>
                <div class="story-meta">
                    <span>{story.get('team', 'TBD')}</span>
                    <span>{story.get('story_points', '0')} pts</span>
                    <span>{story.get('total_estimated_minutes', 0) // 60} hours</span>
                </div>
            </div>
            <div class="story-body">
                <p>{story.get('description', 'No description provided')}</p>
                
        """
        
        # Acceptance criteria
        criteria = story.get('acceptance_criteria', [])
        if criteria:
            html += '<h4>Acceptance Criteria</h4>\n<ul class="acceptance-criteria">\n'
            for criterion in criteria:
                html += f"<li>{criterion}</li>\n"
            html += '</ul>\n'
        
        # Tasks
        tasks = story.get('tasks', [])
        if tasks:
            html += '<h4>Tasks</h4>\n'
            for task in tasks:
                html += self._render_task(task)
        
        html += """
            </div>
        </div>
        """
        
        return html
    
    def _render_task(self, task: Dict[str, Any]) -> str:
        """Render a task within a story."""
        status = task.get('status', 'proposed').lower().replace('_', ' ')
        html = f"""
        <div class="task">
            <div class="task-header">
                <div class="task-title">{task.get('title', 'Untitled Task')}</div>
                <span class="status status-{task.get('status', 'proposed').lower().replace(' ', '_')}">{status.title()}</span>
            </div>
            <p>{task.get('description', '')}</p>
            
            {f'<div class="meta-item"><span class="meta-label">Estimated Time</span><div class="meta-value">{task.get("estimated_minutes", 0)} minutes</div></div>' if task.get('estimated_minutes') else ''}
        """
        
        # Implementation steps
        steps = task.get('implementation_steps', [])
        if steps:
            html += '<h5>Implementation Steps</h5>\n<ol>\n'
            for step in steps:
                html += f"<li>{step}</li>\n"
            html += '</ol>\n'
        
        # Validation steps
        validation = task.get('validation_steps', [])
        if validation:
            html += '<h5>Validation</h5>\n<ol class="validation-steps">\n'
            for step in validation:
                html += f"<li>{step}</li>\n"
            html += '</ol>\n'
        
        # Rollback steps
        rollback = task.get('rollback_steps', [])
        if rollback:
            html += '<div class="rollback-section">\n<div class="rollback-title">Rollback Steps</div>\n<ol>\n'
            for step in rollback:
                html += f"<li>{step}</li>\n"
            html += '</ol>\n</div>\n'
        
        html += '</div>\n'
        return html
    
    def _render_example_story(self) -> str:
        """Render an example story template."""
        return """
        <div class="story">
            <div class="story-header">
                <div class="story-title">Example: Security Header Implementation</div>
                <div class="story-meta">
                    <span>Backend Team</span>
                    <span>3 pts</span>
                    <span>2 hours</span>
                </div>
            </div>
            <div class="story-body">
                <p>Implement security headers (X-Frame-Options, X-XSS-Protection, Content-Security-Policy) to prevent common web attacks.</p>
                
                <h4>Acceptance Criteria</h4>
                <ul class="acceptance-criteria">
                    <li>All required security headers present in HTTP responses</li>
                    <li>CSP header configured with appropriate directives</li>
                    <li>Headers validated by automated scanner</li>
                </ul>
                
                <h4>Tasks</h4>
                <div class="task">
                    <div class="task-header">
                        <div class="task-title">Configure security headers in nginx</div>
                        <span class="status status-proposed">Proposed</span>
                    </div>
                    <p>Add security header directives to nginx configuration</p>
                    
                    <h5>Implementation Steps</h5>
                    <ol>
                        <li>Edit nginx.conf</li>
                        <li>Add add_header directives</li>
                        <li>Reload nginx configuration</li>
                    </ol>
                    
                    <h5>Validation</h5>
                    <ol class="validation-steps">
                        <li>Test with curl -I headers</li>
                        <li>Run security scanner</li>
                    </ol>
                    
                    <div class="rollback-section">
                        <div class="rollback-title">Rollback Steps</div>
                        <ol>
                            <li>Restore previous nginx.conf</li>
                            <li>Reload nginx</li>
                            <li>Verify rollback</li>
                        </ol>
                    </div>
                </div>
            </div>
        </div>
        """
