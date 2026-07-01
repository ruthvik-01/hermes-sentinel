"""Report Templates - HTML-based report templates."""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict

from .report_generator import ReportConfig, ReportType


class ReportTemplate(ABC):
    """Base class for report templates."""
    
    @abstractmethod
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render template to HTML string."""
        pass
    
    def _get_base_styles(self, config: ReportConfig) -> str:
        """Get base CSS styles for reports."""
        return f"""
        <style>
            @page {{
                margin: 2.5cm;
                @top-center {{
                    content: "{config.branding.header_text or config.branding.company_name}";
                    font-size: 9pt;
                    color: {config.branding.secondary_color};
                }}
                @bottom-center {{
                    content: "{config.branding.footer_text.format(year=datetime.utcnow().year)}";
                    font-size: 9pt;
                    color: {config.branding.secondary_color};
                }}
            }}
            
            * {{
                box-sizing: border-box;
            }}
            
            body {{
                font-family: 'Segoe UI', Arial, sans-serif;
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
                display: flex;
                flex-direction: column;
                justify-content: center;
                align-items: center;
                min-height: 80vh;
                text-align: center;
                padding: 3rem;
            }}
            
            .cover-logo {{
                max-width: 200px;
                margin-bottom: 2rem;
            }}
            
            .cover-title {{
                font-size: 2.5rem;
                font-weight: 700;
                color: {config.branding.primary_color};
                margin-bottom: 1rem;
            }}
            
            .cover-subtitle {{
                font-size: 1.25rem;
                color: {config.branding.secondary_color};
                margin-bottom: 2rem;
            }}
            
            .cover-meta {{
                font-size: 1rem;
                color: #64748b;
            }}
            
            .cover-classification {{
                background: {config.branding.accent_color if config.classification_level == 'public' else '#dc2626'};
                color: white;
                padding: 0.5rem 1.5rem;
                border-radius: 0.25rem;
                font-weight: 600;
                margin-top: 2rem;
                text-transform: uppercase;
            }}
            
            /* Typography */
            h1 {{
                font-size: 2rem;
                color: {config.branding.primary_color};
                border-bottom: 3px solid {config.branding.primary_color};
                padding-bottom: 0.5rem;
                margin-top: 0;
            }}
            
            h2 {{
                font-size: 1.5rem;
                color: #1a202c;
                margin-top: 2rem;
                border-left: 4px solid {config.branding.primary_color};
                padding-left: 0.75rem;
            }}
            
            h3 {{
                font-size: 1.25rem;
                color: #2d3748;
                margin-top: 1.5rem;
            }}
            
            /* Severity badges */
            .severity {{
                display: inline-block;
                padding: 0.25rem 0.75rem;
                border-radius: 0.25rem;
                font-weight: 600;
                font-size: 0.875rem;
            }}
            
            .severity-critical {{
                background: #fee2e2;
                color: #991b1b;
            }}
            
            .severity-high {{
                background: #ffedd5;
                color: #9a3412;
            }}
            
            .severity-medium {{
                background: #fef3c7;
                color: #92400e;
            }}
            
            .severity-low {{
                background: #dbeafe;
                color: #1e40af;
            }}
            
            .severity-info {{
                background: #f3f4f6;
                color: #4b5563;
            }}
            
            /* Executive Summary */
            .exec-summary {{
                background: #f8fafc;
                padding: 2rem;
                border-radius: 0.5rem;
                margin: 1.5rem 0;
            }}
            
            .risk-badge {{
                padding: 0.75rem 1.5rem;
                border-radius: 0.5rem;
                font-weight: 700;
                font-size: 1.25rem;
                text-align: center;
            }}
            
            .risk-critical {{
                background: #dc2626;
                color: white;
            }}
            
            .risk-high {{
                background: #ea580c;
                color: white;
            }}
            
            .risk-medium {{
                background: #f59e0b;
                color: white;
            }}
            
            .risk-low {{
                background: #10b981;
                color: white;
            }}
            
            /* Findings */
            .finding {{
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                margin: 1.5rem 0;
                overflow: hidden;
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
            }}
            
            .meta-value {{
                font-weight: 600;
                color: #1a202c;
            }}
            
            /* Evidence */
            .evidence-section {{
                background: #f8fafc;
                padding: 1rem;
                border-radius: 0.25rem;
                margin: 1rem 0;
            }}
            
            .evidence-title {{
                font-weight: 600;
                margin-bottom: 0.5rem;
            }}
            
            .code-block {{
                background: #1a202c;
                color: #e2e8f0;
                padding: 1rem;
                border-radius: 0.25rem;
                overflow-x: auto;
                font-family: 'Consolas', 'Monaco', monospace;
                font-size: 0.875rem;
            }}
            
            /* Recommendations */
            .recommendation {{
                border-left: 4px solid {config.branding.accent_color};
                padding: 1rem 1.5rem;
                margin: 1rem 0;
                background: #f0fdf4;
            }}
            
            .recommendation-title {{
                font-weight: 600;
                color: {config.branding.accent_color};
                margin-bottom: 0.5rem;
            }}
            
            /* Tables */
            table {{
                width: 100%;
                border-collapse: collapse;
                margin: 1.5rem 0;
            }}
            
            th {{
                background: {config.branding.primary_color};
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
            
            /* Risk Matrix */
            .risk-matrix {{
                display: grid;
                grid-template-columns: repeat(5, 1fr);
                gap: 2px;
                margin: 2rem 0;
            }}
            
            .risk-cell {{
                aspect-ratio: 1;
                display: flex;
                align-items: center;
                justify-content: center;
                font-weight: 600;
                font-size: 0.875rem;
            }}
            
            .risk-cell-low {{
                background: #dcfce7;
                color: #166534;
            }}
            
            .risk-cell-medium {{
                background: #fef9c3;
                color: #854d0e;
            }}
            
            .risk-cell-high {{
                background: #ffedd5;
                color: #9a3412;
            }}
            
            .risk-cell-critical {{
                background: #fee2e2;
                color: #991b1b;
            }}
            
            /* Stats Grid */
            .stats-grid {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                gap: 1rem;
                margin: 2rem 0;
            }}
            
            .stat-card {{
                background: white;
                border: 1px solid #e2e8f0;
                border-radius: 0.5rem;
                padding: 1.5rem;
                text-align: center;
            }}
            
            .stat-value {{
                font-size: 2rem;
                font-weight: 700;
                color: {config.branding.primary_color};
            }}
            
            .stat-label {{
                color: #64748b;
                font-size: 0.875rem;
            }}
            
            /* Disclaimer */
            .disclaimer {{
                background: #fef3c7;
                border: 1px solid #f59e0b;
                padding: 1rem;
                margin: 2rem 0;
                border-radius: 0.25rem;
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
            }}
        </style>
        """


class ExecutiveReportTemplate(ReportTemplate):
    """Template for executive reports."""
    
    def render(self, report_data: Dict[str, Any], config: ReportConfig) -> str:
        """Render executive report to HTML."""
        assessment = report_data.get("assessment", {})
        statistics = report_data.get("statistics", {})
        branding = report_data.get("branding", {})
        ai_insights = report_data.get("ai_insights", {})
        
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
            {f'<img src="data:image/png;base64,{branding.get("logo_data")}" class="cover-logo" alt="Logo">' if branding.get('logo_data') else ''}
            <div class="cover-title">{report_data['report_info']['title']}</div>
            <div class="cover-subtitle">{report_data['report_info'].get('subtitle', '')}</div>
            <div class="cover-meta">
                <p>Target: <strong>{assessment.get('target', 'N/A')}</strong></p>
                <p>Generated: {report_data['report_info']['generated_at'][:10]}</p>
            </div>
            <div class="cover-classification">{config.classification_level}</div>
        </div>
        
        <!-- Executive Summary -->
        <h1>Executive Summary</h1>
        
        <div class="exec-summary">
            <div style="text-align: center; margin-bottom: 2rem;">
                <div class="risk-badge risk-{exec_summary_content.get('overall_risk', 'low').lower()}">
                    Overall Risk: {exec_summary_content.get('overall_risk', 'N/A')}
                </div>
            </div>
            
            <p>{exec_summary_content.get('risk_description', '')}</p>
            
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-value" style="color: #dc2626;">{statistics.get('severity_breakdown', {}).get('critical', 0)}</div>
                    <div class="stat-label">Critical</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: #ea580c;">{statistics.get('severity_breakdown', {}).get('high', 0)}</div>
                    <div class="stat-label">High</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: #f59e0b;">{statistics.get('severity_breakdown', {}).get('medium', 0)}</div>
                    <div class="stat-label">Medium</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{statistics.get('security_score', 0)}</div>
                    <div class="stat-label">Security Score</div>
                </div>
            </div>
        </div>
        
        <!-- Key Takeaways -->
        <h2>Key Takeaways</h2>
        <ul>
        """
        
        for takeaway in exec_summary_content.get('key_takeaways', []):
            html += f"<li>{takeaway}</li>\n"
        
        html += """</ul>
        
        <!-- AI Insights -->
        """
        
        if ai_insights.get("available"):
            html += f"""
        <h2>AI-Powered Insights</h2>
        <div class="exec-summary" style="background: #ede9fe; border-left: 4px solid #8b5cf6;">
            <p><strong>Executive Analysis:</strong> {ai_insights.get('executive_summary', 'AI analysis available')}</p>
        </div>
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
            html += f"<pre>{str(content)[:500]}...</pre>\n"
        elif isinstance(content, list):
            html += f"<p>{len(content)} items</p>\n"
        else:
            html += f"<p>{str(content)[:200]}</p>\n"
        
        html += "</div>\n"
        return html


class TechnicalReportTemplate(ReportTemplate):
    """Template for technical reports."""
    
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
            {f'<img src="data:image/png;base64,{branding.get("logo_data")}" class="cover-logo" alt="Logo">' if branding.get('logo_data') else ''}
            <div class="cover-title">{report_data['report_info']['title']}</div>
            <div class="cover-subtitle">Technical Assessment Report</div>
            <div class="cover-meta">
                <p>Target: <strong>{assessment.get('target', 'N/A')}</strong></p>
                <p>Generated: {report_data['report_info']['generated_at'][:10]}</p>
            </div>
            <div class="cover-classification">{config.classification_level}</div>
        </div>
        
        <!-- Table of Contents -->
        <h1>Table of Contents</h1>
        <ol>
        """
        
        for section in report_data.get("sections", []):
            html += f'<li>{section.get("title", "")}</li>\n'
        
        html += "</ol>\n"
        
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
                <p>{finding.get('description', 'No description available')}</p>
                
                <div class="finding-meta">
                    <div class="meta-item">
                        <div class="meta-label">Severity</div>
                        <div class="meta-value">{finding.get('severity', 'N/A')}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">Team</div>
                        <div class="meta-value">{finding.get('affected_team', 'N/A')}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">Confidence</div>
                        <div class="meta-value">{finding.get('confidence', 0):.0%}</div>
                    </div>
                    <div class="meta-item">
                        <div class="meta-label">Type</div>
                        <div class="meta-value">{finding.get('finding_type', 'N/A')}</div>
                    </div>
                </div>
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
        </div>
        """
        return html
    
    def _render_generic_section(self, section: Dict[str, Any]) -> str:
        """Render a generic section."""
        html = f'<h1>{section.get("title", "")}</h1>\n'
        content = section.get("content")
        
        if isinstance(content, dict):
            html += f'<pre>{str(content)}</pre>\n'
        elif isinstance(content, list):
            html += f'<p>{len(content)} items in this section</p>\n'
        else:
            html += f'<p>{str(content)}</p>\n'
        
        return html
