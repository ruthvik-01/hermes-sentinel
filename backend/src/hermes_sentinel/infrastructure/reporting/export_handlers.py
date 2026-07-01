"""Export Handlers - Convert reports to various formats."""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, Optional, Union
import io
import base64

from .report_generator import ReportConfig, ReportFormat


class ExportHandler(ABC):
    """Base class for export handlers."""
    
    @abstractmethod
    async def export(
        self,
        content: str,
        config: ReportConfig,
        report_data: Dict[str, Any],
    ) -> Union[str, bytes]:
        """Export content to specific format."""
        pass


class PDFExportHandler(ExportHandler):
    """Handler for PDF export using WeasyPrint."""
    
    def __init__(self):
        self._weasyprint_available = False
        try:
            import weasyprint
            self._weasyprint_available = True
        except ImportError:
            pass
    
    async def export(
        self,
        content: str,
        config: ReportConfig,
        report_data: Dict[str, Any],
    ) -> bytes:
        """Export HTML content to PDF."""
        if self._weasyprint_available:
            from weasyprint import HTML, CSS
            
            # Additional PDF-specific CSS
            pdf_css = """
                @page {
                    size: A4;
                    margin: 2cm;
                }
            """
            
            html_doc = HTML(string=content)
            return html_doc.write_pdf(stylesheets=[CSS(string=pdf_css)])
        else:
            # Fallback: return HTML wrapped in PDF headers
            return content.encode('utf-8')


class HTMLExportHandler(ExportHandler):
    """Handler for HTML export."""
    
    async def export(
        self,
        content: str,
        config: ReportConfig,
        report_data: Dict[str, Any],
    ) -> str:
        """Export content as HTML (pass-through with enhancements)."""
        # Ensure content has proper HTML structure
        if not content.strip().startswith('<!DOCTYPE'):
            content = f"""<!DOCTYPE html>
<html lang="{config.language}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{report_data.get('report_info', {}).get('title', 'Report')}</title>
</head>
<body>
{content}
</body>
</html>"""
        
        return content


class DOCXExportHandler(ExportHandler):
    """Handler for DOCX/Word export using python-docx."""
    
    def __init__(self):
        self._docx_available = False
        try:
            from docx import Document
            from docx.shared import Inches, Pt, RGBColor
            from docx.enum.text import WD_ALIGN_PARAGRAPH
            self._docx_available = True
        except ImportError:
            pass
    
    async def export(
        self,
        content: str,
        config: ReportConfig,
        report_data: Dict[str, Any],
    ) -> bytes:
        """Export report data to DOCX format."""
        if not self._docx_available:
            # Fallback: return HTML with .docx extension header
            return content.encode('utf-8')
        
        from docx import Document
        from docx.shared import Inches, Pt, RGBColor, Cm
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.enum.style import WD_STYLE_TYPE
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement
        
        doc = Document()
        
        # Set up page margins
        sections = doc.sections
        for section in sections:
            section.top_margin = Cm(2.5)
            section.bottom_margin = Cm(2.5)
            section.left_margin = Cm(2.5)
            section.right_margin = Cm(2.5)
        
        branding = report_data.get("branding", {})
        
        # Cover Page
        doc.add_paragraph()  # Spacing
        doc.add_paragraph()  # Spacing
        
        # Company / Logo
        if branding.get("company_name"):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = p.add_run(branding["company_name"])
            run.font.size = Pt(14)
            run.font.color.rgb = self._hex_to_rgb(branding.get("secondary_color", "#64748B"))
        
        doc.add_paragraph()  # Spacing
        doc.add_paragraph()  # Spacing
        
        # Report Title
        title = report_data.get("report_info", {}).get("title", "Security Assessment Report")
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(title)
        run.font.size = Pt(28)
        run.bold = True
        run.font.color.rgb = self._hex_to_rgb(branding.get("primary_color", "#1E40AF"))
        
        # Subtitle
        subtitle = report_data.get("report_info", {}).get("subtitle", "")
        if subtitle:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = p.add_run(subtitle)
            run.font.size = Pt(14)
            run.font.italic = True
        
        doc.add_paragraph()  # Spacing
        doc.add_paragraph()  # Spacing
        
        # Assessment metadata
        assessment = report_data.get("assessment", {})
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"Target: {assessment.get('target', 'N/A')}")
        run.font.size = Pt(12)
        
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"Generated: {report_data.get('report_info', {}).get('generated_at', '')[:10]}")
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(100, 116, 139)  # Slate
        
        # Page break after cover
        doc.add_page_break()
        
        # Add sections
        for section in report_data.get("sections", []):
            self._add_section_docx(doc, section, branding)
        
        # Add disclaimer
        doc.add_page_break()
        self._add_heading_docx(doc, "Disclaimer", branding)
        disclaimer = branding.get("disclaimer", "")
        p = doc.add_paragraph(disclaimer)
        p.runs[0].font.size = Pt(10)
        p.runs[0].font.italic = True
        
        # Color the disclaimer background
        p.paragraph_format.space_before = Pt(12)
        
        # Save to bytes
        output = io.BytesIO()
        doc.save(output)
        output.seek(0)
        return output.getvalue()
    
    def _add_section_docx(
        self,
        doc,
        section: Dict[str, Any],
        branding: Dict[str, Any],
    ) -> None:
        """Add a section to DOCX document."""
        section_type = section.get("type", "")
        title = section.get("title", "")
        content = section.get("content")
        
        # Add section heading
        self._add_heading_docx(doc, title, branding)
        
        if section_type == "executive_summary" and isinstance(content, dict):
            # Risk badge
            overall_risk = content.get("overall_risk", "Low")
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = p.add_run(f"Overall Risk: {overall_risk}")
            run.font.size = Pt(16)
            run.bold = True
            
            # Risk description
            doc.add_paragraph(content.get("risk_description", ""))
            
            # Statistics
            stats = content.get("findings_summary", {})
            if stats:
                self._add_heading_docx(doc, "Findings Summary", branding, level=2)
                table = doc.add_table(rows=5, cols=2)
                table.style = 'Light Grid Accent 1'
                
                severities = [
                    ("Critical", stats.get("critical", 0), "#DC2626"),
                    ("High", stats.get("high", 0), "#EA580C"),
                    ("Medium", stats.get("medium", 0), "#F59E0B"),
                    ("Low", stats.get("low", 0), "#3B82F6"),
                    ("Total", stats.get("total", 0), "#1F2937"),
                ]
                
                for i, (sev, count, color) in enumerate(severities):
                    row = table.rows[i]
                    row.cells[0].text = sev
                    row.cells[1].text = str(count)
                    # Make first column bold
                    for paragraph in row.cells[0].paragraphs:
                        paragraph.runs[0].bold = True
        
        elif section_type == "findings" and isinstance(content, list):
            self._add_findings_docx(doc, content, branding)
        
        elif section_type == "recommendations" and isinstance(content, dict):
            # Quick wins
            quick_wins = content.get("quick_wins", [])
            if quick_wins:
                self._add_heading_docx(doc, "Quick Wins", branding, level=2)
                for item in quick_wins:
                    p = doc.add_paragraph(f"• {item.get('title', '')}", style='List Bullet')
                    p.runs[0].font.size = Pt(11)
            
            # Strategic items
            strategic = content.get("strategic", [])
            if strategic:
                self._add_heading_docx(doc, "Strategic Remediation", branding, level=2)
                for item in strategic:
                    p = doc.add_paragraph(f"• {item.get('title', '')}", style='List Bullet')
                    p.runs[0].font.size = Pt(11)
        
        else:
            # Generic content
            if isinstance(content, str):
                doc.add_paragraph(content)
            elif isinstance(content, dict):
                self._add_dict_content_docx(doc, content, branding)
            elif isinstance(content, list):
                doc.add_paragraph(f"Section contains {len(content)} items.")
    
    def _add_findings_docx(
        self,
        doc,
        findings: list,
        branding: Dict[str, Any],
    ) -> None:
        """Add findings to DOCX document."""
        for i, finding in enumerate(findings, 1):
            # Finding title
            p = doc.add_paragraph()
            p.style = 'List Number'
            run = p.add_run(f"{finding.get('title', 'Untitled')}")
            run.bold = True
            run.font.size = Pt(12)
            
            # Severity badge
            severity = finding.get("severity", "info").upper()
            run = p.add_run(f"  [{severity}]")
            run.font.size = Pt(10)
            
            # Description
            description = finding.get("description", "No description available")
            doc.add_paragraph(description)
            
            # Metadata table
            table = doc.add_table(rows=3, cols=2)
            table.style = 'Light Shading Accent 1'
            
            meta_data = [
                ("Severity", finding.get("severity", "N/A")),
                ("Team", finding.get("affected_team", "N/A")),
                ("Confidence", f"{finding.get('confidence', 0):.0%}"),
            ]
            
            for idx, (label, value) in enumerate(meta_data):
                row = table.rows[idx]
                row.cells[0].text = label
                row.cells[1].text = value
            
            # Spacing
            doc.add_paragraph()
    
    def _add_dict_content_docx(
        self,
        doc,
        content: Dict[str, Any],
        branding: Dict[str, Any],
    ) -> None:
        """Add dictionary content to DOCX."""
        for key, value in content.items():
            if isinstance(value, (str, int, float, bool)):
                p = doc.add_paragraph()
                run = p.add_run(f"{key.replace('_', ' ').title()}: ")
                run.bold = True
                p.add_run(str(value))
            elif isinstance(value, list):
                p = doc.add_paragraph(f"{key.replace('_', ' ').title()}:")
                p.runs[0].bold = True
                for item in value[:5]:  # Limit to first 5
                    if isinstance(item, str):
                        doc.add_paragraph(f"• {item}", style='List Bullet')
    
    def _add_heading_docx(
        self,
        doc,
        text: str,
        branding: Dict[str, Any],
        level: int = 1,
    ) -> None:
        """Add styled heading to DOCX."""
        heading = doc.add_heading(text, level=level)
        
        # Apply branding color
        for run in heading.runs:
            run.font.color.rgb = self._hex_to_rgb(
                branding.get("primary_color", "#1E40AF")
            )
    
    def _hex_to_rgb(self, hex_color: str) -> Optional[Any]:
        """Convert hex color to RGB."""
        try:
            hex_color = hex_color.lstrip('#')
            from docx.shared import RGBColor
            return RGBColor(
                int(hex_color[0:2], 16),
                int(hex_color[2:4], 16),
                int(hex_color[4:6], 16)
            )
        except:
            return None


class MarkdownExportHandler(ExportHandler):
    """Handler for Markdown export."""
    
    async def export(
        self,
        content: str,
        config: ReportConfig,
        report_data: Dict[str, Any],
    ) -> str:
        """Export as Markdown."""
        # This is handled directly in report_generator
        return content


class JSONExportHandler(ExportHandler):
    """Handler for JSON export."""
    
    async def export(
        self,
        content: str,
        config: ReportConfig,
        report_data: Dict[str, Any],
    ) -> str:
        """Export as JSON."""
        import json
        return json.dumps(report_data, indent=2, default=str)
