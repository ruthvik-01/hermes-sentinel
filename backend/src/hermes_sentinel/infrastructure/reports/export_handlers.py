"""
Export Handlers - Convert reports to various formats.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, Union
import json

from .models import ReportConfig, ReportFormat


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
            # Fallback: return HTML wrapped in PDF content type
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


class JSONExportHandler(ExportHandler):
    """Handler for JSON export."""
    
    async def export(
        self,
        content: str,
        config: ReportConfig,
        report_data: Dict[str, Any],
    ) -> str:
        """Export as JSON."""
        return json.dumps(report_data, indent=2, default=str)
