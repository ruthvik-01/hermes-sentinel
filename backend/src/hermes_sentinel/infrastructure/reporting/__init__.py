"""
Report Generator Module - Comprehensive reporting for Hermes Sentinel.

Provides:
- Executive summaries with AI-powered insights
- Technical findings reports
- PDF, HTML, and DOCX export
- Custom branding support
- Evidence attachments
- Risk register export
"""

from .report_generator import ReportGenerator, ReportType, ReportFormat, ReportConfig
from .templates import ReportTemplate, ExecutiveReportTemplate, TechnicalReportTemplate
from .export_handlers import PDFExportHandler, HTMLExportHandler, DOCXExportHandler

__all__ = [
    "ReportGenerator",
    "ReportType",
    "ReportFormat",
    "ReportConfig",
    "ReportTemplate",
    "ExecutiveReportTemplate",
    "TechnicalReportTemplate",
    "PDFExportHandler",
    "HTMLExportHandler",
    "DOCXExportHandler",
]
