"""
Hermes Sentinel - Comprehensive Report Generator

Provides professional security reports in multiple formats:
- Executive Summary Reports
- Technical Detail Reports
- Evidence Collection Reports
- Cloud Architecture Reports
- Engineering Action Plan Reports

Export Formats: JSON, HTML, PDF
"""

from .models import (
    ReportType,
    ReportFormat,
    ReportConfig,
    BrandingConfig,
    ReportSection,
    GeneratedReport,
)
from .generator import ReportGenerator
from .templates import (
    ReportTemplate,
    ExecutiveReportTemplate,
    TechnicalReportTemplate,
    EvidenceReportTemplate,
    CloudArchitectureReportTemplate,
    EngineeringActionPlanTemplate,
)
from .export_handlers import (
    ExportHandler,
    PDFExportHandler,
    HTMLExportHandler,
    JSONExportHandler,
)

__all__ = [
    # Models
    "ReportType",
    "ReportFormat",
    "ReportConfig",
    "BrandingConfig",
    "ReportSection",
    "GeneratedReport",
    # Generator
    "ReportGenerator",
    # Templates
    "ReportTemplate",
    "ExecutiveReportTemplate",
    "TechnicalReportTemplate",
    "EvidenceReportTemplate",
    "CloudArchitectureReportTemplate",
    "EngineeringActionPlanTemplate",
    # Export Handlers
    "ExportHandler",
    "PDFExportHandler",
    "HTMLExportHandler",
    "JSONExportHandler",
]
