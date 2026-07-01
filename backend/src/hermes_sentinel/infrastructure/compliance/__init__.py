"""Compliance infrastructure module.

Core framework definitions and compliance standards engine.
"""

# Existing frameworks
from .frameworks import (
    FrameworkLibrary,
    get_pci_dss_framework,
    get_iso27001_framework,
    get_soc2_framework,
    get_gdpr_framework,
    get_hipaa_framework,
    get_nist_800_53_framework,
)

# New compliance standards
from .standards_mappings import (
    StandardsLibrary,
    StandardDefinition,
    StandardControl,
    StandardType,
    StandardScore,
    ControlScore,
    ComplianceReport,
    ScoreGrade,
    FindingMapping,
    ComplianceLevel,
    NistFunction,
    get_owasp_top10_2021,
    get_owasp_asvs_4_0,
    get_cis_benchmarks,
    get_nist_csf,
    get_standards_library,
)

# Compliance Engine
from .engine import (
    ComplianceEngine,
    get_compliance_engine,
)

# Compliance Service
from .service import (
    ComplianceService,
    get_compliance_service,
)

__all__ = [
    # Legacy frameworks
    "FrameworkLibrary",
    "get_pci_dss_framework",
    "get_iso27001_framework",
    "get_soc2_framework",
    "get_gdpr_framework",
    "get_hipaa_framework",
    "get_nist_800_53_framework",
    # Standards
    "StandardsLibrary",
    "StandardDefinition",
    "StandardControl",
    "StandardType",
    "StandardScore",
    "ControlScore",
    "ComplianceReport",
    "ScoreGrade",
    "FindingMapping",
    "ComplianceLevel",
    "NistFunction",
    "get_owasp_top10_2021",
    "get_owasp_asvs_4_0",
    "get_cis_benchmarks",
    "get_nist_csf",
    "get_standards_library",
    # Engine
    "ComplianceEngine",
    "get_compliance_engine",
    # Service
    "ComplianceService",
    "get_compliance_service",
]
