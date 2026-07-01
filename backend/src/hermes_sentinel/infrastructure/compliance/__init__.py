"""Compliance infrastructure module.

Simplified version - core framework definitions only.
"""

from .frameworks import (
    FrameworkLibrary,
    get_pci_dss_framework,
    get_iso27001_framework,
    get_soc2_framework,
    get_gdpr_framework,
    get_hipaa_framework,
    get_nist_800_53_framework,
)

__all__ = [
    "FrameworkLibrary",
    "get_pci_dss_framework",
    "get_iso27001_framework",
    "get_soc2_framework",
    "get_gdpr_framework",
    "get_hipaa_framework",
    "get_nist_800_53_framework",
]
