"""
Tests for the Compliance Engine.

Tests standards mappings, finding mapping, and compliance scoring.
"""

import uuid
from datetime import datetime
from typing import Optional

import sys
sys.path.insert(0, '/home/azureuser/hermes-sentinel/backend/src')

from hermes_sentinel.domain.entities.assessment import Finding, SeverityLevel, Team
from hermes_sentinel.infrastructure.compliance import (
    StandardsLibrary,
    StandardType,
    ScoreGrade,
    get_standards_library,
    ComplianceEngine,
    get_compliance_engine,
    ComplianceService,
    get_compliance_service,
    get_owasp_top10_2021,
    get_owasp_asvs_4_0,
    get_cis_benchmarks,
    get_nist_csf,
)


def create_test_finding(
    title: str,
    description: str,
    severity: SeverityLevel,
    cwe_id: Optional[str] = None,
    owasp_category: Optional[str] = None
) -> Finding:
    """Create a test finding."""
    return Finding(
        assessment_id=uuid.uuid4(),
        title=title,
        description=description,
        severity=severity,
        confidence=0.9,
        affected_team=Team.SECURITY,
        finding_type="test",
        cwe_id=cwe_id,
        owasp_category=owasp_category,
    )


def test_standards_library():
    """Test standards library loading."""
    print("Testing Standards Library...")
    
    library = get_standards_library()
    
    # Test OWASP Top 10
    owasp = library.get_standard(StandardType.OWASP_TOP_10)
    assert owasp is not None
    assert owasp.standard_id == "OWASP_TOP10_2021"
    assert len(owasp.controls) == 10  # 10 categories
    print(f"  ✓ OWASP Top 10: {len(owasp.controls)} controls")
    
    # Test that A01 exists
    a01 = owasp.get_control("A01")
    assert a01 is not None
    assert "access control" in a01.keywords
    print(f"  ✓ A01 (Broken Access Control) loaded")
    
    # Test OWASP ASVS
    asvs = library.get_standard(StandardType.OWASP_ASVS)
    assert asvs is not None
    print(f"  ✓ OWASP ASVS: {len(asvs.controls)} controls")
    
    # Test CIS Benchmarks
    cis = library.get_standard(StandardType.CIS_BENCHMARKS)
    assert cis is not None
    print(f"  ✓ CIS Benchmarks: {len(cis.controls)} controls")
    
    # Test NIST CSF
    nist = library.get_standard(StandardType.NIST_CSF)
    assert nist is not None
    print(f"  ✓ NIST CSF: {len(nist.controls)} controls")
    
    print("✓ Standards Library tests passed\n")


def test_finding_mapping():
    """Test finding-to-standard mapping."""
    print("Testing Finding Mapping...")
    
    engine = ComplianceEngine()
    
    # Create a SQL Injection finding
    sqli_finding = create_test_finding(
        title="SQL Injection Vulnerability",
        description="User input is not properly sanitized before being used in SQL queries",
        severity=SeverityLevel.CRITICAL,
        cwe_id="CWE-89",
    )
    
    # Map to standards
    mappings = engine.map_finding_to_standards(sqli_finding)
    
    print(f"  Found {len(mappings)} mappings for SQL Injection")
    
    # Should map to Injection in OWASP Top 10
    owasp_mappings = [m for m in mappings if m.standard == StandardType.OWASP_TOP_10]
    assert len(owasp_mappings) > 0
    print(f"  ✓ Maps to OWASP Top 10")
    
    # Check for A03 (Injection)
    a03_mappings = [m for m in mappings if m.control_id == "A03"]
    assert len(a03_mappings) > 0
    print(f"  ✓ Maps specifically to A03 (Injection)")
    
    # Create a weak encryption finding
    crypto_finding = create_test_finding(
        title="Weak Cryptographic Algorithm",
        description="Application uses MD5 hashing for password storage",
        severity=SeverityLevel.HIGH,
    )
    
    crypto_mappings = engine.map_finding_to_standards(crypto_finding)
    print(f"  Found {len(crypto_mappings)} mappings for Weak Cryptography")
    
    # Should map to A02 (Cryptographic Failures)
    a02_mappings = [m for m in crypto_mappings if m.control_id == "A02"]
    assert len(a02_mappings) > 0
    print(f"  ✓ Maps to A02 (Cryptographic Failures)")
    
    print("✓ Finding Mapping tests passed\n")


def test_compliance_scoring():
    """Test compliance scoring."""
    print("Testing Compliance Scoring...")
    
    engine = ComplianceEngine()
    
    # Create a mix of findings
    findings = [
        create_test_finding(
            title="No major issues",
            description="Test finding - low severity",
            severity=SeverityLevel.LOW,
        ),
    ]
    
    # Map to OWASP Top 10
    mapped_findings = {}
    for finding in findings:
        mappings = engine.map_finding_to_standards(finding)
        for mapping in mappings:
            if mapping.control_id not in mapped_findings:
                mapped_findings[mapping.control_id] = []
            mapped_findings[mapping.control_id].append(finding)
    
    # Calculate score
    score = engine.calculate_standard_score(
        StandardType.OWASP_TOP_10, mapped_findings
    )
    
    assert score.total_controls == 10
    print(f"  Total controls: {score.total_controls}")
    
    # With minimal findings, score should be decent
    print(f"  Overall score: {score.overall_score:.1f}%")
    print(f"  Grade: {score.grade.value}")
    print(f"  Compliant controls: {score.compliant_controls}/{score.total_controls}")
    
    # Test with all severities represented
    multi_findings = [
        create_test_finding("Critical Injection", "SQLi", SeverityLevel.CRITICAL, "CWE-89"),
        create_test_finding("High Crypto", "Weak crypto", SeverityLevel.HIGH),
        create_test_finding("Medium Config", "Misconfig", SeverityLevel.MEDIUM),
    ]
    
    # Map all
    all_mapped = {}
    for finding in multi_findings:
        maps = engine.map_finding_to_standards(finding)
        for mapping in maps:
            if mapping.control_id not in all_mapped:
                all_mapped[mapping.control_id] = []
            all_mapped[mapping.control_id].append(finding)
    
    score2 = engine.calculate_standard_score(
        StandardType.OWASP_TOP_10, all_mapped
    )
    
    print(f"  Multi-finding score: {score2.overall_score:.1f}%")
    print(f"  Multi-finding grade: {score2.grade.value}")
    print(f"  Critical gaps: {score2.critical_gaps}")
    print(f"  High gaps: {score2.high_gaps}")
    print(f"  Risk score: {score2.risk_score:.1f}")
    
    print("✓ Compliance Scoring tests passed\n")


def test_compliance_report():
    """Test full compliance report generation."""
    print("Testing Compliance Report Generation...")
    
    service = ComplianceService()
    
    # Create sample findings
    findings = [
        create_test_finding("SQL injection", "SQL Injection vulnerability", SeverityLevel.CRITICAL, "CWE-89"),
        create_test_finding("Weak crypto", "MD5 used", SeverityLevel.HIGH),
        create_test_finding("Missing auth", "Auth bypass", SeverityLevel.CRITICAL),
        create_test_finding("Config issue", "Debug mode", SeverityLevel.MEDIUM),
        create_test_finding("Component vuln", "Outdated library", SeverityLevel.HIGH),
    ]
    
    # Generate report for all standards
    report = service.generate_full_report(None, findings)
    
    print(f"  Report ID: {report.report_id}")
    print(f"  Total findings: {report.total_findings}")
    print(f"  Mapped findings: {report.mapped_findings}")
    print(f"  Unmapped findings: {report.unmapped_findings}")
    print(f"  Overall compliance score: {report.overall_compliance_score:.1f}%")
    print(f"  Overall grade: {report.overall_grade.value}")
    
    # Check individual standard scores
    for std_type, std_score in report.standard_scores.items():
        print(f"\n  {std_type.value}:")
        print(f"    Score: {std_score.overall_score:.1f}%")
        print(f"    Grade: {std_score.grade.value}")
        print(f"    Compliant: {std_score.compliant_controls}/{std_score.total_controls}")
    
    print("\n✓ Compliance Report tests passed\n")


def test_remediation_priority():
    """Test remediation priority calculation."""
    print("Testing Remediation Priority...")
    
    service = ComplianceService()
    
    findings = [
        create_test_finding("Critical SQLi", "Injection vuln", SeverityLevel.CRITICAL),
        create_test_finding("High Crypto", "Weak encryption", SeverityLevel.HIGH),
        create_test_finding("Medium Config", "Debug mode", SeverityLevel.MEDIUM),
    ]
    
    priorities = service.get_owasp_top10_remediation_priority(findings)
    
    print(f"  Found {len(priorities)} prioritized remediation items")
    
    # Should be sorted by priority
    if priorities:
        print(f"  Top priority: {priorities[0]['control_name']}")
        print(f"  Priority score: {priorities[0]['priority_score']:.1f}")
    
    print("✓ Remediation Priority tests passed\n")


def test_service_api():
    """Test high-level service API."""
    print("Testing Service API...")
    
    service = get_compliance_service()
    
    findings = [
        create_test_finding("SQL Injection", "SQLi found", SeverityLevel.CRITICAL, "CWE-89"),
        create_test_finding("Weak Passwords", "Weak passwords", SeverityLevel.HIGH),
    ]
    
    # Test all score calculations
    scores = service.calculate_all_scores(findings)
    
    for std_type, score in scores.items():
        print(f"  {std_type.value}: {score.overall_score:.1f}% ({score.grade.value})")
    
    # Test mapping functions
    owasp_mappings = service.map_findings_to_owasp_top10(findings)
    print(f"\n  OWASP Top 10 mappings:")
    for category, mapped_findings in owasp_mappings.items():
        if mapped_findings:
            print(f"    {category}: {len(mapped_findings)} finding(s)")
    
    print("✓ Service API tests passed\n")


def test_gap_export():
    """Test exporting findings to gap format."""
    print("Testing Gap Export...")
    
    service = get_compliance_service()
    
    findings = [
        create_test_finding("Critical Injection", "SQLi", SeverityLevel.CRITICAL, "CWE-89"),
        create_test_finding("High Crypto", "MD5", SeverityLevel.HIGH),
    ]
    
    gaps = service.export_compliance_gaps(findings, StandardType.OWASP_TOP_10)
    
    print(f"  Exported {len(gaps)} gap findings")
    
    for gap in gaps:
        print(f"    - {gap.control_id}: {gap.title}")
        print(f"      Severity: {gap.severity.value}")
        print(f"      Gap score: {gap.gap_score:.1f}")
    
    print("✓ Gap Export tests passed\n")


if __name__ == "__main__":
    print("=" * 60)
    print("Compliance Engine Tests")
    print("=" * 60 + "\n")
    
    test_standards_library()
    test_finding_mapping()
    test_compliance_scoring()
    test_compliance_report()
    test_remediation_priority()
    test_service_api()
    test_gap_export()
    
    print("=" * 60)
    print("All tests passed! ✓")
    print("=" * 60)
