"""Tests for findings and CVSS scoring."""

from webvulnscan.core.finding import Finding, RiskSummary, Severity


def test_risk_summary_counts():
    findings = [
        Finding(
            title="A",
            description="d",
            severity=Severity.CRITICAL,
            category="sql_injection",
            cvss_score=9.8,
        ),
        Finding(
            title="B",
            description="d",
            severity=Severity.LOW,
            category="misconfiguration",
            cvss_score=3.0,
        ),
    ]
    rs = RiskSummary.from_findings(findings)
    assert rs.total_findings == 2
    assert rs.critical == 1
    assert rs.low == 1
    assert rs.max_cvss == 9.8


def test_finding_from_template():
    f = Finding.from_template(
        "sql_injection",
        title="SQLi",
        description="test",
    )
    assert f.cvss_score == 9.8
    assert f.severity == Severity.CRITICAL
