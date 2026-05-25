"""HTTP security headers analysis."""

from __future__ import annotations

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": Severity.MEDIUM,
        "desc": "HSTS not set; browsers may connect over insecure HTTP.",
        "remediation": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "severity": Severity.MEDIUM,
        "desc": "CSP not configured; increased XSS risk.",
        "remediation": "Define a restrictive Content-Security-Policy header.",
    },
    "X-Frame-Options": {
        "severity": Severity.LOW,
        "desc": "Clickjacking protection header missing.",
        "remediation": "Set X-Frame-Options: DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "severity": Severity.LOW,
        "desc": "MIME sniffing protection missing.",
        "remediation": "Set X-Content-Type-Options: nosniff",
    },
    "Referrer-Policy": {
        "severity": Severity.LOW,
        "desc": "Referrer policy not defined.",
        "remediation": "Set Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": Severity.INFO,
        "desc": "Permissions-Policy (Feature-Policy) not set.",
        "remediation": "Restrict browser features via Permissions-Policy.",
    },
}

INSECURE_HEADER_VALUES = {
    "Server": [r".+"],
    "X-Powered-By": [r".+"],
}


class SecurityHeadersScanner(BaseScanner):
    name = "headers"
    description = "Security headers assessment"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        self.report_progress("Analyzing headers", 20)

        status, _, headers = await self.http.get_text(target.base_url)
        if status == 0:
            return findings

        lower_headers = {k.lower(): v for k, v in headers.items()}

        for header, meta in SECURITY_HEADERS.items():
            if header.lower() not in lower_headers:
                findings.append(
                    Finding.from_template(
                        "missing_security_header",
                        title=f"Missing security header: {header}",
                        description=meta["desc"],
                        severity=meta["severity"],
                        url=target.base_url,
                        evidence=f"Header {header} not present in response",
                        remediation=meta["remediation"],
                        cwe_id="CWE-693",
                        scanner=self.name,
                        confidence=0.95,
                    )
                )

        # HSTS value check
        hsts = lower_headers.get("strict-transport-security", "")
        if hsts and "max-age=0" in hsts.replace(" ", ""):
            findings.append(
                Finding.from_template(
                    "misconfiguration",
                    title="HSTS disabled via max-age=0",
                    description="HSTS is explicitly disabled.",
                    severity=Severity.MEDIUM,
                    url=target.base_url,
                    evidence=hsts,
                    scanner=self.name,
                )
            )

        for header in ("Server", "X-Powered-By"):
            val = lower_headers.get(header.lower())
            if val:
                findings.append(
                    Finding(
                        title=f"Information disclosure: {header}",
                        description=f"The {header} header exposes stack/version info.",
                        severity=Severity.INFO,
                        category="information_disclosure",
                        url=target.base_url,
                        evidence=f"{header}: {val}",
                        remediation=f"Remove or genericize the {header} header.",
                        cvss_score=0.0,
                        scanner=self.name,
                    )
                )

        self.report_progress("Headers scan complete", 100)
        return findings
