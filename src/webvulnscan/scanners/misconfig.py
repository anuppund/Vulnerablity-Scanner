"""Common web misconfiguration detection."""

from __future__ import annotations

import logging

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner

logger = logging.getLogger("webvulnscan.scanners.misconfig")


class MisconfigurationScanner(BaseScanner):
    name = "misconfiguration"
    description = "Common security misconfigurations"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        self.report_progress("Checking misconfigurations", 20)

        # HTTP on HTTPS site
        if target.scheme == "https":
            http_url = target.base_url.replace("https://", "http://")
            status, _, _ = await self.http.get_text(http_url)
            if status and status < 400:
                findings.append(
                    Finding.from_template(
                        "misconfiguration",
                        title="HTTP accessible alongside HTTPS",
                        description="Plain HTTP responds; may allow downgrade attacks without HSTS.",
                        severity=Severity.MEDIUM,
                        url=http_url,
                        remediation="Redirect HTTP to HTTPS; enforce HSTS.",
                        scanner=self.name,
                    )
                )

        status, body, headers = await self.http.get_text(target.base_url)
        if status:
            # CORS misconfiguration signals
            acao = headers.get("Access-Control-Allow-Origin", headers.get("access-control-allow-origin", ""))
            if acao == "*":
                findings.append(
                    Finding.from_template(
                        "misconfiguration",
                        title="Permissive CORS policy",
                        description="Access-Control-Allow-Origin: * allows any origin to read responses.",
                        severity=Severity.MEDIUM,
                        url=target.base_url,
                        evidence=acao,
                        remediation="Restrict ACAO to trusted origins; avoid wildcard with credentials.",
                        cwe_id="CWE-942",
                        scanner=self.name,
                    )
                )

            # Debug/error leakage
            debug_markers = ["stack trace", "traceback", "debug=true", "exception", "sql syntax"]
            body_lower = body.lower()
            for marker in debug_markers:
                if marker in body_lower:
                    findings.append(
                        Finding.from_template(
                            "misconfiguration",
                            title="Verbose error/debug output detected",
                            description=f"Response contains '{marker}' which may leak implementation details.",
                            severity=Severity.MEDIUM,
                            url=target.base_url,
                            evidence=marker,
                            remediation="Disable debug mode in production; use custom error pages.",
                            scanner=self.name,
                            confidence=0.6,
                        )
                    )
                    break

            # Cookie flags
            cookies = headers.get("Set-Cookie", headers.get("set-cookie", ""))
            if cookies and "httponly" not in cookies.lower():
                findings.append(
                    Finding(
                        title="Cookie missing HttpOnly flag",
                        description="Session cookies may be accessible to JavaScript (XSS impact).",
                        severity=Severity.MEDIUM,
                        category="misconfiguration",
                        url=target.base_url,
                        evidence=cookies[:200],
                        remediation="Set HttpOnly and Secure on session cookies.",
                        cvss_score=5.0,
                        cwe_id="CWE-1004",
                        scanner=self.name,
                    )
                )

        # Directory listing check on crawled paths
        for url in context.all_urls()[:20]:
            status, text, _ = await self.http.get_text(url)
            if "index of /" in text.lower() or "directory listing" in text.lower():
                findings.append(
                    Finding.from_template(
                        "misconfiguration",
                        title="Possible directory listing enabled",
                        description="Page content suggests directory indexing.",
                        severity=Severity.MEDIUM,
                        url=url,
                        remediation="Disable directory listing in web server config.",
                        scanner=self.name,
                    )
                )

        self.report_progress("Misconfiguration scan complete", 100)
        return findings
