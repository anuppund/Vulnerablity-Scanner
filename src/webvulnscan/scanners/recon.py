"""Basic reconnaissance: DNS hints, reachable endpoints."""

from __future__ import annotations

import logging
import socket

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner

logger = logging.getLogger("webvulnscan.scanners.recon")


class ReconScanner(BaseScanner):
    name = "recon"
    description = "Target reconnaissance"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        self.report_progress("Resolving target", 10)

        try:
            addrs = socket.getaddrinfo(target.host, target.port, proto=socket.IPPROTO_TCP)
            ips = sorted({a[4][0] for a in addrs})
            findings.append(
                Finding(
                    title="Target resolution",
                    description=f"Resolved {target.host} to: {', '.join(ips)}",
                    severity=Severity.INFO,
                    category="information_disclosure",
                    url=target.base_url,
                    scanner=self.name,
                    cvss_score=0.0,
                    confidence=1.0,
                )
            )
        except socket.gaierror as exc:
            logger.warning("DNS resolution failed for %s: %s", target.host, exc)

        status, text, headers = await self.http.get_text(target.base_url)
        if status:
            server = headers.get("Server", headers.get("server", "unknown"))
            findings.append(
                Finding(
                    title="HTTP service reachable",
                    description=f"Base URL responded with HTTP {status}. Server header: {server}",
                    severity=Severity.INFO,
                    category="information_disclosure",
                    url=target.base_url,
                    evidence=f"Server: {server}",
                    scanner=self.name,
                    cvss_score=0.0,
                )
            )

        self.report_progress("Recon complete", 100)
        return findings
