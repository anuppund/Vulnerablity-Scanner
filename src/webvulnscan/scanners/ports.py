"""Async TCP port scanner for common services."""

from __future__ import annotations

import asyncio
import logging

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner

logger = logging.getLogger("webvulnscan.scanners.ports")

SERVICE_NAMES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
}


class PortScanner(BaseScanner):
    name = "port_scan"
    description = "TCP port and service discovery"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        ports = self.config.ports.common_ports
        timeout = self.config.ports.scan_timeout
        open_ports: list[int] = []

        self.report_progress("Scanning ports", 10)
        sem = asyncio.Semaphore(min(50, self.config.scan.max_threads))

        async def probe(port: int) -> int | None:
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(target.host, port),
                        timeout=timeout,
                    )
                    writer.close()
                    await writer.wait_closed()
                    return port
                except (OSError, asyncio.TimeoutError):
                    return None

        results = await asyncio.gather(*[probe(p) for p in ports])
        open_ports = [p for p in results if p is not None]

        for port in open_ports:
            service = SERVICE_NAMES.get(port, "unknown")
            sev = Severity.INFO
            if port in (23, 6379, 9200, 445):
                sev = Severity.MEDIUM
            findings.append(
                Finding.from_template(
                    "open_port",
                    title=f"Open port: {port}/{service}",
                    description=f"TCP port {port} ({service}) is open on {target.host}.",
                    severity=sev,
                    url=f"{target.host}:{port}",
                    evidence=f"TCP connect succeeded",
                    remediation="Close unnecessary ports; restrict via firewall/security groups.",
                    scanner=self.name,
                    confidence=0.9,
                )
            )

        self.report_progress(f"Found {len(open_ports)} open ports", 100)
        return findings
