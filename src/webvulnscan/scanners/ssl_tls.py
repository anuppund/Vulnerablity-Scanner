"""SSL/TLS configuration assessment."""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
from datetime import datetime, timezone

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner

logger = logging.getLogger("webvulnscan.scanners.ssl")


class SSLTLSScanner(BaseScanner):
    name = "ssl_tls"
    description = "TLS/SSL configuration checks"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        if target.scheme != "https" and target.port != 443:
            # Try HTTPS anyway for domain-only targets
            host = target.host
            port = 443
        else:
            host = target.host
            port = target.port if target.scheme == "https" else 443

        self.report_progress("Analyzing TLS", 30)
        result = await asyncio.get_event_loop().run_in_executor(
            None, self._check_tls, host, port
        )
        findings.extend(result)
        self.report_progress("TLS scan complete", 100)
        return findings

    def _check_tls(self, host: str, port: int) -> list[Finding]:
        findings: list[Finding] = []
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    version = ssock.version() or "unknown"
                    cipher = ssock.cipher()

                    findings.append(
                        Finding(
                            title="TLS connection established",
                            description=f"Protocol: {version}, Cipher: {cipher}",
                            severity=Severity.INFO,
                            category="information_disclosure",
                            url=f"https://{host}:{port}",
                            evidence=str(cipher),
                            scanner=self.name,
                            cvss_score=0.0,
                        )
                    )

                    if version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                        findings.append(
                            Finding.from_template(
                                "weak_ssl",
                                title=f"Weak TLS protocol in use: {version}",
                                description="Deprecated TLS version negotiated.",
                                severity=Severity.HIGH,
                                url=f"https://{host}:{port}",
                                remediation="Disable TLS 1.0/1.1; enforce TLS 1.2+.",
                                cwe_id="CWE-326",
                                scanner=self.name,
                            )
                        )

                    if cert:
                        not_after = cert.get("notAfter")
                        if not_after:
                            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                                tzinfo=timezone.utc
                            )
                            days = (exp - datetime.now(timezone.utc)).days
                            if days < 0:
                                findings.append(
                                    Finding.from_template(
                                        "weak_ssl",
                                        title="Certificate expired",
                                        description=f"Certificate expired {abs(days)} days ago.",
                                        severity=Severity.CRITICAL,
                                        url=f"https://{host}:{port}",
                                        evidence=not_after,
                                        scanner=self.name,
                                    )
                                )
                            elif days < 30:
                                findings.append(
                                    Finding(
                                        title="Certificate expiring soon",
                                        description=f"Certificate expires in {days} days.",
                                        severity=Severity.MEDIUM,
                                        category="weak_ssl",
                                        url=f"https://{host}:{port}",
                                        cvss_score=5.0,
                                        scanner=self.name,
                                    )
                                )
        except ssl.SSLError as exc:
            findings.append(
                Finding.from_template(
                    "weak_ssl",
                    title="TLS handshake failure",
                    description=str(exc),
                    severity=Severity.MEDIUM,
                    url=f"https://{host}:{port}",
                    scanner=self.name,
                )
            )
        except OSError as exc:
            logger.debug("TLS check failed for %s:%s - %s", host, port, exc)

        # Weak cipher probe (optional lightweight)
        weak_findings = self._probe_weak_ciphers(host, port)
        findings.extend(weak_findings)
        return findings

    def _probe_weak_ciphers(self, host: str, port: int) -> list[Finding]:
        findings: list[Finding] = []
        weak_suites = ["DES", "3DES", "RC4", "NULL", "EXPORT", "anon"]
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher = ssock.cipher()
                    if cipher and any(w in cipher[0].upper() for w in weak_suites):
                        findings.append(
                            Finding.from_template(
                                "weak_ssl",
                                title="Weak cipher suite negotiated",
                                description=f"Cipher {cipher[0]} may be considered weak.",
                                severity=Severity.MEDIUM,
                                url=f"https://{host}:{port}",
                                evidence=str(cipher),
                                scanner=self.name,
                            )
                        )
        except Exception:
            pass
        return findings
