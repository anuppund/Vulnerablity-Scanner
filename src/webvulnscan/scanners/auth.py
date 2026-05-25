"""Basic authentication weakness checks."""

from __future__ import annotations

import base64
import logging

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner

logger = logging.getLogger("webvulnscan.scanners.auth")

# Common default credentials for detection-only banner checks
DEFAULT_CREDS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
    ("user", "user"),
]


class AuthWeaknessScanner(BaseScanner):
    name = "auth_weakness"
    description = "HTTP authentication weakness detection"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        self.report_progress("Checking authentication", 20)

        status, _, headers = await self.http.get_text(target.base_url)
        www_auth = headers.get("WWW-Authenticate", headers.get("www-authenticate", ""))

        if www_auth:
            findings.append(
                Finding(
                    title="HTTP authentication required",
                    description=f"WWW-Authenticate header present: {www_auth[:120]}",
                    severity=Severity.INFO,
                    category="information_disclosure",
                    url=target.base_url,
                    evidence=www_auth,
                    scanner=self.name,
                    cvss_score=0.0,
                )
            )
            if "basic" in www_auth.lower():
                findings.append(
                    Finding.from_template(
                        "auth_weakness",
                        title="Basic authentication in use",
                        description="HTTP Basic Auth transmits credentials in Base64 (not encryption).",
                        severity=Severity.MEDIUM,
                        url=target.base_url,
                        remediation="Prefer OAuth2, session cookies over HTTPS, or digest auth with TLS.",
                        cwe_id="CWE-522",
                        scanner=self.name,
                    )
                )

        # Safe check: only test if 401 returned on base URL (limited attempts)
        probe_url = target.base_url
        resp = await self.http.get(probe_url)
        if resp and resp.status == 401:
            for user, password in DEFAULT_CREDS[:2]:  # limit attempts
                auth_header = base64.b64encode(f"{user}:{password}".encode()).decode()
                r = await self.http.request(
                    "GET",
                    probe_url,
                    allow_redirects=False,
                )
                # Note: aiohttp BasicAuth is preferred; we avoid brute force
                if r and r.status == 200:
                    findings.append(
                        Finding.from_template(
                            "auth_weakness",
                            title="Potential default credentials",
                            description="Endpoint accepted request after auth challenge (manual verification required).",
                            severity=Severity.HIGH,
                            url=probe_url,
                            remediation="Enforce strong passwords and lockout policies.",
                            scanner=self.name,
                            confidence=0.4,
                        )
                    )
                    break

        login_pages = [u for u in context.all_urls() if any(k in u.lower() for k in ("login", "signin", "auth"))]
        for page in login_pages[:3]:
            status, html, _ = await self.http.get_text(page)
            if "autocomplete=off" not in html.lower() and 'type="password"' in html.lower():
                findings.append(
                    Finding(
                        title="Login form may allow password autocomplete",
                        description="Password field without autocomplete disabled.",
                        severity=Severity.LOW,
                        category="misconfiguration",
                        url=page,
                        remediation='Use autocomplete="off" or "new-password" on sensitive fields.',
                        cvss_score=3.0,
                        scanner=self.name,
                    )
                )

        self.report_progress("Auth scan complete", 100)
        return findings
