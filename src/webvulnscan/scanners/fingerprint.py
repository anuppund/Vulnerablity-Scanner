"""Technology and framework fingerprinting."""

from __future__ import annotations

import re

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner

TECH_SIGNATURES: list[tuple[str, str, str]] = [
    (r"wp-content|wordpress", "WordPress", "CMS"),
    (r"drupal", "Drupal", "CMS"),
    (r"joomla", "Joomla", "CMS"),
    (r"react|__NEXT_DATA__|next\.js", "React/Next.js", "Frontend"),
    (r"angular", "Angular", "Frontend"),
    (r"vue\.js|vuejs", "Vue.js", "Frontend"),
    (r"bootstrap", "Bootstrap", "CSS Framework"),
    (r"laravel", "Laravel", "PHP Framework"),
    (r"django", "Django", "Python Framework"),
    (r"express|x-powered-by:\s*express", "Express.js", "Node Framework"),
    (r"asp\.net|__VIEWSTATE", "ASP.NET", "Framework"),
    (r"php/\d|x-powered-by:\s*php", "PHP", "Language"),
    (r"nginx", "Nginx", "Web Server"),
    (r"apache", "Apache", "Web Server"),
    (r"cloudflare", "Cloudflare", "CDN/WAF"),
]


class FingerprintScanner(BaseScanner):
    name = "fingerprint"
    description = "Technology stack fingerprinting"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        detected: set[str] = set()

        status, body, headers = await self.http.get_text(target.base_url)
        combined = body + " " + str(headers)

        for pattern, name, category in TECH_SIGNATURES:
            if re.search(pattern, combined, re.I):
                key = f"{name}|{category}"
                if key not in detected:
                    detected.add(key)
                    context.technologies.append(name)
                    findings.append(
                        Finding(
                            title=f"Technology detected: {name}",
                            description=f"Identified {category} component: {name}",
                            severity=Severity.INFO,
                            category="technology_fingerprint",
                            url=target.base_url,
                            evidence=f"{category}: {name}",
                            scanner=self.name,
                            cvss_score=0.0,
                            confidence=0.7,
                        )
                    )

        server = headers.get("Server", headers.get("server", ""))
        if server:
            context.technologies.append(f"Server: {server}")

        self.report_progress(f"Detected {len(detected)} technologies", 100)
        return findings
