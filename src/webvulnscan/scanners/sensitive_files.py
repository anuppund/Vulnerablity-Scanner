"""Sensitive file and directory exposure detection."""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import urljoin

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner
from webvulnscan.utils.payloads import load_lines

logger = logging.getLogger("webvulnscan.scanners.sensitive")


class SensitiveFilesScanner(BaseScanner):
    name = "sensitive_files"
    description = "Sensitive path and file exposure"

    SENSITIVE_SIGNATURES = [
        (b"root:", "passwd-like content"),
        (b"DB_PASSWORD", "environment secrets"),
        (b"APP_KEY", "application secrets"),
        (b"-----BEGIN", "private key material"),
        (b"<?php", "PHP source"),
        (b"sqlite", "database reference"),
    ]

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        paths = load_lines(self.config.wordlists.sensitive_files)
        paths += load_lines(self.config.wordlists.directories)
        paths = list(dict.fromkeys(paths))[:80]

        sem = asyncio.Semaphore(self.config.scan.max_threads)
        total = max(len(paths), 1)
        done = 0

        async def check_path(path: str) -> Finding | None:
            nonlocal done
            url = urljoin(target.base_url + "/", path.lstrip("/"))
            async with sem:
                resp = await self.http.get(url)
            done += 1
            self.report_progress(f"Probing {path}", done / total * 100)
            if resp is None:
                return None
            body = getattr(resp, "_body", b"")
            if resp.status not in (200, 401, 403):
                return None
            if resp.status in (401, 403):
                return Finding(
                    title=f"Protected resource discovered: /{path}",
                    description="Path exists but requires authentication (enumeration signal).",
                    severity=Severity.LOW,
                    category="information_disclosure",
                    url=url,
                    evidence=f"HTTP {resp.status}",
                    scanner=self.name,
                    cvss_score=3.0,
                )
            sig = self._match_sensitive(body)
            if sig or len(body) > 0:
                if resp.status == 200 and (sig or path.endswith((".env", ".git", ".sql", ".zip"))):
                    return Finding.from_template(
                        "sensitive_file_exposure",
                        title=f"Potentially sensitive resource exposed: /{path}",
                        description=f"HTTP 200 returned for sensitive path. {sig or 'Review content manually.'}",
                        severity=Severity.HIGH if sig else Severity.MEDIUM,
                        url=url,
                        evidence=sig or f"Status 200, {len(body)} bytes",
                        remediation="Restrict access via auth, remove from web root, or block in WAF.",
                        cwe_id="CWE-538",
                        scanner=self.name,
                        confidence=0.75 if sig else 0.5,
                    )
            return None

        tasks = [check_path(p) for p in paths]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Finding):
                findings.append(r)

        return findings

    def _match_sensitive(self, body: bytes) -> str:
        for sig, label in self.SENSITIVE_SIGNATURES:
            if sig in body[:8192]:
                return label
        return ""
