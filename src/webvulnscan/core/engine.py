"""Scan orchestration engine."""

from __future__ import annotations

import asyncio
import logging
from typing import Callable

from webvulnscan.config.settings import AppConfig
from webvulnscan.core.finding import Finding, ScanMetadata, ScanResult
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.spider import WebSpider
from webvulnscan.scanners.auth import AuthWeaknessScanner
from webvulnscan.scanners.fingerprint import FingerprintScanner
from webvulnscan.scanners.headers import SecurityHeadersScanner
from webvulnscan.scanners.misconfig import MisconfigurationScanner
from webvulnscan.scanners.ports import PortScanner
from webvulnscan.scanners.recon import ReconScanner
from webvulnscan.scanners.sensitive_files import SensitiveFilesScanner
from webvulnscan.scanners.sql_injection import SQLInjectionScanner
from webvulnscan.scanners.ssl_tls import SSLTLSScanner
from webvulnscan.scanners.waf import WAFDetector
from webvulnscan.scanners.xss import XSSScanner
from webvulnscan.scanners.base import BaseScanner
from webvulnscan.utils.http_client import AsyncHttpClient

logger = logging.getLogger("webvulnscan.engine")


class ScanEngine:
    """Coordinates crawling and modular vulnerability scanners."""

    def __init__(
        self,
        config: AppConfig,
        progress_callback: Callable[[str, float], None] | None = None,
    ) -> None:
        self.config = config
        self.progress_callback = progress_callback

    def _build_scanners(self, http: AsyncHttpClient) -> list[BaseScanner]:
        modules = self.config.modules
        registry: list[tuple[bool, type[BaseScanner]]] = [
            (modules.recon, ReconScanner),
            (modules.waf_detection, WAFDetector),
            (modules.fingerprint, FingerprintScanner),
            (modules.headers, SecurityHeadersScanner),
            (modules.ssl_tls, SSLTLSScanner),
            (modules.port_scan, PortScanner),
            (modules.sensitive_files, SensitiveFilesScanner),
            (modules.misconfiguration, MisconfigurationScanner),
            (modules.auth_weakness, AuthWeaknessScanner),
            (modules.sql_injection, SQLInjectionScanner),
            (modules.xss, XSSScanner),
        ]
        scanners: list[BaseScanner] = []
        for enabled, cls in registry:
            if enabled:
                scanners.append(cls(self.config, http, self.progress_callback))
        return scanners

    async def run_scan(self, targets: list[ScanTarget]) -> ScanResult:
        metadata = ScanMetadata(targets=[t.base_url for t in targets])
        all_findings: list[Finding] = []
        crawl_summary: dict = {}

        async with AsyncHttpClient(self.config) as http:
            spider = WebSpider(self.config, http)
            scanners = self._build_scanners(http)

            for target in targets:
                logger.info("Starting scan for %s", target.base_url)
                context = None

                if self.config.modules.crawl:
                    self._progress(f"Crawling {target.host}", 5)
                    context = await spider.crawl(target)
                    metadata.pages_crawled += len(context.pages)
                else:
                    from webvulnscan.crawlers.models import CrawlContext

                    context = CrawlContext(base_url=target.base_url, host=target.host)
                    status, html, _ = await http.get_text(target.base_url)
                    if status:
                        context.add_page(target.base_url, html)

                for scanner in scanners:
                    if scanner.name == "sql_injection" and not context.injection_points:
                        if self.config.modules.crawl:
                            continue
                    self._progress(f"Running {scanner.name}", 0)
                    try:
                        findings = await scanner.scan(target, context)
                        all_findings.extend(findings)
                        metadata.modules_run.append(scanner.name)
                        if context.waf_detected:
                            metadata.waf_detected = True
                        metadata.technologies = list(
                            set(metadata.technologies + context.technologies)
                        )
                    except Exception as exc:
                        logger.exception("Scanner %s failed: %s", scanner.name, exc)

                crawl_summary[target.base_url] = {
                    "pages": len(context.pages),
                    "forms": len(context.forms),
                    "injection_points": len(context.injection_points),
                    "waf": context.waf_name,
                }

            metadata.requests_made = http.request_count

        # Deduplicate findings by title+url+parameter
        seen: set[tuple] = set()
        unique: list[Finding] = []
        for f in all_findings:
            key = (f.title, f.url, f.parameter, f.category)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        result = ScanResult(
            metadata=metadata,
            findings=sorted(unique, key=lambda x: (-x.cvss_score, x.title)),
            crawl_data=crawl_summary,
        )
        result.finalize()
        return result

    def _progress(self, message: str, percent: float) -> None:
        if self.progress_callback:
            self.progress_callback(message, percent)

    def run(self, targets: list[ScanTarget]) -> ScanResult:
        """Synchronous entry point."""
        return asyncio.run(self.run_scan(targets))
