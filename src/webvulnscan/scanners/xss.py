"""Reflected XSS detection with safe canary payloads."""

from __future__ import annotations

import html
import logging
import uuid

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext, InjectionPoint
from webvulnscan.scanners.base import BaseScanner
from webvulnscan.utils.payloads import load_lines
from webvulnscan.utils.url_helpers import build_url_with_param

logger = logging.getLogger("webvulnscan.scanners.xss")

CANARY = "wvsxsscanary"


class XSSScanner(BaseScanner):
    name = "xss"
    description = "Cross-site scripting detection"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        payloads = load_lines(self.config.wordlists.xss_payloads)
        safe_payloads = [
            f'<{CANARY}>',
            f'"><{CANARY}>',
            f"'><{CANARY}>",
            f"<svg/{CANARY}>",
        ]
        if payloads:
            # Replace alert(1) with canary for safety
            for p in payloads[:8]:
                safe = p.replace("alert(1)", CANARY).replace("alert`1`", CANARY)
                if CANARY in safe or "wvs" in safe.lower():
                    safe_payloads.append(safe)

        points = context.injection_points[:40]
        total = max(len(points), 1)

        for idx, point in enumerate(points):
            self.report_progress(f"Testing XSS on {point.parameter}", (idx + 1) / total * 100)
            result = await self._test_point(point, safe_payloads)
            if result:
                findings.append(result)

        return findings

    async def _test_point(self, point: InjectionPoint, payloads: list[str]) -> Finding | None:
        token = f"{CANARY}{uuid.uuid4().hex[:8]}"
        for payload_template in payloads:
            payload = payload_template.replace(CANARY, token)
            status, body, _ = await self._send(point, payload)
            if status == 0:
                continue

            if token in body and token not in html.escape(token):
                # Reflected without encoding
                if f"<{token}>" in body or f'"{token}"' in body or f"'{token}'" in body or token in body:
                    reflected_raw = token in body and html.escape(token) not in body
                    if reflected_raw or payload.replace(token, "") in body:
                        return Finding.from_template(
                            "xss_reflected",
                            title="Potential Reflected XSS",
                            description=(
                                f"Parameter '{point.parameter}' reflects unsanitized input. "
                                "A canary payload was reflected in the HTTP response."
                            ),
                            severity=Severity.HIGH,
                            url=point.url,
                            parameter=point.parameter,
                            evidence=f"Canary token reflected: {token[:32]}",
                            remediation=(
                                "Encode output contextually (HTML, JS, URL). "
                                "Use Content-Security-Policy and input validation."
                            ),
                            cwe_id="CWE-79",
                            scanner=self.name,
                            confidence=0.8,
                        )
        return None

    async def _send(self, point: InjectionPoint, value: str) -> tuple[int, str, dict]:
        if point.method == "GET":
            url = build_url_with_param(point.url, point.parameter, value)
            return await self.http.get_text(url)
        data = {f.name: f.value for f in (point.form.fields if point.form else [])}
        data[point.parameter] = value
        resp = await self.http.request("POST", point.url, data=data)
        if resp is None:
            return 0, "", {}
        body = getattr(resp, "_body", b"").decode("utf-8", errors="replace")
        return resp.status, body, dict(resp.headers)
