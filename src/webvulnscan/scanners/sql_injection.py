"""SQL injection detection via safe differential and error-based signals."""

from __future__ import annotations

import logging
import re

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext, InjectionPoint
from webvulnscan.scanners.base import BaseScanner
from webvulnscan.utils.payloads import load_lines
from webvulnscan.utils.url_helpers import build_url_with_param

logger = logging.getLogger("webvulnscan.scanners.sqli")

SQL_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL",
    r"Warning.*mysql_",
    r"PostgreSQL.*ERROR",
    r"ORA-\d{5}",
    r"Microsoft SQL Native Client error",
    r"SQLite/JDBCDriver",
    r"sqlite3\.OperationalError",
    r"Unclosed quotation mark",
    r"quoted string not properly terminated",
    r"syntax error at or near",
    r"SQLSTATE\[",
]


class SQLInjectionScanner(BaseScanner):
    name = "sql_injection"
    description = "SQL injection detection (non-destructive)"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        payloads = load_lines(self.config.wordlists.sql_payloads)
        if not payloads:
            payloads = ["'", "' OR '1'='1", "1 AND 1=2", "1' ORDER BY 1--"]

        points = context.injection_points[:50]  # cap for safety
        total = max(len(points), 1)

        for idx, point in enumerate(points):
            self.report_progress(f"Testing {point.parameter}", (idx + 1) / total * 100)
            result = await self._test_point(point, payloads)
            if result:
                findings.append(result)

        return findings

    async def _test_point(self, point: InjectionPoint, payloads: list[str]) -> Finding | None:
        baseline_status, baseline_body, _ = await self._send(point, point.original_value or "1")
        if baseline_status == 0:
            return None

        for payload in payloads:
            status, body, _ = await self._send(point, payload)
            if status == 0:
                continue

            if self._error_based_match(body):
                return Finding.from_template(
                    "sql_injection",
                    title="Potential SQL Injection (error-based)",
                    description=(
                        f"Parameter '{point.parameter}' may be vulnerable to SQL injection. "
                        "Database error patterns detected in response (detection only, no exploitation)."
                    ),
                    severity=Severity.HIGH,
                    url=point.url,
                    parameter=point.parameter,
                    evidence=f"Payload: {payload[:80]} | Pattern matched in response",
                    remediation="Use parameterized queries/prepared statements. Validate and sanitize all inputs.",
                    cwe_id="CWE-89",
                    scanner=self.name,
                    confidence=0.85,
                )

            # Differential: boolean/time-lite without destructive delays
            if payload in ("1 AND 1=1", "1 AND 1=2", "' OR '1'='1", "' OR '1'='2"):
                true_status, true_body, _ = await self._send(point, "1' OR '1'='1")
                false_status, false_body, _ = await self._send(point, "1' OR '1'='2")
                if (
                    true_status == baseline_status
                    and false_status == baseline_status
                    and abs(len(true_body) - len(false_body)) > max(50, len(baseline_body) * 0.15)
                ):
                    return Finding.from_template(
                        "sql_injection",
                        title="Potential SQL Injection (differential response)",
                        description=(
                            f"Parameter '{point.parameter}' shows significantly different responses "
                            "to boolean-style payloads, suggesting possible SQL injection."
                        ),
                        severity=Severity.MEDIUM,
                        url=point.url,
                        parameter=point.parameter,
                        evidence="Boolean payload length differential detected",
                        remediation="Use parameterized queries. Apply input validation and WAF rules.",
                        cwe_id="CWE-89",
                        scanner=self.name,
                        confidence=0.7,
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

    def _error_based_match(self, body: str) -> bool:
        for pattern in SQL_ERROR_PATTERNS:
            if re.search(pattern, body, re.I):
                return True
        return False
