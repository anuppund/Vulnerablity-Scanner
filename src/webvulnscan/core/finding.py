"""Finding models, severity classification, and CVSS scoring."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


# Base CVSS v3.1 vector approximations for common web findings
CVSS_TEMPLATES: dict[str, dict[str, Any]] = {
    "sql_injection": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "xss_reflected": {
        "score": 6.1,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    },
    "xss_stored": {
        "score": 8.2,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
    },
    "missing_security_header": {
        "score": 5.3,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "sensitive_file_exposure": {
        "score": 7.5,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "weak_ssl": {
        "score": 7.4,
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "open_port": {
        "score": 5.0,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "auth_weakness": {
        "score": 8.1,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "misconfiguration": {
        "score": 5.0,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    },
    "information_disclosure": {
        "score": 5.3,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "waf_detected": {
        "score": 0.0,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    },
    "technology_fingerprint": {
        "score": 0.0,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    },
}


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    description: str
    severity: Severity
    category: str
    url: str = ""
    parameter: str = ""
    evidence: str = ""
    remediation: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    cwe_id: str = ""
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    scanner: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @classmethod
    def from_template(
        cls,
        category: str,
        title: str,
        description: str,
        severity: Severity | None = None,
        **kwargs: Any,
    ) -> Finding:
        template = CVSS_TEMPLATES.get(category, {"score": 0.0, "vector": ""})
        sev = severity or _score_to_severity(template["score"])
        return cls(
            title=title,
            description=description,
            severity=sev,
            category=category,
            cvss_score=template["score"],
            cvss_vector=template["vector"],
            **kwargs,
        )


def _score_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.INFO


class RiskSummary(BaseModel):
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    max_cvss: float = 0.0
    average_cvss: float = 0.0
    risk_score: float = 0.0  # 0-100 composite

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> RiskSummary:
        counts = {s: 0 for s in Severity}
        scores: list[float] = []
        for f in findings:
            counts[f.severity] += 1
            if f.cvss_score > 0:
                scores.append(f.cvss_score)

        weights = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 1,
        }
        risk = min(100.0, sum(counts[s] * weights[s] for s in Severity))

        return cls(
            total_findings=len(findings),
            critical=counts[Severity.CRITICAL],
            high=counts[Severity.HIGH],
            medium=counts[Severity.MEDIUM],
            low=counts[Severity.LOW],
            info=counts[Severity.INFO],
            max_cvss=max(scores) if scores else 0.0,
            average_cvss=sum(scores) / len(scores) if scores else 0.0,
            risk_score=round(risk, 2),
        )


class ScanMetadata(BaseModel):
    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    duration_seconds: float = 0.0
    targets: list[str] = Field(default_factory=list)
    pages_crawled: int = 0
    requests_made: int = 0
    modules_run: list[str] = Field(default_factory=list)
    waf_detected: bool = False
    technologies: list[str] = Field(default_factory=list)


class ScanResult(BaseModel):
    metadata: ScanMetadata
    findings: list[Finding] = Field(default_factory=list)
    risk_summary: RiskSummary | None = None
    crawl_data: dict[str, Any] = Field(default_factory=dict)

    def finalize(self) -> None:
        self.metadata.finished_at = datetime.now(timezone.utc)
        if self.metadata.started_at and self.metadata.finished_at:
            delta = self.metadata.finished_at - self.metadata.started_at
            self.metadata.duration_seconds = delta.total_seconds()
        self.risk_summary = RiskSummary.from_findings(self.findings)
