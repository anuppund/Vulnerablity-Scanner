"""SIEM-friendly CEF/ECS-style export."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from webvulnscan.core.finding import ScanResult


class SIEMExporter:
    """Export findings in ECS-inspired JSON for Splunk/Elastic ingestion."""

    def write(self, result: ScanResult, path: str | Path) -> str:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        events = []
        for f in result.findings:
            events.append(
                {
                    "@timestamp": f.timestamp.isoformat(),
                    "event.kind": "alert",
                    "event.category": ["vulnerability"],
                    "event.type": ["info"],
                    "event.severity": _severity_num(f.severity.value),
                    "event.dataset": "webvulnscan",
                    "event.module": f.scanner,
                    "vulnerability.id": f.id,
                    "vulnerability.title": f.title,
                    "vulnerability.description": f.description,
                    "vulnerability.category": f.category,
                    "vulnerability.score.base": f.cvss_score,
                    "vulnerability.enumeration": f.cwe_id or "",
                    "url.full": f.url,
                    "url.query": f.parameter,
                    "observer.vendor": "WebVulnScan",
                    "observer.version": "1.0.0",
                    "scan.id": result.metadata.scan_id,
                    "scan.target": result.metadata.targets,
                }
            )

        doc = {
            "scan": {
                "id": result.metadata.scan_id,
                "started_at": result.metadata.started_at.isoformat(),
                "finished_at": (result.metadata.finished_at or datetime.now(timezone.utc)).isoformat(),
                "targets": result.metadata.targets,
                "risk_score": result.risk_summary.risk_score if result.risk_summary else 0,
            },
            "events": events,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        return str(path.resolve())


def _severity_num(sev: str) -> int:
    return {"critical": 90, "high": 70, "medium": 50, "low": 30, "info": 10}.get(sev, 10)
