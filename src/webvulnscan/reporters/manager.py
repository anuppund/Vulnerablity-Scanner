"""Report manager: history, multi-format export, SIEM."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from webvulnscan.config.settings import AppConfig
from webvulnscan.core.finding import ScanResult
from webvulnscan.reporters.html_report import HTMLReporter
from webvulnscan.reporters.json_report import JSONReporter
from webvulnscan.reporters.pdf_report import PDFReporter
from webvulnscan.reporters.siem_export import SIEMExporter

logger = logging.getLogger("webvulnscan.reporters")


class ReportManager:
    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.output_dir = Path(config.reporting.output_dir)
        self.history_dir = Path(config.reporting.history_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.history_dir.mkdir(parents=True, exist_ok=True)

    def save(self, result: ScanResult, formats: list[str] | None = None) -> dict[str, str]:
        formats = formats or self.config.reporting.formats
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        scan_id = result.metadata.scan_id[:8]
        base = self.output_dir / f"scan_{ts}_{scan_id}"
        paths: dict[str, str] = {}

        if "json" in formats:
            path = JSONReporter().write(result, f"{base}.json")
            paths["json"] = path
        if "html" in formats:
            path = HTMLReporter().write(result, f"{base}.html")
            paths["html"] = path
        if "pdf" in formats:
            path = PDFReporter().write(result, f"{base}.pdf")
            paths["pdf"] = path
        if "siem" in formats:
            path = SIEMExporter().write(result, f"{base}_siem.json")
            paths["siem"] = path

        # History archive
        history_file = self.history_dir / f"scan_{ts}_{scan_id}.json"
        with open(history_file, "w", encoding="utf-8") as f:
            json.dump(result.model_dump(mode="json"), f, indent=2, default=str)

        paths["history"] = str(history_file)
        logger.info("Reports saved: %s", paths)
        return paths
