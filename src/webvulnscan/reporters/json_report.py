"""JSON report export."""

from __future__ import annotations

import json
from pathlib import Path

from webvulnscan.core.finding import ScanResult


class JSONReporter:
    def write(self, result: ScanResult, path: str | Path) -> str:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = result.model_dump(mode="json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, default=str)
        return str(path.resolve())
