"""Minimal web dashboard for scan results."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from webvulnscan.config.settings import load_config

app = FastAPI(title="WebVulnScan Dashboard")


DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>WebVulnScan Dashboard</title>
  <style>
    body { font-family: system-ui; background: #0d1117; color: #c9d1d9; margin: 0; }
    header { background: #161b22; padding: 1rem 2rem; border-bottom: 1px solid #30363d; }
    h1 { margin: 0; color: #58a6ff; font-size: 1.5rem; }
    main { padding: 2rem; max-width: 1200px; margin: 0 auto; }
    .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }
    a { color: #58a6ff; }
    .badge { padding: 2px 8px; border-radius: 4px; font-size: 12px; }
    .critical { background: #ff4757; color: #000; }
    .high { background: #ff6b35; color: #000; }
  </style>
</head>
<body>
  <header><h1>WebVulnScan Dashboard</h1></header>
  <main>
    <p>Authorized testing only. Recent scans from history directory.</p>
    {{ content }}
  </main>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> str:
    cfg = load_config()
    hist = Path(cfg.reporting.history_dir)
    cards = []
    if hist.exists():
        for f in sorted(hist.glob("scan_*.json"), reverse=True)[:15]:
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                meta = data.get("metadata", {})
                rs = data.get("risk_summary", {})
                cards.append(
                    f'<div class="card"><h3>{f.name}</h3>'
                    f'<p>Targets: {", ".join(meta.get("targets", []))}</p>'
                    f'<p>Findings: {rs.get("total_findings", 0)} | Risk: {rs.get("risk_score", 0)}</p>'
                    f'<span class="badge critical">{rs.get("critical", 0)} critical</span> '
                    f'<span class="badge high">{rs.get("high", 0)} high</span></div>'
                )
            except json.JSONDecodeError:
                continue
    content = "".join(cards) if cards else "<p>No scans yet. Run: webvulnscan scan -u https://example.com</p>"
    return DASHBOARD_HTML.replace("{{ content }}", content)
