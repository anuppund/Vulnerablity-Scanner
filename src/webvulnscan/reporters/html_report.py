"""Professional HTML report generation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Template

from webvulnscan.core.finding import ScanResult

_HTML = """<!DOCTYPE html><html><head><meta charset=UTF-8>
<title>WebVulnScan - {{ scan_id }}</title>
<style>body{font-family:Segoe UI,sans-serif;background:#0f1419;color:#e6edf3;padding:2rem}
.card{background:#1a2332;padding:1rem;margin:1rem 0;border-radius:8px;border-left:4px solid #54a0ff}
.critical{border-left-color:#ff4757}.high{border-left-color:#ff6b35}.medium{border-left-color:#ffa502}
.stats{display:grid;grid-template-columns:repeat(6,1fr);gap:1rem}
.stat{background:#1a2332;padding:1rem;text-align:center;border-radius:8px}
.disclaimer{background:#3d2c00;padding:1rem;border-radius:8px}
.meta{color:#8b949e}.evidence{font-family:monospace;background:#0d1117;padding:.5rem}</style></head><body>
<h1>WebVulnScan Security Report</h1>
<p class=meta>Scan {{ scan_id }} | {{ targets }} | {{ duration }}s | {{ generated }}</p>
<p class=disclaimer><b>Legal:</b> Authorized security testing only.</p>
<DIV class=stats>
<DIV class=stat><b style=font-size:2rem>{{ total }}</b><br>Total</DIV>
<DIV class=stat><b style=font-size:2rem;color:#ff4757>{{ critical }}</b><br>Critical</DIV>
<DIV class=stat><b style=font-size:2rem;color:#ff6b35>{{ high }}</b><br>High</DIV>
<DIV class=stat><b style=font-size:2rem;color:#ffa502>{{ medium }}</b><br>Medium</DIV>
<DIV class=stat><b style=font-size:2rem>{{ risk_score }}</b><br>Risk</DIV>
<DIV class=stat><b style=font-size:2rem>{{ max_cvss }}</b><br>CVSS</DIV>
</DIV><h2>Findings</h2>
{% for f in findings %}
<DIV class='card {{ f.severity }}'>
<b>[{{ f.severity|upper }}]</b> {% if f.cvss_score %}CVSS {{ f.cvss_score }}{% endif %}
<h3>{{ f.title }}</h3><p>{{ f.description }}</p>
{% if f.url %}<p class=meta>{{ f.url }}{% if f.parameter %} | {{ f.parameter }}{% endif %}</p>{% endif %}
{% if f.evidence %}<pre class=evidence>{{ f.evidence }}</pre>{% endif %}
{% if f.remediation %}<p><b>Fix:</b> {{ f.remediation }}</p>{% endif %}
</DIV>{% endfor %}
<footer style=margin-top:2rem;color:#8b949e>WebVulnScan v1.0</footer></body></html>""".replace(
    "DIV", "div"
)

HTML_TEMPLATE = Template(_HTML)


class HTMLReporter:
    def write(self, result: ScanResult, path: str | Path) -> str:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        rs = result.risk_summary
        html = HTML_TEMPLATE.render(
            scan_id=result.metadata.scan_id[:8],
            targets=", ".join(result.metadata.targets),
            duration=round(result.metadata.duration_seconds, 2),
            generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            total=rs.total_findings if rs else 0,
            critical=rs.critical if rs else 0,
            high=rs.high if rs else 0,
            medium=rs.medium if rs else 0,
            risk_score=rs.risk_score if rs else 0,
            max_cvss=rs.max_cvss if rs else 0,
            findings=[
                {
                    "severity": f.severity.value,
                    "title": f.title,
                    "description": f.description,
                    "url": f.url,
                    "parameter": f.parameter,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "cvss_score": f.cvss_score,
                }
                for f in result.findings
            ],
        )
        path.write_text(html, encoding="utf-8")
        return str(path.resolve())
