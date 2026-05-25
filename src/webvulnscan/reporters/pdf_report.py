"""PDF report generation using ReportLab."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from webvulnscan.core.finding import ScanResult, Severity


class PDFReporter:
    def write(self, result: ScanResult, path: str | Path) -> str:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        doc = SimpleDocTemplate(str(path), pagesize=letter)
        styles = getSampleStyleSheet()
        story = []

        story.append(Paragraph("WebVulnScan Security Assessment Report", styles["Title"]))
        story.append(Spacer(1, 0.2 * inch))
        meta = result.metadata
        rs = result.risk_summary
        story.append(
            Paragraph(
                f"Scan ID: {meta.scan_id[:8]}<br/>"
                f"Targets: {', '.join(meta.targets)}<br/>"
                f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}<br/>"
                f"Duration: {meta.duration_seconds:.1f}s",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.3 * inch))

        if rs:
            data = [
                ["Metric", "Value"],
                ["Total Findings", str(rs.total_findings)],
                ["Critical", str(rs.critical)],
                ["High", str(rs.high)],
                ["Medium", str(rs.medium)],
                ["Risk Score", str(rs.risk_score)],
                ["Max CVSS", str(rs.max_cvss)],
            ]
            table = Table(data, colWidths=[2.5 * inch, 2 * inch])
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a2332")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ]
                )
            )
            story.append(table)
            story.append(Spacer(1, 0.4 * inch))

        story.append(Paragraph("<b>Legal:</b> Authorized security testing only.", styles["Normal"]))
        story.append(Spacer(1, 0.3 * inch))
        story.append(Paragraph("Findings", styles["Heading2"]))

        for f in result.findings[:100]:
            color = {
                Severity.CRITICAL: "#ff4757",
                Severity.HIGH: "#ff6b35",
                Severity.MEDIUM: "#ffa502",
            }.get(f.severity, "#54a0ff")
            story.append(
                Paragraph(
                    f'<font color="{color}"><b>[{f.severity.value.upper()}]</b></font> '
                    f"<b>{f.title}</b> (CVSS {f.cvss_score})",
                    styles["Heading3"],
                )
            )
            story.append(Paragraph(f.description, styles["Normal"]))
            if f.url:
                story.append(Paragraph(f"URL: {f.url}", styles["Code"]))
            if f.remediation:
                story.append(Paragraph(f"<b>Remediation:</b> {f.remediation}", styles["Normal"]))
            story.append(Spacer(1, 0.15 * inch))

        doc.build(story)
        return str(path.resolve())
