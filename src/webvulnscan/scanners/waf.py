"""Web Application Firewall detection."""

from __future__ import annotations

from webvulnscan.core.finding import Finding, Severity
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext
from webvulnscan.scanners.base import BaseScanner
from webvulnscan.utils.url_helpers import build_url_with_param

WAF_SIGNATURES: dict[str, list[str]] = {
    "Cloudflare": ["cf-ray", "cloudflare", "__cfduid"],
    "AWS WAF": ["awselb", "x-amzn-requestid"],
    "Akamai": ["akamai", "x-akamai"],
    "Imperva/Incapsula": ["incap_ses", "visid_incap", "x-cdn"],
    "Sucuri": ["sucuri", "x-sucuri"],
    "ModSecurity": ["mod_security", "modsecurity"],
    "F5 BIG-IP": ["bigipserver", "f5-"],
    "Barracuda": ["barra_counter_session"],
}


class WAFDetector(BaseScanner):
    name = "waf_detection"
    description = "WAF presence detection"

    async def scan(self, target: ScanTarget, context: CrawlContext) -> list[Finding]:
        findings: list[Finding] = []
        self.report_progress("Probing for WAF", 20)

        status, body, headers = await self.http.get_text(target.base_url)
        header_blob = " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
        body_lower = body.lower()

        for waf_name, signatures in WAF_SIGNATURES.items():
            for sig in signatures:
                if sig.lower() in header_blob or sig.lower() in body_lower:
                    context.waf_detected = True
                    context.waf_name = waf_name
                    findings.append(
                        Finding(
                            title=f"WAF detected: {waf_name}",
                            description=f"Indicators suggest a Web Application Firewall ({waf_name}).",
                            severity=Severity.INFO,
                            category="waf_detected",
                            url=target.base_url,
                            evidence=f"Signature: {sig}",
                            scanner=self.name,
                            cvss_score=0.0,
                            confidence=0.75,
                        )
                    )
                    self.report_progress("WAF detected", 100)
                    return findings

        # Active probe: benign suspicious query
        probe_url = build_url_with_param(target.base_url, "wvs_probe", "<script>test</script>")
        p_status, p_body, p_headers = await self.http.get_text(probe_url)
        if p_status in (403, 406, 419, 429, 503):
            combined = str(p_headers).lower() + p_body.lower()
            for waf_name, signatures in WAF_SIGNATURES.items():
                if any(s in combined for s in signatures):
                    context.waf_detected = True
                    context.waf_name = waf_name
                    findings.append(
                        Finding(
                            title=f"WAF likely blocking probes: {waf_name}",
                            description=f"Blocked request (HTTP {p_status}) with WAF indicators.",
                            severity=Severity.INFO,
                            category="waf_detected",
                            url=probe_url,
                            evidence=f"HTTP {p_status}",
                            scanner=self.name,
                            cvss_score=0.0,
                        )
                    )
                    return findings
            findings.append(
                Finding(
                    title="Possible WAF or IPS (generic block)",
                    description=f"Probe blocked with HTTP {p_status} without identified vendor.",
                    severity=Severity.INFO,
                    category="waf_detected",
                    url=probe_url,
                    scanner=self.name,
                    cvss_score=0.0,
                )
            )
            context.waf_detected = True

        self.report_progress("WAF scan complete", 100)
        return findings
