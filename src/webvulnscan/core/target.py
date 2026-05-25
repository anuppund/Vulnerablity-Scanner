"""Target validation and normalization."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

import validators

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


@dataclass
class ScanTarget:
    raw: str
    url: str
    host: str
    scheme: str
    port: int
    is_domain_only: bool = False

    @property
    def base_url(self) -> str:
        if self.port in (80, 443):
            return f"{self.scheme}://{self.host}"
        return f"{self.scheme}://{self.host}:{self.port}"

    @property
    def netloc(self) -> str:
        return f"{self.host}:{self.port}" if self.port not in (80, 443) else self.host


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def validate_target(raw: str) -> ScanTarget:
    """Validate and normalize a single target string."""
    raw = raw.strip()
    if not raw:
        raise ValueError("Target cannot be empty")

    # Block obviously dangerous / invalid schemes
    if re.match(r"^(file|javascript|data|ftp):", raw, re.I):
        raise ValueError(f"Unsupported or unsafe scheme in target: {raw}")

    is_domain_only = False
    url = raw

    if not raw.startswith(("http://", "https://")):
        if _DOMAIN_RE.match(raw) or validators.domain(raw):
            is_domain_only = True
            url = f"https://{raw}"
        elif raw.startswith("//"):
            url = f"https:{raw}"
        else:
            raise ValueError(f"Invalid target format: {raw}")

    if not validators.url(url, simple_host=True):
        raise ValueError(f"Invalid URL: {raw}")

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Only http/https targets allowed: {raw}")

    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"Could not parse host from: {raw}")

    port = parsed.port or _default_port(parsed.scheme)

    return ScanTarget(
        raw=raw,
        url=url if not url.endswith("/") else url.rstrip("/"),
        host=host.lower(),
        scheme=parsed.scheme,
        port=port,
        is_domain_only=is_domain_only,
    )


def normalize_targets(
    urls: list[str] | None = None,
    domain: str | None = None,
    file_path: str | None = None,
) -> list[ScanTarget]:
    """Normalize targets from CLI inputs."""
    targets: list[ScanTarget] = []
    seen: set[str] = set()

    def add(raw: str) -> None:
        t = validate_target(raw)
        key = t.base_url
        if key not in seen:
            seen.add(key)
            targets.append(t)

    if domain:
        add(domain.strip())

    if urls:
        for u in urls:
            u = u.strip()
            if u:
                add(u)

    if file_path:
        with open(file_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    add(line)

    if not targets:
        raise ValueError("No valid targets provided")

    return targets
