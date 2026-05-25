"""Application configuration with YAML, env, and CLI overrides."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ScanConfig(BaseModel):
    max_depth: int = 3
    max_pages: int = 100
    max_threads: int = 20
    request_timeout: float = 15.0
    connect_timeout: float = 10.0
    rate_limit_delay: float = 0.1
    max_retries: int = 3
    retry_backoff: float = 1.5
    follow_redirects: bool = True
    max_redirects: int = 10
    verify_ssl: bool = True
    respect_robots_txt: bool = False


class ModulesConfig(BaseModel):
    recon: bool = True
    crawl: bool = True
    sql_injection: bool = True
    xss: bool = True
    headers: bool = True
    sensitive_files: bool = True
    ssl_tls: bool = True
    port_scan: bool = True
    auth_weakness: bool = True
    misconfiguration: bool = True
    fingerprint: bool = True
    waf_detection: bool = True


class CrawlConfig(BaseModel):
    same_domain_only: bool = True
    discover_forms: bool = True
    discover_parameters: bool = True
    extensions: list[str] = Field(
        default_factory=lambda: ["html", "htm", "php", "asp", "aspx", "jsp", "js", "json"]
    )


class PortsConfig(BaseModel):
    common_ports: list[int] = Field(
        default_factory=lambda: [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 9200]
    )
    scan_timeout: float = 3.0


class ReportingConfig(BaseModel):
    output_dir: str = "./reports"
    history_dir: str = "./history"
    formats: list[str] = Field(default_factory=lambda: ["html", "json"])
    include_evidence: bool = True
    include_remediation: bool = True


class LoggingConfig(BaseModel):
    level: str = "INFO"
    file: str = "./logs/webvulnscan.log"
    verbose: bool = False


class ApiConfig(BaseModel):
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = 8080


class DashboardConfig(BaseModel):
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = 5000


class WordlistsConfig(BaseModel):
    directories: str = "./data/wordlists/directories.txt"
    sensitive_files: str = "./data/wordlists/sensitive_files.txt"
    sql_payloads: str = "./data/payloads/sql_detection.txt"
    xss_payloads: str = "./data/payloads/xss_detection.txt"


class ScannerMeta(BaseModel):
    name: str = "WebVulnScan"
    version: str = "1.0.0"
    user_agent: str = "WebVulnScan/1.0 (Authorized Security Assessment)"


class AuthConfig(BaseModel):
    username: str = ""
    password: str = ""
    cookie: str = ""
    bearer_token: str = ""


class AppConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="WVS_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    scanner: ScannerMeta = Field(default_factory=ScannerMeta)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    modules: ModulesConfig = Field(default_factory=ModulesConfig)
    crawl: CrawlConfig = Field(default_factory=CrawlConfig)
    ports: PortsConfig = Field(default_factory=PortsConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)
    wordlists: WordlistsConfig = Field(default_factory=WordlistsConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)

    @property
    def project_root(self) -> Path:
        return Path(__file__).resolve().parents[3]


def _deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(config_path: str | Path | None = None) -> AppConfig:
    """Load configuration from default YAML, optional file, and environment."""
    root = Path(__file__).resolve().parents[3]
    default_path = root / "config" / "default.yaml"
    data: dict[str, Any] = {}

    if default_path.exists():
        with open(default_path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

    if config_path:
        path = Path(config_path)
        if path.exists():
            with open(path, encoding="utf-8") as f:
                custom = yaml.safe_load(f) or {}
            data = _deep_merge(data, custom)

    # Environment overrides for common settings
    if os.getenv("WVS_MAX_THREADS"):
        data.setdefault("scan", {})["max_threads"] = int(os.environ["WVS_MAX_THREADS"])
    if os.getenv("WVS_REQUEST_TIMEOUT"):
        data.setdefault("scan", {})["request_timeout"] = float(os.environ["WVS_REQUEST_TIMEOUT"])
    if os.getenv("WVS_LOG_LEVEL"):
        data.setdefault("logging", {})["level"] = os.environ["WVS_LOG_LEVEL"]

    return AppConfig(**data)
