"""Base scanner interface."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Callable

from webvulnscan.core.finding import Finding

if TYPE_CHECKING:
    from webvulnscan.config.settings import AppConfig
    from webvulnscan.core.target import ScanTarget
    from webvulnscan.crawlers.models import CrawlContext
    from webvulnscan.utils.http_client import AsyncHttpClient

logger = logging.getLogger("webvulnscan.scanners")


class BaseScanner(ABC):
    name: str = "base"
    description: str = ""

    def __init__(
        self,
        config: AppConfig,
        http: AsyncHttpClient,
        progress_callback: Callable[[str, float], None] | None = None,
    ) -> None:
        self.config = config
        self.http = http
        self.progress_callback = progress_callback

    def report_progress(self, message: str, percent: float) -> None:
        if self.progress_callback:
            self.progress_callback(f"[{self.name}] {message}", percent)

    @abstractmethod
    async def scan(
        self,
        target: ScanTarget,
        context: CrawlContext,
    ) -> list[Finding]:
        pass
