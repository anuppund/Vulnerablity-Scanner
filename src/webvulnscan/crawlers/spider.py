"""Multi-threaded web spider with form and parameter discovery."""

from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import parse_qs, urljoin, urlparse

from bs4 import BeautifulSoup

from webvulnscan.config.settings import AppConfig
from webvulnscan.core.target import ScanTarget
from webvulnscan.crawlers.models import CrawlContext, DiscoveredForm, FormField, InjectionPoint
from webvulnscan.utils.http_client import AsyncHttpClient
from webvulnscan.utils.url_helpers import extract_links, normalize_url, same_domain

logger = logging.getLogger("webvulnscan.crawler")

INPUT_TYPES = {"text", "search", "email", "password", "hidden", "url", "tel", "number"}


class WebSpider:
    def __init__(self, config: AppConfig, http: AsyncHttpClient) -> None:
        self.config = config
        self.http = http

    async def crawl(self, target: ScanTarget) -> CrawlContext:
        ctx = CrawlContext(base_url=target.base_url, host=target.host)
        queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        visited: set[str] = set()
        start = target.url if not target.is_domain_only else target.base_url

        await queue.put((normalize_url(start), 0))
        max_pages = self.config.scan.max_pages
        max_depth = self.config.scan.max_depth

        while not queue.empty() and len(visited) < max_pages:
            url, depth = await queue.get()
            norm = normalize_url(url)
            if norm in visited or depth > max_depth:
                continue
            if self.config.crawl.same_domain_only and not same_domain(norm, target.host):
                continue

            visited.add(norm)
            status, html, _ = await self.http.get_text(norm)
            if status == 0 or status >= 400:
                continue

            ctx.add_page(norm, html)
            self._extract_forms(norm, html, ctx)
            self._extract_query_params(norm, ctx)

            if depth < max_depth:
                for link in extract_links(html, norm):
                    link_norm = normalize_url(link)
                    if link_norm not in visited:
                        if self._allowed_extension(link_norm):
                            await queue.put((link_norm, depth + 1))

        logger.info("Crawl complete: %s pages, %s injection points", len(ctx.pages), len(ctx.injection_points))
        return ctx

    def _allowed_extension(self, url: str) -> bool:
        path = urlparse(url).path.lower()
        if not path or path.endswith("/"):
            return True
        ext = path.rsplit(".", 1)[-1] if "." in path else ""
        if not ext:
            return True
        return ext in self.config.crawl.extensions

    def _extract_forms(self, page_url: str, html: str, ctx: CrawlContext) -> None:
        if not self.config.crawl.discover_forms:
            return
        soup = BeautifulSoup(html, "lxml")
        for form_tag in soup.find_all("form"):
            action = form_tag.get("action") or page_url
            action = urljoin(page_url, action)
            method = (form_tag.get("method") or "GET").upper()
            fields: list[FormField] = []
            for inp in form_tag.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if not name:
                    continue
                ftype = inp.get("type", "text").lower()
                if ftype in ("submit", "button", "image", "reset"):
                    continue
                fields.append(FormField(name=name, field_type=ftype, value=inp.get("value", "")))

            if not fields:
                continue

            discovered = DiscoveredForm(action=action, method=method, fields=fields, page_url=page_url)
            ctx.forms.append(discovered)

            for field in fields:
                if field.field_type in INPUT_TYPES or field.name:
                    ctx.injection_points.append(
                        InjectionPoint(
                            url=action,
                            parameter=field.name,
                            method=method,
                            original_value=field.value,
                            form=discovered,
                        )
                    )

    def _extract_query_params(self, url: str, ctx: CrawlContext) -> None:
        if not self.config.crawl.discover_parameters:
            return
        parsed = urlparse(url)
        if not parsed.query:
            return
        qs = parse_qs(parsed.query, keep_blank_values=True)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        for param, values in qs.items():
            ctx.injection_points.append(
                InjectionPoint(
                    url=base,
                    parameter=param,
                    method="GET",
                    original_value=values[0] if values else "",
                )
            )
