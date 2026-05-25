"""Crawl context and discovered attack surface models."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class FormField:
    name: str
    field_type: str = "text"
    value: str = ""


@dataclass
class DiscoveredForm:
    action: str
    method: str = "GET"
    fields: list[FormField] = field(default_factory=list)
    page_url: str = ""


@dataclass
class InjectionPoint:
    url: str
    parameter: str
    method: str = "GET"
    original_value: str = ""
    form: DiscoveredForm | None = None


@dataclass
class CrawlContext:
    base_url: str
    host: str
    pages: dict[str, str] = field(default_factory=dict)  # url -> html
    forms: list[DiscoveredForm] = field(default_factory=list)
    injection_points: list[InjectionPoint] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    waf_detected: bool = False
    waf_name: str = ""

    def add_page(self, url: str, html: str) -> None:
        self.pages[url] = html

    def all_urls(self) -> list[str]:
        return list(self.pages.keys())
