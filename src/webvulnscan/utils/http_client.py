"""Async HTTP client with retries, timeouts, and rate limiting."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import aiohttp
from aiohttp import ClientResponse, ClientTimeout

from webvulnscan.config.settings import AppConfig
from webvulnscan.utils.rate_limiter import RateLimiter

logger = logging.getLogger("webvulnscan.http")


class AsyncHttpClient:
    """Production HTTP client for scanner modules."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.rate_limiter = RateLimiter(config.scan.rate_limit_delay)
        self.request_count = 0
        self._session: aiohttp.ClientSession | None = None
        self._sem = asyncio.Semaphore(config.scan.max_threads)

    def _headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": self.config.scanner.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        auth = self.config.auth
        if auth.cookie:
            headers["Cookie"] = auth.cookie
        if auth.bearer_token:
            headers["Authorization"] = f"Bearer {auth.bearer_token}"
        return headers

    def _auth(self) -> aiohttp.BasicAuth | None:
        auth = self.config.auth
        if auth.username and auth.password:
            return aiohttp.BasicAuth(auth.username, auth.password)
        return None

    async def __aenter__(self) -> AsyncHttpClient:
        timeout = ClientTimeout(
            total=self.config.scan.request_timeout,
            connect=self.config.scan.connect_timeout,
        )
        connector = aiohttp.TCPConnector(
            ssl=self.config.scan.verify_ssl,
            limit=self.config.scan.max_threads,
        )
        self._session = aiohttp.ClientSession(
            timeout=timeout,
            connector=connector,
            headers=self._headers(),
        )
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self._session:
            await self._session.close()

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        allow_redirects: bool | None = None,
        raise_for_status: bool = False,
    ) -> ClientResponse | None:
        if not self._session:
            raise RuntimeError("HTTP client not initialized; use async with")

        allow_redirects = (
            allow_redirects
            if allow_redirects is not None
            else self.config.scan.follow_redirects
        )

        last_error: Exception | None = None
        for attempt in range(self.config.scan.max_retries):
            try:
                async with self._sem:
                    await self.rate_limiter.acquire()
                    async with self._session.request(
                        method,
                        url,
                        params=params,
                        data=data,
                        allow_redirects=allow_redirects,
                        max_redirects=self.config.scan.max_redirects,
                        auth=self._auth(),
                    ) as response:
                        self.request_count += 1
                        if raise_for_status and response.status >= 400:
                            response.raise_for_status()
                        # Read body for reuse outside context
                        body = await response.read()
                        response._body = body  # type: ignore[attr-defined]
                        return response
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = exc
                wait = self.config.scan.retry_backoff ** attempt
                logger.debug("Request failed (attempt %s): %s - %s", attempt + 1, url, exc)
                if attempt < self.config.scan.max_retries - 1:
                    await asyncio.sleep(wait)

        logger.warning("Request failed after retries: %s - %s", url, last_error)
        return None

    async def get(self, url: str, **kwargs: Any) -> ClientResponse | None:
        return await self.request("GET", url, **kwargs)

    async def get_text(self, url: str, **kwargs: Any) -> tuple[int, str, dict[str, str]]:
        """Convenience: return status, body text, headers."""
        resp = await self.get(url, **kwargs)
        if resp is None:
            return 0, "", {}
        body = getattr(resp, "_body", b"")
        text = body.decode(resp.charset or "utf-8", errors="replace")
        return resp.status, text, dict(resp.headers)
