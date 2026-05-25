"""Async rate limiter for scan requests."""

from __future__ import annotations

import asyncio
import time


class RateLimiter:
    """Token-bucket style delay between requests."""

    def __init__(self, delay: float = 0.1) -> None:
        self.delay = max(0.0, delay)
        self._lock = asyncio.Lock()
        self._last_request = 0.0

    async def acquire(self) -> None:
        if self.delay <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request
            if elapsed < self.delay:
                await asyncio.sleep(self.delay - elapsed)
            self._last_request = time.monotonic()
