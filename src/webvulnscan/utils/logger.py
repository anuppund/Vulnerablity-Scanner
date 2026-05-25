"""Logging configuration with verbose/debug modes."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from rich.logging import RichHandler


def setup_logging(
    level: str = "INFO",
    log_file: str | None = None,
    verbose: bool = False,
) -> logging.Logger:
    """Configure application logging."""
    log_level = logging.DEBUG if verbose else getattr(logging, level.upper(), logging.INFO)

    root = logging.getLogger("webvulnscan")
    root.handlers.clear()
    root.setLevel(log_level)

    console = RichHandler(
        rich_tracebacks=True,
        show_time=True,
        show_path=verbose,
        markup=True,
    )
    console.setLevel(log_level)
    root.addHandler(console)

    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setLevel(log_level)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
        )
        root.addHandler(file_handler)

    # Quiet noisy third-party loggers unless verbose
    if not verbose:
        for name in ("httpx", "httpcore", "aiohttp", "asyncio"):
            logging.getLogger(name).setLevel(logging.WARNING)

    return root
