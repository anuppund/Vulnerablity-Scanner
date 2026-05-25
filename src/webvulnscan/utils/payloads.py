"""Load custom wordlists and detection payloads."""

from __future__ import annotations

from pathlib import Path


def load_lines(path: str | Path, *, comment_char: str = "#") -> list[str]:
    """Load non-empty lines from a wordlist file."""
    p = Path(path)
    if not p.exists():
        return []
    lines: list[str] = []
    with open(p, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith(comment_char):
                lines.append(line)
    return lines
