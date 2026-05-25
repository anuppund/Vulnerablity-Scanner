"""Tests for wordlist loading."""

from pathlib import Path

from webvulnscan.utils.payloads import load_lines


def test_load_lines(tmp_path: Path):
    wl = tmp_path / "test.txt"
    wl.write_text("# comment\nline1\n\nline2\n", encoding="utf-8")
    lines = load_lines(wl)
    assert lines == ["line1", "line2"]
