"""Tests for target validation."""

import pytest

from webvulnscan.core.target import normalize_targets, validate_target


def test_validate_https_url():
    t = validate_target("https://example.com")
    assert t.host == "example.com"
    assert t.scheme == "https"


def test_validate_domain_only():
    t = validate_target("example.com")
    assert t.is_domain_only
    assert t.scheme == "https"


def test_reject_empty():
    with pytest.raises(ValueError):
        validate_target("")


def test_reject_unsafe_scheme():
    with pytest.raises(ValueError):
        validate_target("file:///etc/passwd")


def test_normalize_multiple_urls():
    targets = normalize_targets(urls=["https://a.com", "https://b.com"])
    assert len(targets) == 2


def test_normalize_dedup():
    targets = normalize_targets(urls=["https://example.com", "https://example.com/"])
    assert len(targets) == 1
