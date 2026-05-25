"""Tests for SQL error pattern matching."""

import re

from webvulnscan.scanners.sql_injection import SQLInjectionScanner, SQL_ERROR_PATTERNS


def test_sql_error_patterns():
    body = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL"
    matched = any(re.search(p, body, re.I) for p in SQL_ERROR_PATTERNS)
    assert matched


def test_error_based_match():
    scanner = SQLInjectionScanner.__new__(SQLInjectionScanner)
    assert scanner._error_based_match("ORA-00933: SQL command not properly ended")
