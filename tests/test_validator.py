"""Tests for the validator module."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from modules.validator import validate_domain, validate_wordlist


class TestValidateDomain:
    """Tests for :func:`validate_domain`."""

    def test_simple_domain(self) -> None:
        assert validate_domain("example.com") == "example.com"

    def test_with_subdomain(self) -> None:
        assert validate_domain("www.example.com") == "www.example.com"

    def test_https_prefix(self) -> None:
        assert validate_domain("https://example.com") == "example.com"

    def test_http_prefix(self) -> None:
        assert validate_domain("HTTP://example.com") == "example.com"

    def test_with_path(self) -> None:
        assert validate_domain("example.com/path/to/page") == "example.com"

    def test_whitespace(self) -> None:
        assert validate_domain("  example.com  ") == "example.com"

    def test_invalid_no_tld(self) -> None:
        assert validate_domain("example") is None

    def test_invalid_empty(self) -> None:
        assert validate_domain("") is None

    def test_invalid_special_chars(self) -> None:
        assert validate_domain("exam ple.com") is None

    def test_ip_address(self) -> None:
        assert validate_domain("192.168.1.1") is None


class TestValidateWordlist:
    """Tests for :func:`validate_wordlist`."""

    def test_valid_wordlist(self) -> None:
        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as f:
            f.write("www\nmail\nftp\n# comment\n; another comment\n")
            f.flush()
            path = f.name
        try:
            words = validate_wordlist(path)
            assert words is not None
            assert words == ["www", "mail", "ftp"]
        finally:
            Path(path).unlink(missing_ok=True)

    def test_file_not_found(self) -> None:
        assert validate_wordlist("/nonexistent/path.txt") is None

    def test_empty_file(self) -> None:
        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as f:
            f.flush()
            path = f.name
        try:
            assert validate_wordlist(path) is None
        finally:
            Path(path).unlink(missing_ok=True)