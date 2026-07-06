"""Tests for the DNS lookup module (mock-based)."""

from __future__ import annotations

import pytest

from modules.dns_lookup import _normalise_subdomain, detect_wildcard


class TestNormaliseSubdomain:
    """Test the internal subdomain normalisation logic."""

    def test_basic(self) -> None:
        result = _normalise_subdomain("www.example.com", "example.com")
        assert result == "www.example.com"

    def test_wildcard_prefix(self) -> None:
        result = _normalise_subdomain("*.www.example.com", "example.com")
        assert result == "www.example.com"

    def test_trailing_dot(self) -> None:
        result = _normalise_subdomain("www.example.com.", "example.com")
        assert result == "www.example.com"

    def test_not_matching_domain(self) -> None:
        result = _normalise_subdomain("www.other.com", "example.com")
        assert result is None

    def test_email_address(self) -> None:
        result = _normalise_subdomain("admin@example.com", "example.com")
        assert result is None

    def test_ip_address(self) -> None:
        result = _normalise_subdomain("192.168.1.1", "example.com")
        assert result is None