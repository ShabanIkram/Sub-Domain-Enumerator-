"""Tests for the exporter module."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from modules.exporter import (
    SubdomainResult,
    export_csv,
    export_json,
    export_txt,
)


@pytest.fixture
def sample_results() -> list[SubdomainResult]:
    return [
        SubdomainResult(
            subdomain="www.example.com",
            status="Alive",
            ip_address="93.184.216.34",
            http_status=200,
            server="ECS (dcb/7EC4)",
            title="Example Domain",
            response_time=0.123,
            dns_a=["93.184.216.34"],
            source="passive",
        ),
        SubdomainResult(
            subdomain="mail.example.com",
            status="Alive",
            ip_address="93.184.216.35",
            http_status=0,
            dns_a=["93.184.216.35"],
            dns_mx=["10 mail.example.com"],
            source="active",
        ),
    ]


def test_export_txt(sample_results: list[SubdomainResult]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = export_txt(sample_results, Path(tmp) / "out.txt")
        assert path.exists()
        content = path.read_text()
        assert "www.example.com" in content
        assert "mail.example.com" in content
        assert "93.184.216.34" in content


def test_export_csv(sample_results: list[SubdomainResult]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = export_csv(sample_results, Path(tmp) / "out.csv")
        assert path.exists()
        content = path.read_text()
        assert "www.example.com" in content
        assert "mail.example.com" in content


def test_export_json(sample_results: list[SubdomainResult]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = export_json(sample_results, Path(tmp) / "out.json")
        assert path.exists()
        data = json.loads(path.read_text())
        assert isinstance(data, list)
        assert len(data) == 2
        assert data[0]["subdomain"] == "www.example.com"
        assert "dns_records" in data[0]