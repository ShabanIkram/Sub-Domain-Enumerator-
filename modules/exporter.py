"""
Export module for scan results.

Supports TXT, CSV, and JSON output formats with a clean, unified API.
Each export function accepts a list of ``SubdomainResult`` dataclass
instances and writes to the specified path.
"""

from __future__ import annotations

import csv
import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Optional

from rich.table import Table
from rich.console import Console

from modules.logger import get_logger

logger = get_logger(__name__)


@dataclass
class SubdomainResult:
    """
    Aggregated result for a single subdomain.

    Attributes
    ----------
    subdomain : str
    status : str
        ``"Alive"``, ``"Dead"``, or ``"Redirecting"``.
    ip_address : str or None
    http_status : int
    server : str or None
    title : str or None
    response_time : float
    dns_a : list[str]
    dns_aaaa : list[str]
    dns_cname : list[str]
    dns_mx : list[str]
    dns_ns : list[str]
    source : str
        Enumeration source (``"passive"``, ``"active"``, or ``"both"``).
    """

    subdomain: str = ""
    status: str = "Unknown"
    ip_address: Optional[str] = None
    http_status: int = 0
    server: Optional[str] = None
    title: Optional[str] = None
    response_time: float = 0.0
    dns_a: list[str] = field(default_factory=list)
    dns_aaaa: list[str] = field(default_factory=list)
    dns_cname: list[str] = field(default_factory=list)
    dns_mx: list[str] = field(default_factory=list)
    dns_ns: list[str] = field(default_factory=list)
    source: str = "unknown"


def _ensure_dir(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


# ── TXT Export ─────────────────────────────────────────────────────────────

def export_txt(
    results: list[SubdomainResult],
    filepath: str | Path,
) -> Path:
    """Export results as a human-readable plain-text report."""
    path = Path(filepath)
    _ensure_dir(path)

    lines: list[str] = [
        "=" * 72,
        "  SubDomain Enumerator — Scan Results",
        "=" * 72,
        "",
    ]

    for r in sorted(results, key=lambda x: x.subdomain):
        lines.append(f"Subdomain  : {r.subdomain}")
        lines.append(f"Status     : {r.status}")
        if r.ip_address:
            lines.append(f"IP Address : {r.ip_address}")
        if r.http_status:
            lines.append(f"HTTP       : {r.http_status}")
        if r.server:
            lines.append(f"Server     : {r.server}")
        if r.title:
            lines.append(f"Title      : {r.title}")
        if r.response_time:
            lines.append(f"Response   : {r.response_time:.3f}s")
        if r.dns_a:
            lines.append(f"A          : {', '.join(r.dns_a)}")
        if r.dns_aaaa:
            lines.append(f"AAAA       : {', '.join(r.dns_aaaa)}")
        if r.dns_cname:
            lines.append(f"CNAME      : {', '.join(r.dns_cname)}")
        if r.dns_mx:
            lines.append(f"MX         : {', '.join(r.dns_mx)}")
        if r.dns_ns:
            lines.append(f"NS         : {', '.join(r.dns_ns)}")
        lines.append(f"Source     : {r.source}")
        lines.append("-" * 72)
        lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    logger.info("Exported TXT report: %s", path)
    return path


# ── CSV Export ─────────────────────────────────────────────────────────────

def export_csv(
    results: list[SubdomainResult],
    filepath: str | Path,
) -> Path:
    """Export results as a CSV file."""
    path = Path(filepath)
    _ensure_dir(path)

    fieldnames = [
        "subdomain", "status", "ip_address", "http_status",
        "server", "title", "response_time", "dns_a", "dns_aaaa",
        "dns_cname", "dns_mx", "dns_ns", "source",
    ]

    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in sorted(results, key=lambda x: x.subdomain):
            row = asdict(r)
            row["dns_a"] = "; ".join(r.dns_a)
            row["dns_aaaa"] = "; ".join(r.dns_aaaa)
            row["dns_cname"] = "; ".join(r.dns_cname)
            row["dns_mx"] = "; ".join(r.dns_mx)
            row["dns_ns"] = "; ".join(r.dns_ns)
            writer.writerow(row)

    logger.info("Exported CSV: %s", path)
    return path


# ── JSON Export ────────────────────────────────────────────────────────────

def export_json(
    results: list[SubdomainResult],
    filepath: str | Path,
) -> Path:
    """Export results as a pretty-printed JSON file."""
    path = Path(filepath)
    _ensure_dir(path)

    data: list[dict[str, Any]] = [
        {
            "subdomain": r.subdomain,
            "status": r.status,
            "ip_address": r.ip_address,
            "http_status": r.http_status,
            "server": r.server,
            "title": r.title,
            "response_time_seconds": round(r.response_time, 4),
            "dns_records": {
                "A": r.dns_a,
                "AAAA": r.dns_aaaa,
                "CNAME": r.dns_cname,
                "MX": r.dns_mx,
                "NS": r.dns_ns,
            },
            "source": r.source,
        }
        for r in sorted(results, key=lambda x: x.subdomain)
    ]

    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    logger.info("Exported JSON: %s", path)
    return path


# ── Rich table display (console) ───────────────────────────────────────────

def display_results_table(
    results: list[SubdomainResult],
    console: Optional[Console] = None,
) -> None:
    """Render results as a colourised Rich table."""
    display = console or Console()

    if not results:
        display.print("[yellow]No results to display.[/yellow]")
        return

    table = Table(title="SubDomain Enumeration Results", title_style="bold cyan")
    table.add_column("Subdomain", style="cyan", no_wrap=True)
    table.add_column("Status", style="bold")
    table.add_column("IP Address")
    table.add_column("HTTP", justify="right")
    table.add_column("Server")
    table.add_column("Source")

    for r in sorted(results, key=lambda x: x.subdomain):
        status_style = {
            "Alive": "green",
            "Redirecting": "yellow",
            "Dead": "red",
            "Unknown": "white",
        }.get(r.status, "white")

        http_str = str(r.http_status) if r.http_status else "-"
        server_str = r.server or "-"
        source_str = r.source

        table.add_row(
            r.subdomain,
            f"[{status_style}]{r.status}[/{status_style}]",
            r.ip_address or "-",
            http_str,
            server_str,
            source_str,
        )

    display.print(table)
    display.print(f"\n[bold]Total subdomains:[/bold] {len(results)}")