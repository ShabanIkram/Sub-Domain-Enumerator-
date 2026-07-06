#!/usr/bin/env python3
"""
SubDomain Enumerator — Professional Subdomain Discovery Toolkit.

Combines passive API enumeration (crt.sh, AlienVault, HackerTarget,
RapidDNS, BufferOver, urlscan.io) with active DNS brute-forcing to
discover subdomains.  Validates results via DNS resolution and HTTP
probing, then exports to TXT/CSV/JSON.

Usage
-----
    python main.py -d example.com
    python main.py -d example.com -w my_wordlist.txt -t 100 -o results
    python main.py -d example.com --passive-only --json
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, NoReturn, Optional

import httpx
from colorama import Fore, Style, init as colorama_init

from config.settings import (
    DEFAULT_THREADS,
    DEFAULT_WORDLIST,
    DNS_TIMEOUT,
    LOGS_DIR,
    OUTPUT_DIR,
    SCAN_MODES,
    USER_AGENT,
)
from modules.active import enumerate_active
from modules.dns_lookup import resolve_all_records, reverse_lookup
from modules.exporter import (
    SubdomainResult,
    display_results_table,
    export_csv,
    export_json,
    export_txt,
)
from modules.http_checker import HttpResult, check_subdomains_http
from modules.logger import get_logger
from modules.passive import enumerate_passive
from modules.utils import Timer, print_banner
from modules.validator import validate_domain, validate_wordlist

colorama_init(autoreset=True)
logger = get_logger(__name__)

# ── Global state for clean shutdown ────────────────────────────────────────
_scan_cancelled: bool = False


def _handle_interrupt(sig: int, frame: Any) -> NoReturn:
    """Handle Ctrl+C gracefully."""
    global _scan_cancelled
    if _scan_cancelled:
        print("\n[!] Force exiting...")
        sys.exit(1)
    _scan_cancelled = True
    print(f"\n{Fore.YELLOW}[!] Scan interrupted — finishing current tasks...")
    print(f"[!] Press Ctrl+C again to force exit.{Style.RESET_ALL}")
    signal.signal(signal.SIGINT, lambda *_: sys.exit(1))


# ── Argument parser ────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="subenum",
        description="Professional SubDomain Enumerator — passive & active recon.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py -d example.com\n"
            "  python main.py -d example.com -w words.txt -t 100 -o results\n"
            "  python main.py -d example.com --passive-only --json --verbose\n"
        ),
    )

    parser.add_argument(
        "-d", "--domain",
        type=str,
        required=True,
        help="Target domain (e.g. example.com)",
    )
    parser.add_argument(
        "-w", "--wordlist",
        type=str,
        default=None,
        help=f"Path to wordlist file (default: {DEFAULT_WORDLIST})",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Concurrency level (default: {DEFAULT_THREADS})",
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Output file path stem (without extension); saved to output/",
    )
    parser.add_argument(
        "-j", "--json",
        action="store_true",
        help="Export results as JSON",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose (DEBUG) logging",
    )
    parser.add_argument(
        "--passive-only",
        action="store_true",
        help="Run passive enumeration only (skip DNS brute-force)",
    )
    parser.add_argument(
        "--active-only",
        action="store_true",
        help="Run active brute-force enumeration only (skip passive)",
    )
    parser.add_argument(
        "--no-http",
        action="store_true",
        help="Skip HTTP validation phase",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the ASCII banner",
    )

    return parser


# ── Core scan orchestrator ─────────────────────────────────────────────────

async def run_scan(
    domain: str,
    wordlist_path: Optional[str] = None,
    concurrency: int = DEFAULT_THREADS,
    passive_only: bool = False,
    active_only: bool = False,
    no_http: bool = False,
) -> list[SubdomainResult]:
    """
    Orchestrate the full subdomain enumeration scan.

    Parameters
    ----------
    domain : str
        Validated target domain.
    wordlist_path : str or None
        Path to custom wordlist.
    concurrency : int
        Concurrent task limit.
    passive_only : bool
        Skip active brute-force.
    active_only : bool
        Skip passive enumeration.
    no_http : bool
        Skip HTTP validation.

    Returns
    -------
    list[SubdomainResult]
        Aggregated results for discovered subdomains.
    """
    global _scan_cancelled

    all_subdomains: set[str] = set()
    results: list[SubdomainResult] = []
    passive_found: set[str] = set()
    active_found: set[str] = set()

    # ── Phase 1: Passive ──────────────────────────────────────────────
    if not active_only and not _scan_cancelled:
        logger.info("Phase 1/3: Passive enumeration started")
        passive_sources = SCAN_MODES["full"][:6]  # all passive sources
        passive_found = await enumerate_passive(domain, sources=passive_sources)
        all_subdomains.update(passive_found)
        logger.info("Passive phase complete: %d unique subdomains", len(passive_found))

    # ── Phase 2: Active ───────────────────────────────────────────────
    if not passive_only and not _scan_cancelled:
        logger.info("Phase 2/3: Active brute-force enumeration started")
        active_found = await enumerate_active(
            domain,
            wordlist_path=wordlist_path,
            concurrency=concurrency,
        )
        all_subdomains.update(active_found)
        logger.info("Active phase complete: %d unique subdomains", len(active_found))

    if _scan_cancelled:
        logger.warning("Scan was interrupted mid-enumeration")
    else:
        logger.info("Total unique subdomains discovered: %d", len(all_subdomains))

    if not all_subdomains:
        logger.warning("No subdomains discovered.")
        return results

    # ── Phase 3: DNS resolution ───────────────────────────────────────
    logger.info("Phase 3/3: DNS resolution and HTTP validation")
    sd_list = sorted(all_subdomains)

    # Resolve all DNS records
    async with httpx.AsyncClient(timeout=DNS_TIMEOUT) as client:
        dns_tasks = {sd: resolve_all_records(sd, client) for sd in sd_list}
        dns_results: dict[str, dict[str, list[str]]] = {}
        for sd, coro in dns_tasks.items():
            if _scan_cancelled:
                break
            dns_results[sd] = await coro

    # HTTP validation (optional)
    http_results_map: dict[str, HttpResult] = {}
    if not no_http and not _scan_cancelled:
        # Only check subdomains that resolved to an A or AAAA record
        resolvable = [
            sd for sd in sd_list
            if dns_results.get(sd, {}).get("A") or dns_results.get(sd, {}).get("AAAA")
        ]
        if resolvable:
            http_checked = await check_subdomains_http(resolvable, concurrency=concurrency)
            for hr in http_checked:
                http_results_map[hr.subdomain] = hr

    # ── Assemble final results ────────────────────────────────────────
    for sd in sd_list:
        if _scan_cancelled:
            break
        dns = dns_results.get(sd, {})
        http = http_results_map.get(sd)

        # Determine status
        if http and http.status_code:
            if 300 <= http.status_code < 400:
                status = "Redirecting"
            else:
                status = "Alive"
        elif dns.get("A") or dns.get("AAAA"):
            status = "Alive"
        else:
            status = "Dead"

        # Best IP
        ips = dns.get("A", [])
        ip_addr = ips[0] if ips else None

        result = SubdomainResult(
            subdomain=sd,
            status=status,
            ip_address=ip_addr,
            http_status=http.status_code if http else 0,
            server=http.server if http else None,
            title=http.title if http else None,
            response_time=http.response_time if http else 0.0,
            dns_a=dns.get("A", []),
            dns_aaaa=dns.get("AAAA", []),
            dns_cname=dns.get("CNAME", []),
            dns_mx=dns.get("MX", []),
            dns_ns=dns.get("NS", []),
            source="both" if sd in passive_found and sd in active_found
                    else "passive" if sd in passive_found
                    else "active",
        )
        results.append(result)

    return results


async def main() -> None:
    """Parse arguments, run scan, display and export results."""
    global _scan_cancelled

    signal.signal(signal.SIGINT, _handle_interrupt)

    parser = _build_parser()
    args = parser.parse_args()

    # ── Verbosity ─────────────────────────────────────────────────────
    if args.verbose:
        logger.setLevel(logging.DEBUG)
        for h in logger.handlers:
            h.setLevel(logging.DEBUG)

    # ── Banner ────────────────────────────────────────────────────────
    if not args.no_banner:
        print_banner()

    # ── Validate domain ───────────────────────────────────────────────
    domain = validate_domain(args.domain)
    if domain is None:
        print(f"{Fore.RED}[ERROR] Invalid domain: {args.domain}{Style.RESET_ALL}")
        sys.exit(1)

    print(f"{Fore.CYAN}[+] Target: {domain}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[+] Concurrency: {args.threads}{Style.RESET_ALL}")

    # ── Resolve output path ───────────────────────────────────────────
    output_stem = args.output or f"results_{domain}"
    output_path = OUTPUT_DIR / output_stem

    # ── Run scan ──────────────────────────────────────────────────────
    timer = Timer()
    with timer:
        results = await run_scan(
            domain=domain,
            wordlist_path=args.wordlist,
            concurrency=args.threads,
            passive_only=args.passive_only,
            active_only=args.active_only,
            no_http=args.no_http,
        )

    # ── Display ───────────────────────────────────────────────────────
    print()
    display_results_table(results)

    elapsed = timer.elapsed
    print(f"\n{Fore.GREEN}[+] Scan completed in {elapsed:.2f}s")
    print(f"[+] Discovered {len(results)} subdomain(s){Style.RESET_ALL}")

    # ── Export ────────────────────────────────────────────────────────
    if results:
        txt_path = export_txt(results, output_path.with_suffix(".txt"))
        csv_path = export_csv(results, output_path.with_suffix(".csv"))
        print(f"{Fore.GREEN}[+] TXT: {txt_path}")
        print(f"[+] CSV: {csv_path}{Style.RESET_ALL}")

        if args.json:
            json_path = export_json(results, output_path.with_suffix(".json"))
            print(f"{Fore.GREEN}[+] JSON: {json_path}{Style.RESET_ALL}")

    logger.info("Scan finished. %d subdomains in %.2fs", len(results), elapsed)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Scan terminated by user.{Style.RESET_ALL}")
        sys.exit(130)