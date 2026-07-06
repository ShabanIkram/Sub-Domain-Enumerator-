"""
Configuration settings for the SubDomain Enumerator.

This module centralizes all configurable constants: API URLs,
timeouts, concurrency limits, default wordlists, and output paths.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final

# ── Project paths ──────────────────────────────────────────────────────────
PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
CONFIG_DIR: Final[Path] = PROJECT_ROOT / "config"
OUTPUT_DIR: Final[Path] = PROJECT_ROOT / "output"
LOGS_DIR: Final[Path] = PROJECT_ROOT / "logs"
DEFAULT_WORDLIST: Final[Path] = CONFIG_DIR / "wordlist.txt"

# ── Ensure directories exist ───────────────────────────────────────────────
for _dir in (OUTPUT_DIR, LOGS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)


# ── Concurrency ────────────────────────────────────────────────────────────
DEFAULT_THREADS: Final[int] = 50
MAX_THREADS: Final[int] = 200
DNS_TIMEOUT: Final[float] = 5.0
HTTP_TIMEOUT: Final[float] = 10.0
API_TIMEOUT: Final[float] = 15.0
MAX_RETRIES: Final[int] = 3
BACKOFF_FACTOR: Final[float] = 1.5  # exponential backoff multiplier

# ── HTTP user-agent ────────────────────────────────────────────────────────
USER_AGENT: Final[str] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/125.0.0.0 Safari/537.36"
)

# ── Passive API endpoints ──────────────────────────────────────────────────
CRTSH_URL: Final[str] = "https://crt.sh/?q=%25.{domain}&output=json"

ALIENVAULT_URL: Final[str] = (
    "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
)

HACKERTARGET_URL: Final[str] = (
    "https://api.hackertarget.com/hostsearch/?q={domain}"
)

RAPIDDNS_URL: Final[str] = "https://rapiddns.io/subdomain/{domain}?page={page}"

BUFFEROVER_DNS_URL: Final[str] = "https://dns.bufferover.run/dns?q=.{domain}"

URLSCAN_URL: Final[str] = (
    "https://urlscan.io/api/v1/search/?q=domain:{domain}"
)

# ── DNS resolver (Google DoH as fallback / primary) ────────────────────────
DOH_URL: Final[str] = "https://dns.google/dns-query"
DOH_HEADERS: Final[dict[str, str]] = {
    "Accept": "application/dns-json",
    "User-Agent": USER_AGENT,
}

# ── Rate limiting ──────────────────────────────────────────────────────────
API_CALL_DELAY: Final[float] = 0.3  # seconds between API calls
RATE_LIMIT_MAX_CALLS: Final[int] = 30
RATE_LIMIT_WINDOW: Final[float] = 60.0  # seconds

# ── Logging ────────────────────────────────────────────────────────────────
LOG_FILE: Final[Path] = LOGS_DIR / "scan.log"
LOG_FORMAT: Final[str] = (
    "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
)
LOG_DATE_FORMAT: Final[str] = "%Y-%m-%d %H:%M:%S"

# ── Scan modes ─────────────────────────────────────────────────────────────
SCAN_MODES: Final[dict[str, list[str]]] = {
    "passive": ["crt.sh", "alienvault", "hackertarget", "rapiddns", "bufferover", "urlscan"],
    "active": ["dns_bruteforce"],
    "full": ["crt.sh", "alienvault", "hackertarget", "rapiddns", "bufferover", "urlscan", "dns_bruteforce"],
}

# ── DNS record types to query ──────────────────────────────────────────────
DNS_RECORD_TYPES: Final[list[str]] = ["A", "AAAA", "CNAME", "MX", "NS"]