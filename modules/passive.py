"""
Passive subdomain enumeration module.

Queries multiple public data sources (Certificate Transparency logs,
threat intelligence feeds, DNS datasets, and urlscan.io) to discover
subdomains without sending a single packet to the target infrastructure.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, AsyncIterator, Optional

import aiohttp
from bs4 import BeautifulSoup

from config.settings import (
    ALIENVAULT_URL,
    API_TIMEOUT,
    BUFFEROVER_DNS_URL,
    CRTSH_URL,
    HACKERTARGET_URL,
    RAPIDDNS_URL,
    URLSCAN_URL,
    USER_AGENT,
)
from modules.logger import get_logger
from modules.utils import async_retry, RateLimiter

logger = get_logger(__name__)

# ── Rate limiter shared across all passive sources ─────────────────────────
_shared_limiter = RateLimiter(max_calls=30, window_seconds=60.0)


# ── Helper ─────────────────────────────────────────────────────────────────

def _normalise_subdomain(raw: str, domain: str) -> Optional[str]:
    """
    Clean and validate a potential subdomain string.

    Strips leading wildcards, whitespace, and ensures the subdomain
    ends with the target *domain*.
    """
    raw = raw.strip().lower()
    # Remove leading wildcard notation
    raw = raw.lstrip("*.")
    # Remove trailing dot
    raw = raw.rstrip(".")

    if not raw.endswith(f".{domain}") and raw != domain:
        return None
    # Filter out pure IP addresses
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", raw):
        return None
    # Filter out email addresses
    if "@" in raw:
        return None
    return raw


def _extract_subdomains_from_html(
    html: str,
    domain: str,
) -> set[str]:
    """Parse subdomains from an HTML page using regex."""
    found: set[str] = set()
    # Pattern: hostname ending with .domain
    pattern = re.compile(
        r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*"
        + re.escape(domain),
        re.IGNORECASE,
    )
    for match in pattern.findall(html):
        cleaned = _normalise_subdomain(match, domain)
        if cleaned:
            found.add(cleaned)
    return found


# ── 1. crt.sh (Certificate Transparency logs) ──────────────────────────────

@async_retry(max_retries=3)
async def query_crtsh(
    domain: str,
    session: aiohttp.ClientSession,
) -> set[str]:
    """Query crt.sh Certificate Transparency log for subdomains."""
    found: set[str] = set()
    url = CRTSH_URL.format(domain=domain)

    await _shared_limiter.acquire_async()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=API_TIMEOUT)) as resp:
            if resp.status != 200:
                logger.warning("crt.sh returned HTTP %d", resp.status)
                return found
            text = await resp.text()
    except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
        logger.debug("crt.sh error: %s", exc)
        return found

    # crt.sh returns JSON array
    try:
        entries = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("crt.sh returned non-JSON response")
        return found

    if not isinstance(entries, list):
        return found

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name_value = entry.get("name_value", "")
        if not name_value:
            continue
        # name_value can contain newline-separated values
        for part in name_value.split("\n"):
            cleaned = _normalise_subdomain(part.strip(), domain)
            if cleaned:
                found.add(cleaned)

    logger.info("crt.sh       : %d subdomains found", len(found))
    return found


# ── 2. AlienVault OTX ──────────────────────────────────────────────────────

@async_retry(max_retries=3)
async def query_alienvault(
    domain: str,
    session: aiohttp.ClientSession,
) -> set[str]:
    """Query AlienVault OTX Passive DNS for subdomains."""
    found: set[str] = set()
    url = ALIENVAULT_URL.format(domain=domain)

    await _shared_limiter.acquire_async()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=API_TIMEOUT)) as resp:
            if resp.status != 200:
                logger.warning("AlienVault OTX returned HTTP %d", resp.status)
                return found
            data = await resp.json()
    except (asyncio.TimeoutError, aiohttp.ClientError, json.JSONDecodeError) as exc:
        logger.debug("AlienVault OTX error: %s", exc)
        return found

    passive_dns = data.get("passive_dns") or []
    for entry in passive_dns:
        hostname = entry.get("hostname", "")
        cleaned = _normalise_subdomain(hostname, domain)
        if cleaned:
            found.add(cleaned)

    logger.info("AlienVault OTX: %d subdomains found", len(found))
    return found


# ── 3. HackerTarget ───────────────────────────────────────────────────────

@async_retry(max_retries=3)
async def query_hackertarget(
    domain: str,
    session: aiohttp.ClientSession,
) -> set[str]:
    """Query HackerTarget hostsearch API for subdomains."""
    found: set[str] = set()
    url = HACKERTARGET_URL.format(domain=domain)

    await _shared_limiter.acquire_async()
    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=API_TIMEOUT),
            headers={"User-Agent": USER_AGENT},
        ) as resp:
            if resp.status != 200:
                logger.warning("HackerTarget returned HTTP %d", resp.status)
                return found
            text = await resp.text()
    except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
        logger.debug("HackerTarget error: %s", exc)
        return found

    # Response format: "hostname,ip" per line
    for line in text.splitlines():
        if "," not in line:
            continue
        hostname = line.split(",")[0].strip()
        cleaned = _normalise_subdomain(hostname, domain)
        if cleaned:
            found.add(cleaned)

    logger.info("HackerTarget  : %d subdomains found", len(found))
    return found


# ── 4. RapidDNS (web scrape) ─────────────────────────────────────────────

@async_retry(max_retries=2)
async def query_rapiddns(
    domain: str,
    session: aiohttp.ClientSession,
) -> set[str]:
    """Scrape RapidDNS.io subdomain pages for subdomains (multi-page)."""
    found: set[str] = set()
    page = 1
    max_pages = 10

    while page <= max_pages:
        url = RAPIDDNS_URL.format(domain=domain, page=page)

        await _shared_limiter.acquire_async()
        try:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=API_TIMEOUT),
                headers={"User-Agent": USER_AGENT},
            ) as resp:
                if resp.status != 200:
                    break
                html = await resp.text()
        except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
            logger.debug("RapidDNS error (page %d): %s", page, exc)
            break

        # Parse HTML table
        soup = BeautifulSoup(html, "lxml")
        rows = soup.select("table.table tr")
        if not rows:
            break

        new_this_page = 0
        for row in rows[1:]:  # skip header
            cols = row.find_all("td")
            if len(cols) >= 1:
                raw = cols[0].get_text(strip=True)
                cleaned = _normalise_subdomain(raw, domain)
                if cleaned and cleaned not in found:
                    found.add(cleaned)
                    new_this_page += 1

        if new_this_page == 0:
            break
        page += 1
        await asyncio.sleep(0.5)

    logger.info("RapidDNS     : %d subdomains found", len(found))
    return found


# ── 5. BufferOver DNS ─────────────────────────────────────────────────────

@async_retry(max_retries=2)
async def query_bufferover(
    domain: str,
    session: aiohttp.ClientSession,
) -> set[str]:
    """Query dns.bufferover.run for historical DNS records."""
    found: set[str] = set()
    url = BUFFEROVER_DNS_URL.format(domain=domain)

    await _shared_limiter.acquire_async()
    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=API_TIMEOUT),
            headers={"User-Agent": USER_AGENT},
        ) as resp:
            if resp.status != 200:
                logger.warning("BufferOver DNS returned HTTP %d", resp.status)
                return found
            data = await resp.json()
    except (asyncio.TimeoutError, aiohttp.ClientError, json.JSONDecodeError) as exc:
        logger.debug("BufferOver DNS error: %s", exc)
        return found

    # FDNS_A entries: "ip,hostname"
    fdns_a = data.get("FDNS_A") or []
    for entry in fdns_a:
        if "," in entry:
            hostname = entry.split(",")[1].strip()
            cleaned = _normalise_subdomain(hostname, domain)
            if cleaned:
                found.add(cleaned)

    # RDNS entries: "ip,hostname"
    rdns = data.get("RDNS") or []
    for entry in rdns:
        if "," in entry:
            hostname = entry.split(",")[1].strip()
            cleaned = _normalise_subdomain(hostname, domain)
            if cleaned:
                found.add(cleaned)

    logger.info("BufferOver   : %d subdomains found", len(found))
    return found


# ── 6. urlscan.io ─────────────────────────────────────────────────────────

@async_retry(max_retries=2)
async def query_urlscan(
    domain: str,
    session: aiohttp.ClientSession,
) -> set[str]:
    """Query urlscan.io search API for subdomains (public, no key needed)."""
    found: set[str] = set()
    url = URLSCAN_URL.format(domain=domain)

    await _shared_limiter.acquire_async()
    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=API_TIMEOUT),
            headers={"User-Agent": USER_AGENT},
        ) as resp:
            if resp.status != 200:
                logger.warning("urlscan.io returned HTTP %d", resp.status)
                return found
            data = await resp.json()
    except (asyncio.TimeoutError, aiohttp.ClientError, json.JSONDecodeError) as exc:
        logger.debug("urlscan.io error: %s", exc)
        return found

    results = data.get("results") or []
    for result in results:
        page = result.get("page", {})
        hostname = page.get("domain", "") or page.get("url", "")
        if hostname:
            cleaned = _normalise_subdomain(hostname, domain)
            if cleaned:
                found.add(cleaned)

    logger.info("urlscan.io   : %d subdomains found", len(found))
    return found


# ── Orchestrator ───────────────────────────────────────────────────────────

async def enumerate_passive(
    domain: str,
    sources: Optional[list[str]] = None,
) -> set[str]:
    """
    Run all (or selected) passive enumeration sources concurrently.

    Parameters
    ----------
    domain : str
        Validated target domain.
    sources : list[str] or None
        Source names to include.  If ``None``, all known sources are used.

    Returns
    -------
    set[str]
        De-duplicated set of discovered subdomains.
    """
    source_map: dict[str, Any] = {
        "crt.sh": query_crtsh,
        "alienvault": query_alienvault,
        "hackertarget": query_hackertarget,
        "rapiddns": query_rapiddns,
        "bufferover": query_bufferover,
        "urlscan": query_urlscan,
    }

    if sources is None:
        sources = list(source_map.keys())

    selected: list[Any] = []
    for s in sources:
        if s in source_map:
            selected.append(source_map[s])
        else:
            logger.warning("Unknown passive source: %s", s)

    if not selected:
        logger.warning("No passive sources selected.")
        return set()

    async with aiohttp.ClientSession(
        headers={"User-Agent": USER_AGENT},
        timeout=aiohttp.ClientTimeout(total=API_TIMEOUT),
    ) as session:
        tasks = [source(domain, session) for source in selected]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    all_found: set[str] = set()
    for i, result in enumerate(results):
        source_name = sources[i] if i < len(sources) else "unknown"
        if isinstance(result, Exception):
            logger.error("Passive source %s failed: %s", source_name, result)
        elif isinstance(result, set):
            all_found.update(result)

    return all_found