"""
Active subdomain enumeration module.

Performs DNS brute-forcing using a wordlist, resolving each candidate
via the unified DNS resolver. Results are de-duplicated and returned
as a set of discovered subdomains.
"""

from __future__ import annotations

import asyncio
from typing import Optional

import httpx

from config.settings import DEFAULT_WORDLIST, DNS_TIMEOUT
from modules.dns_lookup import resolve_record, detect_wildcard
from modules.logger import get_logger
from modules.validator import validate_wordlist

logger = get_logger(__name__)


async def _check_candidate(
    candidate: str,
    domain: str,
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
) -> Optional[str]:
    """
    Resolve a single subdomain candidate.

    Returns the full subdomain (``"sub.example.com"``) if resolvable,
    or ``None``.
    """
    full = f"{candidate}.{domain}"
    async with semaphore:
        records = await resolve_record(full, "A", client)
        if records:
            return full
    return None


async def enumerate_active(
    domain: str,
    wordlist_path: Optional[str] = None,
    wordlist: Optional[list[str]] = None,
    concurrency: int = 50,
) -> set[str]:
    """
    Brute-force subdomains using a wordlist and DNS resolution.

    Parameters
    ----------
    domain : str
        Target domain.
    wordlist_path : str or None
        Path to a wordlist file.
    wordlist : list[str] or None
        Inline subdomain candidates.
    concurrency : int
        Number of concurrent DNS lookups.

    Returns
    -------
    set[str]
        Discovered subdomains.
    """
    # Load wordlist
    if wordlist is not None:
        words = wordlist
    elif wordlist_path is not None:
        loaded = validate_wordlist(wordlist_path)
        if loaded is None:
            return set()
        words = loaded
    else:
        loaded = validate_wordlist(str(DEFAULT_WORDLIST))
        if loaded is None:
            return set()
        words = loaded

    logger.info("Active enumeration with %d candidates", len(words))

    # Detect wildcard DNS first (so we can potentially skip later)
    async with httpx.AsyncClient(timeout=DNS_TIMEOUT) as client:
        wildcard = await detect_wildcard(domain, client)
        if wildcard:
            logger.warning(
                "Wildcard DNS detected — results may include false positives"
            )

        sem = asyncio.Semaphore(concurrency)
        tasks = [_check_candidate(w, domain, client, sem) for w in words]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    resolved: set[str] = set()
    for r in results:
        if isinstance(r, str):
            resolved.add(r)
        elif isinstance(r, Exception):
            logger.debug("Active enum candidate error: %s", r)

    logger.info("Active enumeration: %d subdomains resolved", len(resolved))
    return resolved