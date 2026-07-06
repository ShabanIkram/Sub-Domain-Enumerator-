"""
DNS resolution module.

Handles all DNS record lookups using **dnspython's asynchronous resolver**
and Google's DNS-over-HTTPS (DoH) API as a fallback.  Provides functions
for A, AAAA, CNAME, MX, and NS record queries, plus PTR reverse lookups
and wildcard DNS detection.
"""

from __future__ import annotations

import asyncio
import random
import socket
from typing import Any, Optional

import dns.asyncresolver
import dns.exception
import dns.name
import dns.rdatatype
import httpx

from config.settings import (
    DNS_RECORD_TYPES,
    DNS_TIMEOUT,
    DOH_HEADERS,
    DOH_URL,
    MAX_RETRIES,
)
from modules.logger import get_logger

logger = get_logger(__name__)

# ── Shared resolver (cached) ───────────────────────────────────────────────

_resolver_instance: Optional[dns.asyncresolver.Resolver] = None


def _get_resolver() -> dns.asyncresolver.Resolver:
    """Return a singleton async DNS resolver with sensible defaults."""
    global _resolver_instance
    if _resolver_instance is None:
        _resolver_instance = dns.asyncresolver.Resolver()
        _resolver_instance.timeout = DNS_TIMEOUT
        _resolver_instance.lifetime = DNS_TIMEOUT
        # Rotate through nameservers for resilience
        _resolver_instance.rotate = True
    return _resolver_instance


# ── Mapping from record type string → dns.rdatatype ────────────────────────

_TYPE_MAP: dict[str, int] = {
    "A": dns.rdatatype.A,
    "AAAA": dns.rdatatype.AAAA,
    "CNAME": dns.rdatatype.CNAME,
    "MX": dns.rdatatype.MX,
    "NS": dns.rdatatype.NS,
    "PTR": dns.rdatatype.PTR,
    "SOA": dns.rdatatype.SOA,
    "TXT": dns.rdatatype.TXT,
}


# ── Async DNS queries (dnspython) ──────────────────────────────────────────

async def query_dns(
    hostname: str,
    record_type: str = "A",
) -> Optional[list[str]]:
    """
    Resolve a single DNS record for *hostname* using the async resolver.

    Parameters
    ----------
    hostname : str
        Fully-qualified domain name to query.
    record_type : str
        One of ``"A"``, ``"AAAA"``, ``"CNAME"``, ``"MX"``, ``"NS"``, etc.

    Returns
    -------
    list[str] or None
        List of answer values (e.g. IP addresses for A records), or
        ``None`` if the record does not exist or resolution fails.
    """
    rdtype = _TYPE_MAP.get(record_type.upper())
    if rdtype is None:
        logger.warning("Unsupported DNS record type: %s", record_type)
        return None

    resolver = _get_resolver()
    try:
        answer = await resolver.resolve(hostname, rdtype, raise_on_no_answer=False)
    except dns.exception.DNSException as exc:
        logger.debug("DNS %s %s -> %s", record_type, hostname, exc)
        return None
    except Exception as exc:
        logger.debug("Unexpected DNS error for %s %s: %s", record_type, hostname, exc)
        return None

    if answer is None or not answer.rrset:
        return None

    results: list[str] = []
    for rdata in answer:
        if record_type.upper() == "MX":
            # MX rdata: preference + exchange
            exchange = rdata.exchange  # type: ignore[attr-defined]
            results.append(f"{rdata.preference} {exchange}")
        elif record_type.upper() == "SOA":
            results.append(str(rdata))
        else:
            results.append(str(rdata))
    return results


# ── Google DoH fallback ────────────────────────────────────────────────────

async def query_doh(
    hostname: str,
    record_type: str = "A",
    client: Optional[httpx.AsyncClient] = None,
) -> Optional[list[str]]:
    """
    Resolve DNS via Google's DNS-over-HTTPS JSON API.

    Used as a fallback when the system resolver is unavailable or slow.

    Parameters
    ----------
    hostname : str
        Domain to query.
    record_type : str
        DNS record type (``"A"``, ``"AAAA"``, ``"CNAME"``, ``"MX"``, ``"NS"``).
    client : httpx.AsyncClient or None
        Reusable HTTP client session.

    Returns
    -------
    list[str] or None
    """
    params: dict[str, str] = {
        "name": hostname,
        "type": str(_TYPE_MAP.get(record_type.upper(), 1)),
    }
    close_client = client is None
    client = client or httpx.AsyncClient(timeout=DNS_TIMEOUT, headers=DOH_HEADERS)

    try:
        resp = await client.get(DOH_URL, params=params)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        logger.debug("DoH %s %s -> %s", record_type, hostname, exc)
        return None
    finally:
        if close_client:
            await client.aclose()

    answers = data.get("Answer")
    if not answers:
        return None

    results: list[str] = []
    for ans in answers:
        rdata = ans.get("data", "")
        if record_type.upper() == "MX":
            # Format: "<preference> <exchange>"
            parts = rdata.split()
            if len(parts) >= 2:
                results.append(f"{parts[0]} {parts[-1]}")
        else:
            results.append(rdata)
    return results


# ── Unified resolver (dnspython first, DoH fallback) ───────────────────────

async def resolve_record(
    hostname: str,
    record_type: str = "A",
    client: Optional[httpx.AsyncClient] = None,
) -> Optional[list[str]]:
    """
    Resolve a DNS record, falling back to DoH if the system resolver fails.

    Parameters
    ----------
    hostname : str
    record_type : str
    client : httpx.AsyncClient or None

    Returns
    -------
    list[str] or None
    """
    result = await query_dns(hostname, record_type)
    if result is not None:
        return result
    return await query_doh(hostname, record_type, client)


async def resolve_all_records(
    hostname: str,
    client: Optional[httpx.AsyncClient] = None,
) -> dict[str, list[str]]:
    """
    Resolve all common record types for *hostname* in parallel.

    Returns
    -------
    dict[str, list[str]]
        Keys are record types (``"A"``, ``"AAAA"``, etc.), values are the
        list of answer strings.  Missing/unresolved types are omitted.
    """
    tasks = {
        rtype: resolve_record(hostname, rtype, client)
        for rtype in DNS_RECORD_TYPES
    }
    results: dict[str, list[str]] = {}
    for rtype, coro in tasks.items():
        value = await coro
        if value:
            results[rtype] = value
    return results


# ── PTR reverse lookup ────────────────────────────────────────────────────

async def reverse_lookup(
    ip_address: str,
) -> Optional[list[str]]:
    """
    Perform a PTR (reverse DNS) lookup for an IP address.

    Parameters
    ----------
    ip_address : str
        IPv4 or IPv6 address.

    Returns
    -------
    list[str] or None
        Resolved hostnames.
    """
    try:
        # Use the async resolver; dnspython handles the in-addr.arpa / ip6.arpa
        # conversion automatically.
        resolver = _get_resolver()
        answer = await resolver.resolve(
            dns.name.from_text(ip_address),
            dns.rdatatype.PTR,
        )
        return [str(rdata.target) for rdata in answer]
    except dns.exception.DNSException as exc:
        logger.debug("PTR lookup %s -> %s", ip_address, exc)
        return None
    except Exception as exc:
        logger.debug("PTR error %s: %s", ip_address, exc)
        return None


# ── Wildcard DNS detection ────────────────────────────────────────────────

async def detect_wildcard(
    domain: str,
    client: Optional[httpx.AsyncClient] = None,
) -> bool:
    """
    Check if *domain* uses wildcard DNS.

    Generates a random (non-existent) subdomain and attempts to resolve it.
    If an A/AAAA record is returned, wildcard DNS is present.

    Parameters
    ----------
    domain : str
        The target domain (e.g. ``"example.com"``).
    client : httpx.AsyncClient or None

    Returns
    -------
    bool
        ``True`` if wildcard DNS is detected.
    """
    random_sub = f"wldchk-{random.randint(100000, 999999)}.{domain}"
    results = await resolve_record(random_sub, "A", client)
    if results:
        logger.warning("Wildcard DNS detected on %s (%s)", domain, results)
        return True
    logger.debug("No wildcard DNS for %s", domain)
    return False