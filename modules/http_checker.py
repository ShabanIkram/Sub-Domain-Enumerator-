"""
HTTP validation module.

Checks whether a discovered subdomain is reachable over HTTP/HTTPS,
captures status code, server header, page title, and response time,
and follows redirects automatically.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Optional

import aiohttp
from bs4 import BeautifulSoup

from config.settings import HTTP_TIMEOUT, USER_AGENT
from modules.logger import get_logger

logger = get_logger(__name__)


@dataclass
class HttpResult:
    """
    Result of an HTTP validation check against a subdomain.

    Attributes
    ----------
    subdomain : str
        The subdomain that was checked.
    url : str
        Final URL after redirects.
    status_code : int
        HTTP response status code.
    server : str or None
        ``Server`` header value.
    title : str or None
        HTML ``<title>`` tag content.
    response_time : float
        Response time in seconds.
    error : str or None
        Error message if the request failed.
    """

    subdomain: str
    url: str = ""
    status_code: int = 0
    server: Optional[str] = None
    title: Optional[str] = None
    response_time: float = 0.0
    error: Optional[str] = None


def _extract_title(html: str) -> Optional[str]:
    """Extract the text content of the first ``<title>`` element."""
    try:
        soup = BeautifulSoup(html, "lxml")
        tag = soup.find("title")
        if tag and tag.string:
            return tag.string.strip()[:200]
    except Exception:
        pass
    return None


async def check_http(
    subdomain: str,
    session: aiohttp.ClientSession,
    follow_redirects: bool = True,
) -> HttpResult:
    """
    Perform an HTTP check against a subdomain (HTTPS first, HTTP fallback).

    Parameters
    ----------
    subdomain : str
        Full subdomain (e.g. ``"www.example.com"``).
    session : aiohttp.ClientSession
        Shared session.
    follow_redirects : bool
        Whether to follow HTTP redirects.

    Returns
    -------
    HttpResult
    """
    result = HttpResult(subdomain=subdomain)

    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        start = asyncio.get_event_loop().time()
        try:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=HTTP_TIMEOUT),
                allow_redirects=follow_redirects,
                ssl=False,  # tolerate self-signed / misconfigured certs
            ) as resp:
                result.url = str(resp.url)
                result.status_code = resp.status
                result.server = resp.headers.get("Server")
                result.response_time = asyncio.get_event_loop().time() - start

                # Read body (limited) for title extraction
                body = await resp.content.read(65536)
                result.title = _extract_title(body.decode("utf-8", errors="replace"))
                return result

        except asyncio.TimeoutError:
            result.response_time = asyncio.get_event_loop().time() - start
            continue
        except aiohttp.ClientError as exc:
            result.response_time = asyncio.get_event_loop().time() - start
            continue

    # Neither HTTP nor HTTPS succeeded
    result.error = "Connection failed on HTTP and HTTPS"
    return result


async def check_subdomains_http(
    subdomains: list[str],
    concurrency: int = 30,
) -> list[HttpResult]:
    """
    Run HTTP validation against a list of subdomains concurrently.

    Parameters
    ----------
    subdomains : list[str]
        Subdomains to check.
    concurrency : int
        Concurrent request limit.

    Returns
    -------
    list[HttpResult]
    """
    connector = aiohttp.TCPConnector(
        limit=concurrency,
        limit_per_host=10,
        force_close=True,
        ssl=False,
    )
    timeout = aiohttp.ClientTimeout(total=HTTP_TIMEOUT)
    async with aiohttp.ClientSession(
        connector=connector,
        timeout=timeout,
        headers={"User-Agent": USER_AGENT},
    ) as session:
        tasks = [check_http(sd, session) for sd in subdomains]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    validated: list[HttpResult] = []
    for r in results:
        if isinstance(r, HttpResult):
            validated.append(r)
        elif isinstance(r, Exception):
            logger.debug("HTTP check exception: %s", r)

    return validated