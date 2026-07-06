"""
General-purpose utility functions.

Includes helpers for rate limiting, retry logic, banner generation, and
common data transformations used across the enumerator.
"""

from __future__ import annotations

import asyncio
import random
import time
from collections import deque
from typing import Any, Awaitable, Callable, Optional, TypeVar

from colorama import Fore, Style
from rich.console import Console

from config.settings import BACKOFF_FACTOR, MAX_RETRIES
from modules.logger import get_logger

logger = get_logger(__name__)

T = TypeVar("T")

# ── Banner ─────────────────────────────────────────────────────────────────

BANNER = rf"""{Fore.CYAN}
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ███████╗██╗   ██╗██████╗ ██████╗  ██████╗ ███╗   ███╗    ║
║   ██╔════╝██║   ██║██╔══██╗██╔══██╗██╔═══██╗████╗ ████║    ║
║   ███████╗██║   ██║██║  ██║██████╔╝██║   ██║██╔████╔██║    ║
║   ╚════██║██║   ██║██║  ██║██╔══██╗██║   ██║██║╚██╔╝██║    ║
║   ███████║╚██████╔╝██████╔╝██████╔╝╚██████╔╝██║ ╚═╝ ██║    ║
║   ╚══════╝ ╚═════╝ ╚═════╝ ╚═════╝  ╚═════╝ ╚═╝     ╚═╝    ║
║                                                              ║
║             SubDomain Enumerator  v2.0                       ║
║        Passive + Active Reconnaissance Toolkit               ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}"""


def print_banner(console: Optional[Console] = None) -> None:
    """Print the ASCII art banner to the console."""
    display = console or Console()
    display.print(BANNER, highlight=False)


# ── Rate limiter ───────────────────────────────────────────────────────────

class RateLimiter:
    """
    Sliding-window rate limiter for API calls.

    Ensures no more than *max_calls* are made in any window of
    *window_seconds* seconds.
    """

    def __init__(self, max_calls: int, window_seconds: float) -> None:
        self._max_calls: int = max_calls
        self._window: float = window_seconds
        self._timestamps: deque[float] = deque()

    def acquire(self) -> None:
        """
        Block (spin-sleep) until a call slot is available.

        This is a synchronous helper; for async contexts use
        ``acquire_async`` instead.
        """
        now = time.monotonic()
        # Evict old entries
        while self._timestamps and now - self._timestamps[0] > self._window:
            self._timestamps.popleft()

        if len(self._timestamps) >= self._max_calls:
            sleep_for = self._timestamps[0] + self._window - now
            if sleep_for > 0:
                logger.debug("Rate limit hit — sleeping %.2f s", sleep_for)
                time.sleep(sleep_for)
            self._timestamps.popleft()

        self._timestamps.append(time.monotonic())

    async def acquire_async(self) -> None:
        """Async variant of :meth:`acquire`."""
        now = time.monotonic()
        while self._timestamps and now - self._timestamps[0] > self._window:
            self._timestamps.popleft()

        if len(self._timestamps) >= self._max_calls:
            sleep_for = self._timestamps[0] + self._window - now
            if sleep_for > 0:
                logger.debug("Rate limit hit — sleeping %.2f s", sleep_for)
                await asyncio.sleep(sleep_for)
            self._timestamps.popleft()

        self._timestamps.append(time.monotonic())


# ── Retry decorator (sync) ─────────────────────────────────────────────────

def retry(
    max_retries: int = MAX_RETRIES,
    backoff: float = BACKOFF_FACTOR,
    exceptions: tuple[type[Exception], ...] = (Exception,),
) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """
    Decorator: retry a synchronous function with exponential backoff.

    Parameters
    ----------
    max_retries : int
        Maximum number of attempts.
    backoff : float
        Multiplier for sleep between retries.
    exceptions : tuple[Exception]
        Exception types that trigger a retry.

    Returns
    -------
    Callable
    """
    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        def wrapper(*args: Any, **kwargs: Any) -> T:
            last_exc: Optional[Exception] = None
            for attempt in range(1, max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    last_exc = e
                    if attempt < max_retries:
                        sleep_time = backoff ** (attempt - 1) + random.uniform(0, 0.5)
                        logger.debug(
                            "Retry %d/%d for %s after %.2fs: %s",
                            attempt, max_retries, func.__name__, sleep_time, e,
                        )
                        time.sleep(sleep_time)
            raise last_exc  # type: ignore[misc]
        return wrapper
    return decorator


# ── Retry decorator (async) ────────────────────────────────────────────────

def async_retry(
    max_retries: int = MAX_RETRIES,
    backoff: float = BACKOFF_FACTOR,
    exceptions: tuple[type[Exception], ...] = (Exception,),
) -> Callable[[Callable[..., Awaitable[T]]], Callable[..., Awaitable[T]]]:
    """
    Decorator: retry an async function with exponential backoff.

    Parameters
    ----------
    max_retries : int
        Maximum number of attempts.
    backoff : float
        Multiplier for sleep between retries.
    exceptions : tuple[Exception]
        Exception types that trigger a retry.

    Returns
    -------
    Callable
    """
    def decorator(
        func: Callable[..., Awaitable[T]],
    ) -> Callable[..., Awaitable[T]]:
        async def wrapper(*args: Any, **kwargs: Any) -> T:
            last_exc: Optional[Exception] = None
            for attempt in range(1, max_retries + 1):
                try:
                    return await func(*args, **kwargs)
                except exceptions as e:
                    last_exc = e
                    if attempt < max_retries:
                        sleep_time = backoff ** (attempt - 1) + random.uniform(0, 0.5)
                        logger.debug(
                            "Async retry %d/%d for %s after %.2fs: %s",
                            attempt, max_retries, func.__name__, sleep_time, e,
                        )
                        await asyncio.sleep(sleep_time)
            raise last_exc  # type: ignore[misc]
        return wrapper
    return decorator


# ── Timing context manager ─────────────────────────────────────────────────

class Timer:
    """Simple context manager for measuring elapsed wall-clock time."""

    def __init__(self) -> None:
        self.start: float = 0.0
        self.elapsed: float = 0.0

    def __enter__(self) -> Timer:
        self.start = time.monotonic()
        return self

    def __exit__(self, *args: Any) -> None:
        self.elapsed = time.monotonic() - self.start