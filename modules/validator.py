"""
Input validation utilities.

Provides functions to validate and normalise target domains, file paths,
and CLI argument values before they reach core scanning logic.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from colorama import Fore, Style

from modules.logger import get_logger

logger = get_logger(__name__)

# RFC 1035 compliant domain pattern (simplified)
_DOMAIN_PATTERN: re.Pattern = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$",
)


def validate_domain(domain: str) -> Optional[str]:
    """
    Validate and normalise a domain string.

    Strips protocol prefixes, trailing slashes, whitespace, and
    path/query fragments before matching against RFC 1035 rules.

    Parameters
    ----------
    domain : str
        Raw user-supplied domain (e.g. ``"https://example.com/path"``).

    Returns
    -------
    str or None
        Normalised domain (e.g. ``"example.com"``) or ``None`` if invalid.
    """
    domain = domain.strip()

    # Remove protocol prefix
    for prefix in ("http://", "https://", "ftp://", "sftp://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]

    # Strip path, query, fragment
    idx = domain.find("/")
    if idx != -1:
        domain = domain[:idx]

    # Remove trailing dots
    domain = domain.rstrip(".")

    # Lowercase
    domain = domain.lower()

    if not _DOMAIN_PATTERN.match(domain):
        logger.error("Invalid domain format: %s", domain)
        return None

    logger.debug("Validated domain: %s", domain)
    return domain


def validate_wordlist(path: str) -> Optional[list[str]]:
    """
    Load and validate a wordlist file.

    Each non-empty, non-comment line is treated as a subdomain candidate.
    Lines starting with ``#`` or ``;`` are ignored.

    Parameters
    ----------
    path : str
        Path to the wordlist file.

    Returns
    -------
    list[str] or None
        List of subdomain candidates, or ``None`` on failure.
    """
    p = Path(path)
    if not p.exists():
        logger.error("Wordlist not found: %s", path)
        return None
    if not p.is_file():
        logger.error("Wordlist path is not a file: %s", path)
        return None

    try:
        words: list[str] = [
            line.strip()
            for line in p.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith(("#", ";"))
        ]
    except OSError as exc:
        logger.error("Cannot read wordlist %s: %s", path, exc)
        return None

    if not words:
        logger.warning("Wordlist is empty: %s", path)
        return None

    logger.debug("Loaded %d words from %s", len(words), path)
    return words


def sanitise_filename(name: str) -> str:
    """
    Replace characters unsuitable for filenames with underscores.

    Parameters
    ----------
    name : str
        Arbitrary string (e.g. ``"example.com:80"``).

    Returns
    -------
    str
        Filesystem-safe string.
    """
    return re.sub(r"[^\w\-. ]", "_", name)