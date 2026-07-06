"""
Centralised logging configuration.

Sets up both console (stream) and file handlers with configurable
verbosity.  Exposes a single `get_logger(name)` factory so that every
module logs through the same consistent interface.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import TextIO

from config.settings import LOG_DATE_FORMAT, LOG_FILE, LOG_FORMAT


def _ensure_log_file(path: Path) -> None:
    """Create the log file parent directory if it does not exist."""
    path.parent.mkdir(parents=True, exist_ok=True)


def get_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """
    Return a pre-configured logger with the given *name*.

    Parameters
    ----------
    name : str
        Usually ``__name__`` of the calling module.
    level : int, optional
        Logging level (default ``logging.INFO``).

    Returns
    -------
    logging.Logger
    """
    logger = logging.getLogger(name)

    # Avoid duplicate handlers when the module is reloaded or called
    # multiple times.
    if logger.handlers:
        logger.setLevel(level)
        return logger

    logger.setLevel(level)
    logger.propagate = False

    _ensure_log_file(LOG_FILE)

    # ── File handler ───────────────────────────────────────────────────
    fh = logging.FileHandler(str(LOG_FILE), encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT))
    logger.addHandler(fh)

    # ── Console handler ────────────────────────────────────────────────
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(level)
    ch.setFormatter(logging.Formatter(
        "%(levelname)-8s | %(message)s",
    ))
    logger.addHandler(ch)

    return logger