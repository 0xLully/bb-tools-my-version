from __future__ import annotations

import logging
from logging import Logger
from typing import Literal

from rich.console import Console
from rich.logging import RichHandler

_console = Console()


def get_logger(name: str, level: int | None = None) -> Logger:
    """Return a Rich-powered logger with sane defaults."""

    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = RichHandler(console=_console, show_time=True, show_path=False)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(level or logging.INFO)
        logger.propagate = False
    return logger


def set_global_level(level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]) -> None:
    logging.getLogger().setLevel(level)
