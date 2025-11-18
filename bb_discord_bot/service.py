from __future__ import annotations

from bb_core import get_logger

from .bot import DiscordBotRunner

logger = get_logger(__name__)


class DiscordReconBot:
    """Thin wrapper to keep backward compatibility for the CLI runner."""

    def __init__(self) -> None:
        self._runner = DiscordBotRunner()

    def run(self) -> None:
        self._runner.run()
