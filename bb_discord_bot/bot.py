from __future__ import annotations

import asyncio
import textwrap
import time
from typing import Awaitable, Callable

import discord
from discord import app_commands

from bb_core import get_logger, settings

from .recon_pipeline import ReconPipeline

logger = get_logger(__name__)

ProgressHook = Callable[[str, str, str | None], Awaitable[None]]


class ReconClient(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.none()
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self) -> None:
        self.tree.add_command(scan_command)
        guild_id = settings.discord_guild_id
        if guild_id:
            guild = discord.Object(id=guild_id)
            self.tree.copy_global_to(guild=guild)
            await self.tree.sync(guild=guild)
            logger.info("Slash commands synced to guild %s", guild_id)
        else:
            await self.tree.sync()
            logger.info("Slash commands synced globally (may take an hour)")


def build_embed(stage: str, status: str, details: str | None) -> discord.Embed:
    desc = details or "Working..."
    embed = discord.Embed(title=f"{stage.title()} — {status}", description=desc)
    embed.set_footer(text="Bug Bounty Toolkit Recon")
    return embed


@app_commands.command(name="scan", description="Run automated recon on a target URL")
@app_commands.describe(target_url="The URL or domain to scan")
async def scan_command(interaction: discord.Interaction, target_url: str) -> None:
    if not settings.discord_token:
        await interaction.response.send_message(
            "Server misconfigured: missing DISCORD_TOKEN in environment.", ephemeral=True
        )
        return

    await interaction.response.defer(ephemeral=True, thinking=True)

    async def progress(stage: str, status: str, details: str | None) -> None:
        now = time.monotonic()
        if not hasattr(progress, "_last") or now - progress._last > 1.5:  # type: ignore[attr-defined]
            progress._last = now  # type: ignore[attr-defined]
            await interaction.followup.send(embed=build_embed(stage, status, details), ephemeral=True)

    pipeline = ReconPipeline(target_url, progress_cb=progress)
    try:
        summary_path, archive_path, _ = await pipeline.run()
    except Exception as exc:
        logger.exception("Recon pipeline failed")
        await interaction.followup.send(f"Scan failed: {exc}", ephemeral=True)
        return

    summary_text = summary_path.read_text()
    text_preview = textwrap.shorten(summary_text, width=1800, placeholder="... (see attachment)")
    await interaction.followup.send(
        content=f"Recon complete for `{target_url}`. Summary:\n```json\n{text_preview}\n```",
        file=discord.File(archive_path, filename=archive_path.name),
        ephemeral=False,
    )


class DiscordBotRunner:
    def __init__(self) -> None:
        if not settings.discord_token:
            raise RuntimeError("DISCORD_TOKEN missing; cannot start Discord bot")
        self.client = ReconClient()

    def run(self) -> None:
        logger.info("Starting Discord bot...")
        self.client.run(settings.discord_token)

    async def start_async(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self.run)
