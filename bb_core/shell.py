from __future__ import annotations

import asyncio
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from .log import get_logger

logger = get_logger(__name__)


@dataclass(slots=True)
class ToolResult:
    command: Sequence[str]
    stdout: str
    stderr: str
    exit_code: int
    output_path: Path | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


async def run_tool(
    command: Sequence[str] | str,
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
) -> ToolResult:
    """Run an external recon tool asynchronously and return captured output."""

    if isinstance(command, str):
        cmd_list = shlex.split(command)
    else:
        cmd_list = list(command)

    logger.debug("Executing tool: %s", " ".join(shlex.quote(part) for part in cmd_list))

    process = await asyncio.create_subprocess_exec(
        *cmd_list,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(cwd) if cwd else None,
        env=env,
    )

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise

    result = ToolResult(
        command=cmd_list,
        stdout=stdout_bytes.decode(errors="replace"),
        stderr=stderr_bytes.decode(errors="replace"),
        exit_code=process.returncode,
    )

    if not result.ok:
        logger.warning("Tool failed (%s): %s", result.exit_code, cmd_list[0])
    return result
