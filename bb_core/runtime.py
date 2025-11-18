import asyncio
from typing import Any, Awaitable, Callable


def ensure_event_loop() -> asyncio.AbstractEventLoop:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    return loop


def run(coro: Awaitable[Any]) -> Any:
    """Run the coroutine on the current loop, creating one if necessary."""

    loop = ensure_event_loop()
    if loop.is_running():  # pragma: no cover - handled via higher-level runners
        return asyncio.create_task(coro)
    return loop.run_until_complete(coro)
