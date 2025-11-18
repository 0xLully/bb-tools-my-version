from __future__ import annotations

import asyncio
from typing import Any, Dict

import httpx

from bb_core import get_logger, settings

logger = get_logger(__name__)


async def send_webhook(payload: Dict[str, Any], url: str | None = None) -> None:
    target = url or settings.reports_webhook_url
    if not target:
        logger.info("No webhook configured; skipping notification")
        return
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.post(target, json=payload)
        response.raise_for_status()


def notify_sync(payload: Dict[str, Any], url: str | None = None) -> None:
    try:
        asyncio.run(send_webhook(payload, url))
    except RuntimeError:  # running loop (e.g., FastAPI)
        asyncio.create_task(send_webhook(payload, url))
    except Exception as exc:
        logger.error("Webhook notification failed: %s", exc)
