"""In-process asynchronous event bus.

Publishes structured pipeline events and fans them out to WebSocket
subscribers. A lightweight asyncio-based replacement for a full message
broker; suitable for a single-process deployment.
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, AsyncIterator

log = logging.getLogger(__name__)


class EventBus:
    """Fan-out pub/sub bus keyed by scan id."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def subscribe(self, scan_id: str) -> AsyncIterator[dict[str, Any]]:
        """Yield events for a scan until the consumer disconnects."""
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        async with self._lock:
            self._subscribers[scan_id].add(queue)
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30.0)
                    yield event
                except asyncio.TimeoutError:
                    # Keep the connection alive with a heartbeat ping.
                    yield {"type": "ping", "ts": _now()}
        finally:
            async with self._lock:
                self._subscribers[scan_id].discard(queue)
                if not self._subscribers[scan_id]:
                    self._subscribers.pop(scan_id, None)

    async def publish(self, scan_id: str, event_type: str, **payload: Any) -> None:
        """Broadcast an event to all subscribers of a scan."""
        event: dict[str, Any] = {"type": event_type, "ts": _now(), **payload}
        async with self._lock:
            subscribers = list(self._subscribers.get(scan_id, set()))
        for queue in subscribers:
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                # Drop oldest to keep the stream flowing.
                try:
                    queue.get_nowait()
                    queue.put_nowait(event)
                except Exception:  # noqa: BLE001
                    pass
        if not subscribers:
            log.debug("event for %s (no subscribers): %s", scan_id, event_type)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Singleton event bus for the app.
event_bus = EventBus()


def serialize_event(event: dict[str, Any]) -> str:
    """Serialize an event for WebSocket transport."""
    return json.dumps(event, default=str)
