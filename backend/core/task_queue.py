"""Async task runner.

Runs scan pipelines as asyncio background tasks. For a single-process
deployment this is the simplest reliable option; swap for Celery + Redis
if scaling across workers is needed.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Coroutine

log = logging.getLogger(__name__)


class TaskRunner:
    """Owns long-running asyncio tasks (scan pipelines)."""

    def __init__(self) -> None:
        self._tasks: dict[str, asyncio.Task] = {}

    def start(self, scan_id: str, coro: Coroutine[Any, Any, Any]) -> None:
        """Schedule a coroutine under a scan id."""
        self.cancel(scan_id)  # replace any existing task for this scan
        task = asyncio.create_task(coro, name=f"scan-{scan_id}")
        self._tasks[scan_id] = task

        def _done(t: asyncio.Task) -> None:
            self._tasks.pop(scan_id, None)
            if not t.cancelled():
                exc = t.exception()
                if exc:
                    log.error("scan task %s failed: %s", scan_id, exc)

        task.add_done_callback(_done)

    def cancel(self, scan_id: str) -> bool:
        """Cancel the running task for a scan, if any."""
        task = self._tasks.get(scan_id)
        if task and not task.done():
            task.cancel()
            return True
        return False

    def is_running(self, scan_id: str) -> bool:
        task = self._tasks.get(scan_id)
        return bool(task and not task.done())


task_runner = TaskRunner()
