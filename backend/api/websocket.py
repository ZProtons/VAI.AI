"""WebSocket endpoint for live pipeline streaming."""
from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..core.events import event_bus, serialize_event

router = APIRouter(tags=["websocket"])


@router.websocket("/ws/live/{scan_id}")
async def ws_live(scan_id: str, ws: WebSocket) -> None:
    """Stream live pipeline events for a scan to a connected client."""
    await ws.accept()
    try:
        async for event in event_bus.subscribe(scan_id):
            await ws.send_text(serialize_event(event))
    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: BLE001
        pass
