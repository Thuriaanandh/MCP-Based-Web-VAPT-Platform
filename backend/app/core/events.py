"""In-process async EventBus for real-time WebSocket and SSE fan-out."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import AsyncIterator

from ..models.scan import ScanEvent


class ScanEventBus:
    """Pub/sub fan-out bus keyed by scan_id, with replay buffer for late subscribers."""

    def __init__(self, max_buffer_per_scan: int = 500) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[ScanEvent | None]]] = defaultdict(set)
        self._buffers: dict[str, list[ScanEvent]] = defaultdict(list)
        self._max_buffer = max_buffer_per_scan

    async def publish(self, event: ScanEvent) -> None:
        buf = self._buffers[event.scan_id]
        if len(buf) < self._max_buffer:
            buf.append(event)
        else:
            buf.pop(0)
            buf.append(event)

        for queue in list(self._subscribers.get(event.scan_id, set())):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    async def close_scan(self, scan_id: str) -> None:
        for queue in list(self._subscribers.get(scan_id, set())):
            try:
                queue.put_nowait(None)
            except asyncio.QueueFull:
                pass

    def get_history(self, scan_id: str) -> list[ScanEvent]:
        return list(self._buffers.get(scan_id, []))

    async def subscribe(self, scan_id: str, *, replay: bool = True) -> AsyncIterator[ScanEvent]:
        queue: asyncio.Queue[ScanEvent | None] = asyncio.Queue(maxsize=256)
        self._subscribers[scan_id].add(queue)
        try:
            if replay:
                for event in list(self._buffers.get(scan_id, [])):
                    yield event
            while True:
                event = await queue.get()
                if event is None:
                    break
                yield event
        finally:
            subs = self._subscribers.get(scan_id)
            if subs:
                subs.discard(queue)
                if not subs:
                    self._subscribers.pop(scan_id, None)


event_bus = ScanEventBus()
