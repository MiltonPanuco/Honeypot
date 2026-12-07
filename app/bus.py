"""Bus de eventos en memoria (pub/sub) para empujar eventos a los WebSockets."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

log = logging.getLogger(__name__)


class EventBus:
    """Cada suscriptor recibe su propia cola. Si un cliente es lento, se descartan
    eventos para ese cliente en lugar de bloquear al honeypot."""

    def __init__(self, max_queue: int = 1000) -> None:
        self._subs: set[asyncio.Queue[dict[str, Any]]] = set()
        self._max_queue = max_queue

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._max_queue)
        self._subs.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subs.discard(q)

    def publish(self, event: dict[str, Any]) -> None:
        for q in list(self._subs):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                log.debug("Cola de suscriptor llena, evento descartado")

    @property
    def subscribers(self) -> int:
        return len(self._subs)
