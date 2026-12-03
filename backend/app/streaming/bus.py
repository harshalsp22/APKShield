"""Streaming backbone (Redpanda/Kafka-compatible) with trace IDs, topic ring buffers,
and real-time WebSocket broadcast hooks.

Topics: scan, txn, auth, loan, decisions, intel, drift
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Any, Callable
from ..config import settings

TOPICS = ("scan", "txn", "auth", "loan", "decisions", "intel", "drift")


class StreamBus:
    def __init__(self, max_per_topic: int = 1000):
        self._lock = threading.Lock()
        self._topics: dict[str, deque[dict[str, Any]]] = {t: deque(maxlen=max_per_topic) for t in TOPICS}
        self._offsets: dict[str, int] = defaultdict(int)
        self._timestamps: deque[float] = deque(maxlen=5000)
        self._ws_queues: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()
        self._kafka_producer = None
        self._kafka_checked = False

    def _maybe_kafka_producer(self):
        if self._kafka_checked or not settings.redpanda_brokers:
            return self._kafka_producer
        self._kafka_checked = True
        try:
            from kafka import KafkaProducer  # optional kafka-python
            self._kafka_producer = KafkaProducer(
                bootstrap_servers=[b.strip() for b in settings.redpanda_brokers.split(",") if b.strip()],
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                acks=1,
                request_timeout_ms=500,
            )
        except Exception:
            self._kafka_producer = None
        return self._kafka_producer

    def publish(self, topic: str, payload: dict[str, Any], trace_id: str | None = None) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        if topic not in self._topics:
            self._topics[topic] = deque(maxlen=1000)
        tid = trace_id or f"tr-{uuid.uuid4().hex[:12]}"
        now = time.time()
        with self._lock:
            offset = self._offsets[topic]
            self._offsets[topic] += 1
            event = {
                "trace_id": tid,
                "topic": topic,
                "offset": offset,
                "ts": now,
                "payload": payload,
            }
            self._topics[topic].append(event)
            self._timestamps.append(now)
            subscribers = list(self._ws_queues)

        prod = self._maybe_kafka_producer()
        if prod is not None:
            try:
                prod.send(f"apkshield.{topic}", event)
            except Exception:
                pass

        for loop, q in subscribers:
            if not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(self._safe_put, q, event)
                except Exception:
                    pass

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return event, round(elapsed_ms, 3)

    @staticmethod
    def _safe_put(q: asyncio.Queue, item: dict[str, Any]):
        if q.full():
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
        q.put_nowait(item)

    def subscribe(self) -> tuple[asyncio.AbstractEventLoop, asyncio.Queue]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=250)
        entry = (loop, q)
        with self._lock:
            self._ws_queues.add(entry)
        return entry

    def unsubscribe(self, entry: tuple[asyncio.AbstractEventLoop, asyncio.Queue]):
        with self._lock:
            self._ws_queues.discard(entry)

    def recent(self, topic: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            if topic:
                items = list(self._topics.get(topic, []))
            else:
                items = []
                for q in self._topics.values():
                    items.extend(q)
                items.sort(key=lambda e: e["ts"])
            return items[-limit:]

    def stats(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            recent_10s = sum(1 for ts in self._timestamps if now - ts <= 10.0)
            recent_2s = sum(1 for ts in self._timestamps if now - ts <= 2.0)
            return {
                "backend": "redpanda" if self._kafka_producer is not None else "in-memory-redpanda-compat",
                "offsets": dict(self._offsets),
                "total_events": sum(self._offsets.values()),
                "events_per_sec_2s": round(recent_2s / 2.0, 2),
                "events_per_sec_10s": round(recent_10s / 10.0, 2),
                "ws_clients": len(self._ws_queues),
            }

    def reset(self):
        with self._lock:
            for q in self._topics.values():
                q.clear()
            self._offsets.clear()
            self._timestamps.clear()


bus = StreamBus()
